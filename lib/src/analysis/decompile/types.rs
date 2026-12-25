use super::*;

impl<'a> Decomp<'a> {
    pub(super) fn noteLocal(&mut self, c: i64, addrs: &[u64]) {
        let out = self.localRefs.entry(c).or_default();

        for a in addrs {
            if *a != 0 {
                out.insert(*a);
            }
        }
    }

    pub(super) fn noteParam(&mut self, i: u32, addrs: &[u64]) {
        let out = self.paramRefs.entry(i).or_default();

        for a in addrs {
            if *a != 0 {
                out.insert(*a);
            }
        }
    }

    pub(super) fn noteGlobal(&mut self, a: u64, size: u8, isString: bool, addrs: &[u64]) {
        let g = self.globalUses.entry(a).or_default();

        if isString {
            g.isString = true;
        } else if size > g.size {
            g.size = size;
        }

        for addr in addrs {
            if *addr != 0 {
                g.addrs.insert(*addr);
            }
        }
    }

    pub(super) fn analyzeUsage(&mut self, stmtsOut: &[Vec<TrackedStmt>], edgeOut: &[HashMap<usize, Vec<TrackedStmt>>], terms: &[Term]) {
        let (accesses, stackVars) = crate::analysis::ir::stackAccesses(self.f, &self.a.parsed);
        let mut anyOffsets: HashSet<i64> = HashSet::new();
        let mut realOffsets: HashSet<i64> = HashSet::new();

        for acc in &accesses {
            anyOffsets.insert(acc.offset);
            let isPushPop = self.f.insns.binary_search_by_key(&acc.address, |i| i.address).ok()
                .map(|idx| matches!(self.f.insns[idx].op, Op::Push | Op::Pop)).unwrap_or(false);
            if isPushPop {
                continue;
            }
            realOffsets.insert(acc.offset);
            let sz = if acc.size == 0 { self.ptr as u8 } else { acc.size };
            let e = self.localSizes.entry(acc.offset).or_insert(0);

            if sz > *e {
                *e = sz;
            }
        }

        for c in &stackVars {
            if realOffsets.contains(c) {
                self.localSizes.entry(*c).or_insert(self.ptr as u8);
            }
        }

        for c in &self.f.frame.offsets {
            if !anyOffsets.contains(c) || realOffsets.contains(c) {
                self.localSizes.entry(*c).or_insert(self.ptr as u8);
            }
        }

        for list in stmtsOut {
            for t in list {
                let addrs = t.addrs.clone();
                self.walkStmt(&t.stmt, &addrs);
            }
        }

        for map in edgeOut {
            for list in map.values() {
                for t in list {
                    let addrs = t.addrs.clone();
                    self.walkStmt(&t.stmt, &addrs);
                }
            }
        }

        for (bi, t) in terms.iter().enumerate() {
            let expr = match t {
                Term::Cond(e, _, _) | Term::Switch(e, _, _) => Some(e),
                _ => None,
            };
            if let Some(e) = expr {
                let mut addrs: Vec<u64> = self.blockTermAddrs.get(bi).copied().flatten().into_iter().collect();

                if let Some(condAddrs) = self.blockCondAddrs.get(bi) {
                    for a in condAddrs {
                        if !addrs.contains(a) {
                            addrs.push(*a);
                        }
                    }
                }
                self.walkExpr(e, &addrs);
            }
        }
    }

    pub(super) fn walkStmt(&mut self, s: &Stmt, addrs: &[u64]) {
        match s {
            Stmt::Assign(lv, e) => {
                match lv {
                    LVal::Frame(c) => {
                        self.noteLocal(*c, addrs);
                        self.localSizes.entry(*c).or_insert(0);
                    }
                    LVal::Global(a) => {
                        let sz = self.exprWidth(e);
                        self.noteGlobal(*a, sz, false, addrs);
                    }
                    LVal::Mem(m, sz) => self.walkAddress(m, *sz, addrs),
                    LVal::Named(n) => {
                        if self.tempNames.contains(n) {
                            let refs = self.tempRefs.entry(n.clone()).or_default();

                            for a in addrs {
                                refs.insert(*a);
                            }
                        }
                    }
                }

                self.walkExpr(e, addrs);
            }
            Stmt::Call(_, args) => {
                for a in args {
                    self.walkExpr(a, addrs);
                }
            }
            Stmt::CallIndirect(target, args) => {
                self.walkExpr(target, addrs);
                for a in args {
                    self.walkExpr(a, addrs);
                }
            }
            Stmt::Return(Some(e)) => self.walkExpr(e, addrs),
            Stmt::If(c, inner) => {
                self.walkExpr(c, addrs);

                for s in inner {
                    self.walkStmt(s, addrs);
                }
            }
            _ => {}
        }
    }

    pub(super) fn walkExpr(&mut self, e: &Expr, addrs: &[u64]) {
        match e {
            Expr::Deref(inner, size) => self.walkAddress(inner, *size, addrs),
            Expr::FpMem(a) => {
                self.fpDepth += 1;
                self.walkExpr(a, addrs);
                self.fpDepth -= 1;
            }
            Expr::Local(c) => {
                self.localSizes.entry(*c).or_insert(0);
                self.noteLocal(*c, addrs);
            }
            Expr::Param(i) => {
                if self.narrowDepth == 0 {
                    self.paramFull.insert(*i);
                }
                self.noteParam(*i, addrs);
            }
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(e) {
                    self.noteParam(i, addrs);
                }
            }
            Expr::Global(a) => self.noteGlobal(*a, 0, false, addrs),
            Expr::Str(a) => self.noteGlobal(*a, 0, true, addrs),
            Expr::Reg(n) => {
                if self.tempNames.contains(n) {
                    let refs = self.tempRefs.entry(n.clone()).or_default();

                    for a in addrs {
                        refs.insert(*a);
                    }
                }
            }
            Expr::Sx(a) => {
                self.markSigned(a);
                self.sxDepth += 1;
                self.walkExpr(a, addrs);
                self.sxDepth -= 1;
            }
            Expr::Zx(a) => {
                self.markUnsigned(a);
                self.walkExpr(a, addrs);
            }
            Expr::Trunc(w, a) => {
                self.noteExprWidth(a, *w);
                self.narrowDepth += 1;
                self.walkExpr(a, addrs);
                self.narrowDepth -= 1;
            }
            Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) => self.walkExpr(a, addrs),
            Expr::FpBin(_, _, a, b) => {
                self.fpDepth += 1;
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
                self.fpDepth -= 1;
            }
            Expr::FpUn(_, _, a)
            | Expr::FpConv(_, a)
            | Expr::FpToInt { inner: a, .. } => {
                self.fpDepth += 1;
                self.walkExpr(a, addrs);
                self.fpDepth -= 1;
            }
            Expr::FpFromInt { int_w, signed, inner: a, .. } => {
                if *signed { self.markSigned(a); } else { self.markUnsigned(a); }
                self.noteExprWidth(a, *int_w);
                self.markScalarIntParams(a);
                self.walkExpr(a, addrs);
            }
            Expr::Sar(a, b) => {
                self.markSigned(a);
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
            }
            Expr::Shr(a, b) => {
                self.markUnsigned(a);
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
            }
            Expr::Div(signed, a, b) | Expr::Mod(signed, a, b) => {
                if *signed {
                    self.markSigned(a);
                    self.markSigned(b);
                } else {
                    self.markUnsigned(a);
                    self.markUnsigned(b);
                }
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
            }
            Expr::Cmp(op, a, b) => {
                if op.starts_with('u') {
                    self.markUnsigned(a);
                    self.markUnsigned(b);
                } else if matches!(*op, "<" | "<=" | ">" | ">=") {
                    self.markSigned(a);
                    self.markSigned(b);
                }
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
            }
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) => {
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
            }
            Expr::Cond(a, b, c) => {
                self.walkExpr(a, addrs);
                self.walkExpr(b, addrs);
                self.walkExpr(c, addrs);
            }
            Expr::Call(_, args) => {
                for a in args {
                    self.walkExpr(a, addrs);
                }
            }
            Expr::CallIndirect(target, args) => {
                self.walkExpr(target, addrs);
                for a in args {
                    self.walkExpr(a, addrs);
                }
            }
            _ => {}
        }
    }

    pub(super) fn markScalarIntParams(&mut self, e: &Expr) {
        match e {
            Expr::Param(i) => { self.paramScalarInt.insert(*i); }
            Expr::FpMem(a) | Expr::Trunc(_, a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) => self.markScalarIntParams(a),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) => {
                self.markScalarIntParams(a);
                self.markScalarIntParams(b);
            }
            Expr::Cond(_, a, b) => {
                self.markScalarIntParams(a);
                self.markScalarIntParams(b);
            }
            _ => {}
        }
    }

    pub(super) fn noteExprWidth(&mut self, e: &Expr, w: u8) {
        if w == 0 || w > 8 {
            return;
        }
        match e {
            Expr::Param(i) => {
                let ent = self.paramSizes.entry(*i).or_insert(0);
                if w > *ent { *ent = w; }
            }
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(e) {
                    let ent = self.paramSizes.entry(i).or_insert(0);
                    if w > *ent { *ent = w; }
                }
            }
            Expr::Trunc(_, a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) => self.noteExprWidth(a, w),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) => {
                self.noteExprWidth(a, w);
                self.noteExprWidth(b, w);
            }
            _ => {}
        }
    }

    pub(super) fn markSigned(&mut self, e: &Expr) {
        match e {
            Expr::Deref(inner, size) => self.markSignedAddr(inner, *size),
            Expr::Local(c) => {
                self.localSigned.insert(*c);
                self.localUnsigned.remove(c);
            }
            Expr::Param(i) => {
                self.paramSigned.insert(*i);
                self.paramUnsigned.remove(i);
            }
            Expr::Reg(n) => {
                if self.tempNames.contains(n) {
                    self.tempSigned.insert(n.clone());
                    self.tempUnsigned.remove(n);
                } else if let Some(t) = self.tempTypes.get_mut(n) {
                    t.signed = true;
                    t.typeName = intTypeName(t.size, true);
                }
            }
            Expr::Trunc(w, a) => {
                let narrowLoad = matches!(a.as_ref(), Expr::Deref(_, sz) if *sz > 0 && *sz < *w);
                if !narrowLoad {
                    self.markSigned(a);
                }
            }
            Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) => self.markSigned(a),
            Expr::Add(a, _) | Expr::Sub(a, _) | Expr::Mul(a, _) | Expr::And(a, _) | Expr::Or(a, _) | Expr::Xor(a, _) | Expr::Sar(a, _) => self.markSigned(a),
            Expr::Cond(_, a, b) => {
                self.markSigned(a);
                self.markSigned(b);
            }
            _ => {}
        }
    }

    pub(super) fn markUnsigned(&mut self, e: &Expr) {
        match e {
            Expr::Deref(inner, size) => self.markUnsignedAddr(inner, *size),
            Expr::Local(c) => {
                self.localUnsigned.insert(*c);
                self.localSigned.remove(c);
            }
            Expr::Param(i) => {
                self.paramUnsigned.insert(*i);
                self.paramSigned.remove(i);
            }
            Expr::Reg(n) => {
                if self.tempNames.contains(n) {
                    self.tempUnsigned.insert(n.clone());
                    self.tempSigned.remove(n);
                } else if let Some(t) = self.tempTypes.get_mut(n) {
                    t.signed = false;
                    t.typeName = intTypeName(t.size, false);
                }
            }
            Expr::Trunc(_, a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) => self.markUnsigned(a),
            Expr::Add(a, _) | Expr::Sub(a, _) | Expr::Mul(a, _) | Expr::And(a, _) | Expr::Or(a, _) | Expr::Xor(a, _) | Expr::Shr(a, _) => self.markUnsigned(a),
            Expr::Cond(_, a, b) => {
                self.markUnsigned(a);
                self.markUnsigned(b);
            }
            _ => {}
        }
    }

    pub(super) fn markSignedAddr(&mut self, e: &Expr, size: u8) {
        match e {
            Expr::Local(c) => {
                self.localSigned.insert(*c);
                self.localUnsigned.remove(c);
            }
            Expr::Param(i) => {
                self.paramSigned.insert(*i);
                self.paramUnsigned.remove(i);
            }
            Expr::Global(a) => {
                if let Some(g) = self.globalUses.get_mut(a) {
                    g.signed = true;
                }
            }
            Expr::Trunc(_, a) => self.markSignedAddr(a, size),
            Expr::Add(a, b) => {
                if constI64(b).is_some() {
                    self.markSignedAddr(a, size);
                } else if constI64(a).is_some() {
                    self.markSignedAddr(b, size);
                } else {
                    self.markSignedAddr(a, size);
                    self.markSignedAddr(b, size);
                }
            }
            Expr::Sub(a, _) => self.markSignedAddr(a, size),
            Expr::Deref(inner, _) => self.markSignedAddr(inner, size),
            other => self.markSigned(other),
        }
    }

    pub(super) fn markUnsignedAddr(&mut self, e: &Expr, size: u8) {
        match e {
            Expr::Local(c) => {
                self.localUnsigned.insert(*c);
                self.localSigned.remove(c);
            }
            Expr::Param(i) => {
                self.paramUnsigned.insert(*i);
                self.paramSigned.remove(i);
            }
            Expr::Global(a) => {
                if let Some(g) = self.globalUses.get_mut(a) {
                    g.signed = false;
                }
            }
            Expr::Trunc(_, a) => self.markUnsignedAddr(a, size),
            Expr::Add(a, b) => {
                if constI64(b).is_some() {
                    self.markUnsignedAddr(a, size);
                } else if constI64(a).is_some() {
                    self.markUnsignedAddr(b, size);
                } else {
                    self.markUnsignedAddr(a, size);
                    self.markUnsignedAddr(b, size);
                }
            }
            Expr::Sub(a, _) => self.markUnsignedAddr(a, size),
            Expr::Deref(inner, _) => self.markUnsignedAddr(inner, size),
            other => self.markUnsigned(other),
        }
    }

    pub(super) fn tempAddr(&mut self, n: &str, elem: u8, addrs: &[u64]) {
        if !self.tempNames.contains(n) {
            return;
        }
        let ent = self.tempPointer.entry(n.to_string()).or_insert(elem);

        if (*ent == 0 || *ent > 8) && elem <= 8 {
            *ent = elem;
        } else if elem == 8 && *ent != 8 {
            *ent = elem;
        }
        let refs = self.tempRefs.entry(n.to_string()).or_default();

        for a in addrs {
            if *a != 0 {
                refs.insert(*a);
            }
        }
    }

    pub(super) fn tempField(&mut self, n: &str, off: i64, sz: u8, addrs: &[u64]) {
        if !self.tempNames.contains(n) {
            return;
        }
        if off > 0 {
            let f = self.tempFields.entry(n.to_string()).or_default();
            let e = f.entry(off).or_insert(0);

            if sz > *e {
                *e = sz;
            }
        }
        let refs = self.tempRefs.entry(n.to_string()).or_default();

        for a in addrs {
            if *a != 0 {
                refs.insert(*a);
            }
        }
    }

    pub(super) fn pointerAddr(&mut self, inner: &Expr, loadSize: u8, elemSize: u8, addrs: &[u64]) {
        let elem = if elemSize == 0 || elemSize > 8 { self.ptr as u8 } else { elemSize };

        match inner {
            Expr::Local(c) => {
                let ent = self.localPointer.entry(*c).or_insert(elem);

                if (*ent == 0 || *ent > 8) && elem <= 8 {
                    *ent = elem;
                } else if elem == 8 && *ent != 8 {
                    *ent = elem;
                }

                let sz = self.localSizes.entry(*c).or_insert(0);

                if loadSize > *sz {
                    *sz = loadSize;
                }

                self.noteLocal(*c, addrs);
            }
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(inner) {
                    let ent = if self.fpDepth > 0 {
                        self.fpParamPointer.entry(i).or_insert(elem)
                    } else {
                        self.paramPointer.entry(i).or_insert(elem)
                    };

                    if (*ent == 0 || *ent > 8) && elem <= 8 {
                        *ent = elem;
                    } else if elem == 8 && *ent != 8 {
                        *ent = elem;
                    }
                    self.noteParam(i, addrs);
                }
            }
            Expr::Reg(n) => self.tempAddr(n, elem, addrs),
            Expr::Deref(inner2, psz) => self.pointerAddr(inner2, *psz, elem, addrs),
            Expr::Add(a, b) => {
                if let Some(off) = constI64(b) {
                    self.fieldAccess(a, off, loadSize, addrs);
                    self.walkExpr(b, addrs);
                } else if let Some(off) = constI64(a) {
                    self.fieldAccess(b, off, loadSize, addrs);
                    self.walkExpr(a, addrs);
                } else if let Some(scale) = scaleOf(b) {
                    self.arrayAccess(a, scale, elem, addrs);
                    self.walkExpr(b, addrs);
                } else if let Some(scale) = scaleOf(a) {
                    self.arrayAccess(b, scale, elem, addrs);
                    self.walkExpr(a, addrs);
                } else {
                    self.walkExpr(inner, addrs);
                }
            }
            Expr::Sub(a, b) => {
                if let Some(off) = constI64(b) {
                    self.fieldAccess(a, -off, loadSize, addrs);
                    self.walkExpr(b, addrs);
                } else {
                    self.walkExpr(inner, addrs);
                }
            }
            Expr::Global(a) => {
                let g = self.globalUses.entry(*a).or_default();
                g.pointerElem = Some(elem);
                g.isPointer = true;
                self.noteGlobal(*a, loadSize, false, addrs);
            }
            Expr::Str(a) => self.noteGlobal(*a, 0, true, addrs),
            other => self.walkExpr(other, addrs),
        }
    }

    pub(super) fn noteFieldSign(&mut self, off: i64, sz: u8) {
        if off == 0 || sz == 0 || sz >= 4 {
            return;
        }
        if self.sxDepth > 0 {
            self.fieldSigned.insert((off, sz));
        } else {
            self.fieldUnsigned.insert((off, sz));
        }
    }

    pub(super) fn paramField(&mut self, i: u32, off: i64, sz: u8, addrs: &[u64]) {
        self.noteFieldSign(off, sz);
        if self.fpDepth > 0 {
            let ent = self.fpParamPointer.entry(i).or_insert(sz);
            if sz > *ent { *ent = sz; }
            self.noteParam(i, addrs);
            return;
        }
        let ent = self.paramPointer.entry(i).or_insert(sz);

        if sz > *ent {
            *ent = sz;
        }
        if off != 0 {
            let f = self.paramFields.entry(i).or_default();
            let e = f.entry(off).or_insert(0);

            if sz > *e {
                *e = sz;
            }
        }

        self.noteParam(i, addrs);
    }

    pub(super) fn fieldAccess(&mut self, base: &Expr, off: i64, size: u8, addrs: &[u64]) {
        let sz = if size == 0 { self.ptr as u8 } else { size };

        match base {
            Expr::Local(c) => {
                let ent = self.localSizes.entry(*c).or_insert(0);

                if sz > *ent {
                    *ent = sz;
                }

                self.noteLocal(*c, addrs);

                if off != 0 {
                    self.noteFieldSign(off, sz);
                    let f = self.fieldAccesses.entry(*c).or_default();
                    let e = f.entry(off).or_insert(0);

                    if sz > *e {
                        *e = sz;
                    }

                    let m = self.arrayMaxOffset.entry(*c).or_insert(0);
                    let end = off.saturating_add(sz as i64);

                    if end > *m {
                        *m = end;
                    }
                }
            }
            Expr::Param(i) => self.paramField(*i, off, sz, addrs),
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(base) {
                    self.paramField(i, off, sz, addrs);
                }
            }
            Expr::Global(a) => {
                if off != 0 {
                    self.noteFieldSign(off, sz);
                }
                let g = self.globalUses.entry(*a).or_default();
                g.pointerElem = Some(sz);

                if off != 0 {
                    let e = g.fields.entry(off).or_insert(0);

                    if sz > *e {
                        *e = sz;
                    }
                }
                self.noteGlobal(*a, sz, false, addrs);
            }
            Expr::Deref(inner, psz) => {
                let pe = if *psz == 0 { sz } else { *psz };
                self.noteFieldSign(off, sz);
                match inner.as_ref() {
                    Expr::Local(c) => {
                        if off != 0 {
                            let f = self.fieldAccesses.entry(*c).or_default();
                            let e = f.entry(off).or_insert(0);
                            if sz > *e { *e = sz; }
                        }
                        self.pointerAddr(inner, self.ptr as u8, pe, addrs);
                    }
                    Expr::Global(a) => {
                        let g = self.globalUses.entry(*a).or_default();
                        if off != 0 {
                            let e = g.fields.entry(off).or_insert(0);
                            if sz > *e { *e = sz; }
                        }
                        g.isPointer = true;
                        self.pointerAddr(inner, self.ptr as u8, pe, addrs);
                    }
                    _ => self.pointerAddr(inner, self.ptr as u8, pe, addrs),
                }
            }
            Expr::Reg(n) => {
                self.tempAddr(n, sz, addrs);
                self.tempField(n, off, sz, addrs);
            }
            other => self.walkExpr(other, addrs),
        }
    }

    pub(super) fn arrayAccess(&mut self, base: &Expr, scale: u64, size: u8, addrs: &[u64]) {
        let elem = if scale > 0 && scale <= 8 {
            scale as u8
        } else if size > 0 {
            size
        } else {
            self.ptr as u8
        };

        match base {
            Expr::Local(c) => {
                self.arrayBases.entry(*c).or_insert(ArrayType { elemSize: elem, len: 0 });
                self.arrayIndexed.insert(*c);
                let ent = self.localSizes.entry(*c).or_insert(0);

                if elem > *ent {
                    *ent = elem;
                }

                self.noteLocal(*c, addrs);
            }
            Expr::Param(i) => {
                let ent = if self.fpDepth > 0 {
                    self.fpParamPointer.entry(*i).or_insert(elem)
                } else {
                    self.paramPointer.entry(*i).or_insert(elem)
                };

                if elem > *ent {
                    *ent = elem;
                }

                self.noteParam(*i, addrs);
            }
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(base) {
                    let ent = if self.fpDepth > 0 {
                        self.fpParamPointer.entry(i).or_insert(elem)
                    } else {
                        self.paramPointer.entry(i).or_insert(elem)
                    };

                    if elem > *ent {
                        *ent = elem;
                    }
                    self.noteParam(i, addrs);
                }
            }
            Expr::Global(a) => {
                let g = self.globalUses.entry(*a).or_default();
                g.pointerElem = Some(elem);
                self.noteGlobal(*a, elem, false, addrs);
            }
            Expr::Deref(inner, psz) => self.pointerAddr(inner, *psz, elem, addrs),
            Expr::Reg(n) => self.tempAddr(n, elem, addrs),
            other => self.walkExpr(other, addrs),
        }
    }

    pub(super) fn walkAddress(&mut self, e: &Expr, size: u8, addrs: &[u64]) {
        let sz = if size == 0 { self.ptr as u8 } else { size };

        match e {
            Expr::FpMem(a) => {
                self.fpDepth += 1;
                self.walkAddress(a, size, addrs);
                self.fpDepth -= 1;
            }
            Expr::Local(c) => {
                let ent = self.localSizes.entry(*c).or_insert(0);

                if sz > *ent {
                    *ent = sz;
                }

                self.noteLocal(*c, addrs);
            }
            Expr::StackArg(_) => {
                if let Some(i) = self.paramIndexOf(e) {
                    self.paramField(i, 0, sz, addrs);
                }
            }
            Expr::Param(i) => {
                let ent = if self.fpDepth > 0 {
                    self.fpParamPointer.entry(*i).or_insert(sz)
                } else {
                    self.paramPointer.entry(*i).or_insert(sz)
                };

                if sz > *ent {
                    *ent = sz;
                }

                self.noteParam(*i, addrs);
            }
            Expr::Global(a) => self.noteGlobal(*a, sz, false, addrs),
            Expr::Str(a) => self.noteGlobal(*a, 0, true, addrs),
            Expr::Reg(n) => self.tempAddr(n, sz, addrs),
            Expr::Deref(inner, psz) => self.pointerAddr(inner, *psz, sz, addrs),
            Expr::Add(a, b) => {
                if let Some(off) = constI64(b) {
                    self.fieldAccess(a, off, sz, addrs);
                    self.walkExpr(b, addrs);
                } else if let Some(off) = constI64(a) {
                    self.fieldAccess(b, off, sz, addrs);
                    self.walkExpr(a, addrs);
                } else if let Some(scale) = scaleOf(b) {
                    self.arrayAccess(a, scale, sz, addrs);
                    self.walkExpr(b, addrs);
                } else if let Some(scale) = scaleOf(a) {
                    self.arrayAccess(b, scale, sz, addrs);
                    self.walkExpr(a, addrs);
                } else {
                    self.walkExpr(e, addrs);
                }
            }
            Expr::Sub(a, b) => {
                if let Some(off) = constI64(b) {
                    self.fieldAccess(a, -off, sz, addrs);
                    self.walkExpr(b, addrs);
                } else {
                    self.walkExpr(e, addrs);
                }
            }
            _ => self.walkExpr(e, addrs),
        }
    }

    pub(super) fn exprWidth(&self, e: &Expr) -> u8 {
        match e {
            Expr::Const(_) => 0,
            Expr::Global(_) | Expr::Str(_) | Expr::StackArg(_) | Expr::Sp => self.ptr as u8,
            Expr::Local(c) => self.localTypes.get(c).map(|t| if t.size == 0 { self.ptr as u8 } else { t.size }).unwrap_or(self.ptr as u8),
            Expr::Param(i) => self.paramTypes.get(i).map(|t| if t.size == 0 { self.ptr as u8 } else { t.size })
                .or_else(|| self.paramSizes.get(i).copied().filter(|s| *s > 0)).unwrap_or(self.ptr as u8),
            Expr::Reg(n) => self.tempTypes.get(n).map(|t| if t.size == 0 { self.ptr as u8 } else { t.size }).unwrap_or(self.ptr as u8),
            Expr::Deref(_, size) => if *size == 0 { self.ptr as u8 } else { *size },
            Expr::FpMem(a) => self.exprWidth(a),
            Expr::Trunc(w, _) => if *w == 0 { self.ptr as u8 } else { *w },
            Expr::FpBin(_, w, _, _) | Expr::FpUn(_, w, _) | Expr::FpConv(w, _) => *w,
            Expr::FpFromInt { fp_w, .. } => *fp_w,
            Expr::FpToInt { int_w, .. } => *int_w,
            Expr::FpConst(w, _) => *w,
            Expr::Zx(_) | Expr::Sx(_) | Expr::Not(_) | Expr::BitNot(_) | Expr::Neg(_) | Expr::Cmp(_, _, _) | Expr::Cond(_, _, _) | Expr::Call(_, _) | Expr::CallIndirect(_, _) => self.ptr as u8,
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) => self.exprWidth(a).max(self.exprWidth(b)),
        }
    }

    pub(super) fn typeNameIsUnsigned(t: &str) -> bool {
        let l = t.to_ascii_lowercase();
        l.starts_with("uint") || l.starts_with("unsigned") || l.starts_with("size_t")
            || (l.contains("size_t") && !l.contains("ssize_t"))
    }

    pub(super) fn scalarVarType(&self, size: u8, signed: bool, unsigned: bool) -> VarType {
        let w = if size == 0 || size > 8 { self.ptr as u8 } else { size };
        let name = if w == 8 {
            if unsigned { "uint64_t".into() } else { "int64_t".into() }
        } else {
            intTypeName(w, signed && !unsigned)
        };
        VarType { typeName: name, size: w, pointer: false, signed: signed && !unsigned, array: None, fields: Vec::new() }
    }

        fn registerStruct(&mut self, name: &str, fields: &[(i64, u8)], signed: bool) {
        if fields.len() < 2 || self.structs.contains_key(name) { return; }
        let end = fields.iter().map(|(o, s)| o.saturating_add(*s as i64)).max().unwrap_or(0).max(0) as u32;
        let align = fields.iter().map(|(_, s)| (*s as u32).clamp(1, 8)).max().unwrap_or(1);
        let size = ((end + align - 1) / align) * align;
        let list: Vec<PseudoField> = fields.iter().map(|(o, s)| {
            let key = (*o, *s);
            let fsigned = if self.fieldUnsigned.contains(&key) {
                false
            } else if self.fieldSigned.contains(&key) {
                true
            } else {
                signed
            };
            PseudoField { offset: *o, size: *s, typeName: intTypeName(*s, fsigned) }
        }).collect();
        self.structs.insert(name.to_string(), PseudoStruct { name: name.to_string(), size, fields: list });
    }

    pub(super) fn typeForExpr(&self, e: &Expr, ptrSize: u8) -> VarType {
        let default = VarType { typeName: "int64_t".into(), size: ptrSize, pointer: false, signed: false, array: None, fields: Vec::new() };
        match e {
            Expr::Param(i) => self.paramTypes.get(i).cloned().unwrap_or(default),
            Expr::Reg(n) => {
                if let Some(t) = self.tempTypes.get(n) {
                    t.clone()
                } else if n.starts_with("xmm") || n.starts_with('q') && n[1..].chars().all(|c| c.is_ascii_digit()) {
                    fpVarType(16)
                } else if n.starts_with("ymm") {
                    fpVarType(32)
                } else {
                    default
                }
            }
            Expr::FpBin(_, w, _, _) | Expr::FpUn(_, w, _) | Expr::FpConv(w, _) => fpVarType(*w),
            Expr::FpFromInt { fp_w, .. } => fpVarType(*fp_w),
            Expr::FpToInt { int_w, signed, .. } => self.scalarVarType(*int_w, *signed, !*signed),
            Expr::FpConst(w, _) => fpVarType(*w),
            Expr::Call(name, _) => self.callReturnTypes.get(name).cloned().unwrap_or(default),
            Expr::CallIndirect(_, _) => default,
            Expr::Sx(_) => self.scalarVarType(ptrSize, true, false),
            Expr::Zx(_) => self.scalarVarType(ptrSize, false, true),
            Expr::Trunc(w, a) => {
                let unsigned = self.exprUnsigned(a);
                let signed = self.exprSigned(a);
                self.scalarVarType(*w, signed, unsigned)
            }
            Expr::Div(signed, a, b) | Expr::Mod(signed, a, b) => {
                let w = self.exprWidth(a).max(self.exprWidth(b));
                self.scalarVarType(w, *signed, !*signed)
            }
            Expr::FpMem(a) => {
                if let Expr::Deref(_, size) = a.as_ref() {
                    let sz = if *size == 0 { ptrSize } else { *size };
                    if sz == 4 || sz == 8 {
                        return fpVarType(sz);
                    }
                }
                self.typeForExpr(a, ptrSize)
            }
            Expr::Deref(inner, size) => {
                let sz = if *size == 0 { ptrSize } else { *size };
                let signed = self.addressSigned(inner);
                let unsigned = self.addressUnsigned(inner);
                self.scalarVarType(sz, signed, unsigned)
            }
            Expr::Cond(_, a, b) => {
                let ta = self.typeForExpr(a, ptrSize);
                let tb = self.typeForExpr(b, ptrSize);
                if ta.pointer && tb.pointer { ta } else if ta.size >= tb.size && ta.pointer == tb.pointer { ta } else {
                    let w = self.exprWidth(e);
                    let w = if w == 0 || w > 8 { ptrSize } else { w };
                    let signed = ta.signed || tb.signed;
                    let unsigned = (!signed) && (ta.typeName.starts_with("uint") || tb.typeName.starts_with("uint"));
                    self.scalarVarType(w, signed, unsigned)
                }
            }
            _ => {
                let w = self.exprWidth(e);
                let w = if w == 0 || w > 8 { ptrSize } else { w };
                self.scalarVarType(w, self.exprSigned(e), self.exprUnsigned(e))
            }
        }
    }

    pub(super) fn exprSigned(&self, e: &Expr) -> bool {
        match e {
            Expr::Sx(_) => true,
            Expr::Zx(_) | Expr::Cmp(_, _, _) => false,
            Expr::Shr(_, _) => false,
            Expr::Sar(_, _) => true,
            Expr::Trunc(_, a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::FpMem(a) => self.exprSigned(a),
            Expr::Div(s, _, _) | Expr::Mod(s, _, _) => *s,
            Expr::Reg(n) => self.tempTypes.get(n).map(|t| t.signed).unwrap_or_else(|| self.tempSigned.contains(n)),
            Expr::Param(i) => self.paramTypes.get(i).map(|t| t.signed).unwrap_or_else(|| !self.paramUnsigned.contains(i)),
            Expr::FpToInt { signed, .. } => *signed,
            Expr::Local(c) => self.localTypes.get(c).map(|t| t.signed).unwrap_or_else(|| self.localSigned.contains(c)),
            Expr::Deref(inner, _) => self.addressSigned(inner),
            Expr::Global(a) => self.globalUses.get(a).map(|g| g.signed).unwrap_or(false),
            Expr::Call(name, _) => self.callReturnTypes.get(name).map(|t| t.signed).unwrap_or(false),
            Expr::CallIndirect(_, _) => false,
            Expr::Cond(_, a, b) => self.exprSigned(a) || self.exprSigned(b),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) => self.exprSigned(a) || self.exprSigned(b),
            _ => false,
        }
    }

    pub(super) fn exprUnsigned(&self, e: &Expr) -> bool {
        match e {
            Expr::Zx(_) => true,
            Expr::Sx(_) => false,
            Expr::Shr(_, _) => true,
            Expr::Sar(_, _) => false,
            Expr::Trunc(_, a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::FpMem(a) => self.exprUnsigned(a),
            Expr::Div(s, _, _) | Expr::Mod(s, _, _) => !*s,
            Expr::Cmp(op, _, _) => op.starts_with('u'),
            Expr::Param(i) => self.paramUnsigned.contains(i),
            Expr::FpToInt { signed, .. } => !*signed,
            Expr::Reg(n) => self.tempUnsigned.contains(n),
            Expr::Local(c) => self.localUnsigned.contains(c),
            Expr::Deref(inner, _) => self.addressUnsigned(inner),
            Expr::Global(_) => false,
            Expr::Call(name, _) => self.callReturnTypes.get(name).map(|t| Decomp::typeNameIsUnsigned(&t.typeName)).unwrap_or(false),
            Expr::CallIndirect(_, _) => false,
            Expr::Cond(_, a, b) => self.exprUnsigned(a) || self.exprUnsigned(b),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) => self.exprUnsigned(a) || self.exprUnsigned(b),
            _ => false,
        }
    }

    fn quickSpecialType(&self, e: &Expr) -> Option<VarType> {
        let isSpecial = |t: &VarType| matches!(t.typeName.as_str(), "float" | "double" | "__m128" | "__m256");
        match e {
            Expr::FpBin(_, w, _, _) | Expr::FpUn(_, w, _) | Expr::FpConv(w, _) => Some(fpVarType(*w)),
            Expr::FpFromInt { fp_w, .. } | Expr::FpConst(fp_w, _) => Some(fpVarType(*fp_w)),
            Expr::FpToInt { int_w, signed, .. } => Some(self.scalarVarType(*int_w, *signed, !*signed)),
            Expr::Param(i) => self.fpParamWidths.get(i).map(|w| fpVarType(*w)),
            Expr::Reg(n) => {
                if n.starts_with("xmm") { return Some(fpVarType(16)); }
                if n.starts_with("ymm") { return Some(fpVarType(32)); }
                let t = self.tempTypes.get(n)?;
                if isSpecial(t) { Some(t.clone()) } else { None }
            }
            Expr::Local(c) => {
                let t = self.localTypes.get(c)?;
                if isSpecial(t) { Some(t.clone()) } else { None }
            }
            Expr::Call(name, _) => {
                let t = self.callReturnTypes.get(name)?;
                if isSpecial(t) { Some(t.clone()) } else { None }
            }
            Expr::CallIndirect(_, _) => None,
            Expr::FpMem(a) => {
                if let Expr::Deref(_, size) = a.as_ref() {
                    let sz = if *size == 0 { self.ptr as u8 } else { *size };
                    if sz == 4 || sz == 8 {
                        return Some(fpVarType(sz));
                    }
                }
                self.quickSpecialType(a)
            }
            _ => None,
        }
    }

    pub(super) fn addressUnsigned(&self, e: &Expr) -> bool {
        match e {
            Expr::FpMem(a) => self.addressUnsigned(a),
            Expr::Param(i) => self.paramUnsigned.contains(i),
            Expr::Local(c) => self.localUnsigned.contains(c),
            Expr::Trunc(_, a) => self.addressUnsigned(a),
            Expr::Add(a, b) => {
                if constI64(b).is_some() { self.addressUnsigned(a) }
                else if constI64(a).is_some() { self.addressUnsigned(b) }
                else { self.addressUnsigned(a) || self.addressUnsigned(b) }
            }
            Expr::Sub(a, _) => self.addressUnsigned(a),
            Expr::Deref(inner, _) => self.addressUnsigned(inner),
            _ => false,
        }
    }

    pub(super) fn addressSigned(&self, e: &Expr) -> bool {
        match e {
            Expr::FpMem(a) => self.addressSigned(a),
            Expr::Param(i) => self.paramSigned.contains(i),
            Expr::Local(c) => self.localSigned.contains(c),
            Expr::Global(a) => self.globalUses.get(a).map(|g| g.signed).unwrap_or(false),
            Expr::Add(a, b) => {
                if constI64(b).is_some() { self.addressSigned(a) }
                else if constI64(a).is_some() { self.addressSigned(b) }
                else { self.addressSigned(a) || self.addressSigned(b) }
            }
            Expr::Sub(a, _) => self.addressSigned(a),
            Expr::Deref(inner, _) => self.addressSigned(inner),
            _ => false,
        }
    }

    pub(super) fn inferTypes(&mut self, stmtsOut: &[Vec<TrackedStmt>], edgeOut: &[HashMap<usize, Vec<TrackedStmt>>], _terms: &[Term]) {
        let ptrSize = self.ptr as u8;
        let nParams = self.paramNames.len();

        self.callReturnTypes.clear();
        for g in &self.a.functions {
            let ps = parseDemangled(g);
            let name = if !ps.name.is_empty() { ps.name.clone() } else if !g.name.is_empty() { g.name.clone() } else { format!("sub_{:x}", g.start) };
            let ret = if let Some(r) = &ps.ret {
                normalizeType(r)
            } else if g.frame.returnsValue {
                "int64_t".to_string()
            } else {
                "void".to_string()
            };
            if !ret.is_empty() && ret != "void" {
                self.callReturnTypes.insert(name, typeFromName(&ret, ptrSize));
            }
        }
        for (name, w) in &self.fpCallReturns {
            self.callReturnTypes.insert(name.clone(), fpVarType(*w));
        }
        let gkeys: Vec<u64> = self.globalUses.keys().copied().collect();
        for a in gkeys {
            let (fields, signed) = {
                let g = &self.globalUses[&a];
                (g.fields.iter().map(|(k, v)| (*k, *v)).collect::<Vec<(i64, u8)>>(), g.signed)
            };
            if fields.len() >= 2 && !isArrayLayout(&fields) {
                let name = layoutName(&fields);
                self.registerStruct(&name, &fields, signed);
                if let Some(g) = self.globalUses.get_mut(&a) {
                    g.structName = Some(name);
                }
            }
        }
        for i in 0..nParams {
            let hint = self.parsedSig.params.get(i).map(|s| normalizeType(s)).filter(|s| !s.is_empty() && s != "void");
            let iu = i as u32;
            let unsigned = self.paramUnsigned.contains(&iu);
            let signed = self.paramSigned.contains(&iu) && !unsigned;
            let pfields: Vec<(i64, u8)> = self.paramFields.get(&iu).map(|m| m.iter().map(|(k, v)| (*k, *v)).collect()).unwrap_or_default();
            let isStruct = pfields.len() >= 2 && !isArrayLayout(&pfields);
            let vt = if let Some(t) = hint {
                let pointer = t.contains('*') || t.ends_with('*');
                let (fields, typeName) = if pointer && isStruct {
                    if let Some(base) = namedStructBase(&t) {
                        self.registerStruct(&base, &pfields, signed);
                        (pfields.clone(), t)
                    } else {
                        let name = layoutName(&pfields);
                        self.registerStruct(&name, &pfields, signed);
                        (pfields.clone(), format!("{} *", name))
                    }
                } else {
                    (Vec::new(), t)
                };
                let signed = signed || (!unsigned && typeNameSaysSigned(&typeName));
                let size = if pointer { ptrSize } else { typeFromName(&typeName, ptrSize).size };
                VarType { typeName, size, pointer, signed, array: None, fields }
            } else if let Some(w) = self.fpParamWidths.get(&iu).copied() {
                fpVarType(w)
            } else if self.methodThis && i == 0 {
                let (t, class) = match &self.methodClass {
                    Some(c) if !c.is_empty() => (format!("{} *", c), Some(c.clone())),
                    _ => ("void *".to_string(), None),
                };
                let fields = if isStruct {
                    if let Some(c) = &class {
                        self.registerStruct(c, &pfields, signed);
                    }
                    pfields.clone()
                } else {
                    Vec::new()
                };
                VarType { typeName: t, size: ptrSize, pointer: true, signed, array: None, fields }
            } else if let Some(elem) = self.paramPointer.get(&iu).copied() {
                if isStruct {
                    let name = layoutName(&pfields);
                    self.registerStruct(&name, &pfields, signed);
                    VarType { typeName: format!("{} *", name), size: ptrSize, pointer: true, signed, array: None, fields: pfields }
                } else {
                    let t = if elem == 0 || elem > 8 { "void *".to_string() } else { format!("{} *", intTypeName(elem, signed)) };
                    VarType { typeName: t, size: ptrSize, pointer: true, signed, array: None, fields: Vec::new() }
                }
            } else if isStruct {
                let name = layoutName(&pfields);
                self.registerStruct(&name, &pfields, signed);
                VarType { typeName: format!("{} *", name), size: ptrSize, pointer: true, signed, array: None, fields: pfields }
            } else if let Some(elem) = self.fpParamPointer.get(&iu).copied().filter(|_| !self.paramScalarInt.contains(&iu)) {
                let t = if elem == 0 || elem > 8 { "void *".to_string() } else { format!("{} *", intTypeName(elem, signed)) };
                VarType { typeName: t, size: ptrSize, pointer: true, signed, array: None, fields: Vec::new() }
            } else if self.paramFull.contains(&iu) || self.paramSizes.contains_key(&iu) {
                let sz = if self.paramFull.contains(&iu) { ptrSize } else { self.paramSizes.get(&iu).copied().unwrap_or(0) };
                let sz = if sz == 0 || sz > ptrSize { ptrSize } else { sz };
                let narrow = sz < ptrSize;
                self.scalarVarType(sz, narrow && self.paramSigned.contains(&iu) && !unsigned, narrow && unsigned)
            } else {
                VarType { typeName: "int64_t".to_string(), size: ptrSize, pointer: false, signed: false, array: None, fields: Vec::new() }
            };

            self.paramTypes.insert(iu, vt);
        }

        let mut localKeys: BTreeSet<i64> = BTreeSet::new();
        localKeys.extend(self.localSizes.keys().copied());
        localKeys.extend(self.localRefs.keys().copied());
        localKeys.extend(self.localPointer.keys().copied());
        localKeys.extend(self.arrayBases.keys().copied());
        localKeys.extend(self.fieldAccesses.keys().copied());

        for c in localKeys.clone() {
            if self.isArgCoord(c) {
                continue;
            }

            let mut size = self.localSizes.get(&c).copied().unwrap_or(ptrSize);

            if size == 0 || size > 8 {
                size = ptrSize;
            }
            let unsigned = self.localUnsigned.contains(&c);
            let signed = self.localSigned.contains(&c) && !unsigned;
            let lfields: Vec<(i64, u8)> = self.fieldAccesses.get(&c).map(|m| m.iter().map(|(k, v)| (*k, *v)).collect()).unwrap_or_default();
            let vt = if let Some(elem) = self.localPointer.get(&c).copied() {
                if lfields.len() >= 2 && !isArrayLayout(&lfields) {
                    let name = layoutName(&lfields);
                    self.registerStruct(&name, &lfields, signed);
                    VarType { typeName: format!("{} *", name), size: ptrSize, pointer: true, signed, array: None, fields: lfields }
                } else {
                    let elem = if elem == 0 || elem > 8 { 0 } else { elem };
                    let t = if elem == 0 { "void *".to_string() } else { format!("{} *", intTypeName(elem, signed)) };
                    VarType { typeName: t, size: ptrSize, pointer: true, signed, array: None, fields: Vec::new() }
                }
            } else if self.arrayIndexed.contains(&c) || self.arrayBases.contains_key(&c) {
                let elem = self.arrayBases.get(&c).map(|a| a.elemSize).unwrap_or(size);
                let elem = if elem == 0 || elem > 8 { 1 } else { elem };
                let maxEnd = self.arrayMaxOffset.get(&c).copied().unwrap_or(0);
                let boundary = localKeys.iter().copied().filter(|x| *x > c && *x < 0).min().unwrap_or(0);
                let span = (boundary - c).max(0) as usize;
                let len = if maxEnd > 0 {
                    ((maxEnd as usize) + elem as usize - 1) / elem as usize
                } else if span > 0 {
                    span / elem as usize
                } else {
                    1
                }.clamp(1, 64);
                VarType { typeName: intTypeName(elem, signed), size: elem, pointer: false, signed, array: Some(ArrayType { elemSize: elem, len }), fields: Vec::new() }
            } else if let Some(fields) = self.fieldAccesses.get(&c) {
                if fields.len() >= 2 {
                    let list: Vec<(i64, u8)> = fields.iter().map(|(k, v)| (*k, *v)).collect();
                    let end = list.iter().map(|(o, s)| o.saturating_add(*s as i64)).max().unwrap_or(0);
                    let sz = end.clamp(1, 255) as u8;
                    VarType { typeName: "anonymous struct".to_string(), size: sz, pointer: false, signed, array: None, fields: list }
                } else {
                    let vt = self.scalarVarType(size, signed, unsigned);
                    VarType { typeName: vt.typeName, size, pointer: false, signed: vt.signed, array: None, fields: Vec::new() }
                }
            } else {
                self.scalarVarType(size, signed, unsigned)
            };
            self.localTypes.insert(c, vt);
        }

        let mut localUpd: Vec<(i64, VarType)> = Vec::new();
        let noteLocalType = |d: &Decomp<'a>, s: &Stmt, out: &mut Vec<(i64, VarType)>| {
            if let Stmt::Assign(LVal::Frame(c), rhs) = s {
                let ty = match d.quickSpecialType(rhs) { Some(t) => t, None => return };
                let cur = d.localTypes.get(c);
                let plainInt = cur.map(|t| !t.pointer && t.array.is_none() && t.fields.is_empty() && (t.typeName.starts_with("int") || t.typeName.starts_with("uint"))).unwrap_or(false);
                if plainInt && !out.iter().any(|(k, _)| k == c) {
                    out.push((*c, ty));
                }
            }
        };
        for stmts in stmtsOut {
            for t in stmts {
                noteLocalType(self, &t.stmt, &mut localUpd);
                if let Stmt::If(_, inner) = &t.stmt {
                    for s in inner { noteLocalType(self, s, &mut localUpd); }
                }
            }
        }
        for map in edgeOut {
            for list in map.values() {
                for t in list { noteLocalType(self, &t.stmt, &mut localUpd); }
            }
        }
        for (c, ty) in localUpd {
            self.localTypes.insert(c, ty);
        }

        for _round in 0..4 {
            let mut changed = false;

            let check = |d: &mut Decomp<'a>, s: &Stmt| -> bool {
                if let Stmt::Assign(LVal::Named(n), rhs) = s {
                    if d.tempNames.contains(n) {
                        let want = d.typeForExpr(rhs, ptrSize);
                        let want = if want.size == 0 { defaultVarType(ptrSize) } else { want };
                        let old = d.tempTypes.get(n);

                        if old.map(|t| (t.size, t.typeName.clone(), t.pointer, t.signed)) != Some((want.size, want.typeName.clone(), want.pointer, want.signed)) {
                            d.tempTypes.insert(n.clone(), want);
                            return true;
                        }
                    }
                }

                false
            };

            for stmts in stmtsOut {
                for t in stmts {
                    if check(self, &t.stmt) {
                        changed = true;
                    }

                    if let Stmt::If(_, inner) = &t.stmt {
                        for s in inner {
                            if check(self, s) {
                                changed = true;
                            }
                        }
                    }
                }
            }

            for map in edgeOut {
                for list in map.values() {
                    for t in list {
                        if check(self, &t.stmt) {
                            changed = true;
                        }
                    }
                }
            }

            if !changed {
                break;
            }
        }

        let tkeys: Vec<String> = self.tempPointer.keys().cloned().collect();
        for n in tkeys {
            let elem = self.tempPointer.get(&n).copied().unwrap_or(0);
            let tfields: Vec<(i64, u8)> = self.tempFields.get(&n).map(|m| m.iter().map(|(k, v)| (*k, *v)).collect()).unwrap_or_default();
            let signed = self.tempTypes.get(&n).map(|t| t.signed).unwrap_or(false);
            let vt = if tfields.len() >= 2 && !isArrayLayout(&tfields) {
                let name = layoutName(&tfields);
                self.registerStruct(&name, &tfields, signed);
                VarType { typeName: format!("{} *", name), size: ptrSize, pointer: true, signed, array: None, fields: tfields }
            } else {
                let t = if elem == 0 || elem > 8 { "void *".to_string() } else { format!("{} *", intTypeName(elem, signed)) };
                VarType { typeName: t, size: ptrSize, pointer: true, signed, array: None, fields: Vec::new() }
            };
            let cur = self.tempTypes.get(&n);
            if !cur.map(|t| t.pointer).unwrap_or(false) {
                self.tempTypes.insert(n, vt);
            }
        }

        let ret = if let Some(r) = &self.parsedSig.ret {
            let t = normalizeType(r);
            if t.is_empty() { None } else { Some(t) }
        } else {
            let mut found: Option<String> = None;

            for stmts in stmtsOut {
                for t in stmts {
                    if let Stmt::Return(Some(e)) = &t.stmt {
                        found = Some(self.returnExprTypeName(e));
                        break;
                    }
                }

                if found.is_some() {
                    break;
                }
            }

            if found.is_none() {
                for map in edgeOut {
                    for list in map.values() {
                        for t in list {
                            if let Stmt::Return(Some(e)) = &t.stmt {
                                found = Some(self.exprTypeName(e));
                                break;
                            }
                        }
                    }
                }
            }

            found
        };
        self.returnType = match ret {
            Some(t) if !t.is_empty() => {
                let numeric = t == "void" || t == "float" || t == "double" || t.starts_with("int") || t.starts_with("uint");
                if self.fpReturnWidth > 0 && numeric {
                    fpTypeName(self.fpReturnWidth).to_string()
                } else {
                    t
                }
            }
            _ => if self.fpReturnWidth > 0 {
                fpTypeName(self.fpReturnWidth).to_string()
            } else if self.f.frame.returnsValue {
                "int64_t".to_string()
            } else {
                "void".to_string()
            },
        };
    }

    pub(super) fn exprTypeName(&self, e: &Expr) -> String {
        match e {
            Expr::Param(i) => self.paramTypes.get(i).map(|t| t.typeName.clone()).unwrap_or_else(|| "int64_t".to_string()),
            Expr::Reg(n) => self.tempTypes.get(n).map(|t| t.typeName.clone()).unwrap_or_else(|| self.typeForExpr(e, self.ptr as u8).typeName),
            _ => self.typeForExpr(e, self.ptr as u8).typeName,
        }
    }

    fn returnExprTypeName(&self, e: &Expr) -> String {
        if let Expr::Trunc(w, inner) = e {
            if *w > 0 && *w < self.ptr as u8 {
                if let Expr::Reg(n) = inner.as_ref() {
                    if !self.tempSigned.contains(n) && !self.tempUnsigned.contains(n) {
                        return if self.ptr == 8 { "int64_t".into() } else { "int32_t".into() };
                    }
                }
            }
        }
        let t = self.exprTypeName(e);
        if t == "uint64_t" {
            if let Expr::Reg(n) = e {
                if !self.tempUnsigned.contains(n) {
                    return "int64_t".into();
                }
            }
        }
        t
    }

}

pub(super) fn fpTypeName(width: u8) -> &'static str {
    if width == 4 { "float" } else { "double" }
}

pub(super) fn fpVarType(width: u8) -> VarType {
    if width == 16 || width == 32 {
        VarType { typeName: scalarTypeName(width), size: width, pointer: false, signed: false, array: None, fields: Vec::new() }
    } else {
        let w = if width == 4 { 4 } else { 8 };
        VarType { typeName: fpTypeName(w).into(), size: w, pointer: false, signed: false, array: None, fields: Vec::new() }
    }
}

pub(super) fn scalarTypeName(size: u8) -> String {
    match size {
        1 => "uint8_t".into(),
        2 => "uint16_t".into(),
        4 => "uint32_t".into(),
        16 => "__m128".into(),
        32 => "__m256".into(),
        _ => "int64_t".into(),
    }
}

pub(super) fn intTypeName(size: u8, signed: bool) -> String {
    match size {
        1 => if signed { "int8_t".into() } else { "uint8_t".into() },
        2 => if signed { "int16_t".into() } else { "uint16_t".into() },
        4 => if signed { "int32_t".into() } else { "uint32_t".into() },
        16 => "__m128".into(),
        32 => "__m256".into(),
        _ => "int64_t".into(),
    }
}

pub(super) fn defaultVarType(ptrSize: u8) -> VarType {
    VarType { typeName: "int64_t".into(), size: ptrSize, pointer: false, signed: false, array: None, fields: Vec::new() }
}

pub(super) fn isArrayLayout(fields: &[(i64, u8)]) -> bool {
    let Some((firstOff, firstSize)) = fields.first().copied() else { return false; };
    if firstSize == 0 || firstSize > 8 || firstOff <= 0 { return false; }
    if !fields.iter().all(|(_, s)| *s == firstSize) { return false; }
    let mut expected = firstSize as i64;
    for (off, _) in fields {
        if *off != expected { return false; }
        expected = expected.saturating_add(firstSize as i64);
    }
    true
}

pub(super) fn layoutName(fields: &[(i64, u8)]) -> String {
    let mut sorted: Vec<(i64, u8)> = fields.to_vec();
    sorted.sort_unstable();
    let mut h: u64 = 0xcbf29ce484222325;
    for (off, size) in sorted {
        for b in off.to_le_bytes().iter().chain(std::iter::once(&size)) {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("struct_{:08x}", h as u32)
}

pub(super) fn namedStructBase(t: &str) -> Option<String> {
    let mut s = t.trim().trim_end_matches('&').trim().trim_end_matches('*').trim();
    if let Some(rest) = s.strip_prefix("struct ") { s = rest.trim(); }
    else if let Some(rest) = s.strip_prefix("class ") { s = rest.trim(); }
    s = s.trim_start_matches("const ").trim_start_matches("volatile ").trim();
    if s.is_empty() || s == "void" || s.contains('(') || s.contains('<') || s.contains('*') { return None; }
    let startsUpper = s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false);
    if startsUpper || s.contains("::") { Some(s.to_string()) } else { None }
}

pub(super) fn typeNameSaysSigned(t: &str) -> bool {
    let l = t.to_ascii_lowercase();
    let s = l.trim();
    if s.contains("unsigned") || s.contains("uint") || s.contains("size_t") && !s.contains("ssize_t") || s.contains("bool") { return false; }
    s.contains("int") || s.contains("signed") || s.contains("short") || s.contains("long") || s.contains("char") || s.contains("ssize_t") || s.contains("ptrdiff")
}

pub(super) fn typeFromName(t: &str, ptrSize: u8) -> VarType {
    let raw = t.trim();
    let pointer = raw.contains('*');
    if pointer {
        let signed = typeNameSaysSigned(raw);
        return VarType { typeName: normalizeType(raw), size: ptrSize, pointer: true, signed, array: None, fields: Vec::new() };
    }
    let l = raw.to_ascii_lowercase();
    let signed = typeNameSaysSigned(raw);
    let size = if l.contains("int64") || l.contains("long") || l.contains("double") || l.contains("size_t") || l.contains("intptr") || l.contains("ptrdiff") {
        8
    } else if l.contains("int32") || l.contains("float") || l.contains("dword") || l.contains("unsigned") || l == "int" || l.starts_with("int ") {
        4
    } else if l.contains("int16") || l.contains("short") || l == "word" {
        2
    } else if l.contains("int8") || l.contains("char") || l.contains("bool") || l == "byte" {
        1
    } else {
        ptrSize
    };
    VarType { typeName: normalizeType(raw), size, pointer: false, signed, array: None, fields: Vec::new() }
}

pub(super) fn normalizeType(s: &str) -> String {
    let mut t = s.trim().to_string();

    while t.ends_with('&') {
        t.pop();
        t = t.trim_end().to_string();
        t.push('*');
    }

    t
}

