use super::*;
use super::types::*;

impl<'a> Decomp<'a> {
    pub(super) fn fmtConst(v: u64) -> String {
        let sv = v as i64;

        if sv < 0 && sv > i64::MIN / 2 {
            format!("-0x{:x}", sv.unsigned_abs())
        } else if v >= 10 {
            format!("0x{:x}", v)
        } else {
            format!("{}", v)
        }
    }

    pub(super) fn pp(&self, e: &Expr, parent: u8) -> String {
        let (prec, s) = self.ppInner(e);

        if prec < parent {
            format!("({})", s)
        } else {
            s
        }
    }

    pub(super) fn pointerElemType(&self, e: &Expr) -> Option<(String, u8)> {
        match e {
            Expr::Param(i) => {
                let t = self.paramTypes.get(i)?;
                if t.pointer { Some((t.typeName.clone(), t.size)) } else { None }
            }
            Expr::StackArg(_) => {
                let i = self.paramIndexOf(e)?;
                let t = self.paramTypes.get(&i)?;
                if t.pointer { Some((t.typeName.clone(), t.size)) } else { None }
            }
            Expr::Reg(n) => {
                let t = self.tempTypes.get(n)?;
                if t.pointer { Some((t.typeName.clone(), t.size)) } else { None }
            }
            Expr::Deref(inner, _) => {
                match inner.as_ref() {
                    Expr::Local(c) => {
                        let t = self.localTypes.get(c)?;
                        if t.pointer { Some((t.typeName.clone(), t.size)) } else { None }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn pointerElemSize(t: &str) -> u8 {
        if t.contains("uint8_t") || t.contains("char") || t.contains("int8_t") {
            1
        } else if t.contains("uint16_t") || t.contains("short") {
            2
        } else if t.contains("uint64_t") || t.contains("int64_t") || t.contains("long") || t.contains("size_t") || t.contains("uintptr_t") || t.contains("intptr_t") {
            8
        } else if t.contains("uint32_t") || t.contains("int") {
            4
        } else {
            0
        }
    }

    pub(super) fn derefText(&self, inner: &Expr, size: u8) -> (u8, String) {
        let sz = if size == 0 { self.ptr as u8 } else { size };

        match inner {
            Expr::Local(c) => {
                if self.localTypes.get(c).map(|v| v.array.is_some()).unwrap_or(false) {
                    (12, format!("{}[0]", self.localName(*c)))
                } else {
                    (12, self.localName(*c))
                }
            }
            Expr::Global(a) => {
                if self.stringAt(*a).is_some() {
                    (10, format!("*({} *){}", scalarTypeName(sz), self.pp(inner, 11)))
                } else {
                    let name = self.globalName(*a);
                    let known = self.a.labels.contains_key(a) || self.a.importsBySlot.contains_key(a) || self.a.vtables.iter().any(|v| v.address == *a) || self.a.classes.iter().any(|c| c.address == *a);

                    if let Some(g) = self.globalUses.get(a) {
                        if g.pointerElem == Some(sz) {
                            return (11, format!("*{}", name));
                        }
                        if g.pointerElem.is_none() && g.size == sz {
                            return (12, name);
                        }
                    }
                    if known && sz == self.ptr as u8 {
                        (11, format!("*{}", name))
                    } else if known {
                        (10, format!("*({} *){}", scalarTypeName(sz), name))
                    } else {
                        (10, format!("*({} *)&{}", scalarTypeName(sz), name))
                    }
                }
            }
            Expr::Str(a) => (10, format!("*({} *){}", scalarTypeName(sz), self.pp(&Expr::Str(*a), 11))),
            Expr::Param(_) | Expr::StackArg(_) => {
                let name = self.paramExprName(inner).unwrap_or_default();

                if let Some((t, _)) = self.pointerElemType(inner) {
                    let elem = Decomp::pointerElemSize(&t);

                    if elem == 0 || elem == sz {
                        (11, format!("*{}", name))
                    } else {
                        (10, format!("*({} *)({})", scalarTypeName(sz), name))
                    }
                } else {
                    (10, format!("*({} *)({})", scalarTypeName(sz), name))
                }
            }
            Expr::Reg(n) => {
                if let Some(v) = self.tempTypes.get(n) {
                    let elem = Decomp::pointerElemSize(&v.typeName);

                    if v.pointer && (elem == 0 || elem == sz) {
                        return (11, format!("*{}", n));
                    }
                }

                (10, format!("*({} *)({})", scalarTypeName(sz), n))
            }
            Expr::Deref(ptr, _) => {
                if let Some((t, _)) = self.pointerElemType(ptr) {
                    let elem = Decomp::pointerElemSize(&t);

                    if (elem == 0 || elem == sz) && ptr.as_ref() != inner {
                        if let Expr::Local(c) = ptr.as_ref() {
                            if self.localTypes.get(c).map(|v| v.pointer).unwrap_or(false) {
                                return (11, format!("*{}", self.localName(*c)));
                            }
                        }
                    }
                }

                match ptr.as_ref() {
                    Expr::Local(c) if self.localTypes.get(c).map(|v| v.pointer).unwrap_or(false) => {
                        let t = &self.localTypes[c].typeName;
                        let elem = Decomp::pointerElemSize(t);

                        if elem == 0 || elem == sz {
                            (11, format!("*{}", self.localName(*c)))
                        } else {
                            (10, format!("*({} *)({})", scalarTypeName(sz), self.localName(*c)))
                        }
                    }
                    Expr::Param(_) | Expr::StackArg(_) => {
                        let name = self.paramExprName(ptr).unwrap_or_default();

                        if let Some((t, _)) = self.pointerElemType(ptr) {
                            let elem = Decomp::pointerElemSize(&t);

                            if elem == 0 || elem == sz {
                                (11, format!("*{}", name))
                            } else {
                                (10, format!("*({} *)({})", scalarTypeName(sz), name))
                            }
                        } else {
                            (10, format!("*({} *)({})", scalarTypeName(sz), name))
                        }
                    }
                    Expr::Reg(n) if self.tempTypes.get(n).map(|v| v.pointer).unwrap_or(false) => {
                        let elem = Decomp::pointerElemSize(&self.tempTypes[n].typeName);

                        if elem == 0 || elem == sz {
                            (11, format!("*{}", n))
                        } else {
                            (10, format!("*({} *)({})", scalarTypeName(sz), n))
                        }
                    }
                    Expr::Global(a) => (11, format!("*{}", self.globalName(*a))),
                    _ => (10, format!("*({} *)({})", scalarTypeName(sz), self.pp(ptr, 0))),
                }
            }
            Expr::Add(a, b) => {
                if let Some(scale) = scaleOf(b) {
                    if scale == sz as u64 || scale == 0 {
                        if let Some(t) = self.arrayBaseText(a, b) {
                            return (12, t);
                        }
                    }
                }

                if let Some(scale) = scaleOf(a) {
                    if scale == sz as u64 || scale == 0 {
                        if let Some(t) = self.arrayBaseText(b, a) {
                            return (12, t);
                        }
                    }
                }

                if let Some(off) = constI64(b) {
                    if let Some(t) = self.constOffsetText(a, off, sz) {
                        return (12, t);
                    }
                }

                if let Some(off) = constI64(a) {
                    if let Some(t) = self.constOffsetText(b, off, sz) {
                        return (12, t);
                    }
                }

                (10, format!("*({} *)({})", scalarTypeName(sz), self.pp(inner, 0)))
            }
            other => (10, format!("*({} *)({})", scalarTypeName(sz), self.pp(other, 0))),
        }
    }

    pub(super) fn arrayBaseText(&self, base: &Expr, scaled: &Expr) -> Option<String> {
        let index = match scaled {
            Expr::Mul(a, b) => {
                if matches!(a.as_ref(), Expr::Const(_)) { self.pp(b, 0) } else { self.pp(a, 0) }
            }
            Expr::Shl(a, _) => self.pp(a, 0),
            _ => self.pp(scaled, 0),
        };
        let name = match base {
            Expr::Local(c) if self.localTypes.get(c).map(|v| v.array.is_some()).unwrap_or(false) => self.localName(*c),
            Expr::Param(_) | Expr::StackArg(_) if self.pointerElemType(base).is_some() => self.paramExprName(base)?,
            Expr::Reg(n) if self.tempTypes.get(n).map(|v| v.pointer).unwrap_or(false) => n.clone(),
            Expr::Global(a) if self.globalUses.get(a).map(|g| g.pointerElem.is_some()).unwrap_or(false) => self.globalName(*a),
            Expr::Deref(inner, _) => match inner.as_ref() {
                Expr::Local(c) if self.localTypes.get(c).map(|v| v.pointer).unwrap_or(false) => self.localName(*c),
                Expr::Global(a) => self.globalName(*a),
                _ => return None,
            },
            _ => return None,
        };
        Some(format!("{}[{}]", name, index))
    }

    pub(super) fn fieldAccessText(name: &str, fields: &[(i64, u8)], pointer: bool, off: i64, sz: u8) -> String {
        if fields.iter().any(|(o, s)| *o == off && *s == sz) {
            return format!("{}{}f_{:x}", name, if pointer { "->" } else { "." }, off);
        }
        if pointer {
            format!("*({} *)((uint8_t *){} + {})", scalarTypeName(sz), name, Decomp::fmtConst(off as u64))
        } else {
            format!("*({} *)((uint8_t *)&{} + {})", scalarTypeName(sz), name, Decomp::fmtConst(off as u64))
        }
    }

    pub(super) fn constOffsetText(&self, base: &Expr, off: i64, sz: u8) -> Option<String> {
        if off == 0 {
            return None;
        }

        match base {
            Expr::Local(c) => {
                let vt = self.localTypes.get(c)?;

                if !vt.fields.is_empty() {
                    let fields: Vec<(i64, u8)> = vt.fields.clone();
                    return Some(Decomp::fieldAccessText(&self.localName(*c), &fields, vt.pointer, off, sz));
                }
                if let Some(arr) = &vt.array {
                    let elem = arr.elemSize.max(1) as i64;

                    if off % elem == 0 {
                        return Some(format!("{}[{}]", self.localName(*c), off / elem));
                    }
                }
                if off % sz as i64 == 0 && off > 0 {
                    return Some(format!("{}[{}]", self.localName(*c), off / sz as i64));
                }
            }
            Expr::Param(_) | Expr::StackArg(_) => {
                let i = self.paramIndexOf(base)?;
                let name = self.paramExprName(base)?;

                if let Some(vt) = self.paramTypes.get(&i) {
                    if !vt.fields.is_empty() {
                        let fields: Vec<(i64, u8)> = vt.fields.clone();
                        return Some(Decomp::fieldAccessText(&name, &fields, true, off, sz));
                    }
                }
                if self.pointerElemType(base).is_some() && off % sz as i64 == 0 && off > 0 {
                    return Some(format!("{}[{}]", name, off / sz as i64));
                }
            }
            Expr::Reg(n) => {
                if let Some(vt) = self.tempTypes.get(n) {
                    if !vt.fields.is_empty() {
                        let fields: Vec<(i64, u8)> = vt.fields.clone();
                        return Some(Decomp::fieldAccessText(n, &fields, vt.pointer, off, sz));
                    }
                    if vt.pointer && Decomp::pointerElemSize(&vt.typeName) == sz && off % sz as i64 == 0 && off > 0 {
                        return Some(format!("{}[{}]", n, off / sz as i64));
                    }
                }
            }
            Expr::Global(a) => {
                if let Some(g) = self.globalUses.get(a) {
                    if g.structName.is_some() {
                        let fields: Vec<(i64, u8)> = g.fields.iter().map(|(o, s)| (*o, *s)).collect();
                        return Some(Decomp::fieldAccessText(&self.globalName(*a), &fields, g.isPointer, off, sz));
                    }
                    if g.pointerElem.is_some() && off % sz as i64 == 0 && off > 0 {
                        return Some(format!("{}[{}]", self.globalName(*a), off / sz as i64));
                    }
                }
            }
            Expr::Deref(inner, _) => match inner.as_ref() {
                Expr::Global(a) => {
                    if let Some(g) = self.globalUses.get(a) {
                        if g.structName.is_some() {
                            let fields: Vec<(i64, u8)> = g.fields.iter().map(|(o, s)| (*o, *s)).collect();
                            return Some(Decomp::fieldAccessText(&self.globalName(*a), &fields, true, off, sz));
                        }
                    }
                }
                Expr::Local(c) => {
                    if let Some(vt) = self.localTypes.get(c) {
                        if !vt.fields.is_empty() {
                            let fields: Vec<(i64, u8)> = vt.fields.clone();
                            return Some(Decomp::fieldAccessText(&self.localName(*c), &fields, true, off, sz));
                        }
                    }
                }
                Expr::Param(i) => {
                    if let Some(vt) = self.paramTypes.get(i) {
                        if !vt.fields.is_empty() {
                            let fields: Vec<(i64, u8)> = vt.fields.clone();
                            return Some(Decomp::fieldAccessText(&self.paramName(*i), &fields, true, off, sz));
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }

        None
    }

    fn andIdentity<'e>(&self, other: &'e Expr, mask: &Expr) -> Option<&'e Expr> {
        let Expr::Const(v) = mask else { return None; };
        let full = match self.exprWidth(other) {
            1 => 0xffu64,
            2 => 0xffffu64,
            4 => 0xffff_ffffu64,
            _ => u64::MAX,
        };
        if *v == u64::MAX || (*v & full) == full {
            Some(other)
        } else {
            None
        }
    }

    pub(super) fn ppInner(&self, e: &Expr) -> (u8, String) {
        match e {
            Expr::Const(v) => (12, Decomp::fmtConst(*v)),
            Expr::Sp => (12, self.spReg.clone()),
            Expr::Param(i) => (12, self.paramName(*i)),
            Expr::StackArg(c) => (12, self.stackArgName(*c)),
            Expr::Local(c) => {
                if self.localTypes.get(c).map(|v| v.array.is_some()).unwrap_or(false) {
                    (12, self.localName(*c))
                } else {
                    (10, format!("&{}", self.localName(*c)))
                }
            }
            Expr::Global(a) => {
                let name = self.globalName(*a);
                let known = self.a.labels.contains_key(a) || self.a.importsBySlot.contains_key(a) || self.a.vtables.iter().any(|v| v.address == *a) || self.a.classes.iter().any(|c| c.address == *a);

                if known || self.globalUses.get(a).map(|g| g.pointerElem.is_some() || g.size == 0).unwrap_or(false) {
                    (12, name)
                } else {
                    (10, format!("&{}", name))
                }
            }
            Expr::Str(a) => {
                let text = self.stringAt(*a).unwrap_or("").replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
                (12, format!("\"{}\"", text))
            }
            Expr::Reg(n) => (12, n.clone()),
            Expr::Deref(inner, size) => self.derefText(inner, *size),
            Expr::Not(a) => {
                if let Expr::Cmp(op, _, _) = a.as_ref() {
                    if matches!(*op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "u<" | "u<=" | "u>" | "u>=") {
                        let n = Decomp::negate(a);
                        return self.ppInner(&n);
                    }
                }
                (11, format!("!{}", self.pp(a, 11)))
            }
            Expr::Neg(a) => {
                let inner = self.pp(a, 11);
                if matches!(a.as_ref(), Expr::Neg(_)) {
                    (11, format!("-({})", inner))
                } else {
                    (11, format!("-{}", inner))
                }
            }
            Expr::Zx(a) => {
                let w = self.exprWidth(a);

                if w >= self.ptr as u8 {
                    self.ppInner(a)
                } else {
                    (11, format!("(uint64_t){}", self.pp(a, 11)))
                }
            }
            Expr::Sx(a) => {
                let w = self.exprWidth(a);

                if w >= self.ptr as u8 {
                    return self.ppInner(a);
                }
                let inner = match w {
                    1 => format!("(int8_t){}", self.pp(a, 11)),
                    2 => format!("(int16_t){}", self.pp(a, 11)),
                    4 => format!("(int32_t){}", self.pp(a, 11)),
                    _ => self.pp(a, 11),
                };
                (11, format!("(int64_t){}", inner))
            }
            Expr::Mul(a, b) => (11, format!("{} * {}", self.pp(a, 11), self.pp(b, 12))),
            Expr::Add(a, b) => (10, format!("{} + {}", self.pp(a, 10), self.pp(b, 11))),
            Expr::Sub(a, b) => (10, format!("{} - {}", self.pp(a, 10), self.pp(b, 11))),
            Expr::Shl(a, b) => (9, format!("{} << {}", self.pp(a, 9), self.pp(b, 10))),
            Expr::Rol(a, b) => (13, format!("rol({}, {})", self.pp(a, 0), self.pp(b, 0))),
            Expr::Ror(a, b) => (13, format!("ror({}, {})", self.pp(a, 0), self.pp(b, 0))),
            Expr::Shr(a, b) => (9, format!("{} >> {}", self.pp(a, 9), self.pp(b, 10))),
            Expr::Sar(a, b) => (9, format!("{} >>s {}", self.pp(a, 9), self.pp(b, 10))),
            Expr::And(a, b) => {
                if let Some(x) = self.andIdentity(a, b).or_else(|| self.andIdentity(b, a)) {
                    return self.ppInner(x);
                }
                (7, format!("{} & {}", self.pp(a, 7), self.pp(b, 8)))
            }
            Expr::Xor(a, b) => (6, format!("{} ^ {}", self.pp(a, 6), self.pp(b, 7))),
            Expr::Or(a, b) => (5, format!("{} | {}", self.pp(a, 5), self.pp(b, 6))),
            Expr::Cmp(op, a, b) => {
                // `(x != 0)` where x is already a comparison is redundant.
                if *op == "!=" || *op == "==" {
                    let other = if matches!(b.as_ref(), Expr::Const(0)) {
                        Some(a)
                    } else if matches!(a.as_ref(), Expr::Const(0)) {
                        Some(b)
                    } else {
                        None
                    };

                    if let Some(x) = other {
                        if matches!(x.as_ref(), Expr::Cmp(_, _, _)) {
                            if *op == "!=" {
                                return self.ppInner(x);
                            }
                            let n = Decomp::negate(x);
                            return self.ppInner(&n);
                        }
                    }
                }

                if let Some(base) = op.strip_prefix('u') {
                    (8, format!("{} {} {}", self.ppUnsigned(a), base, self.ppUnsigned(b)))
                } else {
                    (8, format!("{} {} {}", self.pp(a, 8), op, self.pp(b, 9)))
                }
            }
            Expr::Cond(c, a, b) => {
                if matches!(a.as_ref(), Expr::Const(1)) && matches!(b.as_ref(), Expr::Const(0)) {
                    return self.ppInner(c);
                }
                if matches!(a.as_ref(), Expr::Const(0)) && matches!(b.as_ref(), Expr::Const(1)) {
                    let n = Decomp::negate(c);
                    if let Expr::Cmp(_, _, _) = n {
                        return self.ppInner(&n);
                    }
                    return (11, format!("!{}", self.pp(c, 11)));
                }
                (2, format!("{} ? {} : {}", self.pp(c, 3), self.pp(a, 2), self.pp(b, 2)))
            }
            Expr::Call(name, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                (12, format!("{}({})", name, parts.join(", ")))
            }
        }
    }

    pub(super) fn ppUnsigned(&self, e: &Expr) -> String {
        match e {
            Expr::Const(_) => self.pp(e, 11),
            Expr::Cmp(_, _, _) => self.pp(e, 11),
            Expr::Cond(_, a, b) if matches!(a.as_ref(), Expr::Const(0) | Expr::Const(1)) && matches!(b.as_ref(), Expr::Const(0) | Expr::Const(1)) => self.pp(e, 11),
            Expr::Deref(_, s) if *s < 8 => self.pp(e, 11),
            Expr::Local(c) if self.localTypes.get(c).map(|v| v.size < 8 && v.typeName.starts_with("uint")).unwrap_or(false) => self.pp(e, 11),
            _ => format!("(uint64_t){}", self.pp(e, 11)),
        }
    }

    pub(super) fn lvalText(&self, lv: &LVal) -> String {
        match lv {
            LVal::Frame(c) => self.localName(*c),
            LVal::Global(a) => self.globalName(*a),
            LVal::Mem(e, size) => {
                if let Expr::Local(c) = e {
                    let vt = self.localTypes.get(c);

                    if let Some(arr) = vt.and_then(|v| v.array.as_ref()) {
                        let elem = arr.elemSize.max(1) as i64;

                        if *size as i64 == elem {
                            return format!("{}[0]", self.localName(*c));
                        }
                    }

                    if let Some(vt) = vt {
                        if !vt.fields.is_empty() && *size as i64 == vt.fields[0].1 as i64 {
                            return format!("{}.f_{:x}", self.localName(*c), vt.fields[0].0);
                        }
                    }
                }

                if let Expr::Add(a, b) = e {
                    if let Some(off) = constI64(b) {
                        if let Some(t) = self.constOffsetText(a, off, *size) {
                            return t;
                        }
                    }
                }

                self.derefText(e, *size).1
            }
            LVal::Named(n) => n.clone(),
        }
    }

    pub(super) fn stmtText(&self, s: &Stmt) -> String {
        match s {
            Stmt::Assign(lv, e) => format!("{} = {};", self.lvalText(lv), self.pp(e, 0)),
            Stmt::Call(name, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                format!("{}({});", name, parts.join(", "))
            }
            Stmt::Return(Some(e)) => format!("return {};", self.pp(e, 0)),
            Stmt::Return(None) => "return;".into(),
            Stmt::If(c, inner) => {
                let mut s = format!("if ({}) {{\n", self.pp(c, 0));
                for x in inner {
                    s.push_str(&format!("    {}\n", self.stmtText(x)));
                }
                s.push('}');
                s
            }
            Stmt::Opaque(t) => t.clone(),
        }
    }


    pub(super) fn localDecl(&self, c: i64, v: &VarType) -> String {
        if let Some(arr) = &v.array {
            let elem = if v.typeName.contains('*') { scalarTypeName(arr.elemSize) } else { v.typeName.clone() };
            format!("{} {}[{}];", elem, self.localName(c), arr.len)
        } else if !v.fields.is_empty() && !v.pointer {
            let parts: Vec<String> = v.fields.iter().map(|(o, s)| format!("{} f_{:x};", scalarTypeName(*s), o)).collect();
            format!("struct {{ {} }} {};", parts.join(" "), self.localName(c))
        } else {
            format!("{} {};", v.typeName, self.localName(c))
        }
    }

}


fn renderIf(s: &PseudoStmt, pad: &str, indent: usize, out: &mut String) {
    let cond = s.condition.clone().unwrap_or_default();

    if s.children.is_empty() && !s.elseChildren.is_empty() {
        out.push_str(&format!("{}if (!({})) {{\n", pad, cond));
        renderStmts(&s.elseChildren, indent + 1, out);
        out.push_str(&format!("{}}}\n", pad));
        return;
    }

    out.push_str(&format!("{}if ({}) {{\n", pad, cond));
    renderStmts(&s.children, indent + 1, out);

    if s.elseChildren.is_empty() {
        out.push_str(&format!("{}}}\n", pad));
        return;
    }

    let mut cur: &[PseudoStmt] = &s.elseChildren;

    loop {
        if cur.len() == 1 && cur[0].kind == "if" {
            let n = &cur[0];
            let c = n.condition.clone().unwrap_or_default();

            if n.children.is_empty() && !n.elseChildren.is_empty() {
                out.push_str(&format!("{}}} else if (!({})) {{\n", pad, c));
                renderStmts(&n.elseChildren, indent + 1, out);
                out.push_str(&format!("{}}}\n", pad));
                return;
            }

            out.push_str(&format!("{}}} else if ({}) {{\n", pad, c));
            renderStmts(&n.children, indent + 1, out);

            if n.elseChildren.is_empty() {
                out.push_str(&format!("{}}}\n", pad));
                return;
            }

            cur = &n.elseChildren;
            continue;
        }

        out.push_str(&format!("{}}} else {{\n", pad));
        renderStmts(cur, indent + 1, out);
        out.push_str(&format!("{}}}\n", pad));
        return;
    }
}

pub(super) fn renderStmts(stmts: &[PseudoStmt], indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);

    for s in stmts {
        match s.kind.as_str() {
            "if" => renderIf(s, &pad, indent, out),
            "while" => {
                out.push_str(&format!("{}while ({}) {{\n", pad, s.condition.clone().unwrap_or_default()));
                renderStmts(&s.children, indent + 1, out);
                out.push_str(&format!("{}}}\n", pad));
            }
            "dowhile" => {
                out.push_str(&format!("{}do {{\n", pad));
                renderStmts(&s.children, indent + 1, out);
                out.push_str(&format!("{}}} while ({});\n", pad, s.condition.clone().unwrap_or_default()));
            }
            "for" => {
                out.push_str(&format!("{}for ({}; {}; {}) {{\n", pad, s.init.clone().unwrap_or_default(), s.condition.clone().unwrap_or_default(), s.step.clone().unwrap_or_default()));
                renderStmts(&s.children, indent + 1, out);
                out.push_str(&format!("{}}}\n", pad));
            }
            "switch" => {
                out.push_str(&format!("{}switch ({}) {{\n", pad, s.condition.clone().unwrap_or_default()));

                for c in &s.cases {
                    if c.value.is_some() {
                        out.push_str(&format!("{}{}:\n", pad, c.label));
                    } else {
                        out.push_str(&format!("{}default:\n", pad));
                    }

                    renderStmts(&c.statements, indent + 1, out);
                }

                out.push_str(&format!("{}}}\n", pad));
            }
            _ => out.push_str(&format!("{}{}\n", pad, s.text)),
        }
    }
}


pub(super) fn collectUnsupported(stmts: &[PseudoStmt], out: &mut Vec<PseudoUnsupported>) {
    for s in stmts {
        if s.kind == "unsupported" {
            let note = s.text.strip_prefix("/* unsupported instruction: ").and_then(|x| x.strip_suffix(" */")).unwrap_or(&s.text).to_string();
            out.push(PseudoUnsupported {
                address: s.address.unwrap_or(0),
                block: s.block,
                text: s.text.clone(),
                note,
            });
        }

        collectUnsupported(&s.children, out);
        collectUnsupported(&s.elseChildren, out);

        for c in &s.cases {
            collectUnsupported(&c.statements, out);
        }
    }
}

