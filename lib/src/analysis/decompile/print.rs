use super::*;
use super::types::*;

impl<'a> Decomp<'a> {
    pub(super) fn fmtFloat(w: u8, bits: u64) -> String {
        let v = if w == 4 { f32::from_bits(bits as u32) as f64 } else { f64::from_bits(bits) };
        if v == 0.0 {
            return if v.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
        }
        if v.is_nan() { return "NAN".into(); }
        if v.is_infinite() { return if v < 0.0 { "-INFINITY".into() } else { "INFINITY".into() }; }
        let s = format!("{}", v);
        if s.contains('.') || s.contains('e') || s.contains('E') { s } else { format!("{}.0", s) }
    }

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

    pub(super) fn isPointerValue(&self, e: &Expr) -> bool {
        match e {
            Expr::Param(i) => self.paramTypes.get(i).map(|t| t.pointer).unwrap_or(false),
            Expr::StackArg(_) => self.paramIndexOf(e).and_then(|i| self.paramTypes.get(&i)).map(|t| t.pointer).unwrap_or(false),
            Expr::Reg(n) => self.tempTypes.get(n).map(|t| t.pointer).unwrap_or(false),
            Expr::Local(c) => self.localTypes.get(c).map(|t| t.pointer).unwrap_or(false),
            Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) => self.isPointerValue(a),
            Expr::Deref(inner, size) => {
                if let Expr::Local(c) = inner.as_ref() {
                    if let Some(vt) = self.localTypes.get(c) {
                        let sz = if *size == 0 { self.ptr as u8 } else { *size };
                        return vt.pointer && (vt.size == 0 || vt.size == sz);
                    }
                    return false;
                }
                if let Some((t, _)) = self.pointerElemType(inner) {
                    let base = t.trim_end().trim_end_matches('*').trim_end();
                    return base.ends_with('*');
                }
                false
            }
            _ => false,
        }
    }

    pub(super) fn pointerElemType(&self, e: &Expr) -> Option<(String, u8)> {
        if let Expr::FpMem(a) = e { return self.pointerElemType(a); }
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
        let mut base = t.trim();
        let mut stars = 0usize;
        while let Some(rest) = base.strip_suffix('*') {
            stars += 1;
            base = rest.trim();
        }
        if stars == 0 {
            return 0;
        }
        if stars > 1 {
            return 8;
        }
        for q in ["const ", "volatile ", "struct ", "union "] {
            if let Some(rest) = base.strip_prefix(q) { base = rest.trim(); }
        }
        match base {
            "uint8_t" | "int8_t" | "char" | "signed char" | "unsigned char" | "bool" | "_Bool" | "std::byte" => 1,
            "uint16_t" | "int16_t" | "short" | "unsigned short" | "short int" | "char16_t" => 2,
            "uint32_t" | "int32_t" | "int" | "unsigned" | "unsigned int" | "signed int" | "float" | "wchar_t" | "char32_t" => 4,
            "uint64_t" | "int64_t" | "long" | "unsigned long" | "long long" | "unsigned long long" | "size_t" | "uintptr_t" | "intptr_t" | "double" | "long double" => 8,
            "__m128" | "__m128i" | "__m128d" => 16,
            "__m256" | "__m256i" | "__m256d" => 32,
            _ => 0,
        }
    }

    pub(super) fn fpMemText(&self, a: &Expr) -> Option<(u8, String)> {
        let Expr::Deref(inner, size) = a else { return None; };
        let sz = if *size == 0 { self.ptr as u8 } else { *size };
        let fp = match sz {
            4 => "float",
            8 => "double",
            _ => return None,
        };

        if let Some((t, _)) = self.pointerElemType(a) {
            if t.starts_with(fp) {
                return None;
            }
        }

        if let Expr::Add(x, y) = inner.as_ref() {
            for (base, scaled) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())] {
                if let Some(txt) = self.arrayBaseText(base, scaled) {
                    if let Some((b, rest)) = txt.split_once('[') {
                        return Some((12, format!("(({fp} *){})[{}", b, rest)));
                    }
                }
            }
        }

        match inner.as_ref() {
            Expr::Param(_) | Expr::StackArg(_) => {
                let name = self.paramExprName(inner)?;
                Some((11, format!("*({fp} *){}", name)))
            }
            Expr::Local(_) | Expr::Global(_) | Expr::Reg(_) => {
                let (_, text) = self.ppInner(inner);
                Some((11, format!("*({fp} *)({})", text)))
            }
            _ => {
                let (prec, text) = self.derefText(inner, sz);

                for ty in ["uint32_t", "int32_t", "uint64_t", "int64_t"] {
                    let pat = format!("*({} *)", ty);

                    if let Some(rest) = text.strip_prefix(&pat) {
                        return Some((prec, format!("*({} *){}", fp, rest)));
                    }
                }

                if let Some((b, rest)) = text.split_once('[') {
                    return Some((12, format!("(({fp} *){})[{}", b, rest)));
                }

                None
            }
        }
    }

    pub(super) fn derefText(&self, inner: &Expr, size: u8) -> (u8, String) {
        let sz = if size == 0 { self.ptr as u8 } else { size };

        match inner {
            Expr::Local(c) => {
                if let Some(vt) = self.localTypes.get(c) {
                    if let Some(arr) = &vt.array {
                        if arr.elemSize as u8 == sz {
                            return (12, format!("{}[0]", self.localName(*c)));
                        }
                        return (10, format!("*({} *)({})", scalarTypeName(sz), self.localName(*c)));
                    }
                    if vt.size == 0 || vt.size == sz {
                        return (12, self.localName(*c));
                    }
                }
                (10, format!("*({} *)(&{})", scalarTypeName(sz), self.localName(*c)))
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

                    if elem == sz {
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

                    if v.pointer && elem == sz {
                        return (11, format!("*{}", n));
                    }
                }

                (10, format!("*({} *)({})", scalarTypeName(sz), n))
            }
            Expr::Deref(ptr, _) => {
                if let Some((t, _)) = self.pointerElemType(ptr) {
                    let elem = Decomp::pointerElemSize(&t);

                    if elem == sz && ptr.as_ref() != inner {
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

                        if elem == sz {
                            (11, format!("*{}", self.localName(*c)))
                        } else {
                            (10, format!("*({} *)({})", scalarTypeName(sz), self.localName(*c)))
                        }
                    }
                    Expr::Param(_) | Expr::StackArg(_) => {
                        let name = self.paramExprName(ptr).unwrap_or_default();

                        if let Some((t, _)) = self.pointerElemType(ptr) {
                            let elem = Decomp::pointerElemSize(&t);

                            if elem == sz {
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

                        if elem == sz {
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
                    if scale == sz as u64 {
                        if let Some(t) = self.arrayBaseText(a, b) {
                            return (12, t);
                        }
                    }
                }

                if let Some(scale) = scaleOf(a) {
                    if scale == sz as u64 {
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
        let want = scaleOf(scaled)? as u8;
        if want == 0 {
            return None;
        }
        let index = match scaled {
            Expr::Mul(a, b) => {
                if matches!(a.as_ref(), Expr::Const(_)) { self.pp(b, 0) } else { self.pp(a, 0) }
            }
            Expr::Shl(a, _) => self.pp(a, 0),
            _ => self.pp(scaled, 0),
        };
        let name = match base {
            Expr::Local(c) => {
                let vt = self.localTypes.get(c)?;
                if !vt.array.as_ref().map(|a| a.elemSize as u8 == want).unwrap_or(false) {
                    return None;
                }
                self.localName(*c)
            }
            Expr::Param(_) | Expr::StackArg(_) => {
                let (t, _) = self.pointerElemType(base)?;
                if Decomp::pointerElemSize(&t) != want {
                    return None;
                }
                self.paramExprName(base)?
            }
            Expr::Reg(n) => {
                let vt = self.tempTypes.get(n)?;
                if !vt.pointer || Decomp::pointerElemSize(&vt.typeName) != want {
                    return None;
                }
                n.clone()
            }
            Expr::Global(a) => {
                let g = self.globalUses.get(a)?;
                if g.pointerElem != Some(want) {
                    return None;
                }
                self.globalName(*a)
            }
            Expr::Deref(inner, _) => match inner.as_ref() {
                Expr::Local(c) if self.localTypes.get(c).map(|v| v.pointer && Decomp::pointerElemSize(&v.typeName) == want).unwrap_or(false) => self.localName(*c),
                Expr::Global(a) if self.globalUses.get(a).map(|g| g.pointerElem == Some(want)).unwrap_or(false) => self.globalName(*a),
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

                    if elem == sz as i64 && off % elem == 0 {
                        return Some(format!("{}[{}]", self.localName(*c), off / elem));
                    }
                }
                if vt.pointer && Decomp::pointerElemSize(&vt.typeName) == sz && off % sz as i64 == 0 && off > 0 {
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
                if let Some((t, _)) = self.pointerElemType(base) {
                    if Decomp::pointerElemSize(&t) == sz && off % sz as i64 == 0 && off > 0 {
                        return Some(format!("{}[{}]", name, off / sz as i64));
                    }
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
                    if g.pointerElem == Some(sz) && off % sz as i64 == 0 && off > 0 {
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
            Expr::Const(v) => (14, Decomp::fmtConst(*v)),
            Expr::Sp => (14, self.spReg.clone()),
            Expr::Param(i) => (14, self.paramName(*i)),
            Expr::StackArg(c) => (14, self.stackArgName(*c)),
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
                (14, format!("\"{}\"", text))
            }
            Expr::Reg(n) => {
                if self.tempNames.contains(n) {
                    (14, n.clone())
                } else {
                    (14, format!("UNKNOWN_{}", n))
                }
            }
            Expr::Deref(inner, size) => self.derefText(inner, *size),
            Expr::FpMem(a) => self.fpMemText(a).unwrap_or_else(|| self.ppInner(a)),
            Expr::Not(a) => {
                if let Expr::Cmp(op, _, _) = a.as_ref() {
                    if matches!(*op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "u<" | "u<=" | "u>" | "u>=") {
                        let n = Decomp::negate(a);
                        return self.ppInner(&n);
                    }
                }
                (11, format!("!{}", self.pp(a, 13)))
            }
            Expr::BitNot(a) => (11, format!("~{}", self.pp(a, 13))),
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
                    let ty = match w {
                        1 => "uint8_t",
                        2 => "uint16_t",
                        4 => "uint32_t",
                        _ => "uint64_t",
                    };
                    (11, format!("({}){}", ty, self.pp(a, 11)))
                }
            }
            Expr::Sx(a) => {
                let w = self.exprWidth(a);

                if w >= self.ptr as u8 {
                    return self.ppInner(a);
                }
                let ty = match w {
                    1 => "int8_t",
                    2 => "int16_t",
                    4 => "int32_t",
                    _ => return self.ppInner(a),
                };
                (11, format!("({}){}", ty, self.pp(a, 11)))
            }
            Expr::Trunc(w, a) => {
                if let Expr::Call(name, args) = a.as_ref() {
                    if Decomp::isSimdHelper(name) {
                        let parts: Vec<String> = args.iter().map(|x| self.pp(x, 0)).collect();
                        return (14, format!("low{}({}({}))", *w as u32 * 8, name, parts.join(", ")));
                    }
                }
                let iw = self.exprWidth(a);
                if *w == 0 || *w >= self.ptr as u8 || iw <= *w {
                    return self.ppInner(a);
                }
                match a.as_ref() {
                    Expr::Zx(inner) | Expr::Sx(inner) if self.exprWidth(inner) <= *w => return self.ppInner(a),
                    Expr::Cmp(_, _, _) if *w >= 1 => return self.ppInner(a),
                    _ => {}
                }
                if *w == 1 || *w == 2 {
                    let mask = if *w == 1 { 0xffu64 } else { 0xffffu64 };
                    return (7, format!("{} & 0x{:x}", self.pp(a, 7), mask));
                }
                let ty = match *w {
                    4 => "uint32_t",
                    _ => return self.ppInner(a),
                };
                (11, format!("({}){}", ty, self.pp(a, 11)))
            }
            Expr::Mul(a, b) => (12, format!("{} * {}", self.pp(a, 12), self.pp(b, 13))),
            Expr::Div(signed, a, b) => {
                let w = self.cmpWidth(a, b);
                if *signed {
                    (12, format!("{} / {}", self.ppSignedOperand(a, w, 12), self.ppSignedOperand(b, w, 13)))
                } else {
                    (12, format!("{} / {}", self.ppUnsignedOperandAt(a, w), self.ppUnsignedOperandAt(b, w)))
                }
            }
            Expr::Mod(signed, a, b) => {
                let w = self.cmpWidth(a, b);
                if *signed {
                    (12, format!("{} % {}", self.ppSignedOperand(a, w, 12), self.ppSignedOperand(b, w, 13)))
                } else {
                    (12, format!("{} % {}", self.ppUnsignedOperandAt(a, w), self.ppUnsignedOperandAt(b, w)))
                }
            },
            Expr::FpBin(op, _, a, b) => match op {
                FpBinOp::Add => (11, format!("{} + {}", self.pp(a, 11), self.pp(b, 12))),
                FpBinOp::Sub => (11, format!("{} - {}", self.pp(a, 11), self.pp(b, 12))),
                FpBinOp::Mul => (12, format!("{} * {}", self.pp(a, 12), self.pp(b, 13))),
                FpBinOp::Div => (12, format!("{} / {}", self.pp(a, 12), self.pp(b, 13))),
                FpBinOp::Min => (12, format!("fmin({}, {})", self.pp(a, 0), self.pp(b, 0))),
                FpBinOp::Max => (12, format!("fmax({}, {})", self.pp(a, 0), self.pp(b, 0))),
            },
            Expr::FpUn(op, w, a) => match op {
                FpUnOp::Sqrt => (12, format!("{}({})", if *w == 4 { "sqrtf" } else { "sqrt" }, self.pp(a, 0))),
                FpUnOp::Abs => (12, format!("{}({})", if *w == 4 { "fabsf" } else { "fabs" }, self.pp(a, 0))),
                FpUnOp::Neg => (11, format!("-{}", self.pp(a, 13))),
            },
            Expr::FpConv(w, a) => (11, format!("({}){}", if *w == 4 { "float" } else { "double" }, self.pp(a, 12))),
            Expr::FpFromInt { fp_w, int_w, signed, inner } => {
                let mut s = format!("({})", if *fp_w == 4 { "float" } else { "double" });
                if *int_w == 4 {
                    s.push_str(if *signed { "(int32_t)" } else { "(uint32_t)" });
                } else if *int_w == 2 {
                    s.push_str(if *signed { "(int16_t)" } else { "(uint16_t)" });
                }
                let innerRef: &Expr = if *int_w == 4 {
                    if let Expr::Trunc(4, x) = inner.as_ref() { x } else { inner }
                } else {
                    inner
                };
                s.push_str(&self.pp(innerRef, 12));
                (11, s)
            }
            Expr::FpToInt { int_w, signed, trunc, inner } => {
                let ty = if *int_w == 4 { if *signed { "int32_t" } else { "uint32_t" } } else if *signed { "int64_t" } else { "uint64_t" };
                if *trunc {
                    (11, format!("({}){}", ty, self.pp(inner, 12)))
                } else {
                    (11, format!("({})nearbyint({})", ty, self.pp(inner, 0)))
                }
            }
            Expr::FpConst(w, bits) => {
                if *w >= 16 {
                    if *bits == 0 {
                        (14, format!("({}){{ 0 }}", scalarTypeName(*w)))
                    } else {
                        (14, format!("({}){{ {} }}", scalarTypeName(*w), Decomp::fmtConst(*bits)))
                    }
                } else {
                    (14, Decomp::fmtFloat(*w, *bits))
                }
            }
            Expr::Add(a, b) => (11, format!("{} + {}", self.ppBytePtr(a, 11), self.ppBytePtr(b, 12))),
            Expr::Sub(a, b) => (11, format!("{} - {}", self.ppBytePtr(a, 11), self.ppBytePtr(b, 12))),
            Expr::Shl(a, b) => (10, format!("{} << {}", self.pp(a, 10), self.pp(b, 11))),
            Expr::Rol(a, b) => (13, format!("rol({}, {})", self.pp(a, 0), self.pp(b, 0))),
            Expr::Ror(a, b) => (13, format!("ror({}, {})", self.pp(a, 0), self.pp(b, 0))),
            Expr::Shr(a, b) => (10, format!("{} >> {}", self.pp(a, 10), self.pp(b, 11))),
            Expr::Sar(a, b) => {
                let w = if self.exprWidth(a) == 4 { "int32_t" } else { "int64_t" };
                (10, format!("({}){} >> {}", w, self.pp(a, 11), self.pp(b, 11)))
            }
            Expr::And(a, b) => {
                if let Some(x) = self.andIdentity(a, b).or_else(|| self.andIdentity(b, a)) {
                    return self.ppInner(x);
                }
                let ls = if self.isPointerValue(a) {
                    format!("({}){}", if self.ptr >= 8 { "uint64_t" } else { "uint32_t" }, self.pp(a, 11))
                } else {
                    self.pp(a, 7)
                };
                (7, format!("{} & {}", ls, self.pp(b, 8)))
            }
            Expr::Xor(a, b) => {
                let ls = if self.isPointerValue(a) {
                    format!("({}){}", if self.ptr >= 8 { "uint64_t" } else { "uint32_t" }, self.pp(a, 11))
                } else {
                    self.pp(a, 6)
                };
                (6, format!("{} ^ {}", ls, self.pp(b, 7)))
            }
            Expr::Or(a, b) => {
                let ls = if self.isPointerValue(a) {
                    format!("({}){}", if self.ptr >= 8 { "uint64_t" } else { "uint32_t" }, self.pp(a, 11))
                } else {
                    self.pp(a, 5)
                };
                (5, format!("{} | {}", ls, self.pp(b, 6)))
            }
            Expr::Cmp(op, a, b) => {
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

                let prec = if matches!(*op, "==" | "!=") { 8 } else { 9 };
                let fpSide = |e: &Expr| {
                    let t = self.exprTypeName(e);
                    t == "float" || t == "double"
                };
                if fpSide(a) || fpSide(b) {
                    let base = op.strip_prefix('u').unwrap_or(op);
                    return (prec, format!("{} {} {}", self.pp(a, prec), base, self.pp(b, prec + 1)));
                }
                let w = self.cmpWidth(a, b);
                if let Some(base) = op.strip_prefix('u') {
                    (prec, format!("{} {} {}", self.ppUnsignedOperandAt(a, w), base, self.ppUnsignedOperandAt(b, w)))
                } else if prec == 9 {
                    (prec, format!("{} {} {}", self.ppSignedOperand(a, w, prec), op, self.ppSignedOperand(b, w, prec + 1)))
                } else {
                    (prec, format!("{} {} {}", self.pp(a, prec), op, self.pp(b, prec + 1)))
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
                    return (11, format!("!{}", self.pp(c, 13)));
                }
                (2, format!("{} ? {} : {}", self.pp(c, 3), self.pp(a, 2), self.pp(b, 2)))
            }
            Expr::Call(name, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                (14, format!("{}({})", name, parts.join(", ")))
            }
            Expr::CallIndirect(target, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                (14, format!("{}({})", self.indirectTargetText(target), parts.join(", ")))
            }
        }
    }

    pub(super) fn isSimdHelper(name: &str) -> bool {
        matches!(name, "xorpd" | "orpd" | "andpd" | "xorps" | "orps" | "andps" | "pxor" | "pand" | "pandn" | "por" | "pshufd" | "pshufhw" | "pshuflw" | "pshufb" | "pmaddwd" | "pmuludq" | "pmulld" | "pmullw" | "pmulhw" | "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "pcmpgtb" | "pcmpgtw" | "pcmpgtd")
            || ["padd", "psub", "psll", "psrl", "psra", "punpck", "pack"].iter().any(|p| name.starts_with(p))
    }

    fn indirectTargetText(&self, target: &Expr) -> String {
        match target {
            Expr::Deref(inner, _) => match inner.as_ref() {
                Expr::Local(c) => format!("(*{})", self.localName(*c)),
                Expr::Global(a) | Expr::Str(a) => format!("(*{})", self.globalName(*a)),
                _ => format!("({})", self.pp(target, 0)),
            },
            _ => format!("(*{})", self.pp(target, 12)),
        }
    }

    fn ppBytePtr(&self, e: &Expr, parent: u8) -> String {
        let needs_cast = match e {
            Expr::Local(_) | Expr::Global(_) | Expr::Str(_) | Expr::Sp => true,
            _ => {
                if let Some((t, _)) = self.pointerElemType(e) {
                    Self::pointerElemSize(&t) != 1
                } else {
                    let ty = self.exprTypeName(e);
                    let t = ty.trim();
                    t.ends_with('*') && Self::pointerElemSize(t) != 1
                }
            }
        };
        if needs_cast {
            format!("(char *){}", self.pp(e, 11))
        } else {
            self.pp(e, parent)
        }
    }

    fn lvalPtrType(&self, lv: &LVal) -> Option<String> {
        let ty = match lv {
            LVal::Frame(c) => self.localTypes.get(c)?.typeName.clone(),
            LVal::Named(n) => self.tempTypes.get(n)?.typeName.clone(),
            LVal::Global(_) | LVal::Mem(_, _) => return None,
        };
        if ty.contains('*') { Some(ty) } else { None }
    }

    fn cmpWidth(&self, a: &Expr, b: &Expr) -> u8 {
        let wa = if matches!(a, Expr::Const(_)) { 0 } else { self.exprWidth(a) };
        let wb = if matches!(b, Expr::Const(_)) { 0 } else { self.exprWidth(b) };
        let w = wa.max(wb);
        if w == 0 || w > 8 { self.ptr as u8 } else { w }
    }

    fn constAtWidth(v: u64, w: u8) -> u64 {
        if w == 0 || w >= 8 { v } else { v & ((1u64 << (w as u32 * 8)) - 1) }
    }

    pub(super) fn ppSignedOperand(&self, e: &Expr, w: u8, parent: u8) -> String {
        if let Expr::Const(v) = e {
            if w > 0 && w < 8 {
                let bits = w as u32 * 8;
                let x = Decomp::constAtWidth(*v, w);
                if (x & (1u64 << (bits - 1))) != 0 {
                    let sv = ((x << (64 - bits)) as i64) >> (64 - bits);
                    return Decomp::fmtConst(sv as u64);
                }
                return Decomp::fmtConst(x);
            }
            return Decomp::fmtConst(*v);
        }
        if w > 0 && w < 8 && !matches!(e, Expr::Sx(_)) {
            let ty = self.exprTypeName(e);
            if ty == "float" || ty == "double" || ty.starts_with("__m") { return self.pp(e, parent); }
            let needs = matches!(e, Expr::Trunc(_, _) | Expr::Zx(_)) || ty.starts_with("uint") || ty.starts_with("void");
            if needs {
                return format!("(int{}_t){}", w as u32 * 8, self.pp(e, 11));
            }
        }
        self.pp(e, parent)
    }

    pub(super) fn ppUnsignedOperandAt(&self, e: &Expr, w: u8) -> String {
        if let Expr::Const(v) = e {
            let x = Decomp::constAtWidth(*v, w);
            if w < 8 || (x as i64) >= 0 {
                return Decomp::fmtConst(x);
            }
            return format!("0x{:x}", x);
        }
        self.ppUnsigned(e)
    }

    pub(super) fn ppUnsigned(&self, e: &Expr) -> String {
        let fpTy = self.exprTypeName(e);
        if fpTy == "float" || fpTy == "double" { return self.pp(e, 11); }
        let w = self.exprWidth(e);
        let w = if w == 0 || w > 8 { self.ptr as u8 } else { w };
        if let Expr::Call(name, args) = e {
            if Decomp::isSimdHelper(name) {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                return format!("low{}({}({}))", w as u32 * 8, name, parts.join(", "));
            }
        }
        let already = match e {
            Expr::Const(v) => {
                return format!("0x{:x}", Decomp::constAtWidth(*v, w));
            }
            Expr::Cmp(_, _, _) => true,
            Expr::Cond(_, a, b) if matches!(a.as_ref(), Expr::Const(0) | Expr::Const(1)) && matches!(b.as_ref(), Expr::Const(0) | Expr::Const(1)) => true,
            Expr::Deref(_, s) if *s < 8 => true,
            _ => {
                let ty = self.exprTypeName(e);
                ty.starts_with("uint") || ty.starts_with("unsigned") || (ty.contains("size_t") && !ty.contains("ssize_t"))
            }
        };
        if already {
            self.pp(e, 11)
        } else {
            format!("(uint{}_t){}", w as u32 * 8, self.pp(e, 11))
        }
    }

    pub(super) fn lvalText(&self, lv: &LVal) -> String {
        match lv {
            LVal::Frame(c) => self.localName(*c),
            LVal::Global(a) => self.globalName(*a),
            LVal::Mem(e, size) => {
                let e = match e { Expr::FpMem(inner) => inner.as_ref(), _ => e };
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
            Stmt::Assign(lv, e) => {
                let mut rhs = self.pp(e, 0);
                if let LVal::Mem(_, sz) = lv {
                    if *sz >= 16 && (rhs == "0.0" || rhs == "-0.0" || rhs == "0") {
                        rhs = format!("({}){{ 0 }}", scalarTypeName(*sz));
                    }
                }
                if let Some(ty) = self.lvalPtrType(lv) {
                    let cast = format!("({})", ty);
                    let already = rhs.starts_with(&cast);
                    let zero = matches!(e, Expr::Const(0));
                    if !already && !zero && self.exprTypeName(e).trim() != ty.trim() {
                        return format!("{} = {}({});", self.lvalText(lv), cast, rhs);
                    }
                }
                format!("{} = {};", self.lvalText(lv), rhs)
            }
            Stmt::Call(name, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                format!("{}({});", name, parts.join(", "))
            }
            Stmt::CallIndirect(target, args) => {
                let parts: Vec<String> = args.iter().map(|a| self.pp(a, 0)).collect();
                format!("{}({});", self.indirectTargetText(target), parts.join(", "))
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

