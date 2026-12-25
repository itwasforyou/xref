use super::*;
use super::usage::{pureExpr, repeatableExpr};

impl<'a> Decomp<'a> {
    pub(super) fn mkAdd(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x.wrapping_add(y)),
            (x, Expr::Const(0)) => x,
            (Expr::Const(0), x) => x,
            (x, Expr::Const(y)) if (y as i64) < 0 && (y as i64) != i64::MIN => Decomp::mkSub(x, Expr::Const(y.wrapping_neg())),
            (Expr::Const(y), x) if (y as i64) < 0 && (y as i64) != i64::MIN => Decomp::mkSub(x, Expr::Const(y.wrapping_neg())),
            (Expr::Add(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkAdd(*x, Expr::Const(k.wrapping_add(y)))
            }
            (Expr::Const(y), Expr::Add(x, c)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkAdd(*x, Expr::Const(k.wrapping_add(y)))
            }
            (Expr::Sub(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkAdd(*x, Expr::Const(y.wrapping_sub(k)))
            }
            (Expr::Mul(x, c), y) if matches!(c.as_ref(), Expr::Const(_)) && x.as_ref() == &y && pureExpr(&x) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkMul(*x, Expr::Const(k.wrapping_add(1)))
            }
            (x, Expr::Mul(y, c)) if matches!(c.as_ref(), Expr::Const(_)) && &x == y.as_ref() && pureExpr(&x) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkMul(x, Expr::Const(k.wrapping_add(1)))
            }
            (Expr::Mul(x, c1), Expr::Mul(y, c2)) if matches!(c1.as_ref(), Expr::Const(_)) && matches!(c2.as_ref(), Expr::Const(_)) && x.as_ref() == y.as_ref() && pureExpr(&x) => {
                let Expr::Const(k1) = *c1 else { unreachable!() };
                let Expr::Const(k2) = *c2 else { unreachable!() };
                Decomp::mkMul(*x, Expr::Const(k1.wrapping_add(k2)))
            }
            (x, y) => {
                if let Expr::Sub(inner, sub) = &x {
                    if **sub == y && pureExpr(sub) {
                        return (**inner).clone();
                    }
                }

                if let Expr::Sub(inner, sub) = &y {
                    if **sub == x && pureExpr(sub) {
                        return (**inner).clone();
                    }
                }

                Expr::Add(Box::new(x), Box::new(y))
            }
        }
    }

    pub(super) fn mkSub(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x.wrapping_sub(y)),
            (x, Expr::Const(0)) => x,
            (x, Expr::Const(y)) if (y as i64) < 0 && (y as i64) != i64::MIN => Decomp::mkAdd(x, Expr::Const(y.wrapping_neg())),
            (Expr::Add(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkSub(*x, Expr::Const(k.wrapping_add(y)))
            }
            (Expr::Sub(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkSub(*x, Expr::Const(k.wrapping_sub(y)))
            }
            (Expr::Add(x, y), z) if *y == z && pureExpr(&z) => *x,
            (Expr::Add(y, x), z) if *y == z && pureExpr(&z) => *x,
            (x, y) if x == y && repeatableExpr(&x) && !matches!(x, Expr::Reg(_)) => Expr::Const(0),
            (x, y) => Expr::Sub(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkMul(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x.wrapping_mul(y)),
            (x, Expr::Const(0)) if pureExpr(&x) => Expr::Const(0),
            (Expr::Const(0), y) if pureExpr(&y) => Expr::Const(0),
            (x, Expr::Const(1)) => x,
            (Expr::Const(1), x) => x,
            (Expr::Const(y), x) if (y as i64) < 0 => Expr::Neg(Box::new(Decomp::mkMul(x, Expr::Const(y.wrapping_neg())))),
            (Expr::Mul(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkMul(*x, Expr::Const(k.wrapping_mul(y)))
            }
            (Expr::Const(y), Expr::Mul(x, c)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkMul(*x, Expr::Const(k.wrapping_mul(y)))
            }
            (Expr::Const(y), x) => Expr::Mul(Box::new(x), Box::new(Expr::Const(y))),
            (x, y) => Expr::Mul(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkAnd(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x & y),
            (a, Expr::Const(mask)) if mask != u64::MAX && droppable(&a) && lowBits(&a).map_or(false, |bits| bits < 64 && (mask & ((1u64 << bits) - 1)) == 0) => Expr::Const(0),
            (Expr::Const(mask), b) if mask != u64::MAX && droppable(&b) && lowBits(&b).map_or(false, |bits| bits < 64 && (mask & ((1u64 << bits) - 1)) == 0) => Expr::Const(0),
            (Expr::Trunc(w, inner), Expr::Const(mask)) if w > 0 && w < 8 && droppable(inner.as_ref()) && (mask & ((1u64 << (w as u32 * 8)) - 1)) == 0 => Expr::Const(0),
            (Expr::Const(mask), Expr::Trunc(w, inner)) if w > 0 && w < 8 && droppable(inner.as_ref()) && (mask & ((1u64 << (w as u32 * 8)) - 1)) == 0 => Expr::Const(0),
            (x, Expr::Const(0)) if pureExpr(&x) => Expr::Const(0),
            (Expr::Const(0), y) if pureExpr(&y) => Expr::Const(0),
            (Expr::And(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkAnd(*x, Expr::Const(k & y))
            }
            (x, Expr::Const(u64::MAX)) => x,
            (Expr::Const(u64::MAX), y) => y,
            (x, y) if x == y && repeatableExpr(&x) => x,
            (x, y) => Expr::And(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkOr(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x | y),
            (x, Expr::Const(0)) => x,
            (Expr::Const(0), y) => y,
            (Expr::Or(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkOr(*x, Expr::Const(k | y))
            }
            (x, y) if x == y && repeatableExpr(&x) => x,
            (x, y) => Expr::Or(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkXor(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x ^ y),
            (x, Expr::Const(0)) => x,
            (Expr::Const(0), y) => y,
            (Expr::Xor(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkXor(*x, Expr::Const(k ^ y))
            }
            (x, y) if x == y && repeatableExpr(&x) => Expr::Const(0),
            (x, y) => Expr::Xor(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkTrunc(w: u8, e: Expr) -> Expr {
        if w == 0 || w >= 8 {
            return e;
        }
        let mask = (1u64 << (w as u32 * 8)) - 1;
        match e {
            Expr::Const(v) => Expr::Const(v & mask),
            Expr::Trunc(w2, inner) => {
                if w2 <= w { Expr::Trunc(w2, inner) } else { Expr::Trunc(w, inner) }
            }
            other => Expr::Trunc(w, Box::new(other)),
        }
    }

    fn widenSource(e: Expr, srcW: u8) -> Expr {
        if srcW == 0 || srcW >= 8 {
            return e;
        }
        match &e {
            Expr::Const(_) => e,
            Expr::Trunc(w, _) if *w <= srcW => e,
            Expr::Deref(_, size) if *size > 0 && *size <= srcW => e,
            Expr::FpMem(inner) if matches!(inner.as_ref(), Expr::Deref(_, size) if *size > 0 && *size <= srcW) => e,
            _ => Decomp::mkTrunc(srcW, e),
        }
    }

    pub(super) fn mkZx(e: Expr, srcW: u8) -> Expr {
        let e = Decomp::widenSource(e, srcW);
        match e {
            Expr::Const(v) => {
                let mask = if srcW == 0 || srcW >= 8 { u64::MAX } else { (1u64 << (srcW as u32 * 8)) - 1 };
                Expr::Const(v & mask)
            }
            Expr::Deref(inner, size) if size > 0 && size <= 4 => Expr::Deref(inner, size),
            Expr::FpMem(inner) if matches!(inner.as_ref(), Expr::Deref(_, size) if *size > 0 && *size <= 4) => Expr::FpMem(inner),
            Expr::Zx(inner) => Expr::Zx(inner),
            other => Expr::Zx(Box::new(other)),
        }
    }

    pub(super) fn mkSx(e: Expr, srcW: u8) -> Expr {
        let e = Decomp::widenSource(e, srcW);
        match e {
            Expr::Const(v) => {
                if srcW == 0 || srcW >= 8 {
                    return Expr::Const(v);
                }
                let shift = 64 - srcW as u32 * 8;
                let sv = (((v << shift) as i64) >> shift) as u64;
                Expr::Const(sv)
            }
            Expr::Sx(inner) => Expr::Sx(inner),
            other => Expr::Sx(Box::new(other)),
        }
    }

    pub(super) fn staticCond(e: &Expr) -> Option<bool> {
        match e {
            Expr::Const(v) => Some(*v != 0),
            Expr::Not(a) => Decomp::staticCond(a).map(|v| !v),
            Expr::Cmp(op, a, b) => {
                let (Expr::Const(x), Expr::Const(y)) = (a.as_ref(), b.as_ref()) else { return None; };
                let (x, y) = (*x, *y);
                let both32 = x <= u32::MAX as u64 && y <= u32::MAX as u64;
                let signedFits = (x <= i32::MAX as u64 && y <= i32::MAX as u64)
                    || (x >= 0xffff_ffff_8000_0000 && y >= 0xffff_ffff_8000_0000);
                let r = match *op {
                    "==" => {
                        if x == y { true } else if both32 { false } else { return None; }
                    }
                    "!=" => {
                        if x == y { false } else if both32 { true } else { return None; }
                    }
                    "<" | "<=" | ">" | ">=" => {
                        let narrowAmbiguous = |v: u64| (0x80..=0xff).contains(&v) || (0x8000..=0xffff).contains(&v);
                        if (!signedFits || narrowAmbiguous(x) || narrowAmbiguous(y)) && x != y { return None; }
                        let (sx, sy) = (x as i64, y as i64);
                        match *op {
                            "<" => sx < sy,
                            "<=" => sx <= sy,
                            ">" => sx > sy,
                            _ => sx >= sy,
                        }
                    }
                    "u<" | "u<=" | "u>" | "u>=" => {
                        if !both32 && x != y { return None; }
                        match *op {
                            "u<" => x < y,
                            "u<=" => x <= y,
                            "u>" => x > y,
                            _ => x >= y,
                        }
                    }
                    _ => return None,
                };
                Some(r)
            }
            Expr::Cond(c, a, b) => {
                if Decomp::staticCond(c)? { Decomp::staticCond(a) } else { Decomp::staticCond(b) }
            }
            _ => None,
        }
    }

    pub(super) fn mkCond(c: Expr, a: Expr, b: Expr) -> Expr {
        if let Some(t) = Decomp::staticCond(&c) {
            return if t { a } else { b };
        }
        if a == b && pureExpr(&c) {
            return a;
        }
        if let Expr::Cond(c2, t, f) = &c {
            if matches!(**t, Expr::Const(1)) && matches!(**f, Expr::Const(0)) {
                return Decomp::mkCond((**c2).clone(), a, b);
            }
            if matches!(**t, Expr::Const(0)) && matches!(**f, Expr::Const(1)) {
                return Decomp::mkCond(Decomp::negate(c2), a, b);
            }
        }
        if matches!(c, Expr::Cmp(_, _, _)) {
            if a == Expr::Const(1) && b == Expr::Const(0) {
                return c;
            }
            if a == Expr::Const(0) && b == Expr::Const(1) {
                return Decomp::negate(&c);
            }
        }
        Expr::Cond(Box::new(c), Box::new(a), Box::new(b))
    }

    pub(super) fn mkShift(mk: fn(Box<Expr>, Box<Expr>) -> Expr, a: Expr, b: Expr) -> Expr {
        match (&a, &b) {
            (Expr::Const(x), Expr::Const(y)) if (*y as u32) < 32 => {
                let sh = *y as u32;
                let folded = match mk(Box::new(Expr::Const(0)), Box::new(Expr::Const(0))) {
                    Expr::Shl(_, _) if *x <= u32::MAX as u64 => Some(x << sh),
                    Expr::Shr(_, _) if *x <= u32::MAX as u64 => Some(x >> sh),
                    Expr::Sar(_, _) => {
                        if (0x80..=0xff).contains(x) || (0x8000..=0xffff).contains(x) { None } else {
                            let s32 = (((*x as u32) as i32) >> sh) as u32 as u64;
                            let s64 = ((*x as i64) >> sh) as u64;
                            (s32 == s64).then_some(s64)
                        }
                    }
                    _ => None,
                };
                match folded {
                    Some(v) => Expr::Const(v),
                    None => mk(Box::new(a), Box::new(b)),
                }
            }
            (Expr::Trunc(w, inner), Expr::Const(y)) if *w > 0 && *w < 8 && (*y as u32) >= *w as u32 * 8 && droppable(inner.as_ref()) => {
                let isShr = matches!(mk(Box::new(Expr::Const(0)), Box::new(Expr::Const(0))), Expr::Shr(_, _));
                if isShr { Expr::Const(0) } else { mk(Box::new(a.clone()), Box::new(b.clone())) }
            }
            (x, Expr::Const(0)) => x.clone(),
            (x, Expr::Const(y)) if (*y as u32) < 64 => {
                let probe = mk(Box::new(Expr::Const(0)), Box::new(Expr::Const(0)));
                let sh = *y as u32;
                if matches!(probe, Expr::Shr(_, _)) {
                    if let Expr::Or(p, q) = x {
                        let lhs = Decomp::mkShift(Expr::Shr, *p.clone(), Expr::Const(*y));
                        let rhs = Decomp::mkShift(Expr::Shr, *q.clone(), Expr::Const(*y));
                        return Decomp::mkOr(lhs, rhs);
                    }
                    if droppable(x) && lowBits(x).map_or(false, |bits| bits <= sh) {
                        return Expr::Const(0);
                    }
                    if let Expr::Shl(inner, k) = x {
                        if let Expr::Const(kk) = k.as_ref() {
                            if *kk == *y && lowBits(inner).map_or(false, |bits| bits + sh <= 64) {
                                return *inner.clone();
                            }
                        }
                    }
                }
                mk(Box::new(x.clone()), Box::new(Expr::Const(*y)))
            }
            (x, y) => mk(Box::new(x.clone()), Box::new(y.clone())),
        }
    }

}

fn droppable(e: &Expr) -> bool {
    if pureExpr(e) {
        return true;
    }
    match e {
        Expr::Div(_, a, b) | Expr::Mod(_, a, b) => droppable(a) && droppable(b),
        Expr::Trunc(_, a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Neg(a) | Expr::BitNot(a) | Expr::Not(a)
        | Expr::FpMem(a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a)
        | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => droppable(a),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b)
        | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b)
        | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => droppable(a) && droppable(b),
        Expr::Cond(a, b, c) => droppable(a) && droppable(b) && droppable(c),
        _ => false,
    }
}

fn lowBits(e: &Expr) -> Option<u32> {
    match e {
        Expr::Const(v) => Some(64 - v.leading_zeros()),
        Expr::Trunc(w, a) => {
            if *w == 0 {
                return None;
            }
            let width = (*w as u32).saturating_mul(8);
            Some(lowBits(a).map_or(width, |inner| width.min(inner)))
        }
        Expr::Zx(a) => lowBits(a),
        Expr::And(a, b) => match (lowBits(a), lowBits(b)) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn byte_call() -> Expr {
        Expr::Trunc(1, Box::new(Expr::Call("foo".to_string(), Vec::new())))
    }

    fn byte_load() -> Expr {
        Expr::Trunc(1, Box::new(Expr::Deref(Box::new(Expr::Reg("rsi".to_string())), 1)))
    }

    #[test]
    fn zero_folds_keep_calls_and_memory_reads() {
        let masked = Decomp::mkAnd(byte_call(), Expr::Const(0xffffff00));
        assert!(matches!(masked, Expr::And(_, _)), "AND fold dropped a call: {:?}", masked);
        let shifted = Decomp::mkShift(Expr::Shr, byte_call(), Expr::Const(8));
        assert!(matches!(shifted, Expr::Shr(_, _)), "shift fold dropped a call: {:?}", shifted);
        let masked_load = Decomp::mkAnd(byte_load(), Expr::Const(0xffffff00));
        assert!(matches!(masked_load, Expr::And(_, _)), "AND fold dropped a memory read: {:?}", masked_load);
        let shifted_load = Decomp::mkShift(Expr::Shr, byte_load(), Expr::Const(8));
        assert!(matches!(shifted_load, Expr::Shr(_, _)), "shift fold dropped a memory read: {:?}", shifted_load);
        let div = Expr::Trunc(1, Box::new(Expr::Div(false, Box::new(Expr::Reg("rax".to_string())), Box::new(Expr::Reg("rcx".to_string())))));
        assert!(matches!(Decomp::mkAnd(div.clone(), Expr::Const(0xffffff00)), Expr::Const(0)));
        assert!(matches!(Decomp::mkShift(Expr::Shr, div, Expr::Const(8)), Expr::Const(0)));
    }
}
