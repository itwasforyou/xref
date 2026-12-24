use super::*;
use super::usage::{exprHasCall, pureExpr};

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
            (x, y) if x == y && !exprHasCall(&x) && !matches!(x, Expr::Reg(_)) => Expr::Const(0),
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
            (x, Expr::Const(0)) if pureExpr(&x) => Expr::Const(0),
            (Expr::Const(0), y) if pureExpr(&y) => Expr::Const(0),
            (Expr::And(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkAnd(*x, Expr::Const(k & y))
            }
            (x, Expr::Const(u64::MAX)) => x,
            (Expr::Const(u64::MAX), y) => y,
            (x, y) if x == y && !exprHasCall(&x) => x,
            (x, y) => Expr::And(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkOr(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x | y),
            (x, Expr::Const(0)) if pureExpr(&x) => x,
            (Expr::Const(0), y) if pureExpr(&y) => y,
            (Expr::Or(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkOr(*x, Expr::Const(k | y))
            }
            (x, y) if x == y && !exprHasCall(&x) => x,
            (x, y) => Expr::Or(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkXor(a: Expr, b: Expr) -> Expr {
        match (a, b) {
            (Expr::Const(x), Expr::Const(y)) => Expr::Const(x ^ y),
            (x, Expr::Const(0)) if pureExpr(&x) => x,
            (Expr::Const(0), y) if pureExpr(&y) => y,
            (Expr::Xor(x, c), Expr::Const(y)) if matches!(*c, Expr::Const(_)) => {
                let Expr::Const(k) = *c else { unreachable!() };
                Decomp::mkXor(*x, Expr::Const(k ^ y))
            }
            (x, y) if x == y && !exprHasCall(&x) => Expr::Const(0),
            (x, y) => Expr::Xor(Box::new(x), Box::new(y)),
        }
    }

    pub(super) fn mkZx(e: Expr) -> Expr {
        match e {
            Expr::Const(v) => Expr::Const(v),
            Expr::Deref(inner, size) if size <= 4 => Expr::Deref(inner, size),
            Expr::Zx(inner) => Expr::Zx(inner),
            other => Expr::Zx(Box::new(other)),
        }
    }

    pub(super) fn mkSx(e: Expr) -> Expr {
        match e {
            Expr::Const(v) => Expr::Const(v),
            Expr::Sx(inner) => Expr::Sx(inner),
            other => Expr::Sx(Box::new(other)),
        }
    }

    /// Evaluates a condition expression that depends only on constants.
    pub(super) fn staticCond(e: &Expr) -> Option<bool> {
        match e {
            Expr::Const(v) => Some(*v != 0),
            Expr::Not(a) => Decomp::staticCond(a).map(|v| !v),
            Expr::Cmp(op, a, b) => {
                let (Expr::Const(x), Expr::Const(y)) = (a.as_ref(), b.as_ref()) else { return None; };
                let (x, y) = (*x, *y);
                // Cmp nodes carry no operand width: 32-bit immediates may be
                // stored zero-extended while the CPU compares them as signed
                // 32-bit values. Fold only when every supported width agrees.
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
                        if !signedFits && x != y { return None; }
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
            _ => None,
        }
    }

    /// Builds a select expression, folding constant conditions, identical arms
    /// and boolean `cond ? 1 : 0` / `cond ? 0 : 1` patterns.
    pub(super) fn mkCond(c: Expr, a: Expr, b: Expr) -> Expr {
        if let Some(t) = Decomp::staticCond(&c) {
            return if t { a } else { b };
        }
        if a == b && !exprHasCall(&a) && !exprHasCall(&c) {
            return a;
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
                        let s32 = (((*x as u32) as i32) >> sh) as u32 as u64;
                        let s64 = ((*x as i64) >> sh) as u64;
                        (s32 == s64).then_some(s64)
                    }
                    _ => None,
                };
                match folded {
                    Some(v) => Expr::Const(v),
                    None => mk(Box::new(a), Box::new(b)),
                }
            }
            (x, Expr::Const(0)) => x.clone(),
            (x, y) => mk(Box::new(x.clone()), Box::new(y.clone())),
        }
    }

}
