use super::{Cond, Flow, Insn, MemRef, Op, Operand};

fn gpr(n: u32, sf: bool, sp: bool) -> String {
    if n & 31 == 31 {
        return if sp {
            "sp".into()
        } else if sf {
            "xzr".into()
        } else {
            "wzr".into()
        };
    }

    format!("{}{}", if sf { "x" } else { "w" }, n & 31)
}

fn sext(v: u32, width: u32) -> i64 {
    let shift = 64 - width;
    (((v as u64) << shift) as i64) >> shift
}

fn fmtImm(v: i64) -> String {
    if v < 0 {
        format!("#-0x{:x}", -(v as i128))
    } else if v >= 10 {
        format!("#0x{:x}", v)
    } else {
        format!("#{}", v)
    }
}

fn fmtMem(m: &MemRef) -> String {
    if m.base.is_none() && m.index.is_none() {
        return format!("0x{:x}", m.abs.unwrap_or(m.disp as u64));
    }

    let mut s = String::new();

    if let Some(base) = &m.base {
        s.push_str(base);
    }

    if let Some(index) = &m.index {
        if !s.is_empty() {
            s.push_str(", ");
        }

        s.push_str(index);

        if m.scale > 1 {
            s.push_str(&format!(", lsl #{}", m.scale.trailing_zeros()));
        }
    }

    if m.disp != 0 {
        if !s.is_empty() {
            s.push_str(", ");
        }

        if m.disp > 0 {
            s.push_str(&format!("#0x{:x}", m.disp));
        } else {
            s.push_str(&format!("#-0x{:x}", -(m.disp as i128)));
        }
    }

    format!("[{}]", s)
}

fn fmtOps(ops: &[Operand], hash: bool) -> String {
    let mut parts = Vec::with_capacity(ops.len());

    for op in ops {
        match op {
            Operand::Reg(r) => parts.push(r.clone()),
            Operand::Imm(v) => parts.push(if hash { fmtImm(*v) } else if *v < 0 { format!("-0x{:x}", -( *v as i128)) } else { format!("0x{:x}", *v as u64) }),
            Operand::Mem(m) => parts.push(fmtMem(m)),
        }
    }

    parts.join(", ")
}

fn rotRight(v: u64, r: u32, esize: u32) -> u64 {
    if esize == 64 {
        if r == 0 { v } else { (v >> r) | (v << (64 - r)) }
    } else {
        let mask = (1u64 << esize) - 1;
        let v = v & mask;
        if r == 0 { v } else { ((v >> r) | (v << (esize - r))) & mask }
    }
}

pub fn decodeBitmask(n: u32, imms: u32, immr: u32) -> Option<u64> {
    let combined = (n << 6) | ((!imms) & 0x3f);
    let len = 31 - combined.leading_zeros();

    if len < 1 {
        return None;
    }

    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;

    if s == levels {
        return None;
    }

    let r = immr & levels;
    let welem = if s + 1 >= 64 { u64::MAX } else { (1u64 << (s + 1)) - 1 };
    let elem = rotRight(welem, r, esize);
    let mut out = 0u64;
    let mut i = 0u32;

    while i < 64 {
        out |= elem << i;
        i += esize;
    }

    Some(out)
}

struct A64 {
    addr: u64,
}

fn condOf(c: u32) -> Cond {
    match c & 15 {
        0 => Cond::Eq,
        1 => Cond::Ne,
        2 => Cond::Ae,
        3 => Cond::B,
        4 => Cond::S,
        5 => Cond::Ns,
        6 => Cond::O,
        7 => Cond::No,
        8 => Cond::A,
        9 => Cond::Be,
        10 => Cond::Ge,
        11 => Cond::Lt,
        12 => Cond::Gt,
        13 => Cond::Le,
        _ => Cond::Al,
    }
}

fn shiftName(s: u32) -> &'static str {
    ["lsl", "lsr", "asr", "ror"][(s & 3) as usize]
}

fn fpr(n: u32, sz: u32) -> String {
    match sz {
        0 => format!("s{}", n & 31),
        1 => format!("d{}", n & 31),
        3 => format!("h{}", n & 31),
        _ => format!("q{}", n & 31),
    }
}

fn vecTypeOf(q: bool, size: u32) -> &'static str {
    match (q, size) {
        (false, 0) => "8b",
        (true, 0) => "16b",
        (false, 1) => "4h",
        (true, 1) => "8h",
        (false, 2) => "2s",
        (true, 2) => "4s",
        _ => if q { "2d" } else { "1d" },
    }
}

fn vecReg(n: u32, ty: &str) -> String {
    format!("v{}.{}", n & 31, ty)
}

fn fpImmBits(imm8: u32, sz: u32) -> (f64, u64) {
    let (expBits, fracBits): (u32, u32) = match sz {
        0 => (8, 23),
        1 => (11, 52),
        3 => (5, 10),
        _ => (8, 23),
    };
    let sign = (imm8 >> 7) & 1;
    let b6 = (imm8 >> 6) & 1;
    let mut exp: u64 = ((1 - b6) as u64) << (expBits - 1);

    for i in 0..(expBits - 3) {
        if b6 == 1 {
            exp |= 1u64 << (expBits - 2 - i);
        }
    }

    exp |= ((imm8 >> 4) & 3) as u64;
    let frac = ((imm8 & 0xf) as u64) << (fracBits - 4);
    let bits = ((sign as u64) << (expBits + fracBits)) | (exp << fracBits) | frac;

    let val = match sz {
        0 => f32::from_bits(bits as u32) as f64,
        1 => f64::from_bits(bits),
        _ => {
            let e = ((bits >> 10) & 0x1f) as i32;
            let f = (bits & 0x3ff) as f64 / 1024.0;
            let mag = if e == 0 {
                f * 2f64.powi(-14)
            } else if e == 31 {
                if f == 0.0 { f64::INFINITY } else { f64::NAN }
            } else {
                (1.0 + f) * 2f64.powi(e - 15)
            };
            if (bits >> 15) & 1 != 0 { -mag } else { mag }
        }
    };
    (val, bits)
}

fn fmtFpImm(v: f64) -> String {
    if v == 0.0 {
        if v.is_sign_negative() { "#-0.0".into() } else { "#0.0".into() }
    } else if v.fract() == 0.0 && v.abs() < 1.0e15 {
        format!("#{:.1}", v)
    } else {
        format!("#{}", v)
    }
}

impl A64 {
    fn makeRaw(&self, mnemonic: &str, operands: String, ops: Vec<Operand>, op: Op, cond: Option<Cond>, flow: Flow, target: Option<u64>) -> Insn {
        let mut memAddr = None;

        for item in &ops {
            if let Operand::Mem(m) = item {
                if memAddr.is_none() {
                    memAddr = m.abs;
                }
            }
        }

        Insn {
            address: self.addr,
            size: 4,
            bytes: Vec::new(),
            mnemonic: mnemonic.to_string(),
            operands,
            op,
            ops,
            cond,
            flow,
            target,
            memAddr,
        }
    }

    fn make(&self, mnemonic: &str, ops: Vec<Operand>, op: Op, cond: Option<Cond>, flow: Flow, target: Option<u64>) -> Insn {
        let hash = !matches!(flow, Flow::Jump | Flow::Cond | Flow::Call);
        let text = if hash { fmtOps(&ops, true) } else {
            let mut parts = Vec::new();

            for item in &ops {
                match item {
                    Operand::Reg(r) => parts.push(r.clone()),
                    Operand::Imm(v) => parts.push(format!("0x{:x}", *v as u64)),
                    Operand::Mem(m) => parts.push(fmtMem(m)),
                }
            }

            parts.join(", ")
        };

        self.makeRaw(mnemonic, text, ops, op, cond, flow, target)
    }

    fn plain(&self, mnemonic: &str, op: Op, flow: Flow) -> Insn {
        self.make(mnemonic, Vec::new(), op, None, flow, None)
    }

    fn other(&self) -> Insn {
        self.plain(".word", Op::Other, Flow::Halt)
    }

    fn invalid(&self, w: u32) -> Insn {
        self.makeRaw(".word", format!("0x{:08x}", w), Vec::new(), Op::Other, None, Flow::Halt, None)
    }

    fn dpImm(&self, w: u32) -> Insn {
        let sf = (w >> 31) & 1 != 0;
        let top = (w >> 24) & 0x1f;
        let width: u32 = if sf { 64 } else { 32 };

        if top == 0x10 {
            let isPage = (w >> 31) & 1 != 0;
            let immlo = (w >> 29) & 3;
            let immhi = (w >> 5) & 0x7ffff;
            let imm = sext((immhi << 2) | immlo, 21);
            let rd = w & 31;
            let reg = Operand::Reg(gpr(rd, true, false));

            if isPage {
                let page = (self.addr & !0xfff).wrapping_add((imm << 12) as u64);
                return self.make("adrp", vec![reg, Operand::Imm(page as i64)], Op::Adrp, None, Flow::Next, None);
            }

            let target = self.addr.wrapping_add(imm as u64);
            return self.make("adr", vec![reg, Operand::Imm(target as i64)], Op::Lea, None, Flow::Next, None);
        }

        if top == 0x11 {
            let isSub = (w >> 30) & 1 != 0;
            let sets = (w >> 29) & 1 != 0;
            let shift = (w >> 22) & 3;
            let imm = (((w >> 10) & 0xfff) << if shift == 1 { 12 } else { 0 }) as i64;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let rnOp = Operand::Reg(gpr(rn, sf, true));

            if sets && rd == 31 {
                let name = if isSub { "cmp" } else { "cmn" };
                return self.make(name, vec![rnOp, Operand::Imm(imm)], Op::Cmp, None, Flow::Next, None);
            }

            let name = match (isSub, sets) {
                (false, false) => "add",
                (false, true) => "adds",
                (true, false) => "sub",
                (true, true) => "subs",
            };
            let rdOp = Operand::Reg(gpr(rd, sf, !sets));
            let op = if isSub { Op::Sub } else { Op::Add };
            return self.make(name, vec![rdOp, rnOp, Operand::Imm(imm)], op, None, Flow::Next, None);
        }

        if (w & 0x1f800000) == 0x12000000 {
            let opc = (w >> 29) & 3;
            let n = (w >> 22) & 1;
            let immr = (w >> 16) & 0x3f;
            let imms = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let Some(value) = decodeBitmask(n, imms, immr) else { return self.other(); };
            let imm = Operand::Imm(value as i64);
            let rnOp = Operand::Reg(gpr(rn, sf, opc != 3));

            if opc == 3 && rd == 31 {
                return self.make("tst", vec![rnOp, imm], Op::Test, None, Flow::Next, None);
            }

            if opc == 1 && rn == 31 {
                return self.make("mov", vec![Operand::Reg(gpr(rd, sf, true)), imm], Op::Mov, None, Flow::Next, None);
            }

            let name = ["and", "orr", "eor", "ands"][opc as usize];
            let op = match opc { 0 | 3 => Op::And, 1 => Op::Or, _ => Op::Xor };
            return self.make(name, vec![Operand::Reg(gpr(rd, sf, opc != 3)), rnOp, imm], op, None, Flow::Next, None);
        }

        if (w & 0x1f800000) == 0x12800000 {
            let opc = (w >> 29) & 3;
            let hw = (w >> 21) & 3;
            let imm16 = (w >> 5) & 0xffff;
            let value = (imm16 << (hw * 16)) as i64;
            let rd = w & 31;
            let rdOp = Operand::Reg(gpr(rd, sf, false));

            match opc {
                2 => {
                    if hw == 0 {
                        return self.make("mov", vec![rdOp, Operand::Imm(value)], Op::Mov, None, Flow::Next, None);
                    }

                    return self.make("movz", vec![rdOp, Operand::Imm(value)], Op::Mov, None, Flow::Next, None);
                }
                0 => return self.make("movn", vec![rdOp, Operand::Imm(value)], Op::Other, None, Flow::Next, None),
                3 => return self.make("movk", vec![rdOp, Operand::Imm(value)], Op::Other, None, Flow::Next, None),
                _ => return self.other(),
            }
        }

        if (w & 0x1f800000) == 0x13000000 {
            let opc = (w >> 29) & 3;
            let immr = (w >> 16) & 0x3f;
            let imms = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let rdOp = Operand::Reg(gpr(rd, sf, false));
            let rnOp = Operand::Reg(gpr(rn, sf, false));

            if opc == 2 {
                if imms == width - 1 {
                    return self.make("lsr", vec![rdOp, rnOp, Operand::Imm(immr as i64)], Op::Shr, None, Flow::Next, None);
                }

                if imms < immr && (imms + 1) & (width - 1) == immr {
                    return self.make("lsl", vec![rdOp, rnOp, Operand::Imm((width - immr) as i64)], Op::Shl, None, Flow::Next, None);
                }

                if imms >= immr {
                    return self.make("ubfx", vec![rdOp, rnOp, Operand::Imm(immr as i64), Operand::Imm((imms - immr + 1) as i64)], Op::Other, None, Flow::Next, None);
                }

                return self.make("ubfiz", vec![rdOp, rnOp, Operand::Imm((width - immr) as i64), Operand::Imm((imms + 1) as i64)], Op::Other, None, Flow::Next, None);
            }

            if opc == 0 {
                if imms == width - 1 {
                    return self.make("asr", vec![rdOp, rnOp, Operand::Imm(immr as i64)], Op::Sar, None, Flow::Next, None);
                }

                if immr == 0 && (imms == 7 || imms == 15 || imms == 31) {
                    let name = match imms { 7 => "sxtb", 15 => "sxth", _ => "sxtw" };
                    return self.make(name, vec![rdOp, rnOp], Op::Movsx, None, Flow::Next, None);
                }

                if imms >= immr {
                    return self.make("sbfx", vec![rdOp, rnOp, Operand::Imm(immr as i64), Operand::Imm((imms - immr + 1) as i64)], Op::Other, None, Flow::Next, None);
                }

                return self.make("sbfiz", vec![rdOp, rnOp, Operand::Imm((width - immr) as i64), Operand::Imm((imms + 1) as i64)], Op::Other, None, Flow::Next, None);
            }

            if opc == 1 {
                if imms >= immr {
                    if rn == 31 {
                        return self.make("bfc", vec![rdOp, Operand::Imm(immr as i64), Operand::Imm((imms - immr + 1) as i64)], Op::Other, None, Flow::Next, None);
                    }

                    return self.make("bfxil", vec![rdOp, rnOp, Operand::Imm(immr as i64), Operand::Imm((imms - immr + 1) as i64)], Op::Other, None, Flow::Next, None);
                }

                return self.make("bfi", vec![rdOp, rnOp, Operand::Imm((width - immr) as i64), Operand::Imm((imms + 1) as i64)], Op::Other, None, Flow::Next, None);
            }

            return self.other();
        }

        if (w & 0x1f800000) == 0x13800000 {
            let rm = (w >> 16) & 31;
            let lsb = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let rdOp = Operand::Reg(gpr(rd, sf, false));
            let rnOp = Operand::Reg(gpr(rn, sf, false));

            if rn == rm {
                return self.make("ror", vec![rdOp, rnOp, Operand::Imm(lsb as i64)], Op::Ror, None, Flow::Next, None);
            }

            return self.make("extr", vec![rdOp, rnOp, Operand::Reg(gpr(rm, sf, false)), Operand::Imm(lsb as i64)], Op::Other, None, Flow::Next, None);
        }

        self.other()
    }

    fn branch(&self, w: u32) -> Result<Insn, String> {
        if (w & 0x7c000000) == 0x14000000 {
            let link = (w >> 31) & 1 != 0;
            let imm = sext(w & 0x03ffffff, 26) << 2;
            let target = self.addr.wrapping_add(imm as u64);
            let ops = vec![Operand::Imm(target as i64)];

            if link {
                return Ok(self.make("bl", ops, Op::Call, None, Flow::Call, Some(target)));
            }

            return Ok(self.make("b", ops, Op::Jmp, None, Flow::Jump, Some(target)));
        }

        if (w & 0xff000010) == 0x54000000 {
            let cond = condOf(w & 15);
            let imm = sext((w >> 5) & 0x7ffff, 19) << 2;
            let target = self.addr.wrapping_add(imm as u64);

            if cond == Cond::Al {
                return Ok(self.make("b", vec![Operand::Imm(target as i64)], Op::Jmp, None, Flow::Jump, Some(target)));
            }

            let name = format!("b.{}", Cond::armSuffix(cond));
            return Ok(self.make(&name, vec![Operand::Imm(target as i64)], Op::Jcc, Some(cond), Flow::Cond, Some(target)));
        }

        if (w & 0x7e000000) == 0x34000000 {
            let sf = (w >> 31) & 1 != 0;
            let isNz = (w >> 24) & 1 != 0;
            let imm = sext((w >> 5) & 0x7ffff, 19) << 2;
            let target = self.addr.wrapping_add(imm as u64);
            let rt = w & 31;
            let name = if isNz { "cbnz" } else { "cbz" };
            let ops = vec![Operand::Reg(gpr(rt, sf, false)), Operand::Imm(target as i64)];
            return Ok(self.make(name, ops, Op::Jcc, None, Flow::Cond, Some(target)));
        }

        if (w & 0x7e000000) == 0x36000000 {
            let b5 = (w >> 31) & 1;
            let isNz = (w >> 24) & 1 != 0;
            let bitpos = (b5 << 5) | ((w >> 19) & 0x1f);
            let imm = sext((w >> 5) & 0x3fff, 14) << 2;
            let target = self.addr.wrapping_add(imm as u64);
            let rt = w & 31;
            let name = if isNz { "tbnz" } else { "tbz" };
            let rtStr = gpr(rt, bitpos >= 32, false);
            let ops = vec![Operand::Reg(rtStr.clone()), Operand::Imm(bitpos as i64), Operand::Imm(target as i64)];
            let text = format!("{}, {}, 0x{:x}", rtStr, fmtImm(bitpos as i64), target);
            return Ok(self.makeRaw(name, text, ops, Op::Jcc, None, Flow::Cond, Some(target)));
        }

        if (w & 0xff000000) == 0xd6000000 {
            let opc = (w >> 21) & 0xf;
            let rn = (w >> 5) & 31;
            let reg = Operand::Reg(gpr(rn, true, false));

            return Ok(match opc {
                0 => self.make("br", vec![reg], Op::Jmp, None, Flow::Indirect, None),
                1 => self.make("blr", vec![reg], Op::Call, None, Flow::Call, None),
                2 => {
                    let ops = if rn == 30 { Vec::new() } else { vec![reg] };
                    self.make("ret", ops, Op::Ret, None, Flow::Ret, None)
                }
                _ => self.other(),
            });
        }

        if (w & 0xff000000) == 0xd4000000 {
            let opc = (w >> 21) & 7;
            let imm = (w & 0xffff) as i64;

            return Ok(match opc {
                0 => self.make("svc", vec![Operand::Imm(imm)], Op::Syscall, None, Flow::Next, None),
                1 => self.make("brk", vec![Operand::Imm(imm)], Op::Halt, None, Flow::Halt, None),
                2 => self.make("hlt", vec![Operand::Imm(imm)], Op::Halt, None, Flow::Halt, None),
                _ => self.other(),
            });
        }

        if (w & 0xffc00000) == 0xd5000000 {
            if (w & 0xfff00000) == 0xd5300000 || (w & 0xfff00000) == 0xd5100000 {
                let isRead = (w & 0xfff00000) == 0xd5300000;
                let rt = w & 31;
                let sys = (((w >> 16) & 0x1f) << 5) | ((w >> 5) & 0x1f) | (((w >> 19) & 3) << 14) | (((w >> 20) & 1) << 11);
                let text = format!("{}, sys_0x{:04x}", gpr(rt, true, false), sys);
                return Ok(self.makeRaw(if isRead { "mrs" } else { "msr" }, text, vec![Operand::Reg(gpr(rt, true, false))], Op::Other, None, Flow::Next, None));
            }

            if (w & 0xfffff01f) == 0xd503201f {
                let imm = (w >> 5) & 0x7f;
                let name = match imm { 0 => "nop", 1 => "yield", 2 => "wfe", 3 => "wfi", 4 => "sev", 5 => "sevl", _ => "hint" };
                let ops = if name == "hint" { vec![Operand::Imm(imm as i64)] } else { Vec::new() };
                return Ok(self.make(name, ops, Op::Nop, None, Flow::Next, None));
            }

            return Ok(self.plain("sys", Op::Other, Flow::Next));
        }

        if (w & 0x3b000000) == 0x18000000 {
            let opc = (w >> 30) & 3;
            let v = (w >> 26) & 1;
            let imm = sext((w >> 5) & 0x7ffff, 19) << 2;
            let target = self.addr.wrapping_add(imm as u64);
            let rt = w & 31;

            if v == 1 {
                let (prefix, bytes) = match opc {
                    0 => ("s", 4u8),
                    1 => ("d", 8u8),
                    2 => ("q", 16u8),
                    _ => return Ok(self.other()),
                };
                let reg = format!("{}{}", prefix, rt);
                let mem = Operand::Mem(MemRef { base: None, index: None, scale: 1, disp: target as i64, size: bytes, seg: None, abs: Some(target) });
                return Ok(self.make("ldr", vec![Operand::Reg(reg), mem], Op::Mov, None, Flow::Next, None));
            }

            if opc == 3 {
                return Ok(self.plain("prfm", Op::Other, Flow::Next));
            }

            let mem = Operand::Mem(MemRef { base: None, index: None, scale: 1, disp: target as i64, size: if opc == 0 { 4 } else { 8 }, seg: None, abs: Some(target) });
            let dest = Operand::Reg(gpr(rt, opc != 0, false));
            let name = if opc == 2 { "ldrsw" } else { "ldr" };
            return Ok(self.make(name, vec![dest, mem], Op::Mov, None, Flow::Next, None));
        }

        Ok(self.invalid(w))
    }

    fn lsInsn(&self, size: u32, opc: u32, rt: u32, mem: MemRef) -> Insn {
        let (name, load, signed, dest64, valid) = lsName(size, opc);

        if !valid {
            return self.other();
        }

        let regStr = gpr(rt, dest64, false);
        let reg = Operand::Reg(regStr.clone());
        let text = format!("{}, {}", regStr, fmtMem(&mem));
        let memOp = Operand::Mem(mem);
        let ops = if load { vec![reg, memOp] } else { vec![memOp, reg] };
        let op = if load && signed { Op::Movsx } else { Op::Mov };
        self.makeRaw(name, text, ops, op, None, Flow::Next, None)
    }

    fn loadStore(&self, w: u32) -> Result<Insn, String> {
        if (w >> 26) & 1 != 0 && (w & 0x3a000000) != 0x28000000 {
            if let Some(insn) = self.vectorLdSt(w).or_else(|| self.simd(w)) {
                return Ok(insn);
            }

            return Ok(self.invalid(w));
        }

        if (w & 0x3a000000) == 0x28000000 {
            let opc = (w >> 30) & 3;
            let v = (w >> 26) & 1 != 0;
            let mode = (w >> 23) & 7;
            let load = (w >> 22) & 1 != 0;
            let imm7 = sext((w >> 15) & 0x7f, 7);
            let rt2 = (w >> 10) & 31;
            let rn = (w >> 5) & 31;
            let rt = w & 31;

            if opc == 3 || !(1..=3).contains(&mode) || (!v && opc == 1 && !load) {
                return Ok(self.other());
            }

            let scale: i64 = if v { match opc { 0 => 4, 1 => 8, _ => 16 } } else if opc == 2 { 8 } else { 4 };
            let offset = imm7 * scale;
            let base = gpr(rn, true, true);
            let (name, r1, r2) = if v {
                let fp = |n: u32| format!("{}{}", match opc { 0 => "s", 1 => "d", _ => "q" }, n);
                (if load { "ldp" } else { "stp" }, fp(rt), fp(rt2))
            } else {
                match opc {
                    0 => (if load { "ldp" } else { "stp" }, gpr(rt, false, false), gpr(rt2, false, false)),
                    1 => ("ldpsw", gpr(rt, true, false), gpr(rt2, true, false)),
                    _ => (if load { "ldp" } else { "stp" }, gpr(rt, true, false), gpr(rt2, true, false)),
                }
            };
            let mem = MemRef { base: Some(base.clone()), index: None, scale: 1, disp: if mode == 1 { 0 } else { offset }, size: 1 << (scale as u32).trailing_zeros(), seg: None, abs: None };
            let text = match mode {
                1 => format!("{}, {}, [{}], {}", r1, r2, base, fmtImm(offset)),
                3 => format!("{}, {}, {}!", r1, r2, fmtMem(&mem)),
                _ => format!("{}, {}, {}", r1, r2, fmtMem(&mem)),
            };
            let ops = vec![Operand::Reg(r1), Operand::Reg(r2), Operand::Mem(mem)];
            return Ok(self.makeRaw(name, text, ops, Op::Mov, None, Flow::Next, None));
        }

        if (w & 0x3b000000) == 0x39000000 {
            let size = (w >> 30) & 3;
            let v = (w >> 26) & 1 != 0;
            let opc = (w >> 22) & 3;
            let imm12 = (w >> 10) & 0xfff;
            let rn = (w >> 5) & 31;
            let rt = w & 31;
            let mem = MemRef { base: Some(gpr(rn, true, true)), index: None, scale: 1, disp: (imm12 << size) as i64, size: (1u8 << size), seg: None, abs: None };

            if v {
                return Ok(self.invalid(w));
            }

            return Ok(self.lsInsn(size, opc, rt, mem));
        }

        if (w & 0x3b200000) == 0x38000000 || (w & 0x3b200c00) == 0x38200800 {
            let size = (w >> 30) & 3;
            let v = (w >> 26) & 1 != 0;
            let opc = (w >> 22) & 3;
            let regOffset = (w >> 21) & 1 != 0;
            let rn = (w >> 5) & 31;
            let rt = w & 31;

            if v {
                return Ok(self.invalid(w));
            }

            let (name, load, signed, dest64, valid) = lsName(size, opc);

            if !valid {
                return Ok(self.other());
            }

            let base = gpr(rn, true, true);
            let regStr = gpr(rt, dest64, false);
            let regOp = Operand::Reg(regStr.clone());
            let op = if load && signed { Op::Movsx } else { Op::Mov };

            if regOffset {
                let rm = (w >> 16) & 31;
                let option = (w >> 13) & 7;
                let s = (w >> 12) & 1 != 0;
                let extend = ["uxtb", "uxth", "uxtw", "lsl", "sxtb", "sxth", "sxtw", "sxtx"][option as usize];
                let shift = if s { size } else { 0 };
                let mem = MemRef { base: Some(base.clone()), index: Some(gpr(rm, false, false)), scale: (1u32 << shift) as u8, disp: 0, size: 1 << size, seg: None, abs: None };
                let memOp = Operand::Mem(mem);
                let text;

                if option == 3 || option == 7 {
                    text = if load { fmtOps(&[regOp.clone(), memOp.clone()], true) } else { fmtOps(&[memOp.clone(), regOp.clone()], true) };
                } else {
                    let idx = if shift > 0 { format!("w{}, {} #{}", rm, extend, shift) } else { format!("w{}, {}", rm, extend) };
                    text = if load { format!("{}, [{}, {}]", regStr, base, idx) } else { format!("[{}, {}], {}", base, idx, regStr) };
                }

                let ops = if load { vec![regOp, memOp] } else { vec![memOp, regOp] };
                return Ok(self.makeRaw(name, text, ops, op, None, Flow::Next, None));
            }

            let mode = (w >> 10) & 3;
            let imm9 = sext((w >> 12) & 0x1ff, 9);

            if mode == 2 {
                return Ok(self.other());
            }

            let mut mem = MemRef { base: Some(base.clone()), index: None, scale: 1, disp: imm9, size: 1 << size, seg: None, abs: None };
            let uname;
            let text;

            match mode {
                0 => {
                    uname = format!("{}ur{}", &name[..2], &name[2..]);
                    let memOp = Operand::Mem(mem.clone());
                    text = fmtOps(&[regOp.clone(), memOp], true);
                }
                1 => {
                    uname = name.to_string();
                    mem.disp = 0;
                    text = format!("{}, [{}], {}", regStr, base, fmtImm(imm9));
                }
                _ => {
                    uname = name.to_string();
                    text = format!("{}, {}!", regStr, fmtMem(&mem));
                }
            }

            let memOp = Operand::Mem(mem);
            let ops = if load { vec![regOp, memOp] } else { vec![memOp, regOp] };
            return Ok(self.makeRaw(&uname, text, ops, op, None, Flow::Next, None));
        }

        Ok(self.invalid(w))
    }

    fn dpReg(&self, w: u32) -> Insn {
        let sf = (w >> 31) & 1 != 0;

        if (w & 0x1f000000) == 0x0a000000 {
            let opc = (w >> 29) & 3;
            let shift = (w >> 22) & 3;
            let n = (w >> 21) & 1 != 0;
            let rm = (w >> 16) & 31;
            let imm6 = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let rdStr = gpr(rd, sf, opc != 3);
            let rnStr = gpr(rn, sf, opc != 3);
            let rmStr = gpr(rm, sf, false);

            if !n && shift == 0 {
                if opc == 1 && rn == 31 {
                    return self.make("mov", vec![Operand::Reg(rdStr), Operand::Reg(rmStr)], Op::Mov, None, Flow::Next, None);
                }

                if opc == 3 && rd == 31 {
                    return self.make("tst", vec![Operand::Reg(rnStr), Operand::Reg(rmStr)], Op::Test, None, Flow::Next, None);
                }

                if opc == 1 && rn == rm && imm6 > 0 {
                    if shift == 0 {
                        return self.make("lsl", vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Imm(imm6 as i64)], Op::Shl, None, Flow::Next, None);
                    }

                    let (name, dop) = match shift { 1 => ("lsr", Op::Shr), 2 => ("asr", Op::Sar), _ => ("ror", Op::Ror) };
                    return self.make(name, vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Imm(imm6 as i64)], dop, None, Flow::Next, None);
                }

                let name = if n { ["bic", "orn", "eon", "bics"][opc as usize] } else { ["and", "orr", "eor", "ands"][opc as usize] };
                let ops = vec![Operand::Reg(rdStr.clone()), Operand::Reg(rnStr.clone()), Operand::Reg(rmStr.clone())];
                let dop = if n { Op::Other } else { match opc { 0 => Op::And, 1 => Op::Or, 2 => Op::Xor, _ => Op::And } };
                return self.make(name, ops, dop, None, Flow::Next, None);
            }

            let name = if n { ["bic", "orn", "eon", "bics"][opc as usize] } else { ["and", "orr", "eor", "ands"][opc as usize] };
            let text = format!("{}, {}, {}, {} {}", rdStr, rnStr, rmStr, shiftName(shift), imm6);
            let ops = vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Reg(rmStr), Operand::Imm(imm6 as i64)];
            return self.makeRaw(name, text, ops, Op::Other, None, Flow::Next, None);
        }

        if (w & 0x1f200000) == 0x0b000000 {
            let isSub = (w >> 30) & 1 != 0;
            let sets = (w >> 29) & 1 != 0;
            let shift = (w >> 22) & 3;
            let rm = (w >> 16) & 31;
            let imm6 = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let rmStr = gpr(rm, sf, false);

            if shift == 0 {
                if sets && rd == 31 {
                    let name = if isSub { "cmp" } else { "cmn" };
                    return self.make(name, vec![Operand::Reg(gpr(rn, sf, false)), Operand::Reg(rmStr)], Op::Cmp, None, Flow::Next, None);
                }

                let name = match (isSub, sets) { (false, false) => "add", (false, true) => "adds", (true, false) => "sub", _ => "subs" };
                let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false)), Operand::Reg(rmStr)];
                return self.make(name, ops, if isSub { Op::Sub } else { Op::Add }, None, Flow::Next, None);
            }

            let name = match (isSub, sets) { (false, false) => "add", (false, true) => "adds", (true, false) => "sub", _ => "subs" };
            let rnStr = gpr(rn, sf, false);
            let rdStr = gpr(rd, sf, false);
            let text = format!("{}, {}, {}, {} {}", rdStr, rnStr, rmStr, shiftName(shift), imm6);
            let ops = vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Reg(rmStr), Operand::Imm(imm6 as i64)];
            return self.makeRaw(name, text, ops, Op::Other, None, Flow::Next, None);
        }

        if (w & 0x1f200000) == 0x0b200000 {
            let isSub = (w >> 30) & 1 != 0;
            let sets = (w >> 29) & 1 != 0;
            let rm = (w >> 16) & 31;
            let option = (w >> 13) & 7;
            let imm3 = (w >> 10) & 7;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let extend = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"][option as usize];
            let rmStr = gpr(rm, option == 3 || option == 7, false);
            let rnStr = gpr(rn, sf, false);
            let ext = if option != 3 || imm3 != 0 { format!(", {} {}", extend, imm3) } else { String::new() };

            if sets && rd == 31 {
                let name = if isSub { "cmp" } else { "cmn" };
                let text = format!("{}, {}{}", rnStr, rmStr, ext);
                return self.makeRaw(name, text, vec![Operand::Reg(rnStr), Operand::Reg(rmStr)], Op::Cmp, None, Flow::Next, None);
            }

            let name = match (isSub, sets) { (false, false) => "add", (false, true) => "adds", (true, false) => "sub", _ => "subs" };

            if ext.is_empty() {
                let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(rnStr), Operand::Reg(rmStr)];
                return self.make(name, ops, if isSub { Op::Sub } else { Op::Add }, None, Flow::Next, None);
            }

            let rdStr = gpr(rd, sf, false);
            let text = format!("{}, {}, {}{}", rdStr, rnStr, rmStr, ext);
            let ops = vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Reg(rmStr)];
            return self.makeRaw(name, text, ops, Op::Other, None, Flow::Next, None);
        }

        if (w & 0x1fe00000) == 0x1a000000 {
            let isSub = (w >> 30) & 1 != 0;
            let sets = (w >> 29) & 1 != 0;
            let rm = (w >> 16) & 31;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let name = match (isSub, sets) { (false, false) => "adc", (false, true) => "adcs", (true, false) => "sbc", _ => "sbcs" };
            let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false)), Operand::Reg(gpr(rm, sf, false))];
            return self.make(name, ops, if isSub { Op::Sbb } else { Op::Adc }, None, Flow::Next, None);
        }

        if (w & 0x1fe00000) == 0x1a400000 {
            let isCmp = (w >> 30) & 1 != 0;
            let isImm = (w >> 11) & 1 != 0;
            let field = (w >> 16) & 31;
            let condRaw = (w >> 12) & 15;
            let nzcv = w & 15;
            let rn = (w >> 5) & 31;
            let name = if isCmp { "ccmp" } else { "ccmn" };
            let rnStr = gpr(rn, sf, false);
            let second = if isImm { fmtImm(field as i64) } else { gpr(field, sf, false) };
            let suffix = Cond::armSuffix(condOf(condRaw));
            let text = format!("{}, {}, {}, {}", rnStr, second, fmtImm(nzcv as i64), suffix);
            let ops = vec![Operand::Reg(rnStr), Operand::Reg(gpr(field, sf, false))];
            return self.makeRaw(name, text, ops, Op::Other, Some(condOf(condRaw)), Flow::Next, None);
        }

        if (w & 0x1fe00000) == 0x1a800000 {
            let op = (w >> 30) & 1;
            let op2 = (w >> 10) & 3;
            let rm = (w >> 16) & 31;
            let condRaw = (w >> 12) & 15;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let cond = condOf(condRaw);
            let inv = Cond::armSuffix(condOf(condRaw ^ 1));
            let rdStr = gpr(rd, sf, false);
            let rnStr = gpr(rn, sf, false);
            let rmStr = gpr(rm, sf, false);
            let suffix = Cond::armSuffix(cond);

            if rn == 31 && rm == 31 && op2 == 1 && op == 0 {
                let text = format!("{}, {}", rdStr, suffix);
                return self.makeRaw("cset", text, vec![Operand::Reg(rdStr.clone()), Operand::Imm(1), Operand::Imm(0)], Op::Cmov, Some(cond), Flow::Next, None);
            }

            if rn == 31 && rm == 31 && op2 == 0 && op == 1 {
                let text = format!("{}, {}", rdStr, suffix);
                return self.makeRaw("csetm", text, vec![Operand::Reg(rdStr), Operand::Imm(-1), Operand::Imm(0)], Op::Other, Some(cond), Flow::Next, None);
            }

            if rm == rn && rn != 31 {
                let name = match (op, op2) { (0, 1) => "cinc", (1, 0) => "cinv", (1, 1) => "cneg", _ => "csel" };

                if name != "csel" {
                    let text = format!("{}, {}, {}", rdStr, rnStr, inv);
                    return self.makeRaw(name, text, vec![Operand::Reg(rdStr), Operand::Reg(rnStr)], Op::Other, Some(cond), Flow::Next, None);
                }
            }

            let name = match (op, op2) { (0, 0) => "csel", (0, 1) => "csinc", (1, 0) => "csinv", _ => "csneg" };
            let text = format!("{}, {}, {}, {}", rdStr, rnStr, rmStr, suffix);
            let ops = vec![Operand::Reg(rdStr), Operand::Reg(rnStr), Operand::Reg(rmStr)];
            let dop = if name == "csel" { Op::Cmov } else { Op::Other };
            return self.makeRaw(name, text, ops, dop, Some(cond), Flow::Next, None);
        }

        if (w & 0x5fe00000) == 0x1ac00000 {
            let rm = (w >> 16) & 31;
            let opcode = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let (name, dop) = match opcode {
                2 => ("udiv", Op::Div),
                3 => ("sdiv", Op::Div),
                8 => ("lsl", Op::Shl),
                9 => ("lsr", Op::Shr),
                10 => ("asr", Op::Sar),
                11 => ("ror", Op::Ror),
                _ => return self.other(),
            };
            let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false)), Operand::Reg(gpr(rm, sf, false))];
            return self.make(name, ops, dop, None, Flow::Next, None);
        }

        if (w & 0x5fe00000) == 0x5ac00000 {
            let opcode = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let name = match opcode {
                0 => "rbit",
                1 => "rev16",
                2 => if sf { "rev32" } else { "rev" },
                3 => "rev",
                4 => "clz",
                5 => "cls",
                _ => return self.other(),
            };
            let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false))];
            return self.make(name, ops, Op::Other, None, Flow::Next, None);
        }

        if (w & 0x1f000000) == 0x1b000000 {
            let op31 = (w >> 21) & 7;
            let rm = (w >> 16) & 31;
            let o0 = (w >> 15) & 1 != 0;
            let ra = (w >> 10) & 31;
            let rn = (w >> 5) & 31;
            let rd = w & 31;

            if op31 == 0 {
                if !o0 && ra == 31 {
                    let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false)), Operand::Reg(gpr(rm, sf, false))];
                    return self.make("mul", ops, Op::Mul, None, Flow::Next, None);
                }

                let name = if o0 { "msub" } else { "madd" };
                let ops = vec![Operand::Reg(gpr(rd, sf, false)), Operand::Reg(gpr(rn, sf, false)), Operand::Reg(gpr(rm, sf, false)), Operand::Reg(gpr(ra, sf, false))];
                return self.make(name, ops, Op::Other, None, Flow::Next, None);
            }

            return self.other();
        }

        self.other()
    }
    fn fpScalar(&self, w: u32) -> Option<Insn> {
        if (w & 0x5f200c00) == 0x1e200800 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let opc = (w >> 12) & 0xf;
            let name = match opc {
                0 => "fmul",
                1 => "fdiv",
                2 => "fadd",
                3 => "fsub",
                4 => "fmax",
                5 => "fmin",
                6 => "fmaxnm",
                7 => "fminnm",
                8 => "fnmul",
                _ => return None,
            };
            let rd = fpr(w & 31, sz);
            let rn = fpr((w >> 5) & 31, sz);
            let rm = fpr((w >> 16) & 31, sz);
            let op = match opc {
                0 | 8 => Op::Mul,
                1 => Op::Div,
                2 => Op::Add,
                3 => Op::Sub,
                _ => Op::Other,
            };
            return Some(self.make(name, vec![Operand::Reg(rd), Operand::Reg(rn), Operand::Reg(rm)], op, None, Flow::Next, None));
        }

        if (w & 0x5f000000) == 0x1f000000 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let o1 = (w >> 21) & 1;
            let o0 = (w >> 15) & 1;
            let name = match (o1, o0) {
                (0, 0) => "fmadd",
                (0, 1) => "fmsub",
                (1, 0) => "fnmadd",
                _ => "fnmsub",
            };
            let rd = fpr(w & 31, sz);
            let rn = fpr((w >> 5) & 31, sz);
            let rm = fpr((w >> 16) & 31, sz);
            let ra = fpr((w >> 10) & 31, sz);
            return Some(self.make(name, vec![Operand::Reg(rd), Operand::Reg(rn), Operand::Reg(rm), Operand::Reg(ra)], Op::Other, None, Flow::Next, None));
        }

        if (w & 0x5f203c00) == 0x1e202000 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let zero = (w >> 3) & 1 != 0;
            let signal = (w >> 4) & 1 != 0;
            let name = if signal { "fcmpe" } else { "fcmp" };
            let rn = fpr((w >> 5) & 31, sz);
            let rm = fpr((w >> 16) & 31, sz);
            let second = if zero { "#0.0".to_string() } else { rm.clone() };
            let text = format!("{}, {}", rn, second);
            let ops = vec![Operand::Reg(rn), if zero { Operand::Imm(0) } else { Operand::Reg(rm) }];
            return Some(self.makeRaw(name, text, ops, Op::Cmp, None, Flow::Next, None));
        }

        if (w & 0x5f201c00) == 0x1e200400 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let name = if (w >> 4) & 1 != 0 { "fccmpe" } else { "fccmp" };
            let rn = fpr((w >> 5) & 31, sz);
            let rm = fpr((w >> 16) & 31, sz);
            let nzcv = w & 0xf;
            let cond = condOf((w >> 12) & 15);
            let text = format!("{}, {}, {}, {}", rn, rm, fmtImm(nzcv as i64), Cond::armSuffix(cond));
            let ops = vec![Operand::Reg(rn), Operand::Reg(rm), Operand::Imm(nzcv as i64)];
            return Some(self.makeRaw(name, text, ops, Op::Other, Some(cond), Flow::Next, None));
        }

        if (w & 0x5f200c00) == 0x1e200c00 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let cond = condOf((w >> 12) & 15);
            let rd = fpr(w & 31, sz);
            let rn = fpr((w >> 5) & 31, sz);
            let rm = fpr((w >> 16) & 31, sz);
            let text = format!("{}, {}, {}, {}", rd, rn, rm, Cond::armSuffix(cond));
            let ops = vec![Operand::Reg(rd), Operand::Reg(rn), Operand::Reg(rm)];
            return Some(self.makeRaw("fcsel", text, ops, Op::Cmov, Some(cond), Flow::Next, None));
        }

        if (w & 0x5f20fc00) == 0x1e200000 {
            let sf = (w >> 31) & 1 != 0;
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let rmode = (w >> 19) & 3;
            let opc = (w >> 16) & 7;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let gprDst = gpr(rd, sf, false);
            let gprSrc = gpr(rn, sf, false);
            let fpDst = fpr(rd, sz);
            let fpSrc = fpr(rn, sz);
            let conv = match opc {
                2 if rmode == 0 => Some(("scvtf", fpDst, gprSrc)),
                3 if rmode == 0 => Some(("ucvtf", fpDst, gprSrc)),
                0 => Some((["fcvtns", "fcvtps", "fcvtms", "fcvtzs"][rmode as usize], gprDst, fpSrc)),
                1 => Some((["fcvtnu", "fcvtpu", "fcvtmu", "fcvtzu"][rmode as usize], gprDst, fpSrc)),
                4 if rmode == 0 => Some(("fcvtas", gprDst, fpSrc)),
                5 if rmode == 0 => Some(("fcvtau", gprDst, fpSrc)),
                _ => None,
            };

            if let Some((name, dst, src)) = conv {
                return Some(self.make(name, vec![Operand::Reg(dst), Operand::Reg(src)], Op::Other, None, Flow::Next, None));
            }
        }

        if (w & 0x5f207c00) == 0x1e204000 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let opc = (((w >> 16) & 0x1f) << 1) | ((w >> 15) & 1);
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let (name, dop) = match opc {
                0 => ("fmov", Op::Mov),
                1 => ("fabs", Op::Other),
                2 => ("fneg", Op::Other),
                3 => ("fsqrt", Op::Other),
                4 | 5 | 7 => ("fcvt", Op::Other),
                8 => ("frintn", Op::Other),
                9 => ("frintp", Op::Other),
                10 => ("frintm", Op::Other),
                11 => ("frintz", Op::Other),
                12 => ("frinta", Op::Other),
                14 => ("frintx", Op::Other),
                15 => ("frinti", Op::Other),
                _ => return None,
            };
            let (dstSz, srcSz) = match opc {
                4 => (0, sz),
                5 => (1, sz),
                7 => (3, sz),
                _ => (sz, sz),
            };
            return Some(self.make(name, vec![Operand::Reg(fpr(rd, dstSz)), Operand::Reg(fpr(rn, srcSz))], dop, None, Flow::Next, None));
        }

        if (w & 0x7f3ffc00) == 0x1e260000 || (w & 0x7f3ffc00) == 0x1e270000 {
            let ty = (w >> 22) & 3;
            let sf = (w >> 31) & 1 != 0;
            let (fpPrefix, gpr64) = match ty {
                0 => ("s", false),
                1 => ("d", true),
                3 => ("h", false),
                _ => return None,
            };

            if gpr64 != sf {
                return None;
            }

            let rd = w & 31;
            let rn = (w >> 5) & 31;
            let gprOf = |n: u32| format!("{}{}", if gpr64 { "x" } else { "w" }, n);
            let fpOf = |n: u32| format!("{}{}", fpPrefix, n);

            if (w & 0x7f3ffc00) == 0x1e260000 {
                return Some(self.make("fmov", vec![Operand::Reg(gprOf(rd)), Operand::Reg(fpOf(rn))], Op::Mov, None, Flow::Next, None));
            }

            return Some(self.make("fmov", vec![Operand::Reg(fpOf(rd)), Operand::Reg(gprOf(rn))], Op::Mov, None, Flow::Next, None));
        }

        if (w & 0x5f001000) == 0x1e001000 && (w & 0x00200000) != 0 {
            let sz = (w >> 22) & 3;

            if sz == 2 {
                return None;
            }

            let imm8 = (w >> 13) & 0xff;
            let (val, bits) = fpImmBits(imm8, sz);
            let rd = fpr(w & 31, sz);
            let text = format!("{}, {}", rd, fmtFpImm(val));
            return Some(self.makeRaw("fmov", text, vec![Operand::Reg(rd), Operand::Imm(bits as i64)], Op::Other, None, Flow::Next, None));
        }

        None
    }

    fn simd(&self, w: u32) -> Option<Insn> {
        if (w & 0xbf201000) == 0x0c000000 {
            let nib = (w >> 12) & 0xf;
            let (nregs, structN) = match nib {
                0 => (4usize, 4u32),
                2 => (4, 1),
                4 => (3, 3),
                6 => (3, 1),
                8 => (2, 2),
                0xa => (2, 1),
                _ => return None,
            };
            let q = (w >> 30) & 1 != 0;
            let load = (w >> 22) & 1 != 0;
            let post = (w >> 23) & 1 != 0;
            let rm = (w >> 16) & 31;
            let size = (w >> 10) & 3;

            if size == 3 && !q {
                return None;
            }

            let rn = gpr((w >> 5) & 31, true, true);
            let rt = w & 31;

            if rt as usize + nregs > 32 {
                return None;
            }

            let ty = vecTypeOf(q, size);
            let regs: Vec<String> = (0..nregs).map(|k| vecReg(rt + k as u32, ty)).collect();
            let regBytes: u32 = if q { 16 } else { 8 };
            let total = (nregs as u32) * regBytes;
            let mem = MemRef { base: Some(rn.clone()), index: None, scale: 1, disp: 0, size: total as u8, seg: None, abs: None };
            let text = if post && rm == 31 {
                format!("{{{}}}, [{}], #{}", regs.join(", "), rn, total)
            } else if !post && rm == 0 {
                format!("{{{}}}, [{}]", regs.join(", "), rn)
            } else {
                return None;
            };
            let mut ops: Vec<Operand> = regs.into_iter().map(Operand::Reg).collect();
            if load { ops.push(Operand::Mem(mem)); } else { ops.insert(0, Operand::Mem(mem)); }
            let prefix = if load { "ld" } else { "st" };
            let name = format!("{}{}", prefix, structN);
            return Some(self.makeRaw(&name, text, ops, Op::Mov, None, Flow::Next, None));
        }

        if (w & 0xbf000000) == 0x0d000000 && ((w >> 22) & 1) != 0 {
            let nib = (w >> 12) & 0xf;

            if nib != 0xc && nib != 0xe {
                return None;
            }

            let q = (w >> 30) & 1 != 0;
            let post = (w >> 23) & 1 != 0;
            let rm = (w >> 16) & 31;
            let hi = (w >> 21) & 1 != 0;
            let count: u32 = (if nib == 0xe { 2 } else { 0 }) + if hi { 1 } else { 0 } + 1;
            let size = (w >> 10) & 3;

            if size == 3 && !q {
                return None;
            }

            let rn = gpr((w >> 5) & 31, true, true);
            let rt = w & 31;

            if rt + count > 32 {
                return None;
            }

            let ty = vecTypeOf(q, size);
            let regs: Vec<String> = (0..count).map(|k| vecReg(rt + k, ty)).collect();
            let elemBytes = 1u32 << size;
            let total = count * elemBytes;
            let mem = MemRef { base: Some(rn.clone()), index: None, scale: 1, disp: 0, size: total as u8, seg: None, abs: None };
            let text = if post && rm == 31 {
                format!("{{{}}}, [{}], #{}", regs.join(", "), rn, total)
            } else if !post && rm == 0 {
                format!("{{{}}}, [{}]", regs.join(", "), rn)
            } else {
                return None;
            };
            let mut ops: Vec<Operand> = regs.into_iter().map(Operand::Reg).collect();
            ops.push(Operand::Mem(mem));
            let name = format!("ld{}r", count);
            return Some(self.makeRaw(&name, text, ops, Op::Mov, None, Flow::Next, None));
        }

        if (w & 0x9f200400) == 0x0e200400 {
            let q = (w >> 30) & 1 != 0;
            let u = (w >> 29) & 1 != 0;
            let b23 = (w >> 23) & 1 != 0;
            let sz22 = (w >> 22) & 1 != 0;
            let opc = (w >> 11) & 0x1f;
            let rm = (w >> 16) & 31;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            let fpName = match (opc, u, b23) {
                (0x19, false, false) => Some("fmla"),
                (0x19, false, true) => Some("fmls"),
                (0x1a, false, false) => Some("fadd"),
                (0x1a, false, true) => Some("fsub"),
                (0x1a, true, false) => Some("faddp"),
                (0x1a, true, true) => Some("fabd"),
                (0x18, false, false) => Some("fmaxnm"),
                (0x18, false, true) => Some("fminnm"),
                (0x1b, true, false) => Some("fmul"),
                (0x1e, false, false) => Some("fmax"),
                (0x1e, false, true) => Some("fmin"),
                (0x1f, true, false) => Some("fdiv"),
                (0x1c, false, false) => Some("fcmeq"),
                (0x1c, true, true) => Some("fcmgt"),
                (0x1c, true, false) => Some("fcmge"),
                _ => None,
            };

            if let Some(name) = fpName {
                if sz22 && !q {
                    return None;
                }

                let ty = if sz22 { "2d" } else if q { "4s" } else { "2s" };
                let dst = vecReg(rd, ty);
                let a = vecReg(rn, ty);
                let b = vecReg(rm, ty);
                let op = match name {
                    "fadd" | "faddp" => Op::Add,
                    "fsub" | "fabd" => Op::Sub,
                    "fmul" => Op::Mul,
                    "fdiv" => Op::Div,
                    "fcmeq" | "fcmgt" | "fcmge" => Op::Cmp,
                    _ => Op::Other,
                };
                return Some(self.make(name, vec![Operand::Reg(dst), Operand::Reg(a), Operand::Reg(b)], op, None, Flow::Next, None));
            }

            let size = ((b23 as u32) << 1) | sz22 as u32;
            let ty = vecTypeOf(q, size);
            let (name, op) = match (opc, u, b23, sz22) {
                (0x10, false, _, _) => ("add", Op::Add),
                (0x10, true, _, _) => ("sub", Op::Sub),
                (0x13, false, _, _) if size <= 2 => ("mul", Op::Mul),
                (0x03, false, false, false) => ("and", Op::And),
                (0x03, false, true, false) => ("orr", Op::Or),
                (0x03, true, false, false) => ("eor", Op::Xor),
                (0x06, false, _, _) => ("cmgt", Op::Cmp),
                (0x06, true, _, _) => ("cmhi", Op::Cmp),
                (0x07, false, _, _) => ("cmge", Op::Cmp),
                (0x07, true, _, _) => ("cmhs", Op::Cmp),
                (0x11, true, _, _) => ("cmeq", Op::Cmp),
                _ => return None,
            };
            let dst = vecReg(rd, ty);
            let a = vecReg(rn, ty);
            let b = vecReg(rm, ty);
            return Some(self.make(name, vec![Operand::Reg(dst), Operand::Reg(a), Operand::Reg(b)], op, None, Flow::Next, None));
        }

        if (w & 0x9f3e0c00) == 0x0e200800 {
            let q = (w >> 30) & 1 != 0;
            let u = (w >> 29) & 1 != 0;
            let b23 = (w >> 23) & 1 != 0;
            let sz = (w >> 22) & 1 != 0;
            let b16 = (w >> 16) & 1 != 0;
            let opc = (w >> 12) & 0xf;

            if sz && !q {
                return None;
            }

            let ty = if sz { "2d" } else if q { "4s" } else { "2s" };
            let name = match (u, b23, b16, opc) {
                (false, true, false, 0xf) => Some(("fabs", false)),
                (true, true, false, 0xf) => Some(("fneg", false)),
                (true, true, true, 0xf) => Some(("fsqrt", false)),
                (false, false, true, 0x8) => Some(("frintn", false)),
                (true, false, true, 0x8) => Some(("frinta", false)),
                (false, true, true, 0x8) => Some(("frintp", false)),
                (false, false, true, 0x9) => Some(("frintm", false)),
                (true, false, true, 0x9) => Some(("frintx", false)),
                (false, true, true, 0x9) => Some(("frintz", false)),
                (true, true, true, 0x9) => Some(("frinti", false)),
                (false, true, true, 0xd) => Some(("frecpe", false)),
                (true, true, true, 0xd) => Some(("frsqrte", false)),
                (false, true, false, 0xc) => Some(("fcmgt", true)),
                (true, true, false, 0xc) => Some(("fcmge", true)),
                (false, true, false, 0xd) => Some(("fcmeq", true)),
                (true, true, false, 0xd) => Some(("fcmle", true)),
                (false, true, false, 0xe) => Some(("fcmlt", true)),
                _ => None,
            };
            let Some((name, isCmp)) = name else { return None; };
            let dst = vecReg(w & 31, ty);
            let src = vecReg((w >> 5) & 31, ty);

            if isCmp {
                let text = format!("{}, {}, #0.0", dst, src);
                let ops = vec![Operand::Reg(dst), Operand::Reg(src), Operand::Imm(0)];
                return Some(self.makeRaw(name, text, ops, Op::Cmp, None, Flow::Next, None));
            }

            return Some(self.make(name, vec![Operand::Reg(dst), Operand::Reg(src)], Op::Other, None, Flow::Next, None));
        }

        if (w & 0x9f800400) == 0x0f000400 {
            let immh = (w >> 19) & 0xf;

            if immh == 0 {
                let q = (w >> 30) & 1 != 0;
                let u = (w >> 29) & 1 != 0;
                let cmode = (w >> 12) & 0xf;
                let opBit = (w >> 11) & 1;
                let imm8 = (((w >> 16) & 7) << 5) | ((w >> 5) & 0x1f);
                let rd = w & 31;

                if opBit != 0 {
                    return None;
                }

                if cmode & 1 != 0 {
                    let (ty, shift) = match cmode {
                        0x1 => (if q { "4s" } else { "2s" }, 0u32),
                        0x3 => (if q { "4s" } else { "2s" }, 8),
                        0x5 => (if q { "4s" } else { "2s" }, 16),
                        0x7 => (if q { "4s" } else { "2s" }, 24),
                        0x9 => (if q { "8h" } else { "4h" }, 0),
                        0xb => (if q { "8h" } else { "4h" }, 8),
                        _ => return None,
                    };
                    let name = if u { "bic" } else { "orr" };
                    let val = (imm8 as u64) << shift;
                    let dst = vecReg(rd, ty);
                    let immText = if imm8 < 10 { format!("#{}", imm8) } else { format!("#0x{:x}", imm8) };
                    let text = if shift > 0 {
                        format!("{}, {}, lsl #{}", dst, immText, shift)
                    } else {
                        format!("{}, {}", dst, immText)
                    };
                    return Some(self.makeRaw(name, text, vec![Operand::Reg(dst), Operand::Imm(val as i64)], Op::Other, None, Flow::Next, None));
                }

                if cmode == 0xe && u {
                    if imm8 != 0 {
                        return None;
                    }
                    let dst = if q { vecReg(rd, "2d") } else { format!("d{}", rd) };
                    let text = format!("{}, #0", dst);
                    return Some(self.makeRaw("movi", text, vec![Operand::Reg(dst), Operand::Imm(0)], Op::Other, None, Flow::Next, None));
                }

                let (ty, shift): (&'static str, u32) = match cmode {
                    0x0 => (if q { "4s" } else { "2s" }, 0),
                    0x2 => (if q { "4s" } else { "2s" }, 8),
                    0x4 => (if q { "4s" } else { "2s" }, 16),
                    0x6 => (if q { "4s" } else { "2s" }, 24),
                    0x8 => (if q { "8h" } else { "4h" }, 0),
                    0xa => (if q { "8h" } else { "4h" }, 8),
                    0xe if !u => (if q { "16b" } else { "8b" }, 0),
                    _ => return None,
                };
                let name = if u { "mvni" } else { "movi" };
                let val = (imm8 as u64) << shift;
                let dst = vecReg(rd, ty);
                let immText = if imm8 < 10 { format!("#{}", imm8) } else { format!("#0x{:x}", imm8) };
                let text = if shift > 0 {
                    format!("{}, {}, lsl #{}", dst, immText, shift)
                } else {
                    format!("{}, {}", dst, immText)
                };
                return Some(self.makeRaw(name, text, vec![Operand::Reg(dst), Operand::Imm(val as i64)], Op::Other, None, Flow::Next, None));
            }

            let q = (w >> 30) & 1 != 0;
            let u = (w >> 29) & 1 != 0;
            let opc = (w >> 11) & 0x1f;
            let (name, dop) = match (opc, u) {
                (0x00, true) => ("ushr", Op::Shr),
                (0x00, false) => ("sshr", Op::Sar),
                (0x0a, false) => ("shl", Op::Shl),
                _ => return None,
            };
            let top = 63 - (immh as u64).leading_zeros();
            let esize = 8u32 << top;
            let imm = (immh << 3) | ((w >> 16) & 7);
            let shiftOpt = if dop == Op::Shl { imm.checked_sub(esize) } else { (2 * esize).checked_sub(imm) };
            let Some(shift) = shiftOpt else { return None; };

            if shift >= esize {
                return None;
            }

            let ty = vecTypeOf(q, top);
            let rd = vecReg(w & 31, ty);
            let rn = vecReg((w >> 5) & 31, ty);
            return Some(self.make(name, vec![Operand::Reg(rd), Operand::Reg(rn), Operand::Imm(shift as i64)], dop, None, Flow::Next, None));
        }

        if (w & 0x9fe0fc00) == 0x0e000c00 {
            let imm5 = (w >> 16) & 0x1f;

            if imm5 == 0 || imm5 > 8 || (imm5 & (imm5 - 1)) != 0 {
                return None;
            }

            let q = (w >> 30) & 1 != 0;
            let size = imm5.trailing_zeros();
            let ty = vecTypeOf(q, size);
            let dst = vecReg(w & 31, ty);
            let src = gpr((w >> 5) & 31, size == 3, false);
            return Some(self.make("dup", vec![Operand::Reg(dst), Operand::Reg(src)], Op::Other, None, Flow::Next, None));
        }

        if (w & 0xbf000000) == 0x0c000000 && ((w >> 12) & 0xf) == 0x7 {
            let q = (w >> 30) & 1 != 0;
            let load = (w >> 22) & 1 != 0;
            let post = (w >> 23) & 1 != 0;
            let rm = (w >> 16) & 31;
            let size = (w >> 10) & 3;
            let rn = gpr((w >> 5) & 31, true, true);
            let rt = w & 31;
            let ty = vecTypeOf(q, size);
            let reg = vecReg(rt, ty);

            if !post && rm == 0 {
                let mem = MemRef { base: Some(rn.clone()), index: None, scale: 1, disp: 0, size: if q { 16 } else { 8 }, seg: None, abs: None };
                let text = format!("{{{}}}, [{}]", reg, rn);
                let ops = if load { vec![Operand::Reg(reg), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(reg)] };
                return Some(self.makeRaw(if load { "ld1" } else { "st1" }, text, ops, Op::Mov, None, Flow::Next, None));
            }

            if post && rm == 31 {
                let imm = if q { 16 } else { 8 };
                let mem = MemRef { base: Some(rn.clone()), index: None, scale: 1, disp: 0, size: if q { 16 } else { 8 }, seg: None, abs: None };
                let text = format!("{{{}}}, [{}], #{}", reg, rn, imm);
                let ops = if load { vec![Operand::Reg(reg), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(reg)] };
                return Some(self.makeRaw(if load { "ld1" } else { "st1" }, text, ops, Op::Mov, None, Flow::Next, None));
            }

            return None;
        }

        None
    }

    fn vectorLdSt(&self, w: u32) -> Option<Insn> {
        if (w & 0x3b000000) == 0x39000000 {
            let size = (w >> 30) & 3;
            let opc = (w >> 22) & 3;
            let imm12 = ((w >> 10) & 0xfff) as i64;
            let rn = gpr((w >> 5) & 31, true, true);
            let rt = w & 31;
            let load = opc & 1 != 0;
            let (prefix, bytes): (&str, u32) = if size == 0 && opc >= 2 {
                ("q", 16)
            } else {
                match size {
                    0 => ("b", 1),
                    1 => ("h", 2),
                    2 => ("s", 4),
                    _ => ("d", 8),
                }
            };
            let disp = imm12 << bytes.trailing_zeros();
            let reg = format!("{}{}", prefix, rt);
            let mem = MemRef { base: Some(rn), index: None, scale: 1, disp, size: bytes as u8, seg: None, abs: None };
            let text = format!("{}, {}", reg, fmtMem(&mem));
            let ops = if load { vec![Operand::Reg(reg), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(reg)] };
            return Some(self.makeRaw(if load { "ldr" } else { "str" }, text, ops, Op::Mov, None, Flow::Next, None));
        }

        let isRegOff = (w & 0x3b200c00) == 0x38200800;
        let isImm9 = matches!(w & 0x3b200c00, 0x38000000 | 0x38000400 | 0x38000c00);

        if !isRegOff && !isImm9 {
            return None;
        }

        let size = (w >> 30) & 3;
        let opc = (w >> 22) & 3;
        let rn = gpr((w >> 5) & 31, true, true);
        let rt = w & 31;
        let load = opc & 1 != 0;
        let (prefix, bytes): (&str, u32) = if size == 0 && opc >= 2 {
            ("q", 16)
        } else {
            match size {
                0 => ("b", 1),
                1 => ("h", 2),
                2 => ("s", 4),
                _ => ("d", 8),
            }
        };
        let reg = format!("{}{}", prefix, rt);

        if isRegOff {
            let rm = (w >> 16) & 31;
            let option = (w >> 13) & 7;
            let s = (w >> 12) & 1 != 0;
            let isLsl = option == 3 || option == 7;
            let extend = ["uxtb", "uxth", "uxtw", "lsl", "sxtb", "sxth", "sxtw", "sxtx"][option as usize];
            let shift = if s { bytes.trailing_zeros() } else { 0 };
            let idx = gpr(rm, isLsl, false);
            let idxText = if isLsl {
                if shift > 0 { format!("{}, lsl #{}", idx, shift) } else { idx.clone() }
            } else if shift > 0 {
                format!("w{}, {} #{}", rm, extend, shift)
            } else {
                format!("w{}, {}", rm, extend)
            };
            let mem = MemRef { base: Some(rn.clone()), index: Some(idx.clone()), scale: (1u32 << shift) as u8, disp: 0, size: bytes as u8, seg: None, abs: None };
            let text = format!("{}, [{}, {}]", reg, rn, idxText);
            let ops = if load { vec![Operand::Reg(reg), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(reg)] };
            return Some(self.makeRaw(if load { "ldr" } else { "str" }, text, ops, Op::Mov, None, Flow::Next, None));
        }

        let mode = (w >> 10) & 3;
        let imm9 = sext((w >> 12) & 0x1ff, 9);
        let mem = MemRef { base: Some(rn.clone()), index: None, scale: 1, disp: if mode == 1 { 0 } else { imm9 }, size: bytes as u8, seg: None, abs: None };
        let name = match (load, mode) {
            (true, 0) => "ldur",
            (false, 0) => "stur",
            (true, _) => "ldr",
            (false, _) => "str",
        };
        let text = match mode {
            0 => format!("{}, {}", reg, fmtMem(&mem)),
            1 => format!("{}, [{}], {}", reg, rn, fmtImm(imm9)),
            _ => format!("{}, {}!", reg, fmtMem(&mem)),
        };
        let ops = if load { vec![Operand::Reg(reg), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(reg)] };
        Some(self.makeRaw(name, text, ops, Op::Mov, None, Flow::Next, None))
    }

}

fn lsName(size: u32, opc: u32) -> (&'static str, bool, bool, bool, bool) {
    match (size, opc) {
        (0, 0) => ("strb", false, false, false, true),
        (1, 0) => ("strh", false, false, false, true),
        (2, 0) => ("str", false, false, false, true),
        (3, 0) => ("str", false, false, true, true),
        (0, 1) => ("ldrb", true, false, false, true),
        (1, 1) => ("ldrh", true, false, false, true),
        (2, 1) => ("ldr", true, false, false, true),
        (3, 1) => ("ldr", true, false, true, true),
        (0, 2) => ("ldrsb", true, true, true, true),
        (1, 2) => ("ldrsh", true, true, true, true),
        (2, 2) => ("ldrsw", true, true, true, true),
        (0, 3) => ("ldrsb", true, true, false, true),
        (1, 3) => ("ldrsh", true, true, false, true),
        _ => ("ldst", true, false, true, false),
    }
}

pub fn decode(bytes: &[u8], address: u64) -> Result<Insn, String> {
    if bytes.len() < 4 {
        return Err("Truncated instruction.".into());
    }

    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d = A64 { addr: address };

    if w == 0xd503201f {
        return Ok(d.plain("nop", Op::Nop, Flow::Next));
    }

    let op0 = (w >> 25) & 15;

    if op0 & 0b1110 == 0b1000 {
        return Ok(d.dpImm(w));
    }

    if op0 & 0b1110 == 0b1010 {
        return d.branch(w);
    }

    if (w & 0x3b000000) == 0x18000000 {
        return d.branch(w);
    }

    if op0 & 0b0101 == 0b0100 {
        return d.loadStore(w);
    }

    if op0 & 0b0111 == 0b0101 {
        return Ok(d.dpReg(w));
    }

    if let Some(insn) = d.fpScalar(w) {
        return Ok(insn);
    }

    if let Some(insn) = d.simd(w) {
        return Ok(insn);
    }

    Ok(d.invalid(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(w: u32, addr: u64) -> Insn {
        decode(&w.to_le_bytes(), addr).unwrap()
    }

    #[test]
    fn decodesBranches() {
        let a = at(0x94000010, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.target, a.flow), ("bl", Some(0x1040), Flow::Call));

        let b = at(0x14000010, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.target, b.flow), ("b", Some(0x1040), Flow::Jump));

        let c = at(0x54000040, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.target, c.cond), ("b.eq", Some(0x1008), Some(Cond::Eq)));

        let d = at(0xb4000040, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.target, d.operands.as_str()), ("cbz", Some(0x1008), "x0, 0x1008"));

        let e = at(0xd65f03c0, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.flow), ("ret", Flow::Ret));

        let f = at(0xd63f0100, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.flow, f.operands.as_str()), ("blr", Flow::Call, "x8"));

        let g = at(0x36080000, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.operands.as_str()), ("tbz", "w0, #1, 0x1000"));

        let h = at(0x90000000, 0x401000);
        assert_eq!((h.mnemonic.as_str(), h.operands.as_str(), h.op), ("adrp", "x0, #0x401000", Op::Adrp));

        let i = at(0xb0000000, 0x401000);
        assert_eq!(i.operands, "x0, #0x402000");

        let lo = at(0x54000003, 0x1000);
        assert_eq!((lo.mnemonic.as_str(), lo.cond, lo.flow), ("b.lo", Some(Cond::B), Flow::Cond));

        let al = at(0x5400000e, 0x1000);
        assert_eq!((al.mnemonic.as_str(), al.cond, al.flow, al.target), ("b", None, Flow::Jump, Some(0x1000)));

        let nv = at(0x5400000f, 0x1000);
        assert_eq!((nv.mnemonic.as_str(), nv.cond, nv.flow, nv.target), ("b", None, Flow::Jump, Some(0x1000)));
    }

    #[test]
    fn decodesPrologueAndLoads() {
        let a = at(0xa9bf7bfd, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("stp", "x29, x30, [sp, #-0x10]!", Op::Mov));

        let b = at(0xa8c17bfd, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str()), ("ldp", "x29, x30, [sp], #0x10"));

        let c = at(0xf9400820, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("ldr", "x0, [x1, #0x10]", Op::Mov));

        let d = at(0xf90007e0, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str()), ("str", "x0, [sp, #0x8]"));

        let e = at(0x910003fd, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str()), ("add", "x29, sp, #0"));

        let f = at(0xd10083ff, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str(), f.op), ("sub", "sp, sp, #0x20", Op::Sub));

        let g = at(0x39400020, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.operands.as_str()), ("ldrb", "w0, [x1]"));

        let h = at(0xb9400020, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.operands.as_str()), ("ldr", "w0, [x1]"));
    }

    #[test]
    fn decodesAluAndMoves() {
        let a = at(0xaa0103e0, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("mov", "x0, x1", Op::Mov));

        let b = at(0x52800020, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("mov", "w0, #1", Op::Mov));

        let c = at(0xd2a24680, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str()), ("movz", "x0, #0x12340000"));

        let d = at(0xd37df020, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("lsl", "x0, x1, #3", Op::Shl));

        let e = at(0xeb01001f, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str(), e.op), ("cmp", "x0, x1", Op::Cmp));

        let f = at(0xf100141f, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str(), f.op), ("cmp", "x0, #5", Op::Cmp));

        let g = at(0x92400c20, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.operands.as_str()), ("and", "x0, x1, #0xf"));

        let h = at(0x9b027c20, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.operands.as_str(), h.op), ("mul", "x0, x1, x2", Op::Mul));

        let i = at(0x1ac20820, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("udiv", "w0, w1, w2"));

        let j = at(0xd503201f, 0x1000);
        assert_eq!((j.mnemonic.as_str(), j.op), ("nop", Op::Nop));
    }

    #[test]
    fn decodesFpAndSimd() {
        let a = at(0x1e222820, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("fadd", "s0, s1, s2", Op::Add));
        let b = at(0x1e622820, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str()), ("fadd", "d0, d1, d2"));
        let c = at(0x1f428c20, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str()), ("fmsub", "d0, d1, d2, d3"));
        let d = at(0x1e612000, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("fcmp", "d0, d1", Op::Cmp));
        let e = at(0x1e2e1000, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str()), ("fmov", "s0, #1.0"));
        let f = at(0x1e709000, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str()), ("fmov", "d0, #-2.5"));
        let g = at(0x1e260000, 0x1000);
        assert_eq!(g.operands.as_str(), "w0, s0");
        let h = at(0x9e670000, 0x1000);
        assert_eq!(h.operands.as_str(), "d0, x0");
        let i = at(0x1e220000, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("scvtf", "s0, w0"));
        let j = at(0x1e380000, 0x1000);
        assert_eq!((j.mnemonic.as_str(), j.operands.as_str()), ("fcvtzs", "w0, s0"));
        let k = at(0x1e620c20, 0x1000);
        assert_eq!((k.mnemonic.as_str(), k.operands.as_str()), ("fcsel", "d0, d1, d2, eq"));
        let l = at(0x1e22c000, 0x1000);
        assert_eq!((l.mnemonic.as_str(), l.operands.as_str()), ("fcvt", "d0, s0"));
        let m = at(0x1e624020, 0x1000);
        assert_eq!((m.mnemonic.as_str(), m.operands.as_str()), ("fcvt", "s0, d1"));
        let n = at(0x4e22d420, 0x1000);
        assert_eq!((n.mnemonic.as_str(), n.operands.as_str()), ("fadd", "v0.4s, v1.4s, v2.4s"));
        let o = at(0x4ea28420, 0x1000);
        assert_eq!((o.mnemonic.as_str(), o.operands.as_str()), ("add", "v0.4s, v1.4s, v2.4s"));
        let p = at(0x6ea28c20, 0x1000);
        assert_eq!((p.mnemonic.as_str(), p.operands.as_str()), ("cmeq", "v0.4s, v1.4s, v2.4s"));
        let q = at(0x4e22cc20, 0x1000);
        assert_eq!((q.mnemonic.as_str(), q.operands.as_str()), ("fmla", "v0.4s, v1.4s, v2.4s"));
        let r = at(0x6f0d0420, 0x1000);
        assert_eq!((r.mnemonic.as_str(), r.operands.as_str(), r.op), ("ushr", "v0.16b, v1.16b, #3", Op::Shr));
        let s = at(0x4f435420, 0x1000);
        assert_eq!((s.mnemonic.as_str(), s.operands.as_str()), ("shl", "v0.2d, v1.2d, #3"));
        let t = at(0x4e040c20, 0x1000);
        assert_eq!((t.mnemonic.as_str(), t.operands.as_str()), ("dup", "v0.4s, w1"));
        let u = at(0x4f000420, 0x1000);
        assert_eq!((u.mnemonic.as_str(), u.operands.as_str()), ("movi", "v0.4s, #1"));
        let v = at(0x3dc00420, 0x1000);
        assert_eq!((v.mnemonic.as_str(), v.operands.as_str()), ("ldr", "q0, [x1, #0x10]"));
        let w2 = at(0x3c9f0c20, 0x1000);
        assert_eq!((w2.mnemonic.as_str(), w2.operands.as_str()), ("str", "q0, [x1, #-0x10]!"));
        let x = at(0x4cdf7820, 0x1000);
        assert_eq!((x.mnemonic.as_str(), x.operands.as_str()), ("ld1", "{v0.4s}, [x1], #16"));
    }

    #[test]
    fn decodesVectorLoadsStoresAndPairs() {
        let a = at(0x3dc00100, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("ldr", "q0, [x8]", Op::Mov));
        assert!(matches!(a.ops.get(1), Some(Operand::Mem(m)) if m.size == 16 && m.disp == 0));

        let b = at(0x3c9e03a0, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("stur", "q0, [x29, #-0x20]", Op::Mov));
        assert!(matches!(b.ops.get(0), Some(Operand::Mem(m)) if m.size == 16 && m.disp == -0x20));

        let c = at(0xadbf07e0, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("stp", "q0, q1, [sp, #-0x20]!", Op::Mov));
        let d = at(0xacc107e0, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("ldp", "q0, q1, [sp], #0x20", Op::Mov));
    }

    #[test]
    fn decodesFpPairsHalfPrecisionAndLiterals() {
        let p = at(0x6dbf07e0, 0x1000);
        assert_eq!((p.mnemonic.as_str(), p.operands.as_str(), p.op), ("stp", "d0, d1, [sp, #-0x10]!", Op::Mov));
        assert!(matches!(p.ops.get(2), Some(Operand::Mem(m)) if m.size == 8 && m.disp == -16));

        let h1 = at(0x1e23c000, 0x1000);
        assert_eq!((h1.mnemonic.as_str(), h1.operands.as_str()), ("fcvt", "h0, s0"));
        let h2 = at(0x1ee24020, 0x1000);
        assert_eq!((h2.mnemonic.as_str(), h2.operands.as_str()), ("fcvt", "s0, h1"));
        let h3 = at(0x1e63c020, 0x1000);
        assert_eq!((h3.mnemonic.as_str(), h3.operands.as_str()), ("fcvt", "h0, d1"));
        let h4 = at(0x1ee2c020, 0x1000);
        assert_eq!((h4.mnemonic.as_str(), h4.operands.as_str()), ("fcvt", "d0, h1"));
        let c1 = at(0x1ee20000, 0x1000);
        assert_eq!((c1.mnemonic.as_str(), c1.operands.as_str()), ("scvtf", "h0, w0"));
        let c2 = at(0x1ef80000, 0x1000);
        assert_eq!((c2.mnemonic.as_str(), c2.operands.as_str()), ("fcvtzs", "w0, h0"));
        let m1 = at(0x1ee60000, 0x1000);
        assert_eq!((m1.mnemonic.as_str(), m1.operands.as_str(), m1.op), ("fmov", "w0, h0", Op::Mov));
        let m2 = at(0x1ee70000, 0x1000);
        assert_eq!((m2.mnemonic.as_str(), m2.operands.as_str(), m2.op), ("fmov", "h0, w0", Op::Mov));

        let i1 = at(0x1e2e1000, 0x1000);
        assert_eq!((i1.mnemonic.as_str(), i1.operands.as_str()), ("fmov", "s0, #1.0"));
        assert!(matches!(i1.ops.get(1), Some(Operand::Imm(v)) if *v as u64 == 0x3f80_0000));
        let i2 = at(0x1e709000, 0x1000);
        assert_eq!((i2.mnemonic.as_str(), i2.operands.as_str()), ("fmov", "d0, #-2.5"));
        assert!(matches!(i2.ops.get(1), Some(Operand::Imm(v)) if *v as u64 == 0xc004_0000_0000_0000));
        let i3 = at(0x1eee1000, 0x1000);
        assert_eq!((i3.mnemonic.as_str(), i3.operands.as_str()), ("fmov", "h0, #1.0"));
        assert!(matches!(i3.ops.get(1), Some(Operand::Imm(v)) if *v == 0x3c00));

        let s = at(0x1c000000, 0x1000);
        assert_eq!((s.mnemonic.as_str(), s.operands.as_str(), s.op), ("ldr", "s0, 0x1000", Op::Mov));
        let d = at(0x5c000000, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("ldr", "d0, 0x1000", Op::Mov));
        let q = at(0x9c000000, 0x1000);
        assert_eq!((q.mnemonic.as_str(), q.operands.as_str(), q.op), ("ldr", "q0, 0x1000", Op::Mov));
        assert!(matches!(q.ops.get(1), Some(Operand::Mem(m)) if m.abs == Some(0x1000) && m.size == 16));
    }

    #[test]
    fn decodesVectorFpMiscAndMultipleStructures() {
        let fabs = at(0x4ea0f820, 0x1000);
        assert_eq!((fabs.mnemonic.as_str(), fabs.operands.as_str()), ("fabs", "v0.4s, v1.4s"));
        let fneg = at(0x6ee0f820, 0x1000);
        assert_eq!((fneg.mnemonic.as_str(), fneg.operands.as_str()), ("fneg", "v0.2d, v1.2d"));
        let sqrt = at(0x6ee1f820, 0x1000);
        assert_eq!((sqrt.mnemonic.as_str(), sqrt.operands.as_str()), ("fsqrt", "v0.2d, v1.2d"));
        let frintn = at(0x4e618820, 0x1000);
        assert_eq!((frintn.mnemonic.as_str(), frintn.operands.as_str()), ("frintn", "v0.2d, v1.2d"));
        let frinta = at(0x6e218820, 0x1000);
        assert_eq!((frinta.mnemonic.as_str(), frinta.operands.as_str()), ("frinta", "v0.4s, v1.4s"));
        let frintm = at(0x4e219820, 0x1000);
        assert_eq!((frintm.mnemonic.as_str(), frintm.operands.as_str()), ("frintm", "v0.4s, v1.4s"));
        let frecpe = at(0x4ea1d820, 0x1000);
        assert_eq!((frecpe.mnemonic.as_str(), frecpe.operands.as_str()), ("frecpe", "v0.4s, v1.4s"));
        let frsqrte = at(0x6ee1d820, 0x1000);
        assert_eq!((frsqrte.mnemonic.as_str(), frsqrte.operands.as_str()), ("frsqrte", "v0.2d, v1.2d"));
        let zc = at(0x6ea0d820, 0x1000);
        assert_eq!((zc.mnemonic.as_str(), zc.operands.as_str(), zc.op), ("fcmle", "v0.4s, v1.4s, #0.0", Op::Cmp));
        let lt = at(0x4ea0e820, 0x1000);
        assert_eq!((lt.mnemonic.as_str(), lt.operands.as_str(), lt.op), ("fcmlt", "v0.4s, v1.4s, #0.0", Op::Cmp));
        let gt0 = at(0x4ea0c820, 0x1000);
        assert_eq!((gt0.mnemonic.as_str(), gt0.operands.as_str()), ("fcmgt", "v0.4s, v1.4s, #0.0"));
        let addp = at(0x6e62d420, 0x1000);
        assert_eq!((addp.mnemonic.as_str(), addp.operands.as_str(), addp.op), ("faddp", "v0.2d, v1.2d, v2.2d", Op::Add));
        let abd = at(0x6ea2d420, 0x1000);
        assert_eq!((abd.mnemonic.as_str(), abd.operands.as_str(), abd.op), ("fabd", "v0.4s, v1.4s, v2.4s", Op::Sub));
        let mx = at(0x4e22c420, 0x1000);
        assert_eq!((mx.mnemonic.as_str(), mx.operands.as_str()), ("fmaxnm", "v0.4s, v1.4s, v2.4s"));
        let mn = at(0x4ee2c420, 0x1000);
        assert_eq!((mn.mnemonic.as_str(), mn.operands.as_str()), ("fminnm", "v0.2d, v1.2d, v2.2d"));

        let movi8 = at(0x4f00e640, 0x1000);
        assert_eq!((movi8.mnemonic.as_str(), movi8.operands.as_str()), ("movi", "v0.16b, #0x12"));
        let mvni = at(0x6f008640, 0x1000);
        assert_eq!((mvni.mnemonic.as_str(), mvni.operands.as_str()), ("mvni", "v0.8h, #0x12"));
        let mvni_s = at(0x6f0727e0, 0x1000);
        assert_eq!((mvni_s.mnemonic.as_str(), mvni_s.operands.as_str()), ("mvni", "v0.4s, #0xff, lsl #8"));
        let movi_z = at(0x6f00e400, 0x1000);
        assert_eq!((movi_z.mnemonic.as_str(), movi_z.operands.as_str()), ("movi", "v0.2d, #0"));
        let movi_d = at(0x2f00e400, 0x1000);
        assert_eq!((movi_d.mnemonic.as_str(), movi_d.operands.as_str()), ("movi", "d0, #0"));
        let orr = at(0x4f001640, 0x1000);
        assert_eq!((orr.mnemonic.as_str(), orr.operands.as_str()), ("orr", "v0.4s, #0x12"));
        let bic = at(0x6f0717e1, 0x1000);
        assert_eq!((bic.mnemonic.as_str(), bic.operands.as_str()), ("bic", "v1.4s, #0xff"));

        let l1 = at(0x4c40a000, 0x1000);
        assert_eq!((l1.mnemonic.as_str(), l1.operands.as_str(), l1.op), ("ld1", "{v0.16b, v1.16b}, [x0]", Op::Mov));
        assert!(matches!(l1.ops.get(2), Some(Operand::Mem(m)) if m.size == 32));
        let l3 = at(0x0c406000, 0x1000);
        assert_eq!((l3.mnemonic.as_str(), l3.operands.as_str()), ("ld1", "{v0.8b, v1.8b, v2.8b}, [x0]"));
        let l4 = at(0x4c402000, 0x1000);
        assert_eq!((l4.mnemonic.as_str(), l4.operands.as_str()), ("ld1", "{v0.16b, v1.16b, v2.16b, v3.16b}, [x0]"));
        let lp = at(0x4cdfac00, 0x1000);
        assert_eq!((lp.mnemonic.as_str(), lp.operands.as_str()), ("ld1", "{v0.2d, v1.2d}, [x0], #32"));
        let sp = at(0x4c9fa000, 0x1000);
        assert_eq!((sp.mnemonic.as_str(), sp.operands.as_str()), ("st1", "{v0.16b, v1.16b}, [x0], #32"));
        assert!(matches!(sp.ops.get(0), Some(Operand::Mem(m)) if m.size == 32));
        let ld2 = at(0x4c408800, 0x1000);
        assert_eq!((ld2.mnemonic.as_str(), ld2.operands.as_str()), ("ld2", "{v0.4s, v1.4s}, [x0]"));
        let ld3 = at(0x4cdf4800, 0x1000);
        assert_eq!((ld3.mnemonic.as_str(), ld3.operands.as_str()), ("ld3", "{v0.4s, v1.4s, v2.4s}, [x0], #48"));
        let ld4 = at(0x4cdf0800, 0x1000);
        assert_eq!((ld4.mnemonic.as_str(), ld4.operands.as_str()), ("ld4", "{v0.4s, v1.4s, v2.4s, v3.4s}, [x0], #64"));
        let r1 = at(0x4d40c800, 0x1000);
        assert_eq!((r1.mnemonic.as_str(), r1.operands.as_str()), ("ld1r", "{v0.4s}, [x0]"));
        let r2 = at(0x4dffc800, 0x1000);
        assert_eq!((r2.mnemonic.as_str(), r2.operands.as_str()), ("ld2r", "{v0.4s, v1.4s}, [x0], #8"));
    }

    #[test]
    fn rejectsUnsupportedEncodings() {
        let a = at(0x00000000, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.op), (".word", Op::Other));
        let b = at(0xffffffff, 0x1000);
        assert_eq!(b.mnemonic.as_str(), ".word");
        let c = at(0x4e000000, 0x1000);
        assert_eq!(c.mnemonic.as_str(), ".word");
        assert_eq!((a.flow, b.flow, c.flow), (Flow::Halt, Flow::Halt, Flow::Halt));
    }
}
