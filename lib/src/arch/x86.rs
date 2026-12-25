use super::{Cond, Flow, Insn, MemRef, Op, Operand, fmtOpsMode};

#[derive(Clone, Copy)]
struct Vex {
    map: u8,
    pp: u8,
    l: bool,
    vvvv: u8,
}

struct Dec<'a> {
    b: &'a [u8],
    p: usize,
    addr: u64,
    is64: bool,
    rex: u8,
    hasRex: bool,
    p66: bool,
    p67: bool,
    rep: u8,
    lock: bool,
    seg: Option<&'static str>,
    vex: Option<Vex>,
}

fn alu(code: u8) -> (Op, &'static str) {
    match (code >> 3) & 7 {
        0 => (Op::Add, "add"),
        1 => (Op::Or, "or"),
        2 => (Op::Adc, "adc"),
        3 => (Op::Sbb, "sbb"),
        4 => (Op::And, "and"),
        5 => (Op::Sub, "sub"),
        6 => (Op::Xor, "xor"),
        _ => (Op::Cmp, "cmp"),
    }
}

fn shiftName(reg: u8) -> Option<(Op, &'static str)> {
    match reg & 7 {
        0 => Some((Op::Rol, "rol")),
        1 => Some((Op::Ror, "ror")),
        4 => Some((Op::Shl, "shl")),
        5 => Some((Op::Shr, "shr")),
        6 => Some((Op::Shl, "sal")),
        7 => Some((Op::Sar, "sar")),
        _ => None,
    }
}

impl<'a> Dec<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.p).ok_or("Truncated instruction.")?;
        self.p += 1;
        Ok(v)
    }

    fn peek(&self) -> Result<u8, String> {
        self.b.get(self.p).copied().ok_or_else(|| "Truncated instruction.".to_string())
    }

    fn imm16u(&mut self) -> Result<i64, String> {
        let a = self.byte()? as u64;
        let b = self.byte()? as u64;
        Ok(u16::from_le_bytes([a as u8, b as u8]) as i64)
    }

    fn imm32u(&mut self) -> Result<i64, String> {
        let mut v = 0u64;

        for i in 0..4 {
            v |= (self.byte()? as u64) << (i * 8);
        }

        Ok(v as u32 as i64)
    }

    fn imm32s(&mut self) -> Result<i64, String> {
        Ok(self.imm32u()? as u32 as i32 as i64)
    }

    fn imm64(&mut self) -> Result<i64, String> {
        let mut v = 0u64;

        for i in 0..8 {
            v |= (self.byte()? as u64) << (i * 8);
        }

        Ok(v as i64)
    }

    fn imm8s(&mut self) -> Result<i64, String> {
        Ok(self.byte()? as i8 as i64)
    }

    fn osz(&self) -> u8 {
        if self.rex & 8 != 0 {
            8
        } else if self.p66 {
            2
        } else {
            4
        }
    }

    fn addrSize(&self) -> u8 {
        if self.is64 && !self.p67 {
            8
        } else {
            4
        }
    }

    fn regName(&self, idx: u8, size: u8) -> String {
        let i = (idx & 15) as usize;

        match size {
            1 => {
                if i < 4 {
                    ["al", "cl", "dl", "bl"][i].to_string()
                } else if i < 8 {
                    if self.hasRex {
                        ["spl", "bpl", "sil", "dil"][i - 4].to_string()
                    } else {
                        ["ah", "ch", "dh", "bh"][i - 4].to_string()
                    }
                } else {
                    format!("r{}b", i)
                }
            }
            2 => {
                if i < 8 {
                    ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][i].to_string()
                } else {
                    format!("r{}w", i)
                }
            }
            4 => {
                if i < 8 {
                    ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][i].to_string()
                } else {
                    format!("r{}d", i)
                }
            }
            8 => {
                if i < 8 {
                    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"][i].to_string()
                } else {
                    format!("r{}", i)
                }
            }
            16 => format!("xmm{}", i),
            32 => format!("ymm{}", i),
            _ => format!("xmm{}", i),
        }
    }

    fn modrm(&mut self, size: u8) -> Result<(u8, Operand), String> {
        self.modrmSz(size, size)
    }

    fn modrmSz(&mut self, _regSize: u8, rmSize: u8) -> Result<(u8, Operand), String> {
        let m = self.byte()?;
        let md = m >> 6;
        let reg = ((m >> 3) & 7) | (((self.rex >> 2) & 1) << 3);
        let rm = (m & 7) | ((self.rex & 1) << 3);

        if md == 3 {
            return Ok((reg, Operand::Reg(self.regName(rm, rmSize))));
        }

        let mut base: Option<u8> = None;
        let mut index: Option<u8> = None;
        let mut scale = 1u8;
        let mut disp: i64 = 0;
        let mut rip = false;
        let mrm = m & 7;

        if mrm == 4 {
            let sib = self.byte()?;
            scale = 1 << (sib >> 6);
            let idx = ((sib >> 3) & 7) | (((self.rex >> 1) & 1) << 3);

            if idx != 4 {
                index = Some(idx);
            }

            let b = sib & 7;

            if b == 5 && md == 0 {
                disp = self.imm32s()?;
            } else {
                base = Some(b | ((self.rex & 1) << 3));
            }
        } else if mrm == 5 && md == 0 {
            if self.is64 && !self.p67 {
                rip = true;
                disp = self.imm32s()?;
            } else {
                disp = self.imm32u()?;
            }
        } else {
            base = Some(rm);
        }

        if md == 1 {
            disp = disp.wrapping_add(self.imm8s()?);
        } else if md == 2 {
            disp = disp.wrapping_add(self.imm32s()?);
        }

        let asz = self.addrSize();
        let mem = MemRef {
            base: if rip { Some("rip".into()) } else { base.map(|b| self.regName(b, asz)) },
            index: index.map(|i| self.regName(i, asz)),
            scale,
            disp,
            size: rmSize,
            seg: self.seg.map(|s| s.to_string()),
            abs: None,
        };

        Ok((reg, Operand::Mem(mem)))
    }

    fn immFor(&mut self, size: u8, is8: bool) -> Result<i64, String> {
        if size == 1 {
            return Ok(self.byte()? as i64);
        }

        if is8 {
            let v = self.byte()? as i8 as i64;

            return Ok(match size {
                2 => (v as i16 as u16) as i64,
                4 => (v as i32 as u32) as i64,
                _ => v,
            });
        }

        match size {
            2 => self.imm16u(),
            4 => self.imm32u(),
            _ => self.imm32s(),
        }
    }

    fn mk(&self, mnemonic: &str, mut ops: Vec<Operand>, op: Op, cond: Option<Cond>, flow: Flow, target: Option<u64>, ptrSize: Option<u8>) -> Insn {
        let size = self.p.min(self.b.len()) as u32;
        let bytes = self.b[..size as usize].to_vec();
        let hexImm = matches!(flow, Flow::Jump | Flow::Cond | Flow::Call);
        let mut memAddr = None;

        for item in ops.iter_mut() {
            if let Operand::Mem(m) = item {
                if m.base.as_deref() == Some("rip") {
                    let abs = self.addr.wrapping_add(size as u64).wrapping_add(m.disp as u64);
                    m.abs = Some(abs);
                    if memAddr.is_none() {
                        memAddr = Some(abs);
                    }
                } else if m.base.is_none() && m.index.is_none() {
                    let abs = m.disp as u64;
                    m.abs = Some(abs);
                    if memAddr.is_none() {
                        memAddr = Some(abs);
                    }
                }
            }
        }

        let operands = fmtOpsMode(&ops, ptrSize, hexImm);

        Insn {
            address: self.addr,
            size,
            bytes,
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

    fn plain(&self, mnemonic: &str, op: Op, flow: Flow) -> Insn {
        self.mk(mnemonic, Vec::new(), op, None, flow, None, None)
    }

    fn relTarget(&self, rel: i64) -> u64 {
        self.addr.wrapping_add(self.p as u64).wrapping_add(rel as u64)
    }

    fn pre(&self) -> &'static str {
        if self.lock {
            "lock "
        } else if self.rep == 0xf3 {
            "rep "
        } else if self.rep == 0xf2 {
            "repne "
        } else {
            ""
        }
    }

    fn run(&mut self) -> Result<Insn, String> {
        let op = self.byte()?;
        let osz = self.osz();
        let asz = self.addrSize();

        match op {
            0x0f => self.run0f(),
            0x00..=0x3f if op & 7 < 6 => {
                let (aluOp, name) = alu(op);
                let form = op & 7;

                match form {
                    0 => {
                        let (reg, rm) = self.modrm(1)?;
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![rm, Operand::Reg(self.regName(reg, 1))], aluOp, None, Flow::Next, None, Some(1)))
                    }
                    1 => {
                        let (reg, rm) = self.modrm(osz)?;
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![rm, Operand::Reg(self.regName(reg, osz))], aluOp, None, Flow::Next, None, ps))
                    }
                    2 => {
                        let (reg, rm) = self.modrmSz(1, 1)?;
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![Operand::Reg(self.regName(reg, 1)), rm], aluOp, None, Flow::Next, None, Some(1)))
                    }
                    3 => {
                        let (reg, rm) = self.modrm(osz)?;
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![Operand::Reg(self.regName(reg, osz)), rm], aluOp, None, Flow::Next, None, ps))
                    }
                    4 => {
                        let imm = self.immFor(1, false)?;
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![Operand::Reg(self.regName(0, 1)), Operand::Imm(imm)], aluOp, None, Flow::Next, None, None))
                    }
                    5 => {
                        let imm = self.immFor(osz, false)?;
                        Ok(self.mk(&format!("{}{}", self.pre(), name), vec![Operand::Reg(self.regName(0, osz)), Operand::Imm(imm)], aluOp, None, Flow::Next, None, None))
                    }
                    _ => Err(format!("Invalid opcode 0x{:02x}.", op)),
                }
            }
            0x50..=0x57 => {
                let size = if self.is64 { 8 } else if self.p66 { 2 } else { 4 };
                let reg = (op & 7) | ((self.rex & 1) << 3);
                Ok(self.mk("push", vec![Operand::Reg(self.regName(reg, size))], Op::Push, None, Flow::Next, None, None))
            }
            0x58..=0x5f => {
                let size = if self.is64 { 8 } else if self.p66 { 2 } else { 4 };
                let reg = (op & 7) | ((self.rex & 1) << 3);
                Ok(self.mk("pop", vec![Operand::Reg(self.regName(reg, size))], Op::Pop, None, Flow::Next, None, None))
            }
            0x63 => {
                if self.is64 {
                    let (reg, rm) = self.modrmSz(osz, 4)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(4) } else { None };
                    Ok(self.mk("movsxd", vec![Operand::Reg(self.regName(reg, osz)), rm], Op::Movsx, None, Flow::Next, None, ps))
                } else {
                    let (reg, rm) = self.modrmSz(2, 2)?;
                    Ok(self.mk("arpl", vec![rm, Operand::Reg(self.regName(reg, 2))], Op::Other, None, Flow::Next, None, None))
                }
            }
            0x68 => {
                let imm = if self.p66 { self.imm16u()? } else if self.is64 { self.imm32s()? } else { self.imm32u()? };
                Ok(self.mk("push", vec![Operand::Imm(imm)], Op::Push, None, Flow::Next, None, None))
            }
            0x69 | 0x6b => {
                let (reg, rm) = self.modrm(osz)?;
                let imm = self.immFor(osz, op == 0x6b)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk("imul", vec![Operand::Reg(self.regName(reg, osz)), rm, Operand::Imm(imm)], Op::Imul, None, Flow::Next, None, ps))
            }
            0x6a => {
                let v = self.byte()? as i8 as i64;
                let imm = if self.is64 { v } else if self.p66 { (v as i16 as u16) as i64 } else { (v as i32 as u32) as i64 };
                Ok(self.mk("push", vec![Operand::Imm(imm)], Op::Push, None, Flow::Next, None, None))
            }
            0x6c..=0x6f => {
                let base = match op { 0x6c => "insb", 0x6d => if self.p66 { "insw" } else { "insd" }, 0x6e => "outsb", _ => if self.p66 { "outsw" } else { "outsd" } };
                let name = format!("{}{}", self.pre(), base);
                let accSize = if op & 1 == 0 { 1 } else if self.p66 { 2 } else { 4 };
                let seg = self.seg.map(|s| s.to_string());
                let dx = Operand::Reg("dx".into());
                let (di, si) = if self.p67 { ("edi", "esi") } else { ("rdi", "rsi") };
                let ops = if op == 0x6c || op == 0x6d {
                    vec![Operand::Mem(MemRef { base: Some(di.into()), index: None, scale: 1, disp: 0, size: accSize, seg: Some("es".into()), abs: None }), dx]
                } else {
                    vec![dx, Operand::Mem(MemRef { base: Some(si.into()), index: None, scale: 1, disp: 0, size: accSize, seg, abs: None })]
                };
                Ok(self.mk(&name, ops, Op::Intrinsic, None, Flow::Next, None, Some(accSize)))
            }
            0x70..=0x7f => {
                let rel = self.imm8s()?;
                let target = self.relTarget(rel);
                let cc = op & 15;
                Ok(self.mk(&format!("j{}", Cond::x86Suffix(cc)), vec![Operand::Imm(target as i64)], Op::Jcc, Some(Cond::fromX86(cc)), Flow::Cond, Some(target), None))
            }
            0x80 | 0x82 | 0x81 | 0x83 => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let (gop, gname) = alu((reg & 7) << 3);
                let imm = self.immFor(size, op == 0x83)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk(gname, vec![rm, Operand::Imm(imm)], gop, None, Flow::Next, None, ps))
            }
            0x84 | 0x85 => {
                let size = if op == 0x84 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk("test", vec![rm, Operand::Reg(self.regName(reg, size))], Op::Test, None, Flow::Next, None, ps))
            }
            0x86 | 0x87 => {
                let size = if op == 0x86 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk("xchg", vec![rm, Operand::Reg(self.regName(reg, size))], Op::Xchg, None, Flow::Next, None, ps))
            }
            0x88..=0x8b => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                let r = Operand::Reg(self.regName(reg, size));
                let ops = if op < 0x8a { vec![rm, r] } else { vec![r, rm] };
                Ok(self.mk("mov", ops, Op::Mov, None, Flow::Next, None, ps))
            }
            0x8c => {
                let (reg, rm) = self.modrm(2)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(2) } else { None };
                let seg = *["es", "cs", "ss", "ds", "fs", "gs"].get((reg & 7) as usize).ok_or_else(|| "Invalid segment register.".to_string())?;
                Ok(self.mk("mov", vec![rm, Operand::Reg(seg.into())], Op::Mov, None, Flow::Next, None, ps))
            }
            0x8d => {
                let (reg, rm) = self.modrm(osz)?;
                Ok(self.mk("lea", vec![Operand::Reg(self.regName(reg, osz)), rm], Op::Lea, None, Flow::Next, None, None))
            }
            0x8e => {
                let (reg, rm) = self.modrm(2)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(2) } else { None };
                let seg = *["es", "cs", "ss", "ds", "fs", "gs"].get((reg & 7) as usize).ok_or_else(|| "Invalid segment register.".to_string())?;
                Ok(self.mk("mov", vec![Operand::Reg(seg.into()), rm], Op::Mov, None, Flow::Next, None, ps))
            }
            0x8f => {
                let size = if self.is64 { 8 } else { osz };
                let (g, rm) = self.modrm(size)?;

                if g & 7 != 0 {
                    return Err(format!("Invalid group 1a opcode /{}.", g & 7));
                }

                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk("pop", vec![rm], Op::Pop, None, Flow::Next, None, ps))
            }
            0x90..=0x97 => {
                let reg = (op & 7) | ((self.rex & 1) << 3);

                if reg == 0 {
                    if self.rep == 0xf3 {
                        return Ok(self.plain("pause", Op::Nop, Flow::Next));
                    }

                    return Ok(self.mk("nop", Vec::new(), Op::Nop, None, Flow::Next, None, None));
                }

                let size = if self.is64 { if self.rex & 8 != 0 { 8 } else { 4 } } else { osz };
                Ok(self.mk("xchg", vec![Operand::Reg(self.regName(0, size)), Operand::Reg(self.regName(reg, size))], Op::Xchg, None, Flow::Next, None, None))
            }
            0x98 => Ok(self.plain(if self.p66 { "cbw" } else if self.rex & 8 != 0 { "cdqe" } else { "cwde" }, Op::Intrinsic, Flow::Next)),
            0x99 => Ok(self.plain(if self.p66 { "cwd" } else if self.rex & 8 != 0 { "cqo" } else { "cdq" }, Op::Intrinsic, Flow::Next)),
            0x9b => Ok(self.plain("wait", Op::Nop, Flow::Next)),
            0x9c => Ok(self.plain(if self.p66 { "pushf" } else if self.is64 { "pushfq" } else { "pushfd" }, Op::Push, Flow::Next)),
            0x9d => Ok(self.plain(if self.p66 { "popf" } else if self.is64 { "popfq" } else { "popfd" }, Op::Pop, Flow::Next)),
            0x9e => Ok(self.plain("sahf", Op::Intrinsic, Flow::Next)),
            0x9f => Ok(self.plain("lahf", Op::Intrinsic, Flow::Next)),
            0xa0..=0xa3 => {
                let size = if op & 1 == 0 { 1 } else if self.rex & 8 != 0 { 8 } else { osz };
                let addr = if asz == 8 { self.imm64()? } else { self.imm32u()? };
                let mem = Operand::Mem(MemRef { base: None, index: None, scale: 1, disp: addr, size, seg: self.seg.map(|s| s.to_string()), abs: None });
                let acc = Operand::Reg(self.regName(0, size));
                let ops = if op < 0xa2 { vec![acc, mem] } else { vec![mem, acc] };
                Ok(self.mk("mov", ops, Op::Mov, None, Flow::Next, None, Some(size)))
            }
            0xa4..=0xa7 | 0xaa..=0xaf => {
                let base = match op {
                    0xa4 | 0xa5 => "movs",
                    0xa6 | 0xa7 => "cmps",
                    0xaa | 0xab => "stos",
                    0xac | 0xad => "lods",
                    _ => "scas",
                };
                let suffix = if op & 1 == 0 { "b" } else if self.p66 { "w" } else if self.rex & 8 != 0 { "q" } else { "d" };
                let name = format!("{}{}{}", self.pre(), base, suffix);
                let mut ops = Vec::new();
                let accSize = if op & 1 == 0 { 1 } else if self.p66 { 2 } else if self.rex & 8 != 0 { 8 } else { 4 };
                let seg = self.seg.map(|s| s.to_string());
                let (di, si) = if self.p67 { ("edi", "esi") } else { ("rdi", "rsi") };
                let rdi = || Operand::Mem(MemRef { base: Some(di.into()), index: None, scale: 1, disp: 0, size: accSize, seg: Some("es".into()), abs: None });
                let rsi = || Operand::Mem(MemRef { base: Some(si.into()), index: None, scale: 1, disp: 0, size: accSize, seg: seg.clone(), abs: None });
                let acc = || Operand::Reg(self.regName(0, accSize));
                match op {
                    0xa4 | 0xa5 => { ops.push(rdi()); ops.push(rsi()); }
                    0xa6 | 0xa7 => { ops.push(rsi()); ops.push(rdi()); }
                    0xaa | 0xab => { ops.push(rdi()); ops.push(acc()); }
                    0xac | 0xad => { ops.push(acc()); ops.push(rsi()); }
                    _ => { ops.push(acc()); ops.push(rdi()); }
                }
                Ok(self.mk(&name, ops, Op::Intrinsic, None, Flow::Next, None, Some(accSize)))
            }
            0xa8 | 0xa9 => {
                let size = if op == 0xa8 { 1 } else { osz };
                let imm = self.immFor(size, false)?;
                Ok(self.mk("test", vec![Operand::Reg(self.regName(0, size)), Operand::Imm(imm)], Op::Test, None, Flow::Next, None, None))
            }
            0xb0..=0xb7 => {
                let reg = (op & 7) | ((self.rex & 1) << 3);
                let imm = self.byte()? as i64;
                Ok(self.mk("mov", vec![Operand::Reg(self.regName(reg, 1)), Operand::Imm(imm)], Op::Mov, None, Flow::Next, None, None))
            }
            0xb8..=0xbf => {
                let reg = (op & 7) | ((self.rex & 1) << 3);
                let imm = if self.rex & 8 != 0 { self.imm64()? } else if self.p66 { self.imm16u()? } else { self.imm32u()? };
                let size = if self.rex & 8 != 0 { 8 } else { osz };
                Ok(self.mk("mov", vec![Operand::Reg(self.regName(reg, size)), Operand::Imm(imm)], Op::Mov, None, Flow::Next, None, None))
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let Some((sop, sname)) = shiftName(reg) else { return Err("Invalid shift group.".into()); };
                let count = match op {
                    0xc0 | 0xc1 => Operand::Imm(self.byte()? as i64),
                    0xd0 | 0xd1 => Operand::Imm(1),
                    _ => Operand::Reg("cl".into()),
                };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk(sname, vec![rm, count], sop, None, Flow::Next, None, ps))
            }
            0xc2 => {
                let imm = self.imm16u()?;
                Ok(self.mk("ret", vec![Operand::Imm(imm)], Op::Ret, None, Flow::Ret, None, None))
            }
            0xc3 => Ok(self.plain("ret", Op::Ret, Flow::Ret)),
            0xc4 | 0xc5 => {
                if self.is64 {
                    return self.runVex(op);
                }

                let (reg, rm) = self.modrm(osz)?;
                let name = if op == 0xc4 { "les" } else { "lds" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk(name, vec![Operand::Reg(self.regName(reg, osz)), rm], Op::Other, None, Flow::Next, None, ps))
            }
            0xc6 | 0xc7 => {
                let size = if op == 0xc6 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;

                if reg & 7 != 0 {
                    return Err(format!("Invalid group 11 opcode /{}.", reg & 7));
                }

                let imm = self.immFor(size, false)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.mk("mov", vec![rm, Operand::Imm(imm)], Op::Mov, None, Flow::Next, None, ps))
            }
            0xc8 => {
                let frame = self.imm16u()?;
                let level = self.byte()? as i64;
                Ok(self.mk("enter", vec![Operand::Imm(frame), Operand::Imm(level)], Op::Intrinsic, None, Flow::Next, None, None))
            }
            0xc9 => Ok(self.plain("leave", Op::Intrinsic, Flow::Next)),
            0xca => {
                let imm = self.imm16u()?;
                let name = if self.rex & 8 != 0 { "retfq" } else { "retf" };
                Ok(self.mk(name, vec![Operand::Imm(imm)], Op::Ret, None, Flow::Ret, None, None))
            }
            0xcb => Ok(self.plain(if self.rex & 8 != 0 { "retfq" } else { "retf" }, Op::Ret, Flow::Ret)),
            0xcc => Ok(self.plain("int3", Op::Halt, Flow::Halt)),
            0xcd => {
                let imm = self.byte()? as i64;
                Ok(self.mk("int", vec![Operand::Imm(imm)], Op::Syscall, None, Flow::Next, None, None))
            }
            0xce => Ok(self.plain("into", Op::Halt, Flow::Halt)),
            0xcf => Ok(self.plain(if self.rex & 8 != 0 { "iretq" } else { "iretd" }, Op::Ret, Flow::Ret)),
            0xd8..=0xdf => self.decodeFpu(op),
            0xe0..=0xe3 => {
                let rel = self.imm8s()?;
                let target = self.relTarget(rel);
                let name = ["loopne", "loope", "loop", if asz == 8 { "jrcxz" } else { "jecxz" }][(op - 0xe0) as usize];
                let cond = if op == 0xe3 { Some(Cond::Cxz) } else { None };
                Ok(self.mk(name, vec![Operand::Imm(target as i64)], Op::Jcc, cond, Flow::Cond, Some(target), None))
            }
            0xe4..=0xe7 => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let imm = self.byte()? as i64;
                let acc = Operand::Reg(self.regName(0, size));
                let port = Operand::Imm(imm);
                if op < 0xe6 {
                    Ok(self.intrinInsn("in", vec![acc, port], None))
                } else {
                    Ok(self.intrinInsn("out", vec![port, acc], None))
                }
            }
            0xe8 => {
                let rel = self.imm32s()?;
                let target = self.relTarget(rel);
                Ok(self.mk("call", vec![Operand::Imm(target as i64)], Op::Call, None, Flow::Call, Some(target), None))
            }
            0xe9 => {
                let rel = self.imm32s()?;
                let target = self.relTarget(rel);
                Ok(self.mk("jmp", vec![Operand::Imm(target as i64)], Op::Jmp, None, Flow::Jump, Some(target), None))
            }
            0xeb => {
                let rel = self.imm8s()?;
                let target = self.relTarget(rel);
                Ok(self.mk("jmp", vec![Operand::Imm(target as i64)], Op::Jmp, None, Flow::Jump, Some(target), None))
            }
            0xec..=0xef => {
                let size = if op & 1 == 0 { 1 } else { osz };
                let acc = Operand::Reg(self.regName(0, size));
                let dx = Operand::Reg("dx".into());
                if op < 0xee {
                    Ok(self.intrinInsn("in", vec![acc, dx], None))
                } else {
                    Ok(self.intrinInsn("out", vec![dx, acc], None))
                }
            }
            0xf1 => Ok(self.plain("int1", Op::Halt, Flow::Halt)),
            0xf4 => Ok(self.plain("hlt", Op::Halt, Flow::Halt)),
            0xf5 => Ok(self.plain("cmc", Op::Intrinsic, Flow::Next)),
            0xf6 | 0xf7 => {
                let size = if op == 0xf6 { 1 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let g = reg & 7;
                let (gop, gname) = match g {
                    0 | 1 => (Op::Test, "test"),
                    2 => (Op::Not, "not"),
                    3 => (Op::Neg, "neg"),
                    4 => (Op::Mul, "mul"),
                    5 => (Op::Imul, "imul"),
                    6 => (Op::Div, "div"),
                    _ => (Op::Div, "idiv"),
                };
                if g < 2 {
                    let imm = self.immFor(size, false)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                    Ok(self.mk(gname, vec![rm, Operand::Imm(imm)], gop, None, Flow::Next, None, ps))
                } else {
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                    Ok(self.mk(gname, vec![rm], gop, None, Flow::Next, None, ps))
                }
            }
            0xf8 => Ok(self.plain("clc", Op::Intrinsic, Flow::Next)),
            0xf9 => Ok(self.plain("stc", Op::Intrinsic, Flow::Next)),
            0xfa => Ok(self.plain("cli", Op::Intrinsic, Flow::Next)),
            0xfb => Ok(self.plain("sti", Op::Intrinsic, Flow::Next)),
            0xfc => Ok(self.plain("cld", Op::Intrinsic, Flow::Next)),
            0xfd => Ok(self.plain("std", Op::Intrinsic, Flow::Next)),
            0xfe | 0xff => {
                let peek = self.peek()?;
                let g = (peek >> 3) & 7;
                let size = if op == 0xfe { 1 } else if self.is64 && matches!(g, 2 | 4 | 6) { 8 } else { osz };
                let (reg, rm) = self.modrm(size)?;
                let isMem = matches!(rm, Operand::Mem(_));

                match reg & 7 {
                    0 => Ok(self.mk("inc", vec![rm], Op::Inc, None, Flow::Next, None, if isMem { Some(size) } else { None })),
                    1 => Ok(self.mk("dec", vec![rm], Op::Dec, None, Flow::Next, None, if isMem { Some(size) } else { None })),
                    2 if op == 0xff => Ok(self.mk("call", vec![rm], Op::Call, None, Flow::Call, None, if isMem { Some(size) } else { None })),
                    4 if op == 0xff => Ok(self.mk("jmp", vec![rm], Op::Jmp, None, Flow::Indirect, None, if isMem { Some(size) } else { None })),
                    6 if op == 0xff => Ok(self.mk("push", vec![rm], Op::Push, None, Flow::Next, None, if isMem { Some(size) } else { None })),
                    _ => Err(format!("Invalid group 5 opcode /{}.", reg & 7)),
                }
            }
            _ => Err(format!("Invalid opcode 0x{:02x}.", op)),
        }
    }

    fn prefetchName(&self, reg: u8) -> &'static str {
        match reg & 7 {
            0 => "prefetchnta",
            1 => "prefetcht0",
            2 => "prefetcht1",
            _ => "prefetcht2",
        }
    }

    fn group7(&mut self) -> Result<Insn, String> {
        let m = self.peek()?;
        let md = m >> 6;

        if md == 3 {
            self.byte()?;
            let reg = (m >> 3) & 7;
            let rm = m & 7;
            let name = match (reg, rm) {
                (0, 1) => "vmcall",
                (0, 2) => "vmlaunch",
                (0, 3) => "vmresume",
                (0, 4) => "vmxoff",
                (1, 0) => "monitor",
                (1, 1) => "mwait",
                (2, 0) => "xgetbv",
                (2, 1) => "xsetbv",
                (7, 0) => "swapgs",
                (7, 1) => "rdtscp",
                _ => "0f01",
            };
            let op = match name {
                "xgetbv" | "xsetbv" | "rdtscp" | "monitor" | "mwait" => Op::Intrinsic,
                _ => Op::Other,
            };
            return Ok(self.plain(name, op, Flow::Next));
        }

        let osz = self.osz();
        let (reg, rm) = self.modrm(osz)?;
        let name = match reg & 7 {
            0 => "sgdt",
            1 => "sidt",
            2 => "lgdt",
            3 => "lidt",
            4 => "smsw",
            6 => "lmsw",
            7 => "invlpg",
            _ => "0f01",
        };
        let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
        let op = if name == "smsw" { Op::Mov } else { Op::Other };
        Ok(self.mk(name, vec![rm], op, None, Flow::Next, None, ps))
    }

    fn group15(&mut self) -> Result<Insn, String> {
        let m = self.peek()?;
        let md = m >> 6;
        let reg7 = (m >> 3) & 7;

        if md == 3 {
            self.byte()?;

            if self.rep == 0xf3 && reg7 <= 3 {
                let name = ["rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase"][reg7 as usize];
                let rm = (m & 7) | ((self.rex & 1) << 3);
                let size = if self.rex & 8 != 0 { 8 } else { 4 };
                return Ok(self.mk(name, vec![Operand::Reg(self.regName(rm, size))], Op::Intrinsic, None, Flow::Next, None, None));
            }

            let name = match reg7 {
                5 => "lfence",
                6 => "mfence",
                7 => "sfence",
                _ => "0fae",
            };

            if name == "0fae" {
                return Ok(self.plain(name, Op::Other, Flow::Next));
            }

            return Ok(self.plain(name, Op::Nop, Flow::Next));
        }

        let (reg, mut rm) = self.modrm(0)?;
        let name = match reg & 7 {
            0 => "fxsave",
            1 => "fxrstor",
            2 => "ldmxcsr",
            3 => "stmxcsr",
            4 => "xsave",
            5 => "xrstor",
            6 => "xsaveopt",
            _ => "clflush",
        };
        let size = match reg & 7 {
            2 | 3 => 4,
            7 => 1,
            _ => 0,
        };

        if let Operand::Mem(mm) = &mut rm {
            mm.size = size;
        }

        let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
        let op = match name {
            "ldmxcsr" | "stmxcsr" | "clflush" => Op::Intrinsic,
            _ => Op::Other,
        };
        Ok(self.mk(name, vec![rm], op, None, Flow::Next, None, ps))
    }

    fn group9(&mut self) -> Result<Insn, String> {
        let m = self.peek()?;
        let md = m >> 6;

        if md == 3 {
            let (reg, rm) = self.modrm(self.osz())?;
            let name = match reg & 7 {
                6 => "rdrand",
                7 => "rdseed",
                _ => "0fc7",
            };
            let op = if name == "0fc7" { Op::Other } else { Op::Intrinsic };
            return Ok(self.mk(name, vec![rm], op, None, Flow::Next, None, None));
        }

        let wide = self.rex & 8 != 0;
        let (reg, rm) = self.modrm(if wide { 16 } else { 8 })?;

        if reg & 7 == 1 {
            let name = if wide { "cmpxchg16b" } else { "cmpxchg8b" };
            let ps = if matches!(rm, Operand::Mem(_)) { Some(if wide { 16 } else { 8 }) } else { None };
            return Ok(self.mk(name, vec![rm], Op::Intrinsic, None, Flow::Next, None, ps));
        }

        Ok(self.mk("0fc7", vec![rm], Op::Other, None, Flow::Next, None, None))
    }

    fn sseK(&self) -> u8 {
        if self.rep == 0xf3 {
            2
        } else if self.rep == 0xf2 {
            3
        } else if self.p66 {
            1
        } else {
            0
        }
    }

    fn vecModrm(&mut self, memSize: u8) -> Result<(u8, Operand), String> {
        let (reg, mut rm) = self.modrm(16)?;

        if let Operand::Mem(m) = &mut rm {
            m.size = memSize;
        }

        Ok((reg, rm))
    }

    fn mmxReg(idx: u8) -> String {
        format!("mm{}", idx & 7)
    }

    fn mmxOperand(op: Operand) -> Operand {
        match op {
            Operand::Reg(r) => match r.strip_prefix("xmm").and_then(|n| n.parse::<u8>().ok()) {
                Some(n) => Operand::Reg(Self::mmxReg(n)),
                None => Operand::Reg(r),
            },
            o => o,
        }
    }

    fn simd2(&mut self, name: &str, memSize: u8) -> Result<Insn, String> {
        self.simd2m(name, memSize, false)
    }

    fn simd2m(&mut self, name: &str, memSize: u8, mmx: bool) -> Result<Insn, String> {
        let (reg, rm) = self.vecModrm(memSize)?;
        let (dst, rm) = if mmx {
            (Operand::Reg(Self::mmxReg(reg)), Self::mmxOperand(rm))
        } else {
            (Operand::Reg(self.regName(reg, 16)), rm)
        };
        let ps = if matches!(rm, Operand::Mem(_)) { Some(memSize) } else { None };
        Ok(self.simdInsn(name, vec![dst, rm], ps))
    }

    fn simdStore(&mut self, name: &str, memSize: u8) -> Result<Insn, String> {
        self.simdStoreM(name, memSize, false)
    }

    fn simdStoreM(&mut self, name: &str, memSize: u8, mmx: bool) -> Result<Insn, String> {
        let (reg, rm) = self.vecModrm(memSize)?;
        let (src, rm) = if mmx {
            (Operand::Reg(Self::mmxReg(reg)), Self::mmxOperand(rm))
        } else {
            (Operand::Reg(self.regName(reg, 16)), rm)
        };
        let ps = if matches!(rm, Operand::Mem(_)) { Some(memSize) } else { None };
        Ok(self.mk(name, vec![rm, src], Op::Mov, None, Flow::Next, None, ps))
    }

    fn simdLoad(&mut self, name: &str, memSize: u8) -> Result<Insn, String> {
        self.simdLoadM(name, memSize, false)
    }

    fn simdLoadM(&mut self, name: &str, memSize: u8, mmx: bool) -> Result<Insn, String> {
        let (reg, rm) = self.vecModrm(memSize)?;
        let (dst, rm) = if mmx {
            (Operand::Reg(Self::mmxReg(reg)), Self::mmxOperand(rm))
        } else {
            (Operand::Reg(self.regName(reg, 16)), rm)
        };
        let ps = if matches!(rm, Operand::Mem(_)) { Some(memSize) } else { None };
        Ok(self.mk(name, vec![dst, rm], Op::Mov, None, Flow::Next, None, ps))
    }

    fn simdInsn(&self, name: &str, ops: Vec<Operand>, ptr: Option<u8>) -> Insn {
        self.mk(name, ops, Op::Simd, None, Flow::Next, None, ptr)
    }

    fn otherSimdInsn(&self, name: &str, ops: Vec<Operand>, ptr: Option<u8>) -> Insn {
        let mut insn = self.simdInsn(name, ops, ptr);
        insn.op = Op::Other;
        insn
    }

    fn intrinInsn(&self, name: &str, ops: Vec<Operand>, ptr: Option<u8>) -> Insn {
        self.mk(name, ops, Op::Intrinsic, None, Flow::Next, None, ptr)
    }

    fn sseAluInfo(op2: u8, k: u8) -> Option<(&'static str, u8, bool)> {
        let ms: [u8; 4] = [16, 16, 4, 8];
        let i = (k & 3) as usize;

        match op2 {
            0x51 => Some((match k { 0 => "sqrtps", 1 => "sqrtpd", 2 => "sqrtss", _ => "sqrtsd" }, ms[i], true)),
            0x52 => if k == 0 || k == 2 { Some((if k == 0 { "rsqrtps" } else { "rsqrtss" }, ms[i], true)) } else { None },
            0x53 => if k == 0 || k == 2 { Some((if k == 0 { "rcpps" } else { "rcpss" }, ms[i], true)) } else { None },
            0x54 => if k < 2 { Some((if k == 0 { "andps" } else { "andpd" }, 16, false)) } else { None },
            0x55 => if k < 2 { Some((if k == 0 { "andnps" } else { "andnpd" }, 16, false)) } else { None },
            0x56 => if k < 2 { Some((if k == 0 { "orps" } else { "orpd" }, 16, false)) } else { None },
            0x57 => if k < 2 { Some((if k == 0 { "xorps" } else { "xorpd" }, 16, false)) } else { None },
            0x58 => Some((match k { 0 => "addps", 1 => "addpd", 2 => "addss", _ => "addsd" }, ms[i], false)),
            0x59 => Some((match k { 0 => "mulps", 1 => "mulpd", 2 => "mulss", _ => "mulsd" }, ms[i], false)),
            0x5a => Some((match k { 0 => "cvtps2pd", 1 => "cvtpd2ps", 2 => "cvtss2sd", _ => "cvtsd2ss" }, [8u8, 16, 4, 8][i], true)),
            0x5b => if k <= 2 { Some((match k { 0 => "cvtdq2ps", 1 => "cvtps2dq", _ => "cvttps2dq" }, 16, true)) } else { None },
            0x5c => Some((match k { 0 => "subps", 1 => "subpd", 2 => "subss", _ => "subsd" }, ms[i], false)),
            0x5d => Some((match k { 0 => "minps", 1 => "minpd", 2 => "minss", _ => "minsd" }, ms[i], false)),
            0x5e => Some((match k { 0 => "divps", 1 => "divpd", 2 => "divss", _ => "divsd" }, ms[i], false)),
            0x5f => Some((match k { 0 => "maxps", 1 => "maxpd", 2 => "maxss", _ => "maxsd" }, ms[i], false)),
            _ => None,
        }
    }

    fn legacySimd(&mut self, op2: u8) -> Result<Option<Insn>, String> {
        let k = self.sseK();
        let gprOsz = if self.rex & 8 != 0 { 8 } else { 4 };

        match op2 {
            0x10 | 0x11 => {
                let memsz = match k { 2 => 4, 3 => 8, _ => 16 };
                let name = match k { 1 => "movupd", 2 => "movss", 3 => "movsd", _ => "movups" };
                let (reg, rm) = self.vecModrm(memsz)?;
                let x = Operand::Reg(self.regName(reg, 16));
                let ps = if matches!(rm, Operand::Mem(_)) { Some(memsz) } else { None };
                let ops = if op2 == 0x10 { vec![x, rm] } else { vec![rm, x] };
                Ok(Some(self.mk(name, ops, Op::Mov, None, Flow::Next, None, ps)))
            }
            0x12 | 0x16 => {
                let (reg, mut rm) = self.vecModrm(8)?;
                let x = Operand::Reg(self.regName(reg, 16));

                if k == 0 && matches!(rm, Operand::Reg(_)) {
                    let name = if op2 == 0x12 { "movhlps" } else { "movlhps" };
                    return Ok(Some(self.simdInsn(name, vec![x, rm], None)));
                }

                let (name, ms, simd) = match (op2, k) {
                    (0x12, 0) => ("movlps", 8u8, false),
                    (0x12, 1) => ("movlpd", 8, false),
                    (0x12, 2) => ("movsldup", 16, true),
                    (0x12, 3) => ("movddup", 8, true),
                    (0x16, 0) => ("movhps", 8, false),
                    (0x16, 1) => ("movhpd", 8, false),
                    (0x16, 2) => ("movshdup", 16, true),
                    _ => return Ok(None),
                };
                if let Operand::Mem(m) = &mut rm {
                    m.size = ms;
                }
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                if simd {
                    Ok(Some(self.simdInsn(name, vec![x, rm], ps)))
                } else {
                    Ok(Some(self.mk(name, vec![x, rm], Op::Mov, None, Flow::Next, None, ps)))
                }
            }
            0x13 | 0x17 => {
                if k > 1 {
                    return Ok(None);
                }
                let name = match (op2, k) {
                    (0x13, 0) => "movlps",
                    (0x13, _) => "movlpd",
                    (_, 0) => "movhps",
                    _ => "movhpd",
                };
                Ok(Some(self.simdStore(name, 8)?))
            }
            0x14 | 0x15 => {
                if k > 1 {
                    return Ok(None);
                }
                let name = match (op2, k) {
                    (0x14, 0) => "unpcklps",
                    (0x14, _) => "unpcklpd",
                    (_, 0) => "unpckhps",
                    _ => "unpckhpd",
                };
                Ok(Some(self.simd2(name, 16)?))
            }
            0x28 | 0x29 => {
                if k > 1 {
                    return Ok(None);
                }
                let name = if k == 1 { "movapd" } else { "movaps" };
                if op2 == 0x28 { Ok(Some(self.simdLoad(name, 16)?)) } else { Ok(Some(self.simdStore(name, 16)?)) }
            }
            0x2a => {
                if k <= 1 {
                    let (reg, rm) = self.vecModrm(8)?;
                    let rm = Self::mmxOperand(rm);
                    let name = if k == 0 { "cvtpi2ps" } else { "cvtpi2pd" };
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(8) } else { None };
                    Ok(Some(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm], ps)))
                } else {
                    let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                    let (reg, rm) = self.modrm(sz)?;
                    let name = if k == 2 { "cvtsi2ss" } else { "cvtsi2sd" };
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                    Ok(Some(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm], ps)))
                }
            }
            0x2b => {
                if k > 1 {
                    return Ok(None);
                }
                let name = if k == 1 { "movntpd" } else { "movntps" };
                Ok(Some(self.simdStore(name, 16)?))
            }
            0x2c | 0x2d => {
                if k <= 1 {
                    let ms = if k == 1 { 16u8 } else { 8 };
                    let (reg, rm) = self.vecModrm(ms)?;
                    let name = match (op2, k) {
                        (0x2c, 0) => "cvttps2pi",
                        (0x2c, _) => "cvttpd2pi",
                        (_, 0) => "cvtps2pi",
                        _ => "cvtpd2pi",
                    };
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                    Ok(Some(self.simdInsn(name, vec![Operand::Reg(Self::mmxReg(reg)), rm], ps)))
                } else {
                    let ms = if k == 2 { 4u8 } else { 8 };
                    let (reg, rm) = self.vecModrm(ms)?;
                    let name = match (op2, k) {
                        (0x2c, 2) => "cvttss2si",
                        (0x2c, _) => "cvttsd2si",
                        (_, 2) => "cvtss2si",
                        _ => "cvtsd2si",
                    };
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                    Ok(Some(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, gprOsz)), rm], ps)))
                }
            }
            0x2e | 0x2f => {
                if k > 1 {
                    return Ok(None);
                }
                let ms = if k == 0 { 4u8 } else { 8 };
                let (reg, rm) = self.vecModrm(ms)?;
                let name = match (op2, k) {
                    (0x2e, 0) => "ucomiss",
                    (0x2e, _) => "ucomisd",
                    (_, 0) => "comiss",
                    _ => "comisd",
                };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                Ok(Some(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm], ps)))
            }
            0x50 => {
                if k > 1 {
                    return Ok(None);
                }
                let (reg, rm) = self.vecModrm(16)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid movmskps/pd memory source.".into());
                }
                let name = if k == 0 { "movmskps" } else { "movmskpd" };
                Ok(Some(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, gprOsz)), rm], None)))
            }
            0x51..=0x5f => {
                let Some((name, ms, unary)) = Self::sseAluInfo(op2, k) else { return Ok(None); };
                let (reg, rm) = self.vecModrm(ms)?;
                let dst = Operand::Reg(self.regName(reg, 16));
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                let _ = unary;
                Ok(Some(self.simdInsn(name, vec![dst, rm], ps)))
            }
            0x60..=0x6b => {
                if k > 1 {
                    return Ok(None);
                }
                let names = ["punpcklbw", "punpcklwd", "punpckldq", "packsswb", "pcmpgtb", "pcmpgtw", "pcmpgtd", "packuswb", "punpckhbw", "punpckhwd", "punpckhdq", "packssdw"];
                let name = names[(op2 - 0x60) as usize];
                let mmx = k == 0;
                let ms = if mmx { 8 } else { 16 };
                Ok(Some(self.simd2m(name, ms, mmx)?))
            }
            0x6c | 0x6d => {
                if k != 1 {
                    return Ok(None);
                }
                let name = if op2 == 0x6c { "punpcklqdq" } else { "punpckhqdq" };
                Ok(Some(self.simd2(name, 16)?))
            }
            0x6e => {
                if k > 1 {
                    return Ok(None);
                }
                let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                let (reg, rm) = self.modrm(sz)?;
                let name = if sz == 8 { "movq" } else { "movd" };
                let dst = if k == 0 { Self::mmxReg(reg) } else { self.regName(reg, 16) };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                Ok(Some(self.mk(name, vec![Operand::Reg(dst), rm], Op::Mov, None, Flow::Next, None, ps)))
            }
            0x6f => {
                let name = match k { 0 => "movq", 1 => "movdqa", 2 => "movdqu", _ => return Ok(None) };
                let ms = if k == 0 { 8 } else { 16 };
                Ok(Some(self.simdLoadM(name, ms, k == 0)?))
            }
            0x7f => {
                let name = match k { 0 => "movq", 1 => "movdqa", 2 => "movdqu", _ => return Ok(None) };
                let ms = if k == 0 { 8 } else { 16 };
                Ok(Some(self.simdStoreM(name, ms, k == 0)?))
            }
            0x70 => {
                let name = match k { 0 => "pshufw", 1 => "pshufd", 2 => "pshuflw", _ => "pshufhw" };
                let mmx = k == 0;
                let ms = if mmx { 8 } else { 16 };
                let (reg, rm) = self.vecModrm(ms)?;
                let (dst, rm) = if mmx { (Self::mmxReg(reg), Self::mmxOperand(rm)) } else { (self.regName(reg, 16), rm) };
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                Ok(Some(self.simdInsn(name, vec![Operand::Reg(dst), rm, Operand::Imm(imm)], ps)))
            }
            0x71..=0x73 => {
                if k > 1 {
                    return Ok(None);
                }
                let (reg, rm) = self.vecModrm(16)?;

                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid packed shift operand.".into());
                }

                if k == 0 && op2 == 0x73 && matches!(reg & 7, 3 | 7) {
                    return Ok(None);
                }
                let rm = if k == 0 { Self::mmxOperand(rm) } else { rm };
                let imm = self.byte()? as i64;
                let name = match (op2, reg & 7) {
                    (0x71, 2) => "psrlw",
                    (0x71, 4) => "psraw",
                    (0x71, 6) => "psllw",
                    (0x72, 2) => "psrld",
                    (0x72, 4) => "psrad",
                    (0x72, 6) => "pslld",
                    (0x73, 2) => "psrlq",
                    (0x73, 3) => "psrldq",
                    (0x73, 6) => "psllq",
                    (0x73, 7) => "pslldq",
                    _ => return Err("Invalid packed shift group.".into()),
                };
                Ok(Some(self.simdInsn(name, vec![rm, Operand::Imm(imm)], None)))
            }
            0x74..=0x76 => {
                if k > 1 {
                    return Ok(None);
                }
                let name = match op2 { 0x74 => "pcmpeqb", 0x75 => "pcmpeqw", _ => "pcmpeqd" };
                let mmx = k == 0;
                let ms = if mmx { 8 } else { 16 };
                Ok(Some(self.simd2m(name, ms, mmx)?))
            }
            0x77 => Ok(Some(self.plain("emms", Op::Nop, Flow::Next))),
            0x7c | 0x7d => {
                if k != 1 && k != 3 {
                    return Ok(None);
                }
                let name = match (op2, k) {
                    (0x7c, 1) => "haddpd",
                    (0x7c, _) => "haddps",
                    (_, 1) => "hsubpd",
                    _ => "hsubps",
                };
                Ok(Some(self.simd2(name, 16)?))
            }
            0x7e => {
                if k == 2 {
                    let (reg, rm) = self.vecModrm(8)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(8) } else { None };
                    return Ok(Some(self.mk("movq", vec![Operand::Reg(self.regName(reg, 16)), rm], Op::Mov, None, Flow::Next, None, ps)));
                }
                if k > 1 {
                    return Ok(None);
                }
                let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                let (reg, rm) = self.modrm(sz)?;
                let name = if sz == 8 { "movq" } else { "movd" };
                let src = if k == 0 { Self::mmxReg(reg) } else { self.regName(reg, 16) };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                Ok(Some(self.mk(name, vec![rm, Operand::Reg(src)], Op::Mov, None, Flow::Next, None, ps)))
            }
            0xc2 => {
                let (name, ms) = match k { 0 => ("cmpps", 16u8), 1 => ("cmppd", 16), 2 => ("cmpss", 4), _ => ("cmpsd", 8) };
                let (reg, rm) = self.vecModrm(ms)?;
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                Ok(Some(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm, Operand::Imm(imm)], ps)))
            }
            0xc4 => {
                let (reg, mut rm) = self.modrm(4)?;
                if let Operand::Mem(m) = &mut rm {
                    m.size = 2;
                }
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(2) } else { None };
                Ok(Some(self.simdInsn("pinsrw", vec![Operand::Reg(self.regName(reg, 16)), rm, Operand::Imm(imm)], ps)))
            }
            0xc5 => {
                let (reg, rm) = self.modrm(16)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Ok(None);
                }
                let imm = self.byte()? as i64;
                let dw = if self.rex & 8 != 0 { 8 } else { 4 };
                Ok(Some(self.intrinInsn("pextrw", vec![Operand::Reg(self.regName(reg, dw)), rm, Operand::Imm(imm)], None)))
            }
            0xc6 => {
                if k > 1 {
                    return Ok(None);
                }
                let name = if k == 1 { "shufpd" } else { "shufps" };
                let (reg, rm) = self.vecModrm(16)?;
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(16) } else { None };
                Ok(Some(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm, Operand::Imm(imm)], ps)))
            }
            0xd0..=0xff => self.legacyPackedD(op2, k),
            _ => Ok(None),
        }
    }

    fn legacyPackedD(&mut self, op2: u8, k: u8) -> Result<Option<Insn>, String> {
        let ms = if k == 0 { 8 } else { 16 };

        match op2 {
            0xd0 => {
                if k == 1 {
                    Ok(Some(self.simd2("addsubpd", 16)?))
                } else if k == 3 {
                    Ok(Some(self.simd2("addsubps", 16)?))
                } else {
                    Ok(None)
                }
            }
            0xd1 | 0xd2 | 0xd3 | 0xd4 | 0xd5 | 0xd8..=0xdf | 0xe0..=0xe5 | 0xe8..=0xee | 0xef | 0xf1..=0xf6 | 0xf8..=0xfe => {
                if k > 1 {
                    return Ok(None);
                }
                let name = match op2 {
                    0xd1 => "psrlw", 0xd2 => "psrld", 0xd3 => "psrlq", 0xd4 => "paddq", 0xd5 => "pmullw",
                    0xd8 => "psubusb", 0xd9 => "psubusw", 0xda => "pminub", 0xdb => "pand", 0xdc => "paddusb", 0xdd => "paddusw", 0xde => "pmaxub", 0xdf => "pandn",
                    0xe0 => "pavgb", 0xe1 => "psraw", 0xe2 => "psrad", 0xe3 => "pavgw", 0xe4 => "pmulhuw", 0xe5 => "pmulhw",
                    0xe8 => "psubsb", 0xe9 => "psubsw", 0xea => "pminsw", 0xeb => "por", 0xec => "paddsb", 0xed => "paddsw", 0xee => "pmaxsw", 0xef => "pxor",
                    0xf1 => "psllw", 0xf2 => "pslld", 0xf3 => "psllq", 0xf4 => "pmuludq", 0xf5 => "pmaddwd", 0xf6 => "psadbw",
                    0xf8 => "psubb", 0xf9 => "psubw", 0xfa => "psubd", 0xfb => "psubq", 0xfc => "paddb", 0xfd => "paddw", _ => "paddd",
                };
                Ok(Some(self.simd2m(name, ms, k == 0)?))
            }
            0xd6 => {
                match k {
                    1 => {
                        let (reg, rm) = self.vecModrm(8)?;
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(8) } else { None };
                        Ok(Some(self.mk("movq", vec![rm, Operand::Reg(self.regName(reg, 16))], Op::Mov, None, Flow::Next, None, ps)))
                    }
                    2 => {
                        let (reg, rm) = self.vecModrm(8)?;
                        Ok(Some(self.mk("movq2dq", vec![Operand::Reg(self.regName(reg, 16)), rm], Op::Mov, None, Flow::Next, None, None)))
                    }
                    3 => {
                        let (reg, rm) = self.vecModrm(8)?;
                        Ok(Some(self.mk("movdq2q", vec![Operand::Reg(format!("mm{}", reg & 7)), rm], Op::Mov, None, Flow::Next, None, None)))
                    }
                    _ => Ok(None),
                }
            }
            0xd7 => {
                if k > 1 {
                    return Ok(None);
                }
                let (reg, rm) = self.vecModrm(16)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Ok(None);
                }
                let rm = if k == 0 { Self::mmxOperand(rm) } else { rm };
                let dw = if self.rex & 8 != 0 { 8 } else { 4 };
                Ok(Some(self.intrinInsn("pmovmskb", vec![Operand::Reg(self.regName(reg, dw)), rm], None)))
            }
            0xe6 => {
                let name = match k { 1 => "cvttpd2dq", 2 => "cvtdq2pd", 3 => "cvtpd2dq", _ => return Ok(None) };
                let ms = if k == 2 { 8 } else { 16 };
                Ok(Some(self.simd2(name, ms)?))
            }
            0xe7 => {
                if k == 1 {
                    Ok(Some(self.simdStore("movntdq", 16)?))
                } else if k == 0 {
                    Ok(Some(self.simdStoreM("movntq", 8, true)?))
                } else {
                    Ok(None)
                }
            }
            0xf0 => {
                if k == 3 {
                    Ok(Some(self.simdLoad("lddqu", 16)?))
                } else {
                    Ok(None)
                }
            }
            0xf7 => {
                if k > 1 {
                    return Ok(None);
                }
                let (reg, rm) = self.vecModrm(ms)?;
                let mmx = k == 0;
                let (dst, rm) = if mmx { (Self::mmxReg(reg), Self::mmxOperand(rm)) } else { (self.regName(reg, 16), rm) };
                let name = if k == 1 { "maskmovdqu" } else { "maskmovq" };
                Ok(Some(self.intrinInsn(name, vec![Operand::Reg(dst), rm], None)))
            }
            _ => Ok(None),
        }
    }

    fn unknown0f(&mut self, op2: u8) -> Result<Insn, String> {
        let (_, rm) = self.modrm(16)?;
        Ok(self.mk(&format!("0f{:02x}", op2), vec![rm], Op::Other, None, Flow::Next, None, None))
    }

    fn run0f(&mut self) -> Result<Insn, String> {
        let rep = self.rep;
        let osz = self.osz();
        let op2 = self.byte()?;

        match op2 {
            0x00 => {
                let (reg, rm) = self.modrm(osz)?;
                let name = match reg & 7 { 0 => "sldt", 1 => "str", 2 => "lldt", 3 => "ltr", 4 => "verr", 5 => "verw", _ => "0f00" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk(name, vec![rm], Op::Intrinsic, None, Flow::Next, None, ps))
            }
            0x01 => self.group7(),
            0x05 => Ok(self.plain("syscall", Op::Syscall, Flow::Next)),
            0x06 => Ok(self.plain("clts", Op::Other, Flow::Next)),
            0x07 => Ok(self.plain("sysret", Op::Other, Flow::Next)),
            0x08 => Ok(self.plain("invd", Op::Other, Flow::Next)),
            0x09 => Ok(self.plain("wbinvd", Op::Other, Flow::Next)),
            0x0b => Ok(self.plain("ud2", Op::Halt, Flow::Halt)),
            0x0d => {
                let (_, rm) = self.modrm(1)?;
                Ok(self.mk("prefetchw", vec![rm], Op::Nop, None, Flow::Next, None, Some(1)))
            }
            0x0e => Ok(self.plain("femms", Op::Other, Flow::Next)),
            0x0f => {
                let (_, rm) = self.modrm(8)?;
                self.byte()?;
                Ok(self.mk("3dnow", vec![rm], Op::Other, None, Flow::Next, None, None))
            }
            0x18 => {
                let (reg, rm) = self.modrm(1)?;
                let name = self.prefetchName(reg);
                let ps = if matches!(rm, Operand::Mem(_)) { Some(1) } else { None };
                Ok(self.mk(name, vec![rm], Op::Nop, None, Flow::Next, None, ps))
            }
            0x19..=0x1d => {
                let (_, rm) = self.modrm(1)?;
                Ok(self.mk("nop", vec![rm], Op::Nop, None, Flow::Next, None, None))
            }
            0x1e => {
                let nxt = self.peek()?;

                if rep == 0xf3 && (nxt == 0xfa || nxt == 0xfb) {
                    self.byte()?;
                    return Ok(self.plain(if nxt == 0xfa { "endbr64" } else { "endbr32" }, Op::Nop, Flow::Next));
                }

                let (_, rm) = self.modrm(osz)?;
                Ok(self.mk("nop", vec![rm], Op::Nop, None, Flow::Next, None, None))
            }
            0x1f => {
                let (_, rm) = self.modrm(osz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk("nop", vec![rm], Op::Nop, None, Flow::Next, None, ps))
            }
            0x30 => Ok(self.plain("wrmsr", Op::Other, Flow::Next)),
            0x31 => Ok(self.plain("rdtsc", Op::Intrinsic, Flow::Next)),
            0x32 => Ok(self.plain("rdmsr", Op::Other, Flow::Next)),
            0x33 => Ok(self.plain("rdpmc", Op::Other, Flow::Next)),
            0x34 => Ok(self.plain("sysenter", Op::Other, Flow::Next)),
            0x35 => Ok(self.plain("sysexit", Op::Other, Flow::Next)),
            0x37 => Ok(self.plain("getsec", Op::Other, Flow::Next)),
            0x38 | 0x3a => self.simdMap(op2 == 0x3a, None),
            0x40..=0x4f => {
                let cc = op2 & 15;
                let (reg, rm) = self.modrm(osz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk(&format!("cmov{}", Cond::x86Suffix(cc)), vec![Operand::Reg(self.regName(reg, osz)), rm], Op::Cmov, Some(Cond::fromX86(cc)), Flow::Next, None, ps))
            }
            0x80..=0x8f => {
                let rel = self.imm32s()?;
                let target = self.relTarget(rel);
                let cc = op2 & 15;
                Ok(self.mk(&format!("j{}", Cond::x86Suffix(cc)), vec![Operand::Imm(target as i64)], Op::Jcc, Some(Cond::fromX86(cc)), Flow::Cond, Some(target), None))
            }
            0x90..=0x9f => {
                let cc = op2 & 15;
                let (_, rm) = self.modrm(1)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(1) } else { None };
                Ok(self.mk(&format!("set{}", Cond::x86Suffix(cc)), vec![rm], Op::Setcc, Some(Cond::fromX86(cc)), Flow::Next, None, ps))
            }
            0xa0 | 0xa1 | 0xa8 | 0xa9 => {
                let (name, dop) = if op2 < 0xa8 { ("push", Op::Push) } else { ("pop", Op::Pop) };
                let seg = if op2 & 1 == 0 { "fs" } else { "gs" };
                Ok(self.mk(name, vec![Operand::Reg(seg.into())], dop, None, Flow::Next, None, None))
            }
            0xa2 => Ok(self.plain("cpuid", Op::Intrinsic, Flow::Next)),
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let name = match op2 { 0xa3 => "bt", 0xab => "bts", 0xb3 => "btr", _ => "btc" };
                let (reg, rm) = self.modrm(osz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.intrinInsn(name, vec![rm, Operand::Reg(self.regName(reg, osz))], ps))
            }
            0xa4 | 0xa5 | 0xac | 0xad => {
                let name = if op2 < 0xac { "shld" } else { "shrd" };
                let (reg, rm) = self.modrm(osz)?;
                let count = if op2 & 1 == 0 { Operand::Imm(self.byte()? as i64) } else { Operand::Reg("cl".into()) };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.intrinInsn(name, vec![rm, Operand::Reg(self.regName(reg, osz)), count], ps))
            }
            0xaa => Ok(self.plain("rsm", Op::Other, Flow::Next)),
            0xae => self.group15(),
            0xaf => {
                let (reg, rm) = self.modrm(osz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.mk("imul", vec![Operand::Reg(self.regName(reg, osz)), rm], Op::Imul, None, Flow::Next, None, ps))
            }
            0xb0 | 0xb1 | 0xc0 | 0xc1 => {
                let size = if op2 & 1 == 0 { 1 } else { osz };
                let name = if op2 < 0xc0 { "cmpxchg" } else { "xadd" };
                let (reg, rm) = self.modrm(size)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(size) } else { None };
                Ok(self.intrinInsn(name, vec![rm, Operand::Reg(self.regName(reg, size))], ps))
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let srcSize = if op2 & 1 == 0 { 1 } else { 2 };
                let signed = op2 >= 0xbe;
                let (reg, rm) = self.modrmSz(osz, srcSize)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(srcSize) } else { None };
                let name = if signed { "movsx" } else { "movzx" };
                Ok(self.mk(name, vec![Operand::Reg(self.regName(reg, osz)), rm], if signed { Op::Movsx } else { Op::Movzx }, None, Flow::Next, None, ps))
            }
            0xb8 => {
                if rep == 0xf3 {
                    let (reg, rm) = self.modrm(osz)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                    Ok(self.intrinInsn("popcnt", vec![Operand::Reg(self.regName(reg, osz)), rm], ps))
                } else {
                    self.unknown0f(op2)
                }
            }
            0xba => {
                let (reg, rm) = self.modrm(osz)?;
                let imm = self.byte()? as i64;
                let name = match reg & 7 { 4 => "bt", 5 => "bts", 6 => "btr", 7 => "btc", _ => "0fba" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                if name == "0fba" {
                    Ok(self.mk(name, vec![rm, Operand::Imm(imm)], Op::Other, None, Flow::Next, None, ps))
                } else {
                    Ok(self.intrinInsn(name, vec![rm, Operand::Imm(imm)], ps))
                }
            }
            0xbc | 0xbd => {
                let (reg, rm) = self.modrm(osz)?;
                let base = if op2 == 0xbc { "bsf" } else { "bsr" };
                let name = if rep == 0xf3 { if op2 == 0xbc { "tzcnt" } else { "lzcnt" } } else { base };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, osz)), rm], ps))
            }
            0xc7 => self.group9(),
            0xc8..=0xcf => {
                let reg = (op2 & 7) | ((self.rex & 1) << 3);
                let size = if self.rex & 8 != 0 { 8 } else { 4 };
                Ok(self.intrinInsn("bswap", vec![Operand::Reg(self.regName(reg, size))], None))
            }
            _ => {
                if let Some(insn) = self.legacySimd(op2)? {
                    Ok(insn)
                } else {
                    self.unknown0f(op2)
                }
            }
        }
    }

    fn simdMap(&mut self, is3a: bool, v: Option<Vex>) -> Result<Insn, String> {
        let op3 = self.byte()?;

        if is3a {
            self.simdMap3a(op3, v)
        } else {
            self.simdMap38(op3, v)
        }
    }

    fn simdMap38(&mut self, op3: u8, v: Option<Vex>) -> Result<Insn, String> {
        let k = self.sseK();
        let osz = self.osz();
        let wide = v.as_ref().map(|x| x.l).unwrap_or(false);
        let vsz = if wide { 32u8 } else { 16u8 };
        if let Some(vv) = &v {
            let o = self.osz();
            match (op3, vv.pp) {
                (0xf2, 0) => {
                    let (reg, rm) = self.modrm(o)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(o) } else { None };
                    return Ok(self.intrinInsn("andn", vec![Operand::Reg(self.regName(reg, o)), Operand::Reg(self.regName(vv.vvvv, o)), rm], ps));
                }
                (0xf3, 0) => {
                    let (reg, rm) = self.modrm(o)?;
                    let name = match reg & 7 { 1 => "blsr", 2 => "blsmsk", 3 => "blsi", _ => "vex2_f3" };
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(o) } else { None };
                    if name == "vex2_f3" {
                        return Ok(self.mk(name, vec![rm], Op::Other, None, Flow::Next, None, ps));
                    }
                    return Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(vv.vvvv, o)), rm], ps));
                }
                (0xf5, 1) | (0xf5, 2) | (0xf5, 3) => {
                    let name = if vv.pp == 1 { "bzhi" } else if vv.pp == 2 { "pext" } else { "pdep" };
                    let (reg, rm) = self.modrm(o)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(o) } else { None };
                    return Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, o)), Operand::Reg(self.regName(vv.vvvv, o)), rm], ps));
                }
                (0xf6, 3) => {
                    let (reg, rm) = self.modrm(o)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(o) } else { None };
                    return Ok(self.intrinInsn("mulx", vec![Operand::Reg(self.regName(reg, o)), Operand::Reg(self.regName(vv.vvvv, o)), rm], ps));
                }
                (0xf7, 1) | (0xf7, 2) | (0xf7, 3) => {
                    let name = if vv.pp == 1 { "shlx" } else if vv.pp == 2 { "sarx" } else { "shrx" };
                    let (reg, rm) = self.modrm(o)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(o) } else { None };
                    return Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, o)), Operand::Reg(self.regName(vv.vvvv, o)), rm], ps));
                }
                _ => {}
            }
        } else {
            match op3 {
                0xf0 => {
                    if self.rep == 0xf2 {
                        let dstSize = if self.rex & 8 != 0 { 8 } else { 4 };
                        let srcSize = if self.p66 { 2 } else { 1 };
                        let (reg, rm) = self.modrmSz(dstSize, srcSize)?;
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(srcSize) } else { None };
                        return Ok(self.intrinInsn("crc32", vec![Operand::Reg(self.regName(reg, dstSize)), rm], ps));
                    }
                    let (reg, rm) = self.modrmSz(osz, osz)?;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                    return Ok(self.intrinInsn("movbe", vec![Operand::Reg(self.regName(reg, osz)), rm], ps));
                }
                0xf6 => {
                    if k == 1 || k == 2 {
                        let name = if k == 1 { "adcx" } else { "adox" };
                        let (reg, rm) = self.modrm(osz)?;
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                        return Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, osz)), rm], ps));
                    }
                }
                _ => {}
            }
        }

        if v.is_some() {
            let packed: Option<(&'static str, u8)> = match op3 {
                0x00 => Some(("pshufb", 0)), 0x01 => Some(("phaddw", 0)), 0x02 => Some(("phaddd", 0)), 0x03 => Some(("phaddsw", 0)),
                0x04 => Some(("pmaddubsw", 0)), 0x05 => Some(("phsubw", 0)), 0x06 => Some(("phsubd", 0)), 0x07 => Some(("phsubsw", 0)),
                0x08 => Some(("psignb", 0)), 0x09 => Some(("psignw", 0)), 0x0a => Some(("psignd", 0)), 0x0b => Some(("pmulhrsw", 0)),
                0x1c => Some(("pabsb", 0)), 0x1d => Some(("pabsw", 0)), 0x1e => Some(("pabsd", 0)),
                0x20 => Some(("pmovsxbw", 8)), 0x21 => Some(("pmovsxbd", 4)), 0x22 => Some(("pmovsxbq", 2)),
                0x23 => Some(("pmovsxwd", 8)), 0x24 => Some(("pmovsxwq", 4)), 0x25 => Some(("pmovsxdq", 8)),
                0x28 => Some(("pmuldq", 0)), 0x29 => Some(("pcmpeqq", 0)), 0x2b => Some(("packusdw", 0)),
                0x30 => Some(("pmovzxbw", 8)), 0x31 => Some(("pmovzxbd", 4)), 0x32 => Some(("pmovzxbq", 2)),
                0x33 => Some(("pmovzxwd", 8)), 0x34 => Some(("pmovzxwq", 4)), 0x35 => Some(("pmovzxdq", 8)),
                0x37 => Some(("pcmpgtq", 0)), 0x38 => Some(("pminsb", 0)), 0x39 => Some(("pminsd", 0)), 0x3a => Some(("pminuw", 0)), 0x3b => Some(("pminud", 0)),
                0x3c => Some(("pmaxsb", 0)), 0x3d => Some(("pmaxsd", 0)), 0x3e => Some(("pmaxuw", 0)), 0x3f => Some(("pmaxud", 0)),
                0x40 => Some(("pmulld", 0)), 0x41 => Some(("phminposuw", 0)),
                0xdb => Some(("aesimc", 0)), 0xdc => Some(("aesenc", 0)), 0xdd => Some(("aesenclast", 0)), 0xde => Some(("aesdec", 0)), 0xdf => Some(("aesdeclast", 0)),
                _ => None,
            };
            let Some(vv) = &v else { unreachable!() };

            if vv.pp == 1 {
                match op3 {
                    0x18 => return self.vexBroadcast("vbroadcastss", vv, 4),
                    0x19 => return self.vexBroadcast("vbroadcastsd", vv, 8),
                    0x1a => return self.vexBroadcast("vbroadcastf128", vv, 16),
                    0x5a => return self.vexBroadcast("vbroadcasti128", vv, 16),
                    0x58 => return self.vexBroadcast("vpbroadcastd", vv, 4),
                    0x59 => return self.vexBroadcast("vpbroadcastq", vv, 8),
                    0x78 => return self.vexBroadcast("vpbroadcastb", vv, 1),
                    0x79 => return self.vexBroadcast("vpbroadcastw", vv, 2),
                    0x16 => return self.vexBinOther("vpermps", vv, 0),
                    0x36 => return self.vexBinOther("vpermd", vv, 0),
                    0x0c => return self.vexBinOther("vpermilps", vv, 0),
                    0x0d => return self.vexBinOther("vpermilpd", vv, 0),
                    0x45 => {
                        let name = if self.rex & 8 != 0 { "vpsrlvq" } else { "vpsrlvd" };
                        return self.vexBinOther(name, vv, 0);
                    }
                    0x46 if self.rex & 8 == 0 => return self.vexBinOther("vpsravd", vv, 0),
                    0x47 => {
                        let name = if self.rex & 8 != 0 { "vpsllvq" } else { "vpsllvd" };
                        return self.vexBinOther(name, vv, 0);
                    }
                    _ => {}
                }
            }

            if op3 == 0x17 {
                let (reg, rm) = self.modrm(vsz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
                return Ok(self.intrinInsn("vptest", vec![Operand::Reg(self.regName(reg, vsz)), rm], ps));
            }

            if op3 == 0x2a {
                let (reg, rm) = self.modrm(vsz)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
                return Ok(self.mk("vmovntdqa", vec![Operand::Reg(self.regName(reg, vsz)), rm], Op::Mov, None, Flow::Next, None, ps));
            }

            if let Some((name, ms)) = packed {
                let unary = matches!(op3, 0x1c | 0x1d | 0x1e | 0x20..=0x25 | 0x30..=0x35 | 0x41 | 0xdb);
                let (reg, mut rm) = self.modrm(vsz)?;
                let memsz = if ms == 0 { vsz } else { ms };
                if let Operand::Mem(m) = &mut rm {
                    m.size = memsz;
                }
                let ps = if matches!(rm, Operand::Mem(_)) { Some(memsz) } else { None };
                let vname = format!("v{}", name);
                let ops = if unary {
                    vec![Operand::Reg(self.regName(reg, vsz)), rm]
                } else {
                    vec![Operand::Reg(self.regName(reg, vsz)), Operand::Reg(self.regName(vv.vvvv, vsz)), rm]
                };
                return Ok(self.simdInsn(&vname, ops, ps));
            }
        } else if k == 1 || k == 0 {
            let packed: Option<(&'static str, u8, bool)> = match op3 {
                0x00 => Some(("pshufb", 16, false)), 0x01 => Some(("phaddw", 16, false)), 0x02 => Some(("phaddd", 16, false)), 0x03 => Some(("phaddsw", 16, false)),
                0x04 => Some(("pmaddubsw", 16, false)), 0x05 => Some(("phsubw", 16, false)), 0x06 => Some(("phsubd", 16, false)), 0x07 => Some(("phsubsw", 16, false)),
                0x08 => Some(("psignb", 16, false)), 0x09 => Some(("psignw", 16, false)), 0x0a => Some(("psignd", 16, false)), 0x0b => Some(("pmulhrsw", 16, false)),
                0x1c => Some(("pabsb", 16, true)), 0x1d => Some(("pabsw", 16, true)), 0x1e => Some(("pabsd", 16, true)),
                0x20 => Some(("pmovsxbw", 8, true)), 0x21 => Some(("pmovsxbd", 4, true)), 0x22 => Some(("pmovsxbq", 2, true)),
                0x23 => Some(("pmovsxwd", 8, true)), 0x24 => Some(("pmovsxwq", 4, true)), 0x25 => Some(("pmovsxdq", 8, true)),
                0x28 => Some(("pmuldq", 16, false)), 0x29 => Some(("pcmpeqq", 16, false)), 0x2b => Some(("packusdw", 16, false)),
                0x30 => Some(("pmovzxbw", 8, true)), 0x31 => Some(("pmovzxbd", 4, true)), 0x32 => Some(("pmovzxbq", 2, true)),
                0x33 => Some(("pmovzxwd", 8, true)), 0x34 => Some(("pmovzxwq", 4, true)), 0x35 => Some(("pmovzxdq", 8, true)),
                0x37 => Some(("pcmpgtq", 16, false)), 0x38 => Some(("pminsb", 16, false)), 0x39 => Some(("pminsd", 16, false)), 0x3a => Some(("pminuw", 16, false)), 0x3b => Some(("pminud", 16, false)),
                0x3c => Some(("pmaxsb", 16, false)), 0x3d => Some(("pmaxsd", 16, false)), 0x3e => Some(("pmaxuw", 16, false)), 0x3f => Some(("pmaxud", 16, false)),
                0x40 => Some(("pmulld", 16, false)), 0x41 => Some(("phminposuw", 16, true)),
                0xdb => Some(("aesimc", 16, true)), 0xdc => Some(("aesenc", 16, false)), 0xdd => Some(("aesenclast", 16, false)), 0xde => Some(("aesdec", 16, false)), 0xdf => Some(("aesdeclast", 16, false)),
                _ => None,
            };

            if op3 == 0x17 && k == 1 {
                let (reg, rm) = self.vecModrm(16)?;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(16) } else { None };
                return Ok(self.intrinInsn("ptest", vec![Operand::Reg(self.regName(reg, 16)), rm], ps));
            }

            if op3 == 0x2a && k == 1 {
                return Ok(self.simdLoad("movntdqa", 16)?);
            }

            if let Some((name, ms, unary)) = packed {
                let (reg, mut rm) = self.vecModrm(16)?;
                if let Operand::Mem(m) = &mut rm {
                    m.size = ms;
                }
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                let dst = Operand::Reg(self.regName(reg, 16));
                let _ = unary;
                return Ok(self.simdInsn(name, vec![dst, rm], ps));
            }
        }

        let (_, rm) = self.modrm(16)?;
        Ok(self.mk(&format!("0f38 {:02x}", op3), vec![rm], Op::Other, None, Flow::Next, None, None))
    }

    fn simdMap3a(&mut self, op3: u8, v: Option<Vex>) -> Result<Insn, String> {
        let osz = self.osz();
        let wide = v.as_ref().map(|x| x.l).unwrap_or(false);
        let vsz = if wide { 32u8 } else { 16u8 };
        let isVex = v.is_some();
        let vp = if isVex { "v" } else { "" };

        if let Some(vv) = &v {
            if op3 == 0xf0 && vv.pp == 3 {
                let (reg, rm) = self.modrm(osz)?;
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(osz) } else { None };
                return Ok(self.intrinInsn("rorx", vec![Operand::Reg(self.regName(reg, osz)), rm, Operand::Imm(imm)], ps));
            }

            if vv.pp == 1 {
                let w1 = self.rex & 8 != 0;
                let vsz = if vv.l { 32u8 } else { 16u8 };

                match op3 {
                    0x00 if w1 => return self.vexImmOp("vpermq", vv, true, vsz, vsz),
                    0x01 if w1 => return self.vexImmOp("vpermpd", vv, true, vsz, vsz),
                    0x02 if !w1 => return self.vexImmOp("vpblendd", vv, false, vsz, vsz),
                    0x04 if !w1 => return self.vexImmOp("vpermilps", vv, true, vsz, vsz),
                    0x05 if !w1 => return self.vexImmOp("vpermilpd", vv, true, vsz, vsz),
                    0x06 if !w1 => return self.vexImmOp("vperm2f128", vv, false, vsz, vsz),
                    0x0c if !w1 => return self.vexImmOp("vblendps", vv, false, vsz, vsz),
                    0x0d if !w1 => return self.vexImmOp("vblendpd", vv, false, vsz, vsz),
                    0x0e if !w1 => return self.vexImmOp("vpblendw", vv, false, vsz, vsz),
                    0x18 => return self.vexImmOp("vinsertf128", vv, false, 16, 16),
                    0x19 => return self.vexExtract128("vextractf128", vv),
                    0x38 => return self.vexImmOp("vinserti128", vv, false, 16, 16),
                    0x39 => return self.vexExtract128("vextracti128", vv),
                    0x46 if !w1 => return self.vexImmOp("vperm2i128", vv, false, vsz, vsz),
                    0x4a if !w1 => return self.vexBlendV("vblendvps", vv),
                    0x4b if !w1 => return self.vexBlendV("vblendvpd", vv),
                    0x4c if !w1 => return self.vexBlendV("vpblendvb", vv),
                    _ => {}
                }
            }
        }

        let unary = matches!(op3, 0x08..=0x0b | 0xdf);
        let immIntrin = matches!(op3, 0x14..=0x17 | 0x60..=0x63);
        let known = matches!(op3, 0x08..=0x0b | 0x0f | 0x14..=0x17 | 0x20..=0x22 | 0x40..=0x42 | 0x44 | 0x60..=0x63 | 0xcc | 0xdf);
        let name = match op3 {
            0x08 => "roundps", 0x09 => "roundpd", 0x0a => "roundss", 0x0b => "roundsd",
            0x0f => "palignr",
            0x14 => "pextrb", 0x15 => "pextrw", 0x16 => "pextrd", 0x17 => "extractps",
            0x20 => "pinsrb", 0x21 => "insertps", 0x22 => "pinsrd",
            0x40 => "dpps", 0x41 => "dppd", 0x42 => "mpsadbw", 0x44 => "pclmulqdq",
            0x60 => "pcmpestrm", 0x61 => "pcmpestri", 0x62 => "pcmpistrm", 0x63 => "pcmpistri",
            0xcc => "sha1rnds4", 0xdf => "aeskeygenassist",
            _ => "",
        };

        if known {
            if immIntrin {
                let (reg, mut rm) = self.modrm(4)?;
                if let Operand::Mem(m) = &mut rm {
                    m.size = match op3 {
                        0x14 => 1, 0x15 => 2, 0x16 => if osz == 8 { 8 } else { 4 }, 0x17 => 4, _ => 16,
                    };
                }
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(rm_size(&rm)) } else { None };
                let vec = Operand::Reg(self.regName(reg, if isVex { vsz } else { 16 }));
                return Ok(self.intrinInsn(&format!("{}{}", vp, name), vec![rm, vec, Operand::Imm(imm)], ps));
            }

            let rmSize = match op3 {
                0x20 => 4u8,
                0x22 => if osz == 8 { 8 } else { 4 },
                _ => if isVex { vsz } else { 16 },
            };
            let (reg, mut rm) = self.modrm(rmSize)?;
            if let Operand::Mem(m) = &mut rm {
                let ms = match op3 {
                    0x20 => 1, 0x21 => 4, 0x22 => if osz == 8 { 8 } else { 4 },
                    0x0a => 4, 0x0b => 8,
                    0x08 | 0x09 => 16,
                    _ => if wide { 32 } else { 16 },
                };
                m.size = ms;
            }
            let imm = self.byte()? as i64;
            let ps = if matches!(rm, Operand::Mem(_)) { Some(rm_size(&rm)) } else { None };
            let dst = Operand::Reg(self.regName(reg, if isVex { vsz } else { 16 }));
            let mut ops = vec![dst];
            if let Some(vv) = &v {
                if !unary {
                    ops.push(Operand::Reg(self.regName(vv.vvvv, vsz)));
                }
            }
            ops.push(rm);
            ops.push(Operand::Imm(imm));
            let full = format!("{}{}", vp, name);
            return Ok(self.simdInsn(&full, ops, ps));
        }

        let (_, rm) = self.modrm(16)?;
        let imm = self.byte()? as i64;
        Ok(self.mk(&format!("0f3a {:02x}", op3), vec![rm, Operand::Imm(imm)], Op::Other, None, Flow::Next, None, None))
    }

    fn runVex(&mut self, op: u8) -> Result<Insn, String> {
        let v;

        if op == 0xc5 {
            let b1 = self.byte()?;
            let r = ((b1 >> 7) & 1) ^ 1;
            let vvvv = ((b1 >> 3) & 0xf) ^ 0xf;
            let l = (b1 >> 2) & 1 != 0;
            let pp = b1 & 3;
            self.rex = r << 2;
            self.hasRex = true;
            v = Vex { map: 1, pp, l, vvvv };
        } else {
            let b1 = self.byte()?;
            let b2 = self.byte()?;
            let r = ((b1 >> 7) & 1) ^ 1;
            let x = ((b1 >> 6) & 1) ^ 1;
            let b = ((b1 >> 5) & 1) ^ 1;
            let map = b1 & 0x1f;
            let w = (b2 >> 7) & 1 != 0;
            let vvvv = ((b2 >> 3) & 0xf) ^ 0xf;
            let l = (b2 >> 2) & 1 != 0;
            let pp = b2 & 3;
            self.rex = (r << 2) | (x << 1) | b | if w { 8 } else { 0 };
            self.hasRex = true;
            v = Vex { map, pp, l, vvvv };
        }

        match v.pp {
            1 => self.p66 = true,
            2 => self.rep = 0xf3,
            3 => self.rep = 0xf2,
            _ => {}
        }

        self.vex = Some(v.clone());
        let opc = self.byte()?;

        match v.map {
            1 => self.vexMap1(&v, opc),
            2 => self.simdMap38(opc, Some(v)),
            3 => self.simdMap3a(opc, Some(v)),
            _ => Err(format!("Invalid VEX map {}.", v.map)),
        }
    }

    fn vexVec(&self, idx: u8, v: &Vex) -> Operand {
        Operand::Reg(self.regName(idx, if v.l { 32 } else { 16 }))
    }

    fn vexBin(&mut self, name: &str, v: &Vex, memSize: u8) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let (reg, mut rm) = self.modrm(vsz)?;
        let ms = if memSize == 0 { vsz } else { memSize };
        if let Operand::Mem(m) = &mut rm {
            m.size = ms;
        }
        let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
        Ok(self.simdInsn(name, vec![self.vexVec(reg, v), self.vexVec(v.vvvv, v), rm], ps))
    }

    fn vexBinOther(&mut self, name: &str, v: &Vex, memSize: u8) -> Result<Insn, String> {
        let mut insn = self.vexBin(name, v, memSize)?;
        insn.op = Op::Other;
        Ok(insn)
    }

    fn vexScalarBin(&mut self, name: &str, v: &Vex, memSize: u8) -> Result<Insn, String> {
        let (reg, mut rm) = self.modrm(16)?;
        if let Operand::Mem(m) = &mut rm {
            m.size = memSize;
        }
        let ps = if matches!(rm, Operand::Mem(_)) { Some(memSize) } else { None };
        let dst = Operand::Reg(self.regName(reg, 16));
        let src1 = Operand::Reg(self.regName(v.vvvv, 16));
        Ok(self.simdInsn(name, vec![dst, src1, rm], ps))
    }

    fn vexUnary(&mut self, name: &str, v: &Vex, memSize: u8) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let (reg, mut rm) = self.modrm(vsz)?;
        let ms = if memSize == 0 { vsz } else { memSize };
        if let Operand::Mem(m) = &mut rm {
            m.size = ms;
        }
        let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
        Ok(self.simdInsn(name, vec![self.vexVec(reg, v), rm], ps))
    }

    fn vexBroadcast(&mut self, name: &str, v: &Vex, elemSize: u8) -> Result<Insn, String> {
        let (reg, mut rm) = self.modrm(16)?;
        if let Operand::Mem(m) = &mut rm {
            m.size = elemSize;
        }
        let ps = if matches!(rm, Operand::Mem(_)) { Some(elemSize) } else { None };
        Ok(self.otherSimdInsn(name, vec![self.vexVec(reg, v), rm], ps))
    }

    fn vexImmOp(&mut self, name: &str, v: &Vex, unary: bool, rmSize: u8, memSize: u8) -> Result<Insn, String> {
        let (reg, mut rm) = self.modrm(rmSize)?;
        if let Operand::Mem(m) = &mut rm {
            m.size = memSize;
        }
        let imm = self.byte()? as i64;
        let ps = if matches!(rm, Operand::Mem(_)) { Some(memSize) } else { None };
        let mut ops = vec![self.vexVec(reg, v)];
        if !unary {
            ops.push(self.vexVec(v.vvvv, v));
        }
        ops.push(rm);
        ops.push(Operand::Imm(imm));
        Ok(self.otherSimdInsn(name, ops, ps))
    }

    fn vexExtract128(&mut self, name: &str, _v: &Vex) -> Result<Insn, String> {
        let (reg, mut rm) = self.modrm(16)?;
        if let Operand::Mem(m) = &mut rm {
            m.size = 16;
        }
        let imm = self.byte()? as i64;
        let ps = if matches!(rm, Operand::Mem(_)) { Some(16) } else { None };
        let src = Operand::Reg(self.regName(reg, 32));
        Ok(self.otherSimdInsn(name, vec![rm, src, Operand::Imm(imm)], ps))
    }

    fn vexBlendV(&mut self, name: &str, v: &Vex) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let (reg, mut rm) = self.modrm(vsz)?;
        if let Operand::Mem(m) = &mut rm {
            m.size = vsz;
        }
        let imm = self.byte()?;
        let mask = (imm >> 4) & 0xf;
        let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
        let ops = vec![self.vexVec(reg, v), self.vexVec(v.vvvv, v), rm, self.vexVec(mask, v)];
        Ok(self.otherSimdInsn(name, ops, ps))
    }

    fn vexMov(&mut self, name: &str, v: &Vex, load: bool, memSize: u8) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let (reg, mut rm) = self.modrm(vsz)?;
        let ms = if memSize == 0 { vsz } else { memSize };
        if let Operand::Mem(m) = &mut rm {
            m.size = ms;
        }
        let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
        let dst = self.vexVec(reg, v);
        let ops = if load { vec![dst, rm] } else { vec![rm, dst] };
        Ok(self.mk(name, ops, Op::Mov, None, Flow::Next, None, ps))
    }

    fn vexMap1(&mut self, v: &Vex, opc: u8) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let gprOsz = if self.rex & 8 != 0 { 8 } else { 4 };
        let k = v.pp;

        match opc {
            0x77 => {
                if k == 0 {
                    return Ok(self.plain(if v.l { "vzeroall" } else { "vzeroupper" }, Op::Nop, Flow::Next));
                }
                self.unknown1f(opc)
            }
            0x10 | 0x11 => {
                let name = match k { 0 => "vmovups", 1 => "vmovupd", 2 => "vmovss", _ => "vmovsd" };
                if k >= 2 {
                    let ms = if k == 2 { 4u8 } else { 8 };
                    if opc == 0x11 {
                        let (reg, mut rm) = self.modrm(16)?;
                        if let Operand::Mem(m) = &mut rm { m.size = ms; }
                        let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                        let src = Operand::Reg(self.regName(reg, 16));
                        return Ok(self.mk(name, vec![rm, src], Op::Mov, None, Flow::Next, None, ps));
                    }
                    let (reg, mut rm) = self.modrm(16)?;
                    if let Operand::Mem(m) = &mut rm { m.size = ms; }
                    let dst = Operand::Reg(self.regName(reg, 16));
                    if matches!(rm, Operand::Reg(_)) {
                        let src1 = Operand::Reg(self.regName(v.vvvv, 16));
                        return Ok(self.simdInsn(name, vec![dst, src1, rm], None));
                    }
                    let ps = Some(ms);
                    return Ok(self.mk(name, vec![dst, rm], Op::Mov, None, Flow::Next, None, ps));
                }
                self.vexMov(name, v, opc == 0x10, 0)
            }
            0x28 | 0x29 => {
                let name = if k == 1 { "vmovapd" } else { "vmovaps" };
                self.vexMov(name, v, opc == 0x28, 0)
            }
            0x2b => {
                if k > 1 { return self.unknown1f(opc); }
                let name = if k == 1 { "vmovntpd" } else { "vmovntps" };
                self.vexMov(name, v, false, 0)
            }
            0x2a => {
                if k != 2 && k != 3 { return self.unknown1f(opc); }
                let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                let (reg, rm) = self.modrm(sz)?;
                let name = if k == 2 { "vcvtsi2ss" } else { "vcvtsi2sd" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                let dst = Operand::Reg(self.regName(reg, 16));
                let src1 = Operand::Reg(self.regName(v.vvvv, 16));
                Ok(self.simdInsn(name, vec![dst, src1, rm], ps))
            }
            0x2c | 0x2d => {
                if k != 2 && k != 3 { return self.unknown1f(opc); }
                let ms = if k == 2 { 4u8 } else { 8 };
                let (reg, mut rm) = self.modrm(16)?;
                if let Operand::Mem(m) = &mut rm { m.size = ms; }
                let name = match (opc, k) {
                    (0x2c, 2) => "vcvttss2si",
                    (0x2c, _) => "vcvttsd2si",
                    (_, 2) => "vcvtss2si",
                    _ => "vcvtsd2si",
                };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, gprOsz)), rm], ps))
            }
            0x2e | 0x2f => {
                if k > 1 { return self.unknown1f(opc); }
                let ms = if k == 0 { 4u8 } else { 8 };
                let (reg, mut rm) = self.modrm(16)?;
                if let Operand::Mem(m) = &mut rm { m.size = ms; }
                let name = match (opc, k) {
                    (0x2e, 0) => "vucomiss",
                    (0x2e, _) => "vucomisd",
                    (_, 0) => "vcomiss",
                    _ => "vcomisd",
                };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                Ok(self.simdInsn(name, vec![Operand::Reg(self.regName(reg, 16)), rm], ps))
            }
            0x50 => {
                if k > 1 { return self.unknown1f(opc); }
                let (reg, rm) = self.modrm(vsz)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid vmovmskps/pd memory source.".into());
                }
                let name = if k == 0 { "vmovmskps" } else { "vmovmskpd" };
                Ok(self.intrinInsn(name, vec![Operand::Reg(self.regName(reg, gprOsz)), rm], None))
            }
            0x51..=0x5f => {
                let Some((base, ms, unary)) = Self::sseAluInfo(opc, k) else { return Err(format!("Unknown VEX opcode 0x{:02x}.", opc)); };
                let name = format!("v{}", base);
                let scalar = k >= 2 && opc != 0x5b;
                if scalar {
                    return self.vexScalarBin(&name, v, ms);
                }
                if opc == 0x5a && k == 0 && v.l {
                    let (reg, mut rm) = self.modrm(16)?;
                    if let Operand::Mem(m) = &mut rm { m.size = 16; }
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(16) } else { None };
                    let dst = Operand::Reg(self.regName(reg, 32));
                    return Ok(self.simdInsn(&name, vec![dst, rm], ps));
                }
                if opc == 0x5a && k == 1 && v.l {
                    let (reg, mut rm) = self.modrm(32)?;
                    if let Operand::Mem(m) = &mut rm { m.size = 32; }
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(32) } else { None };
                    let dst = Operand::Reg(self.regName(reg, 16));
                    return Ok(self.simdInsn(&name, vec![dst, rm], ps));
                }
                let m2 = if ms == 16 { 0 } else { ms };
                if unary {
                    self.vexUnary(&name, v, m2)
                } else {
                    self.vexBin(&name, v, m2)
                }
            }
            0x60..=0x6d | 0x74..=0x76 => {
                let name = match opc {
                    0x60 => "vpunpcklbw", 0x61 => "vpunpcklwd", 0x62 => "vpunpckldq", 0x63 => "vpacksswb",
                    0x64 => "vpcmpgtb", 0x65 => "vpcmpgtw", 0x66 => "vpcmpgtd", 0x67 => "vpackuswb",
                    0x68 => "vpunpckhbw", 0x69 => "vpunpckhwd", 0x6a => "vpunpckhdq", 0x6b => "vpackssdw",
                    0x6c => "vpunpcklqdq", 0x6d => "vpunpckhqdq",
                    0x74 => "vpcmpeqb", 0x75 => "vpcmpeqw", _ => "vpcmpeqd",
                };
                self.vexBin(name, v, 0)
            }
            0x6e => {
                let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                let (reg, rm) = self.modrm(sz)?;
                let name = if sz == 8 { "vmovq" } else { "vmovd" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                let dst = Operand::Reg(self.regName(reg, 16));
                Ok(self.mk(name, vec![dst, rm], Op::Mov, None, Flow::Next, None, ps))
            }
            0x6f => {
                let name = match k { 1 => "vmovdqa", 2 => "vmovdqu", _ => return self.unknown1f(opc) };
                self.vexMov(name, v, true, 0)
            }
            0x7f => {
                let name = match k { 1 => "vmovdqa", 2 => "vmovdqu", _ => return self.unknown1f(opc) };
                self.vexMov(name, v, false, 0)
            }
            0x70 => {
                if k == 0 { return self.unknown1f(opc); }
                let name = match k { 1 => "vpshufd", 2 => "vpshuflw", _ => "vpshufhw" };
                let (reg, rm) = self.modrm(vsz)?;
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
                Ok(self.simdInsn(name, vec![self.vexVec(reg, v), rm, Operand::Imm(imm)], ps))
            }
            0x71..=0x73 => {
                let (reg, rm) = self.modrm(vsz)?;

                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid packed shift operand.".into());
                }

                let imm = self.byte()? as i64;
                let name = match (opc, reg & 7) {
                    (0x71, 2) => "vpsrlw", (0x71, 4) => "vpsraw", (0x71, 6) => "vpsllw",
                    (0x72, 2) => "vpsrld", (0x72, 4) => "vpsrad", (0x72, 6) => "vpslld",
                    (0x73, 2) => "vpsrlq", (0x73, 3) => "vpsrldq", (0x73, 6) => "vpsllq", (0x73, 7) => "vpslldq",
                    _ => return Err("Invalid packed shift group.".into()),
                };
                Ok(self.simdInsn(name, vec![self.vexVec(v.vvvv, v), rm, Operand::Imm(imm)], None))
            }
            0x7c | 0x7d => {
                let name = match (opc, k) {
                    (0x7c, 1) => "vhaddpd", (0x7c, _) => "vhaddps",
                    (_, 1) => "vhsubpd", _ => "vhsubps",
                };
                self.vexBin(name, v, 0)
            }
            0x7e => {
                if k == 2 {
                    let (reg, mut rm) = self.modrm(16)?;
                    if let Operand::Mem(m) = &mut rm { m.size = 8; }
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(8) } else { None };
                    let dst = Operand::Reg(self.regName(reg, 16));
                    return Ok(self.mk("vmovq", vec![dst, rm], Op::Mov, None, Flow::Next, None, ps));
                }
                if k != 1 { return self.unknown1f(opc); }
                let sz = if self.rex & 8 != 0 { 8 } else { 4 };
                let (reg, rm) = self.modrm(sz)?;
                let name = if sz == 8 { "vmovq" } else { "vmovd" };
                let ps = if matches!(rm, Operand::Mem(_)) { Some(sz) } else { None };
                let src = Operand::Reg(self.regName(reg, 16));
                Ok(self.mk(name, vec![rm, src], Op::Mov, None, Flow::Next, None, ps))
            }
            0xc2 => {
                let name = match k { 0 => "vcmpps", 1 => "vcmppd", 2 => "vcmpss", _ => "vcmpsd" };
                if k >= 2 {
                    let ms = if k == 2 { 4u8 } else { 8 };
                    let (reg, mut rm) = self.modrm(16)?;
                    if let Operand::Mem(m) = &mut rm { m.size = ms; }
                    let imm = self.byte()? as i64;
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(ms) } else { None };
                    let dst = Operand::Reg(self.regName(reg, 16));
                    let src1 = Operand::Reg(self.regName(v.vvvv, 16));
                    return Ok(self.simdInsn(name, vec![dst, src1, rm, Operand::Imm(imm)], ps));
                }
                let (reg, mut rm) = self.modrm(vsz)?;
                if let Operand::Mem(m) = &mut rm { m.size = vsz; }
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
                Ok(self.simdInsn(name, vec![self.vexVec(reg, v), self.vexVec(v.vvvv, v), rm, Operand::Imm(imm)], ps))
            }
            0xc4 => {
                let (reg, mut rm) = self.modrm(4)?;
                if let Operand::Mem(m) = &mut rm { m.size = 2; }
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(2) } else { None };
                let dst = Operand::Reg(self.regName(reg, 16));
                let src1 = Operand::Reg(self.regName(v.vvvv, 16));
                Ok(self.simdInsn("vpinsrw", vec![dst, src1, rm, Operand::Imm(imm)], ps))
            }
            0xc5 => {
                let (reg, rm) = self.modrm(16)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid vpextrw memory source.".into());
                }
                let imm = self.byte()? as i64;
                let dw = if self.rex & 8 != 0 { 8 } else { 4 };
                Ok(self.intrinInsn("vpextrw", vec![Operand::Reg(self.regName(reg, dw)), rm, Operand::Imm(imm)], None))
            }
            0xc6 => {
                let name = if k == 1 { "vshufpd" } else { "vshufps" };
                let (reg, rm) = self.modrm(vsz)?;
                let imm = self.byte()? as i64;
                let ps = if matches!(rm, Operand::Mem(_)) { Some(vsz) } else { None };
                Ok(self.simdInsn(name, vec![self.vexVec(reg, v), self.vexVec(v.vvvv, v), rm, Operand::Imm(imm)], ps))
            }
            0xd0..=0xff => self.vexPackedD(v, opc),
            _ => self.unknown1f(opc),
        }
    }

    fn vexPackedD(&mut self, v: &Vex, opc: u8) -> Result<Insn, String> {
        let vsz = if v.l { 32 } else { 16 };
        let k = v.pp;

        match opc {
            0xd0 => {
                if k == 1 {
                    self.vexBin("vaddsubpd", v, 0)
                } else if k == 3 {
                    self.vexBin("vaddsubps", v, 0)
                } else {
                    self.unknown1f(opc)
                }
            }
            0xd1 | 0xd2 | 0xd3 | 0xd4 | 0xd5 | 0xd8..=0xdf | 0xe0..=0xe5 | 0xe8..=0xee | 0xef | 0xf1..=0xf6 | 0xf8..=0xfe => {
                let base = match opc {
                    0xd1 => "psrlw", 0xd2 => "psrld", 0xd3 => "psrlq", 0xd4 => "paddq", 0xd5 => "pmullw",
                    0xd8 => "psubusb", 0xd9 => "psubusw", 0xda => "pminub", 0xdb => "pand", 0xdc => "paddusb", 0xdd => "paddusw", 0xde => "pmaxub", 0xdf => "pandn",
                    0xe0 => "pavgb", 0xe1 => "psraw", 0xe2 => "psrad", 0xe3 => "pavgw", 0xe4 => "pmulhuw", 0xe5 => "pmulhw",
                    0xe8 => "psubsb", 0xe9 => "psubsw", 0xea => "pminsw", 0xeb => "por", 0xec => "paddsb", 0xed => "paddsw", 0xee => "pmaxsw", 0xef => "pxor",
                    0xf1 => "psllw", 0xf2 => "pslld", 0xf3 => "psllq", 0xf4 => "pmuludq", 0xf5 => "pmaddwd", 0xf6 => "psadbw",
                    0xf8 => "psubb", 0xf9 => "psubw", 0xfa => "psubd", 0xfb => "psubq", 0xfc => "paddb", 0xfd => "paddw", _ => "paddd",
                };
                self.vexBin(&format!("v{}", base), v, 0)
            }
            0xd6 => {
                if k == 1 {
                    let (reg, mut rm) = self.modrm(16)?;
                    if let Operand::Mem(m) = &mut rm { m.size = 8; }
                    let ps = if matches!(rm, Operand::Mem(_)) { Some(8) } else { None };
                    let src = Operand::Reg(self.regName(reg, 16));
                    Ok(self.mk("vmovq", vec![rm, src], Op::Mov, None, Flow::Next, None, ps))
                } else {
                    self.unknown1f(opc)
                }
            }
            0xd7 => {
                let (reg, rm) = self.modrm(vsz)?;
                if matches!(rm, Operand::Mem(_)) {
                    return Err("Invalid vpmovmskb memory source.".into());
                }
                let dw = if self.rex & 8 != 0 { 8 } else { 4 };
                Ok(self.intrinInsn("vpmovmskb", vec![Operand::Reg(self.regName(reg, dw)), rm], None))
            }
            0xe6 => {
                match k {
                    1 | 3 => {
                        let name = if k == 1 { "vcvttpd2dq" } else { "vcvtpd2dq" };
                        if v.l {
                            let (reg, mut rm) = self.modrm(32)?;
                            if let Operand::Mem(m) = &mut rm { m.size = 32; }
                            let ps = if matches!(rm, Operand::Mem(_)) { Some(32) } else { None };
                            let dst = Operand::Reg(self.regName(reg, 16));
                            Ok(self.simdInsn(name, vec![dst, rm], ps))
                        } else {
                            self.vexUnary(name, v, 0)
                        }
                    }
                    2 => {
                        if v.l {
                            let (reg, mut rm) = self.modrm(16)?;
                            if let Operand::Mem(m) = &mut rm { m.size = 16; }
                            let ps = if matches!(rm, Operand::Mem(_)) { Some(16) } else { None };
                            let dst = Operand::Reg(self.regName(reg, 32));
                            Ok(self.simdInsn("vcvtdq2pd", vec![dst, rm], ps))
                        } else {
                            self.vexUnary("vcvtdq2pd", v, 8)
                        }
                    }
                    _ => self.unknown1f(opc),
                }
            }
            0xe7 => {
                let name = if k == 1 { "vmovntdq" } else { "vmovntq" };
                self.vexMov(name, v, false, 0)
            }
            0xf0 => {
                if k == 3 {
                    self.vexMov("vlddqu", v, true, 0)
                } else {
                    self.unknown1f(opc)
                }
            }
            0xf7 => {
                let (reg, rm) = self.modrm(vsz)?;
                Ok(self.intrinInsn("vmaskmovdqu", vec![self.vexVec(reg, v), rm], None))
            }
            _ => self.unknown1f(opc),
        }
    }

    fn unknown1f(&mut self, opc: u8) -> Result<Insn, String> {
        let (_, rm) = self.modrm(16)?;

        if matches!(opc, 0x70 | 0x71 | 0x72 | 0x73 | 0xc2 | 0xc4 | 0xc5 | 0xc6) {
            self.byte()?;
        }

        Ok(self.mk(&format!("vex1 {:02x}", opc), vec![rm], Op::Other, None, Flow::Next, None, None))
    }

    fn decodeFpu(&mut self, op: u8) -> Result<Insn, String> {
        let m = self.peek()?;
        let md = m >> 6;
        let reg = (m >> 3) & 7;
        let rm = m & 7;

        if md == 3 {
            self.byte()?;
            let st = |i: u8| Operand::Reg(format!("st({})", i));
            let st0 = Operand::Reg("st(0)".into());
            let mut name: String;
            let mut ops: Vec<Operand> = Vec::new();

            match op {
                0xd8 => {
                    let n = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"][reg as usize];
                    name = n.into();
                    if reg == 2 || reg == 3 {
                        ops.push(st(rm));
                    } else {
                        ops.push(st0);
                        ops.push(st(rm));
                    }
                }
                0xd9 => {
                    if reg == 0 { name = "fld".into(); ops.push(st(rm)); }
                    else if reg == 1 { name = "fxch".into(); ops.push(st(rm)); }
                    else if reg == 2 && rm == 0 { name = "fnop".into(); }
                    else if reg == 4 { name = "fstp".into(); ops.push(st(rm)); }
                    else {
                        let cc = (reg << 3) | rm;
                        let special = match cc {
                            0xe0 => Some("fchs"), 0xe1 => Some("fabs"), 0xe4 => Some("ftst"), 0xe5 => Some("fxam"),
                            0xe8 => Some("fld1"), 0xe9 => Some("fldl2t"), 0xea => Some("fldl2e"), 0xeb => Some("fldpi"),
                            0xec => Some("fldlg2"), 0xed => Some("fldln2"), 0xee => Some("fldz"),
                            0xf0 => Some("f2xm1"), 0xf1 => Some("fyl2x"), 0xf2 => Some("fptan"), 0xf3 => Some("fpatan"),
                            0xf4 => Some("fxtract"), 0xf5 => Some("fprem1"), 0xf6 => Some("fdecstp"), 0xf7 => Some("fincstp"),
                            0xf8 => Some("fprem"), 0xf9 => Some("fyl2xp1"), 0xfa => Some("fsqrt"), 0xfb => Some("fsincos"),
                            0xfc => Some("frndint"), 0xfd => Some("fscale"), 0xfe => Some("fsin"), 0xff => Some("fcos"),
                            _ => None,
                        };
                        name = special.map(|s| s.to_string()).unwrap_or_else(|| format!("fpu_d9_{:02x}", cc));
                    }
                }
                0xda => {
                    match reg {
                        0..=3 => { name = ["fcmovb", "fcmove", "fcmovbe", "fcmovu"][reg as usize].into(); ops.push(st0); ops.push(st(rm)); }
                        _ if m == 0xe9 => { name = "fucompp".into(); }
                        _ => { name = format!("fpu_da_{:02x}", m); }
                    }
                }
                0xdb => {
                    match reg {
                        0..=3 => { name = ["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"][reg as usize].into(); ops.push(st0); ops.push(st(rm)); }
                        4 if m == 0xe2 => { name = "fnclex".into(); }
                        4 if m == 0xe3 => { name = "fninit".into(); }
                        5 => { name = "fucomi".into(); ops.push(st0); ops.push(st(rm)); }
                        6 => { name = "fcomi".into(); ops.push(st0); ops.push(st(rm)); }
                        _ => { name = format!("fpu_db_{:02x}", m); }
                    }
                }
                0xdc => {
                    let n = ["fadd", "fmul", "fcom", "fcomp", "fsubr", "fsub", "fdivr", "fdiv"][reg as usize];
                    name = n.into();
                    if reg == 2 || reg == 3 {
                        ops.push(st(rm));
                    } else {
                        ops.push(st(rm));
                        ops.push(st0);
                    }
                }
                0xdd => {
                    match reg {
                        0 => { name = "ffree".into(); ops.push(st(rm)); }
                        1 => { name = "fxch".into(); ops.push(st(rm)); }
                        2 => { name = "fst".into(); ops.push(st(rm)); }
                        3 => { name = "fstp".into(); ops.push(st(rm)); }
                        4 => { name = "fucom".into(); ops.push(st(rm)); }
                        5 => { name = "fucomp".into(); ops.push(st(rm)); }
                        _ => { name = format!("fpu_dd_{:02x}", m); }
                    }
                }
                0xde => {
                    match reg {
                        0..=5 => {
                            let n = ["faddp", "fmulp", "", "fcompp", "fsubrp", "fsubp"][reg as usize];
                            name = n.into();
                            if reg == 2 {
                                name = format!("fpu_de_{:02x}", m);
                            } else if reg == 3 {
                                if m == 0xd9 { name = "fcompp".into(); } else { name = format!("fpu_de_{:02x}", m); }
                            } else {
                                ops.push(st(rm));
                                ops.push(st0);
                            }
                        }
                        6 => { name = "fdivrp".into(); ops.push(st(rm)); ops.push(st0); }
                        7 => { name = "fdivp".into(); ops.push(st(rm)); ops.push(st0); }
                        _ => { name = format!("fpu_de_{:02x}", m); }
                    }
                }
                _ => {
                    match m {
                        0xe0 => { name = "fnstsw".into(); ops.push(Operand::Reg("ax".into())); }
                        5 => { name = "fucomip".into(); ops.push(st0); ops.push(st(rm)); }
                        6 => { name = "fcomip".into(); ops.push(st0); ops.push(st(rm)); }
                        _ => { name = format!("fpu_df_{:02x}", m); }
                    }
                }
            }

            return Ok(self.mk(&name, ops, Op::Other, None, Flow::Next, None, None));
        }

        let (name, ms): (&str, u8) = match op {
            0xd8 => (["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"][reg as usize], 4),
            0xd9 => match reg { 0 => ("fld", 4), 2 => ("fst", 4), 3 => ("fstp", 4), 4 => ("fldenv", 0), 5 => ("fldcw", 2), 6 => ("fnstenv", 0), _ => ("fnstcw", 2) },
            0xda => (["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"][reg as usize], 4),
            0xdb => match reg { 0 => ("fild", 4), 1 => ("fisttp", 4), 2 => ("fist", 4), 3 => ("fistp", 4), 5 => ("fld", 10), 7 => ("fstp", 10), _ => ("fpu_db", 0) },
            0xdc => (["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"][reg as usize], 8),
            0xdd => match reg { 0 => ("fld", 8), 1 => ("fisttp", 8), 2 => ("fst", 8), 3 => ("fstp", 8), 4 => ("frstor", 0), 6 => ("fnsave", 0), 7 => ("fnstsw", 2), _ => ("fpu_dd", 0) },
            0xde => (["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"][reg as usize], 2),
            _ => match reg { 0 => ("fild", 2), 1 => ("fisttp", 2), 2 => ("fist", 2), 3 => ("fistp", 2), 4 => ("fbld", 10), 5 => ("fild", 8), 6 => ("fbstp", 10), _ => ("fistp", 8) },
        };
        let mut rm_op = self.modrm(if ms == 10 { 16 } else if ms == 0 { 8 } else { ms })?;
        if ms == 10 {
            if let Operand::Mem(mm) = &mut rm_op.1 {
                mm.size = 10;
            }
        }
        let ps = if matches!(rm_op.1, Operand::Mem(_)) && ms != 0 { Some(ms) } else { None };
        Ok(self.mk(name, vec![rm_op.1], Op::Other, None, Flow::Next, None, ps))
    }
}

fn rm_size(op: &Operand) -> u8 {
    match op {
        Operand::Mem(m) => m.size,
        _ => 0,
    }
}

pub fn decode(bytes: &[u8], address: u64, is64: bool) -> Result<Insn, String> {
    let mut d = Dec { b: bytes, p: 0, addr: address, is64, rex: 0, hasRex: false, p66: false, p67: false, rep: 0, lock: false, seg: None, vex: None };

    loop {
        let b = *d.b.get(d.p).ok_or("Truncated instruction.")?;

        match b {
            0x66 => { d.p66 = true; d.p += 1; }
            0x67 => { d.p67 = true; d.p += 1; }
            0xf0 => { d.lock = true; d.p += 1; }
            0xf2 | 0xf3 => { d.rep = b; d.p += 1; }
            0x2e => { d.seg = Some("cs"); d.p += 1; }
            0x36 => { d.seg = Some("ss"); d.p += 1; }
            0x3e => { d.seg = Some("ds"); d.p += 1; }
            0x26 => { d.seg = Some("es"); d.p += 1; }
            0x64 => { d.seg = Some("fs"); d.p += 1; }
            0x65 => { d.seg = Some("gs"); d.p += 1; }
            0x40..=0x4f if is64 => { d.rex = b; d.hasRex = true; d.p += 1; }
            _ => break,
        }

        if !(0x40..=0x4f).contains(&b) {
            d.rex = 0;
            d.hasRex = false;
        }

        if d.p > 15 {
            return Err("Too many prefixes.".into());
        }
    }

    if d.p >= d.b.len() {
        return Err("Truncated instruction.".into());
    }

    d.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(bytes: &[u8], addr: u64) -> Insn {
        decode(bytes, addr, true).unwrap()
    }

    #[test]
    fn decodesPrologueAndEpilogue() {
        let a = at(&[0x55], 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("push", "rbp", Op::Push));

        let b = at(&[0x48, 0x89, 0xe5], 0x1001);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("mov", "rbp, rsp", Op::Mov));

        let c = at(&[0x48, 0x83, 0xec, 0x20], 0x1004);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("sub", "rsp, 0x20", Op::Sub));

        let d = at(&[0xc3], 0x1008);
        assert_eq!((d.mnemonic.as_str(), d.flow), ("ret", Flow::Ret));
    }

    #[test]
    fn decodesRipRelative() {
        let a = at(&[0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00], 0x1000);
        assert_eq!(a.operands, "rax, qword ptr [rip+0x10]");
        assert_eq!(a.memAddr, Some(0x1017));
        assert_eq!(a.size, 7);

        let b = at(&[0x48, 0x8d, 0x3d, 0x12, 0x34, 0x00, 0x00], 0x2000);
        assert_eq!(b.mnemonic, "lea");
        assert_eq!(b.operands, "rdi, [rip+0x3412]");
        assert_eq!(b.memAddr, Some(0x5419));
        assert_eq!(b.op, Op::Lea);
    }

    #[test]
    fn decodesMemoryOperands() {
        let a = at(&[0x8b, 0x45, 0xf0], 0);
        assert_eq!(a.operands, "eax, dword ptr [rbp-0x10]");
        assert_eq!(a.op, Op::Mov);

        let b = at(&[0x48, 0x8b, 0x44, 0x24, 0x08], 0);
        assert_eq!(b.operands, "rax, qword ptr [rsp+0x8]");

        let c = at(&[0x48, 0x89, 0x5c, 0x88, 0x10], 0);
        assert_eq!(c.operands, "qword ptr [rax+rcx*4+0x10], rbx");

        let d = at(&[0x0f, 0x1f, 0x44, 0x00, 0x00], 0);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.size), ("nop", "dword ptr [rax+rax]", 5));

        let e = at(&[0xc7, 0x05, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00], 0x400000);
        assert_eq!(e.operands, "dword ptr [rip+0x1000], 1");
        assert_eq!(e.memAddr, Some(0x40100a));
    }

    #[test]
    fn decodesBranches() {
        let a = at(&[0x0f, 0x84, 0x20, 0x00, 0x00, 0x00], 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.flow, a.target, a.cond), ("je", Flow::Cond, Some(0x1026), Some(Cond::Eq)));

        let b = at(&[0x74, 0x05], 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.target), ("je", Some(0x1007)));

        let c = at(&[0xff, 0x25, 0x12, 0x34, 0x56, 0x78], 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.flow), ("jmp", Flow::Indirect));
        assert_eq!(c.memAddr, Some(0x78564418));

        let d = at(&[0xff, 0x15, 0x00, 0x00, 0x00, 0x00], 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.flow, d.target), ("call", Flow::Call, None));
        assert_eq!(d.memAddr, Some(0x1006));

        let e = at(&[0xe8, 0xfb, 0xff, 0xff, 0xff], 0x1000);
        assert_eq!(e.target, Some(0x1000));
    }

    #[test]
    fn decodesImmediatesAndRegs() {
        let a = at(&[0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff], 0);
        assert_eq!(a.operands, "rax, -0x1");

        let b = at(&[0xb8, 0x2a, 0x00, 0x00, 0x00], 0);
        assert_eq!((b.operands.as_str(), b.size), ("eax, 0x2a", 5));

        let c = at(&[0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11], 0);
        assert_eq!(c.operands, "rax, 0x1122334455667788");
        assert_eq!(c.size, 10);

        let d = at(&[0x31, 0xc0], 0);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("xor", "eax, eax", Op::Xor));

        let e = at(&[0x48, 0x89, 0xf7], 0);
        assert_eq!(e.operands, "rdi, rsi");

        let f = at(&[0x40, 0x88, 0xf8], 0);
        assert_eq!(f.operands, "al, dil");
    }

    #[test]
    fn decodesCmovSetccAndTest() {
        let a = at(&[0x0f, 0x44, 0xc3], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op, a.cond), ("cmove", "eax, ebx", Op::Cmov, Some(Cond::Eq)));

        let b = at(&[0x0f, 0x95, 0xc0], 0);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op, b.cond), ("setne", "al", Op::Setcc, Some(Cond::Ne)));

        let c = at(&[0x48, 0x85, 0xc0], 0);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("test", "rax, rax", Op::Test));

        let d = at(&[0x83, 0xf8, 0x05], 0);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str()), ("cmp", "eax, 5"));
    }

    #[test]
    fn decodesModernPrefixes() {
        let a = at(&[0xf3, 0x0f, 0x1e, 0xfa], 0);
        assert_eq!((a.mnemonic.as_str(), a.size, a.op), ("endbr64", 4, Op::Nop));

        let b = at(&[0xf3, 0x90], 0);
        assert_eq!(b.mnemonic, "pause");

        let c = at(&[0xc5, 0xf8, 0x77], 0);
        assert_eq!((c.mnemonic.as_str(), c.size), ("vzeroupper", 3));

        let d = at(&[0xc5, 0xf9, 0x6f, 0x00], 0);
        assert_eq!(d.size, 4);

        let e = at(&[0xc4, 0xe2, 0x7d, 0x18, 0x00], 0);
        assert_eq!(e.size, 5);
    }

    #[test]
    fn decodesStringsAndPushes() {
        let a = at(&[0xf3, 0xa4], 0);
        assert_eq!(a.mnemonic, "rep movsb");

        let b = at(&[0x6a, 0x10], 0);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.size), ("push", "0x10", 2));

        let c = at(&[0x48, 0x8d, 0x64, 0x24, 0xf0], 0);
        assert_eq!(c.operands, "rsp, [rsp-0x10]");

        let d = at(&[0x41, 0x54], 0);
        assert_eq!(d.operands, "r12");

        let e = decode(&[0x0f], 0, true);
        assert!(e.is_err());
    }

    #[test]
    fn decodesAvx2BroadcastExtractAndBlend() {
        let b = at(&[0xc4, 0xe2, 0x79, 0x58, 0xc1], 0);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("vpbroadcastd", "xmm0, xmm1", Op::Other));
        let b2 = at(&[0xc4, 0xe2, 0x7d, 0x58, 0xc1], 0);
        assert_eq!(b2.operands, "ymm0, xmm1");
        let b3 = at(&[0xc4, 0xe2, 0x79, 0x78, 0xc1], 0);
        assert_eq!((b3.mnemonic.as_str(), b3.operands.as_str()), ("vpbroadcastb", "xmm0, xmm1"));
        let b4 = at(&[0xc4, 0xe2, 0x79, 0x18, 0x01], 0);
        assert_eq!((b4.mnemonic.as_str(), b4.operands.as_str()), ("vbroadcastss", "xmm0, dword ptr [rcx]"));

        let e = at(&[0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01], 0);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str(), e.op), ("vextracti128", "xmm1, ymm0, 1", Op::Other));
        let i = at(&[0xc4, 0xe3, 0x7d, 0x38, 0xc1, 0x01], 0);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("vinserti128", "ymm0, ymm0, xmm1, 1"));
        let p = at(&[0xc4, 0xe3, 0x7d, 0x46, 0xc1, 0x01], 0);
        assert_eq!((p.mnemonic.as_str(), p.operands.as_str()), ("vperm2i128", "ymm0, ymm0, ymm1, 1"));
        let d = at(&[0xc4, 0xe2, 0x7d, 0x36, 0xc1], 0);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("vpermd", "ymm0, ymm0, ymm1", Op::Other));
        let q = at(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x01], 0);
        assert_eq!((q.mnemonic.as_str(), q.operands.as_str()), ("vpermq", "ymm0, ymm1, 1"));
        let v = at(&[0xc4, 0xe3, 0x7d, 0x04, 0xc1, 0x01], 0);
        assert_eq!((v.mnemonic.as_str(), v.operands.as_str()), ("vpermilps", "ymm0, ymm1, 1"));
        let bl = at(&[0xc4, 0xe3, 0x7d, 0x4a, 0xc1, 0x20], 0);
        assert_eq!((bl.mnemonic.as_str(), bl.operands.as_str()), ("vblendvps", "ymm0, ymm0, ymm1, ymm2"));
    }

    #[test]
    fn decodesFloatingPointComparesAsSimd() {
        let a = at(&[0x0f, 0x2e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("ucomiss", "xmm0, xmm1", Op::Simd));
        let b = at(&[0x66, 0x0f, 0x2e, 0xc1], 0);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("ucomisd", "xmm0, xmm1", Op::Simd));
        let c = at(&[0xc5, 0xf8, 0x2e, 0xc1], 0);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("vucomiss", "xmm0, xmm1", Op::Simd));
        let d = at(&[0xc5, 0xf9, 0x2e, 0xc1], 0);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("vucomisd", "xmm0, xmm1", Op::Simd));
    }

    #[test]
    fn decodesLegacyScalarConversions() {
        let a = at(&[0xf3, 0x0f, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("cvtsi2ss", "xmm0, ecx", Op::Simd));
        let a = at(&[0xf3, 0x48, 0x0f, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtsi2ss", "xmm0, rcx"));
        let a = at(&[0xf2, 0x0f, 0x2a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtsi2sd", "xmm0, dword ptr [rcx]"));
        let a = at(&[0xf2, 0x48, 0x0f, 0x2a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtsi2sd", "xmm0, qword ptr [rcx]"));

        let a = at(&[0x0f, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtpi2ps", "xmm0, mm1"));
        let a = at(&[0x66, 0x0f, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtpi2pd", "xmm0, mm1"));
        let a = at(&[0x0f, 0x2a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtpi2ps", "xmm0, qword ptr [rcx]"));
        let a = at(&[0x0f, 0x2c, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvttps2pi", "mm0, xmm1"));
        let a = at(&[0x66, 0x0f, 0x2d, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtpd2pi", "mm0, xmmword ptr [rcx]"));

        let a = at(&[0xf3, 0x0f, 0x2c, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("cvttss2si", "eax, xmm1", Op::Intrinsic));
        let a = at(&[0xf3, 0x48, 0x0f, 0x2c, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvttss2si", "rax, xmm1"));
        let a = at(&[0xf2, 0x0f, 0x2d, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtsd2si", "eax, qword ptr [rcx]"));

        let a = at(&[0xf3, 0x0f, 0xe6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtdq2pd", "xmm0, qword ptr [rcx]"));
        let a = at(&[0x66, 0x0f, 0xe6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvttpd2dq", "xmm0, xmmword ptr [rcx]"));
        let a = at(&[0xf2, 0x0f, 0xe6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("cvtpd2dq", "xmm0, xmmword ptr [rcx]"));
    }

    #[test]
    fn decodesLegacyFloatMovesAndBitwiseOps() {
        let a = at(&[0xf3, 0x0f, 0x10, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("movss", "xmm0, xmm1", Op::Mov));
        let a = at(&[0xf3, 0x0f, 0x10, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movss", "xmm0, dword ptr [rcx]"));
        let a = at(&[0xf3, 0x0f, 0x11, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movss", "dword ptr [rcx], xmm0"));
        let a = at(&[0xf2, 0x0f, 0x10, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movsd", "xmm0, qword ptr [rcx]"));

        let a = at(&[0x66, 0x0f, 0x6e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movd", "xmm0, ecx"));
        let a = at(&[0x66, 0x48, 0x0f, 0x6e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movq", "xmm0, rcx"));
        let a = at(&[0x66, 0x0f, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movd", "ecx, xmm0"));
        let a = at(&[0x66, 0x48, 0x0f, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movq", "rcx, xmm0"));
        let a = at(&[0xf3, 0x0f, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movq", "xmm0, xmm1"));
        let a = at(&[0xf3, 0x0f, 0x7e, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movq", "xmm0, qword ptr [rcx]"));

        let a = at(&[0x0f, 0x50, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("movmskps", "eax, xmm1", Op::Intrinsic));
        let a = at(&[0x66, 0x0f, 0x50, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("movmskpd", "eax, xmm1"));
        assert!(decode(&[0x0f, 0x50, 0x01], 0, true).is_err(), "movmskps must reject a memory source");

        let a = at(&[0x0f, 0x57, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("xorps", "xmm0, xmm1", Op::Simd));
        let a = at(&[0x66, 0x0f, 0x57, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("xorpd", "xmm0, xmm1"));
        let a = at(&[0x66, 0x0f, 0xef, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("pxor", "xmm0, xmm1"));
        let a = at(&[0x0f, 0xef, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("pxor", "mm0, mm1"));
    }

    #[test]
    fn decodesVexScalarOperations() {
        let a = at(&[0xc5, 0xfa, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("vcvtsi2ss", "xmm0, xmm0, ecx", Op::Simd));
        let a = at(&[0xc5, 0xfb, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsi2sd", "xmm0, xmm0, ecx"));
        let a = at(&[0xc5, 0xfa, 0x2a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsi2ss", "xmm0, xmm0, dword ptr [rcx]"));
        let a = at(&[0xc4, 0xe1, 0xfa, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsi2ss", "xmm0, xmm0, rcx"));
        let a = at(&[0xc4, 0xe1, 0xfb, 0x2a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsi2sd", "xmm0, xmm0, rcx"));

        let a = at(&[0xc5, 0xfa, 0x2c, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvttss2si", "eax, xmm1"));
        let a = at(&[0xc5, 0xfb, 0x2d, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsd2si", "eax, xmm1"));
        let a = at(&[0xc5, 0xfa, 0x2c, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvttss2si", "eax, dword ptr [rcx]"));
        let a = at(&[0xc5, 0xfb, 0x2d, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsd2si", "eax, qword ptr [rcx]"));

        let a = at(&[0xc5, 0xfa, 0x51, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vsqrtss", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xfb, 0x51, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vsqrtsd", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xfa, 0x5a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtss2sd", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xfb, 0x5a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtsd2ss", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xf8, 0x5a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtps2pd", "xmm0, xmm1"));
        let a = at(&[0xc5, 0xf9, 0x5a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtpd2ps", "xmm0, xmmword ptr [rcx]"));
        let a = at(&[0xc5, 0xfc, 0x5a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtps2pd", "ymm0, xmm1"));
        let a = at(&[0xc5, 0xfc, 0x5a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtps2pd", "ymm0, xmmword ptr [rcx]"));
        let a = at(&[0xc5, 0xfd, 0x5a, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtpd2ps", "xmm0, ymm1"));
        let a = at(&[0xc5, 0xfd, 0x5a, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtpd2ps", "xmm0, ymmword ptr [rcx]"));

        let a = at(&[0xc5, 0xfa, 0x10, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovss", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xfa, 0x10, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("vmovss", "xmm0, dword ptr [rcx]", Op::Mov));
        let a = at(&[0xc5, 0xfa, 0x11, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovss", "dword ptr [rcx], xmm0"));
        let a = at(&[0xc5, 0xfb, 0x10, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovsd", "xmm0, qword ptr [rcx]"));
        let a = at(&[0xc5, 0xfb, 0x11, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovsd", "qword ptr [rcx], xmm0"));

        let a = at(&[0xc5, 0xf9, 0x6e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovd", "xmm0, ecx"));
        let a = at(&[0xc4, 0xe1, 0xf9, 0x6e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovq", "xmm0, rcx"));
        let a = at(&[0xc5, 0xf9, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovd", "ecx, xmm0"));
        let a = at(&[0xc4, 0xe1, 0xf9, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovq", "rcx, xmm0"));
        let a = at(&[0xc5, 0xfa, 0x7e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovq", "xmm0, xmm1"));
        let a = at(&[0xc5, 0xf9, 0xd6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovq", "qword ptr [rcx], xmm0"));

        let a = at(&[0xc5, 0xf8, 0x50, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovmskps", "eax, xmm1"));
        let a = at(&[0xc5, 0xf9, 0x50, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovmskpd", "eax, xmm1"));
        let a = at(&[0xc5, 0xfc, 0x50, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vmovmskps", "eax, ymm1"));
        assert!(decode(&[0xc5, 0xf8, 0x50, 0x01], 0, true).is_err(), "vmovmskps must reject a memory source");

        let a = at(&[0xc5, 0xf8, 0x2e, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vucomiss", "xmm0, dword ptr [rcx]"));
        let a = at(&[0xc5, 0xf9, 0x2e, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vucomisd", "xmm0, qword ptr [rcx]"));
    }

    #[test]
    fn decodesVexPackedAndConversionForms() {
        let a = at(&[0xc5, 0xf9, 0x70, 0xc1, 0x44], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.size), ("vpshufd", "xmm0, xmm1, 0x44", 5));
        let a = at(&[0xc5, 0xfa, 0x70, 0xc1, 0x44], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vpshuflw", "xmm0, xmm1, 0x44"));
        let a = at(&[0xc5, 0xfb, 0x70, 0xc1, 0x44], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vpshufhw", "xmm0, xmm1, 0x44"));

        let a = at(&[0xc5, 0xfa, 0xc2, 0xc1, 0x02], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcmpss", "xmm0, xmm0, xmm1, 2"));
        let a = at(&[0xc5, 0xf8, 0xc2, 0xc1, 0x02], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcmpps", "xmm0, xmm0, xmm1, 2"));

        let a = at(&[0xc5, 0xf8, 0x57, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vxorps", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xf9, 0x57, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vxorpd", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xf9, 0xef, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vpxor", "xmm0, xmm0, xmm1"));
        let a = at(&[0xc5, 0xfd, 0xef, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vpxor", "ymm0, ymm0, ymm1"));

        let a = at(&[0xc5, 0xf9, 0xe6, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvttpd2dq", "xmm0, xmm1"));
        let a = at(&[0xc5, 0xfa, 0xe6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtdq2pd", "xmm0, qword ptr [rcx]"));
        let a = at(&[0xc5, 0xfb, 0xe6, 0x01], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtpd2dq", "xmm0, xmmword ptr [rcx]"));
        let a = at(&[0xc5, 0xfd, 0xe6, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvttpd2dq", "xmm0, ymm1"));
        let a = at(&[0xc5, 0xfe, 0xe6, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("vcvtdq2pd", "ymm0, xmm1"));

        for bytes in [
            &[0xc5, 0xf8, 0x70, 0xc1, 0x44][..],
            &[0xc5, 0xfa, 0x2e, 0xc1][..],
            &[0xc5, 0xf8, 0x2a, 0xc1][..],
            &[0xc5, 0xf8, 0x7e, 0xc1][..],
        ] {
            let a = at(bytes, 0);
            assert!(a.mnemonic.starts_with("vex1 ") && a.op == Op::Other, "{} -> {} {:?}", a.mnemonic, a.operands, a.op);
        }
        let a = at(&[0xc5, 0xf8, 0x6e, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.op), ("vmovd", Op::Mov));
        let a = at(&[0xc5, 0xfb, 0x29, 0xc1], 0);
        assert_eq!((a.mnemonic.as_str(), a.op), ("vmovaps", Op::Mov));
    }
}

