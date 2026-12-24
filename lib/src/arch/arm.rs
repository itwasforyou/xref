use super::{Cond, Flow, Insn, MemRef, Op, Operand};

fn rname(n: u32) -> String {
    match n & 15 {
        13 => "sp".into(),
        14 => "lr".into(),
        15 => "pc".into(),
        other => format!("r{}", other),
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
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
    let mut s = String::new();

    if let Some(base) = &m.base {
        s.push_str(base);
    }

    if let Some(index) = &m.index {
        if !s.is_empty() {
            s.push_str(", ");
        }

        s.push_str(index);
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

fn fmtOps(ops: &[Operand], target: bool) -> String {
    let mut parts = Vec::with_capacity(ops.len());

    for op in ops {
        match op {
            Operand::Reg(r) => parts.push(r.clone()),
            Operand::Imm(v) => parts.push(if target { format!("0x{:x}", *v as u64) } else { fmtImm(*v) }),
            Operand::Mem(m) => parts.push(fmtMem(m)),
        }
    }

    parts.join(", ")
}

fn condSuffix(cond: u32) -> &'static str {
    ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", ""][(cond & 15) as usize]
}

fn condOf(cond: u32) -> Cond {
    match cond & 15 {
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
        _ => Cond::Le,
    }
}

fn build(address: u64, mnemonic: String, ops: Vec<Operand>, op: Op, condRaw: u32, flow: Flow, target: Option<u64>, ptr: bool) -> Insn {
    let operands = fmtOps(&ops, ptr && matches!(flow, Flow::Jump | Flow::Cond | Flow::Call));
    let cond = if condRaw == 14 || condRaw == 15 { None } else { Some(condOf(condRaw)) };
    let mut memAddr = None;

    for item in &ops {
        if let Operand::Mem(m) = item {
            if m.abs.is_some() {
                memAddr = m.abs;
            }
        }
    }

    Insn {
        address,
        size: 4,
        bytes: Vec::new(),
        mnemonic,
        operands,
        op,
        ops,
        cond,
        flow,
        target,
        memAddr,
    }
}

fn shiftName(t: u32) -> &'static str {
    ["lsl", "lsr", "asr", "ror"][(t & 3) as usize]
}

fn regList(mask: u32) -> String {
    let mut names = Vec::new();

    for i in 0..16 {
        if mask & (1 << i) != 0 {
            names.push(rname(i));
        }
    }

    format!("{{{}}}", names.join(", "))
}

fn thumbExpandImm(hw1: u32, hw2: u32) -> u32 {
    let imm12 = (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xff);

    if (imm12 >> 10) & 3 == 0 {
        let b = imm12 & 0xff;

        return match (imm12 >> 8) & 3 {
            0 => b,
            1 => (b << 8) | b,
            2 => (b << 16) | (b << 8) | b,
            _ => (b << 24) | (b << 16) | (b << 8) | b,
        };
    }

    let rot = (imm12 >> 7) & 0x1f;
    let x = imm12 & 0xff;
    let base = 0x80 | (x & 0x7f) | if x & 0x80 == 0 { 0x100 } else { 0 };
    base.rotate_right(rot)
}

fn t2build(address: u64, bytes: &[u8], mnemonic: String, ops: Vec<Operand>, op: Op, cond: Option<Cond>, flow: Flow, target: Option<u64>, ptr: bool) -> Insn {
    let operands = fmtOps(&ops, ptr && matches!(flow, Flow::Jump | Flow::Cond | Flow::Call));
    let mut memAddr = None;

    for item in &ops {
        if let Operand::Mem(m) = item {
            if m.abs.is_some() {
                memAddr = m.abs;
            }
        }
    }

    Insn {
        address,
        size: 4,
        bytes: bytes[..4].to_vec(),
        mnemonic,
        operands,
        op,
        ops,
        cond,
        flow,
        target,
        memAddr,
    }
}

fn thumb2Invalid(address: u64, bytes: &[u8], raw: u32) -> Insn {
    Insn {
        address,
        size: 4,
        bytes: bytes[..4].to_vec(),
        mnemonic: ".word".into(),
        operands: format!("0x{:08x}", raw),
        op: Op::Other,
        ops: Vec::new(),
        cond: None,
        flow: Flow::Halt,
        target: None,
        memAddr: None,
    }
}

fn decodeThumb2(hw1: u32, hw2: u32, bytes: &[u8], address: u64) -> Insn {
    let raw = hw1 | (hw2 << 16);
    let bad = || thumb2Invalid(address, bytes, raw);

    if (hw1 & 0xf800) == 0xf000 && (hw2 & 0x8000) != 0 {
        let top2 = hw2 >> 14;

        if top2 == 3 && (hw2 & 0x1000) != 0 {
            let s = (hw1 >> 10) & 1;
            let j1 = (hw2 >> 13) & 1;
            let j2 = (hw2 >> 11) & 1;
            let i1 = 1 - (j1 ^ s);
            let i2 = 1 - (j2 ^ s);
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3ff) << 12) | ((hw2 & 0x7ff) << 1);
            let target = address.wrapping_add(4).wrapping_add(sext(imm, 25) as u64);
            return t2build(address, bytes, "bl".into(), vec![Operand::Imm(target as i64)], Op::Call, None, Flow::Call, Some(target), true);
        }

        if top2 == 3 {
            if hw2 & 1 != 0 {
                return bad();
            }

            let s = (hw1 >> 10) & 1;
            let j1 = (hw2 >> 13) & 1;
            let j2 = (hw2 >> 11) & 1;
            let i1 = 1 - (j1 ^ s);
            let i2 = 1 - (j2 ^ s);
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3ff) << 12) | (((hw2 >> 1) & 0x3ff) << 2);
            let target = (address.wrapping_add(4) & !3).wrapping_add(sext(imm, 25) as u64);
            return t2build(address, bytes, "blx".into(), vec![Operand::Imm(target as i64)], Op::Call, None, Flow::Call, Some(target), true);
        }

        if (hw2 & 0x1000) != 0 {
            let s = (hw1 >> 10) & 1;
            let j1 = (hw2 >> 13) & 1;
            let j2 = (hw2 >> 11) & 1;
            let i1 = 1 - (j1 ^ s);
            let i2 = 1 - (j2 ^ s);
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3ff) << 12) | ((hw2 & 0x7ff) << 1);
            let target = address.wrapping_add(4).wrapping_add(sext(imm, 25) as u64);
            return t2build(address, bytes, "b.w".into(), vec![Operand::Imm(target as i64)], Op::Jmp, None, Flow::Jump, Some(target), true);
        }

        let c = (hw1 >> 6) & 0xf;

        if c == 15 {
            return bad();
        }

        let s = (hw1 >> 10) & 1;
        let j1 = (hw2 >> 13) & 1;
        let j2 = (hw2 >> 11) & 1;
        let imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((hw1 & 0x3f) << 12) | ((hw2 & 0x7ff) << 1);
        let target = address.wrapping_add(4).wrapping_add(sext(imm, 21) as u64);

        if c == 14 {
            return t2build(address, bytes, "b.w".into(), vec![Operand::Imm(target as i64)], Op::Jmp, None, Flow::Jump, Some(target), true);
        }

        return t2build(address, bytes, format!("b{}.w", condSuffix(c)), vec![Operand::Imm(target as i64)], Op::Jcc, Some(condOf(c)), Flow::Cond, Some(target), true);
    }

    if (hw1 & 0xfbf0) == 0xf240 || (hw1 & 0xfbf0) == 0xf2c0 {
        if (hw2 & 0x8000) != 0 {
            return bad();
        }

        let isTop = (hw1 & 0xfbf0) == 0xf2c0;
        let imm16 = ((hw1 & 0xf) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xff);
        let rd = (hw2 >> 8) & 0xf;
        let ops = vec![Operand::Reg(rname(rd)), Operand::Imm(imm16 as i64)];
        return t2build(address, bytes, if isTop { "movt" } else { "movw" }.into(), ops, if isTop { Op::Other } else { Op::Mov }, None, Flow::Next, None, false);
    }

    if (hw1 & 0xfa00) == 0xf000 && (hw2 & 0x8000) == 0 {
        let op4 = (hw1 >> 5) & 0xf;
        let s = (hw1 >> 4) & 1 != 0;
        let rn = hw1 & 0xf;
        let rd = (hw2 >> 8) & 0xf;
        let val = thumbExpandImm(hw1, hw2) as i64;

        if op4 == 2 && rn == 15 {
            let ops = vec![Operand::Reg(rname(rd)), Operand::Imm(val)];
            return t2build(address, bytes, if s { "movs" } else { "mov" }.into(), ops, if rd == 15 { Op::Other } else { Op::Mov }, None, Flow::Next, None, false);
        }

        if op4 == 3 && rn == 15 {
            let ops = vec![Operand::Reg(rname(rd)), Operand::Imm(val)];
            return t2build(address, bytes, if s { "mvns" } else { "mvn" }.into(), ops, Op::Other, None, Flow::Next, None, false);
        }

        if s && rd == 15 && (op4 == 0 || op4 == 8 || op4 == 13) {
            let ops = vec![Operand::Reg(rname(rn)), Operand::Imm(val)];
            let (name, dop) = if op4 == 0 { ("tst", Op::Test) } else if op4 == 8 { ("cmn", Op::Cmp) } else { ("cmp", Op::Cmp) };
            return t2build(address, bytes, name.into(), ops, dop, None, Flow::Next, None, false);
        }

        let (base, dop) = match op4 {
            0 => ("and", Op::And),
            1 => ("bic", Op::Other),
            2 => ("orr", Op::Or),
            3 => ("orn", Op::Other),
            4 => ("eor", Op::Xor),
            8 => ("add", Op::Add),
            10 => ("adc", Op::Adc),
            11 => ("sbc", Op::Sbb),
            13 => ("sub", Op::Sub),
            14 => ("rsb", Op::Other),
            _ => return bad(),
        };
        let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), Operand::Imm(val)];
        return t2build(address, bytes, format!("{}{}", base, if s { "s" } else { "" }), ops, dop, None, Flow::Next, None, false);
    }

    if (hw1 & 0xfe00) == 0xea00 && (hw2 & 0x8000) == 0 {
        let op4 = (hw1 >> 5) & 0xf;
        let s = (hw1 >> 4) & 1 != 0;
        let rn = hw1 & 0xf;
        let rd = (hw2 >> 8) & 0xf;
        let imm3 = (hw2 >> 12) & 7;
        let imm2 = (hw2 >> 6) & 3;
        let ty = (hw2 >> 4) & 3;
        let rm = hw2 & 0xf;
        let imm5 = (imm3 << 2) | imm2;
        let shifted = ty != 0 || imm5 != 0;

        if rn == 15 && op4 == 2 {
            if !shifted {
                let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
                return t2build(address, bytes, if s { "movs" } else { "mov" }.into(), ops, Op::Mov, None, Flow::Next, None, false);
            }

            let amount = if imm5 == 0 { 32 } else { imm5 };
            let dop = match ty { 0 => Op::Shl, 1 => Op::Shr, 2 => Op::Sar, _ => Op::Ror };
            let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Imm(amount as i64)];
            let mut i = t2build(address, bytes, format!("{}{}", shiftName(ty), if s { "s" } else { "" }), ops, dop, None, Flow::Next, None, false);
            i.operands = format!("{}, {}, {}", rname(rd), rname(rm), fmtImm(amount as i64));
            return i;
        }

        if rn == 15 && op4 == 3 {
            let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
            return t2build(address, bytes, if s { "mvns" } else { "mvn" }.into(), ops, Op::Other, None, Flow::Next, None, false);
        }

        if s && rd == 15 && (op4 == 0 || op4 == 8 || op4 == 13) {
            let mut ops = vec![Operand::Reg(rname(rn)), Operand::Reg(rname(rm))];

            if shifted {
                ops.push(Operand::Imm(imm5 as i64));
            }

            let (name, dop) = if op4 == 0 { ("tst", Op::Test) } else if op4 == 8 { ("cmn", Op::Cmp) } else { ("cmp", Op::Cmp) };
            let mut i = t2build(address, bytes, name.into(), ops, dop, None, Flow::Next, None, false);

            if shifted {
                i.operands = format!("{}, {}, {} #{}", rname(rn), rname(rm), shiftName(ty), imm5);
            }

            return i;
        }

        let (base, dop) = match op4 {
            0 => ("and", Op::And),
            1 => ("bic", Op::Other),
            2 => ("orr", Op::Or),
            3 => ("orn", Op::Other),
            4 => ("eor", Op::Xor),
            8 => ("add", Op::Add),
            10 => ("adc", Op::Adc),
            11 => ("sbc", Op::Sbb),
            13 => ("sub", Op::Sub),
            14 => ("rsb", Op::Other),
            _ => return bad(),
        };
        let mut ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), Operand::Reg(rname(rm))];

        if shifted {
            ops.push(Operand::Imm(imm5 as i64));
        }

        let mut i = t2build(address, bytes, format!("{}{}", base, if s { "s" } else { "" }), ops, dop, None, Flow::Next, None, false);

        if shifted {
            i.operands = format!("{}, {}, {}, {} #{}", rname(rd), rname(rn), rname(rm), shiftName(ty), imm5);
        }

        return i;
    }

    if (hw1 & 0xfe00) == 0xf800 {
        let kind = (hw1 >> 4) & 0xff;
        let rn = hw1 & 0xf;
        let rt = (hw2 >> 12) & 0xf;

        let info = match kind {
            0x8d => Some(("ldr", true, 4u8, true)),
            0x8c => Some(("str", false, 4, true)),
            0x89 => Some(("ldrb", true, 1, true)),
            0x88 => Some(("strb", false, 1, true)),
            0x8b => Some(("ldrh", true, 2, true)),
            0x8a => Some(("strh", false, 2, true)),
            0x85 => Some(("ldr", true, 4, false)),
            0x84 => Some(("str", false, 4, false)),
            0x81 => Some(("ldrb", true, 1, false)),
            0x80 => Some(("strb", false, 1, false)),
            0x83 => Some(("ldrh", true, 2, false)),
            0x82 => Some(("strh", false, 2, false)),
            _ => None,
        };

        let Some((name, isLoad, size, imm12Form)) = info else { return bad(); };

        if imm12Form {
            let imm = (hw2 & 0xfff) as i64;

            if rn == 15 && isLoad {
                let target = (address.wrapping_add(4) & !3).wrapping_add(imm as u64);
                let mem = MemRef { base: None, index: None, scale: 1, disp: target as i64, size, seg: None, abs: Some(target) };
                let ops = vec![Operand::Reg(rname(rt)), Operand::Mem(mem)];
                let mut i = t2build(address, bytes, name.into(), ops, Op::Mov, None, Flow::Next, None, false);
                i.operands = format!("{}, 0x{:x}", rname(rt), target);
                i.memAddr = Some(target);
                return i;
            }

            let mem = MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: imm, size, seg: None, abs: None };
            let ops = if isLoad { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
            let mut i = t2build(address, bytes, name.into(), ops, Op::Mov, None, Flow::Next, None, false);
            i.operands = format!("{}, {}", rname(rt), fmtMem(&mem));
            return i;
        }

        let mode = (hw2 >> 8) & 0xf;
        let imm8 = (hw2 & 0xff) as i64;
        let mut mem = MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: 0, size, seg: None, abs: None };
        let mut text = String::new();

        match mode {
            0 => {
                if (hw2 & 0x0fc0) != 0 {
                    return bad();
                }

                let rm = hw2 & 0xf;
                let sh = (hw2 >> 4) & 3;
                mem.index = Some(rname(rm));
                mem.scale = (1u32 << sh) as u8;
                text = if sh == 0 { format!("{}, [{}, {}]", rname(rt), rname(rn), rname(rm)) } else { format!("{}, [{}, {}, lsl #{}]", rname(rt), rname(rn), rname(rm), sh) };
            }
            0x9 => text = format!("{}, [{}], {}", rname(rt), rname(rn), fmtImm(-imm8)),
            0xb => text = format!("{}, [{}], {}", rname(rt), rname(rn), fmtImm(imm8)),
            0xc => mem.disp = -imm8,
            0xd => {
                mem.disp = -imm8;
                text = format!("{}, {}!", rname(rt), fmtMem(&mem));
            }
            0xe => mem.disp = imm8,
            0xf => {
                mem.disp = imm8;
                text = format!("{}, {}!", rname(rt), fmtMem(&mem));
            }
            _ => return bad(),
        }

        let ops = if isLoad { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
        let mut i = t2build(address, bytes, name.into(), ops, Op::Mov, None, Flow::Next, None, false);

        if text.is_empty() {
            text = format!("{}, {}", rname(rt), fmtMem(&mem));
        }

        i.operands = text;
        return i;
    }

    if (hw1 & 0xff40) == 0xe940 && (hw1 & 0x20) == 0 {
        let u = (hw1 >> 7) & 1 != 0;
        let l = (hw1 >> 4) & 1 != 0;
        let rn = hw1 & 0xf;
        let rd = (hw2 >> 12) & 0xf;
        let rd2 = (hw2 >> 8) & 0xf;
        let imm = ((hw2 & 0xff) * 4) as i64;

        let mem = MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: if u { imm } else { -imm }, size: 4, seg: None, abs: None };
        let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rd2)), Operand::Mem(mem.clone())];

        let mut i = t2build(address, bytes, if l { "ldrd" } else { "strd" }.into(), ops, Op::Other, None, Flow::Next, None, false);
        i.operands = format!("{}, {}, {}", rname(rd), rname(rd2), fmtMem(&mem));

        return i;
    }

    if hw1 == 0xe92d || hw1 == 0xe8bd {
        if hw2 == 0 || (hw2 & 0x2000) != 0 {
            return bad();
        }

        let isPop = hw1 == 0xe8bd;
        let mut ops = Vec::new();

        for i in 0..16 {
            if hw2 & (1 << i) != 0 {
                ops.push(Operand::Reg(rname(i)));
            }
        }

        let mut i = t2build(address, bytes, if isPop { "pop" } else { "push" }.into(), ops, if isPop { Op::Pop } else { Op::Push }, None, Flow::Next, None, false);
        i.operands = regList(hw2);
        return i;
    }

    if (hw1 & 0xfff0) == 0xfa90 && (hw2 & 0xffc0) == 0xf080 && (hw1 & 0xf) == (hw2 & 0xf) {
        let rd = (hw2 >> 8) & 0xf;
        let rm = hw2 & 0xf;
        
        let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
        return t2build(address, bytes, "rev.w".into(), ops, Op::Other, None, Flow::Next, None, false);
    }

    if (hw1 & 0xff00) == 0xfa00 && (hw1 & 0xf) == 0xf && (hw2 & 0xffc0) == 0xf080 {
        let opc = (hw1 >> 4) & 0xf;
        let (name, dop) = match opc {
            0 => ("sxth", Op::Movsx),
            1 => ("uxth", Op::Movzx),
            4 => ("sxtb", Op::Movsx),
            5 => ("uxtb", Op::Movzx),
            _ => return bad(),
        };
        let rd = (hw2 >> 8) & 0xf;
        let rm = hw2 & 0xf;
        let rot = ((hw2 >> 4) & 3) * 8;
        let ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
        let mut i = t2build(address, bytes, name.into(), ops, dop, None, Flow::Next, None, false);

        if rot != 0 {
            i.operands = format!("{}, {}, ror #{}", rname(rd), rname(rm), rot);
        }

        return i;
    }

    bad()
}

pub fn decodeArm(bytes: &[u8], address: u64) -> Result<Insn, String> {
    if bytes.len() < 4 {
        return Err("Truncated instruction.".into());
    }

    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let cond = (w >> 28) & 15;
    let sfx = condSuffix(cond);
    let mut insn;

    if cond == 15 {
        if (w & 0xfe000000) == 0xfa000000 {
            let imm = (sext(w & 0xffffff, 24) << 2) | (((w >> 24) & 1) << 1) as i64;
            let target = address.wrapping_add(8).wrapping_add(imm as u64);
            let mut i = build(address, "blx".into(), vec![Operand::Imm(target as i64)], Op::Call, 15, Flow::Call, Some(target), true);
            i.bytes = bytes[..4].to_vec();
            return Ok(i);
        }

        if (w & 0xfd70f000) == 0xf550f000 {
            insn = build(address, format!("pld{}", fmtOps(&[Operand::Reg(rname(w & 15))], false)), Vec::new(), Op::Nop, 15, Flow::Next, None, false);
            insn.bytes = bytes[..4].to_vec();
            return Ok(insn);
        }

        let mut i = build(address, ".word".into(), Vec::new(), Op::Other, 15, Flow::Halt, None, false);
        i.operands = format!("0x{:08x}", w);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // BX / BLX register
    if (w & 0x0ffffff0) == 0x012fff10 || (w & 0x0ffffff0) == 0x012fff30 {
        let isLink = (w & 0x20) != 0;
        let rm = w & 15;
        let name = format!("{}{}", if isLink { "blx" } else { "bx" }, sfx);
        let flow = if isLink { Flow::Call } else if rm == 14 { Flow::Ret } else { Flow::Indirect };
        let mut i = build(address, name, vec![Operand::Reg(rname(rm))], if isLink { Op::Call } else if rm == 14 { Op::Ret } else { Op::Jmp }, cond, flow, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // BXJ
    if (w & 0x0ffffff0) == 0x012fff20 {
        let mut i = build(address, format!("bxj{}", sfx), vec![Operand::Reg(rname(w & 15))], Op::Other, cond, Flow::Indirect, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // B / BL
    if (w & 0x0e000000) == 0x0a000000 {
        let link = (w & 0x01000000) != 0;
        let imm = sext(w & 0xffffff, 24) << 2;
        let target = address.wrapping_add(8).wrapping_add(imm as u64);
        let name = format!("{}{}", if link { "bl" } else { "b" }, sfx);
        let flow = if link { Flow::Call } else if cond == 14 { Flow::Jump } else { Flow::Cond };

        if link {
            insn = build(address, name, vec![Operand::Imm(target as i64)], Op::Call, cond, flow, Some(target), true);
        } else {
            insn = build(address, name, vec![Operand::Imm(target as i64)], Op::Jmp, cond, flow, Some(target), true);
        }

        insn.bytes = bytes[..4].to_vec();
        return Ok(insn);
    }

    // SVC
    if (w & 0x0f000000) == 0x0f000000 {
        let mut i = build(address, format!("svc{}", sfx), vec![Operand::Imm((w & 0xffffff) as i64)], Op::Syscall, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // BKPT
    if (w & 0x0ff000f0) == 0x01200070 {
        let imm = (((w >> 8) & 0xfff0) | (w & 15)) as i64;
        let mut i = build(address, "bkpt".into(), vec![Operand::Imm(imm)], Op::Halt, 14, Flow::Halt, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // NOP / hints
    if (w & 0x0fffffff) == 0x0320f000 {
        let imm = (w & 0xff) as i64;
        let mut i = build(address, if imm == 0 { "nop".into() } else { format!("hint{}", sfx) }, if imm == 0 { Vec::new() } else { vec![Operand::Imm(imm)] }, Op::Nop, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Multiply / multiply accumulate
    if (w & 0x0fc000f0) == 0x00000090 {
        let acc = (w >> 21) & 1 != 0;
        let sets = (w >> 20) & 1 != 0;
        let rd = (w >> 16) & 15;
        let rn = (w >> 12) & 15;
        let rs = (w >> 8) & 15;
        let rm = w & 15;
        let name = format!("{}{}{}", if acc { "mla" } else { "mul" }, if sets { "s" } else { "" }, sfx);
        let ops = if acc { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Reg(rname(rs)), Operand::Reg(rname(rn))] } else { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Reg(rname(rs))] };
        let mut i = build(address, name, ops, if acc { Op::Other } else { Op::Mul }, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Long multiply
    if (w & 0x0f8000f0) == 0x00800090 {
        let signed = (w >> 22) & 1 != 0;
        let acc = (w >> 21) & 1 != 0;
        let sets = (w >> 20) & 1 != 0;
        let hi = (w >> 16) & 15;
        let lo = (w >> 12) & 15;
        let rs = (w >> 8) & 15;
        let rm = w & 15;
        let name = format!("{}{}{}{}", if signed { "s" } else { "u" }, if acc { "mlal" } else { "mull" }, if sets { "s" } else { "" }, sfx);
        let ops = vec![Operand::Reg(rname(lo)), Operand::Reg(rname(hi)), Operand::Reg(rname(rm)), Operand::Reg(rname(rs))];
        let mut i = build(address, name, ops, Op::Other, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Extra load/store (halfword, signed, double)
    if (w & 0x0e000090) == 0x00000090 && ((w >> 5) & 3) != 0 {
        let p = (w >> 24) & 1 != 0;
        let u = (w >> 23) & 1 != 0;
        let immFlag = (w >> 22) & 1 != 0;
        let wb = (w >> 21) & 1 != 0;
        let l = (w >> 20) & 1 != 0;
        let rn = (w >> 16) & 15;
        let rt = (w >> 12) & 15;
        let sh = (w >> 5) & 3;
        let name = match (l, sh) { (false, 1) => "strh", (true, 1) => "ldrh", (true, 2) => "ldrsb", (true, 3) => "ldrsh", (false, 2) => "ldrd", _ => "ldrh" };
        let off = if immFlag { (((w >> 4) & 0xf0) | (w & 15)) as i64 } else { 0 };
        let disp = if u { off } else { -off };
        let mem = if immFlag {
            MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: if p { disp } else { 0 }, size: 2, seg: None, abs: None }
        } else {
            MemRef { base: Some(rname(rn)), index: Some(rname(w & 15)), scale: 1, disp: 0, size: 2, seg: None, abs: None }
        };
        let ops = vec![Operand::Reg(rname(rt)), Operand::Mem(mem)];
        let mut i = build(address, format!("{}{}", name, sfx), ops, if l { Op::Movzx } else { Op::Mov }, cond, Flow::Next, None, false);
        let _ = wb;
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // MOVW / MOVT
    if (w & 0x0fb00000) == 0x03000000 {
        let isTop = (w >> 22) & 1 != 0;
        let rd = (w >> 12) & 15;
        let imm16 = (((w >> 16) & 15) << 12) | (w & 0xfff);
        let name = format!("{}{}", if isTop { "movt" } else { "movw" }, sfx);
        let mut i = build(address, name, vec![Operand::Reg(rname(rd)), Operand::Imm(imm16 as i64)], if isTop { Op::Other } else { Op::Mov }, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Data processing
    if (w & 0x0c000000) == 0x00000000 {
        let opcode = (w >> 21) & 15;
        let sets = (w >> 20) & 1 != 0;
        let rn = (w >> 16) & 15;
        let rd = (w >> 12) & 15;
        let names = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"];
        let isTest = (8..=11).contains(&opcode);
        let isMove = opcode == 13 || opcode == 15;
        let immForm = (w >> 25) & 1 != 0;
        let op2;

        if immForm {
            let imm8 = w & 0xff;
            let rot = ((w >> 8) & 15) * 2;
            let rotated = if rot == 0 { imm8 } else { (imm8 >> rot) | (imm8 << (32 - rot)) };
            op2 = Operand::Imm(rotated as i64);
        } else {
            let rm = w & 15;
            let st = (w >> 5) & 3;
            let imm5 = (w >> 7) & 31;
            let regShift = (w >> 4) & 1 != 0;
            let regShiftName = shiftName(st);

            if regShift {
                let rs = (w >> 8) & 15;
                let text = format!("{}, {} {}", rname(rm), regShiftName, rname(rs));
                insn = build(address, format!("{}{}{}", names[opcode as usize], if sets && !isTest { "s" } else { "" }, sfx), vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), Operand::Reg(rname(rm))], Op::Other, cond, Flow::Next, None, false);
                insn.operands = format!("{}, {}, {}", if isTest { rname(rn) } else { rname(rd) }, rname(rm), text.split(", ").nth(1).unwrap_or(""));
                insn.bytes = bytes[..4].to_vec();
                return Ok(insn);
            }

            op2 = Operand::Reg(if imm5 > 0 || st != 0 { format!("{} {}", rname(rm), format!("{} #{}", shiftName(st), imm5)) } else { rname(rm) });

            if imm5 > 0 || st != 0 {
                let text = if isTest {
                    format!("{}, {}, {} #{}", rname(rn), rname(rm), shiftName(st), imm5)
                } else if isMove {
                    format!("{}, {}, {} #{}", rname(rd), rname(rm), shiftName(st), imm5)
                } else {
                    format!("{}, {}, {}, {} #{}", rname(rd), rname(rn), rname(rm), shiftName(st), imm5)
                };
                let name = format!("{}{}{}", names[opcode as usize], if sets && !isTest && !isMove { "s" } else { "" }, sfx);
                let mut i = build(address, name, Vec::new(), Op::Other, cond, Flow::Next, None, false);
                if opcode == 13 && st == 0 {
                    i.op = Op::Shl;
                    i.ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Imm(imm5 as i64)];
                } else if opcode == 13 && st == 2 {
                    i.op = Op::Sar;
                    i.ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Imm(imm5 as i64)];
                } else if opcode == 13 && st == 1 {
                    i.op = Op::Shr;
                    i.ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Imm(imm5 as i64)];
                } else {
                    i.ops = if isTest { vec![Operand::Reg(rname(rn)), Operand::Reg(rname(rm))] } else if isMove { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))] } else { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), Operand::Reg(rname(rm))] };
                }
                i.operands = text;
                i.bytes = bytes[..4].to_vec();
                return Ok(i);
            }

        }

        let name = format!("{}{}{}", names[opcode as usize], if sets && !isTest && !isMove { "s" } else { "" }, sfx);
        let (op, ops, flow) = if isTest {
            (if opcode <= 9 { Op::Test } else { Op::Cmp }, vec![Operand::Reg(rname(rn)), op2], Flow::Next)
        } else if opcode == 13 {
            (Op::Mov, vec![Operand::Reg(rname(rd)), op2], Flow::Next)
        } else if opcode == 10 || opcode == 11 {
            (Op::Cmp, vec![Operand::Reg(rname(rn)), op2], Flow::Next)
        } else {
            let dop = match opcode { 0 => Op::And, 1 => Op::Xor, 2 => Op::Sub, 4 => Op::Add, 5 => Op::Adc, 6 => Op::Sbb, 12 => Op::Or, _ => Op::Other };
            (dop, vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), op2], Flow::Next)
        };
        let mut i = build(address, name, ops, op, cond, flow, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Load / store single
    if (w & 0x0c000000) == 0x04000000 {
        let immForm = (w >> 25) & 1 == 0;
        let p = (w >> 24) & 1 != 0;
        let u = (w >> 23) & 1 != 0;
        let b = (w >> 22) & 1 != 0;
        let wb = (w >> 21) & 1 != 0;
        let l = (w >> 20) & 1 != 0;
        let rn = (w >> 16) & 15;
        let rt = (w >> 12) & 15;
        let mut index = None;
        let mut scale = 1u8;
        let mut off: i64 = 0;

        if immForm {
            off = (w & 0xfff) as i64;
        } else {
            let rm = w & 15;
            let st = (w >> 5) & 3;
            let imm5 = (w >> 7) & 31;
            index = Some(rname(rm));
            scale = (1u32 << imm5) as u8;
            let _ = st;
        }

        let disp = if u { off } else { -off };
        let mut abs = None;

        if rn == 15 && immForm && p {
            let target = address.wrapping_add(8).wrapping_add(disp as u64);
            abs = Some(target);
        }

        let name = format!("{}{}{}{}", if l { "ldr" } else { "str" }, if b { "b" } else { "" }, if p && wb { "" } else if !p { "" } else { "" }, sfx);
        let mem = MemRef { base: Some(rname(rn)), index: index.clone(), scale, disp: if p { disp } else { 0 }, size: if b { 1 } else { 4 }, seg: None, abs };
        let ops = if l { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
        let mut text = if l { format!("{}, {}", rname(rt), fmtMem(&mem)) } else { format!("{}, {}", rname(rt), fmtMem(&mem)) };

        if !p {
            text = format!("{}, [{}], {}", rname(rt), rname(rn), fmtImm(disp));
        } else if wb && immForm {
            text = format!("{}, {}!", rname(rt), fmtMem(&mem));
        }

        let mut i = build(address, name, ops, if l && b { Op::Movzx } else { Op::Mov }, cond, Flow::Next, None, false);
        i.operands = text;
        i.memAddr = abs;
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // LDM / STM / PUSH / POP
    if (w & 0x0e000000) == 0x08000000 {
        let p = (w >> 24) & 1 != 0;
        let u = (w >> 23) & 1 != 0;
        let wb = (w >> 21) & 1 != 0;
        let l = (w >> 20) & 1 != 0;
        let rn = (w >> 16) & 15;
        let list = w & 0xffff;
        let isPush = !l && rn == 13 && p && !u && wb;
        let isPop = l && rn == 13 && !p && u && wb;
        let mode = match (p, u) { (false, true) => "ia", (true, true) => "ib", (false, false) => "da", _ => "db" };
        let name = format!("{}{}", if isPush { "push".into() } else if isPop { "pop".into() } else { format!("{}{}", if l { "ldm" } else { "stm" }, mode) }, sfx);
        let mut ops = Vec::new();

        for i in 0..16 {
            if list & (1 << i) != 0 {
                ops.push(Operand::Reg(rname(i)));
            }
        }

        let text = if isPush || isPop { regList(list) } else { format!("{}{}, {}", rname(rn), if wb { "!" } else { "" }, regList(list)) };
        let dop = if (isPush || isPop) && list.count_ones() >= 1 { if isPop { Op::Pop } else { Op::Push } } else { Op::Other };
        let mut i = build(address, name, ops, dop, cond, Flow::Next, None, false);
        i.operands = text;
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // CLZ
    if (w & 0x0fff0ff0) == 0x016f0f10 {
        let mut i = build(address, format!("clz{}", sfx), vec![Operand::Reg(rname((w >> 12) & 15)), Operand::Reg(rname(w & 15))], Op::Other, cond, Flow::Next, None, false);
        i.bytes = bytes[..4].to_vec();
        return Ok(i);
    }

    // Coprocessor / everything else
    insn = build(address, ".word".into(), Vec::new(), Op::Other, cond, Flow::Halt, None, false);
    insn.operands = format!("0x{:08x}", w);
    insn.bytes = bytes[..4].to_vec();
    Ok(insn)
}

pub fn decodeThumb(bytes: &[u8], address: u64, _is64: bool) -> Result<Insn, String> {
    if bytes.len() < 2 {
        return Err("Truncated instruction.".into());
    }

    let hw = u16::from_le_bytes([bytes[0], bytes[1]]) as u32;
    let top = hw >> 11;

    if top == 0x1d || top == 0x1e || top == 0x1f {
        if bytes.len() < 4 {
            return Err("Truncated instruction.".into());
        }

        let hw2 = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
        return Ok(decodeThumb2(hw, hw2, bytes, address));
    }

    let mut mnemonic = "thumb".to_string();
    let mut ops: Vec<Operand> = Vec::new();
    let mut text = String::new();
    let mut op = Op::Other;
    let mut flow = Flow::Next;
    let mut target = None;
    let mut cond = None;
    let mut memAddr = None;

    if top <= 2 {
        let st = (hw >> 11) & 3;
        let imm5 = (hw >> 6) & 31;
        let rm = (hw >> 3) & 7;
        let rd = hw & 7;
        let name = ["lsl", "lsr", "asr", "?"][st as usize];
        mnemonic = format!("{}s", name);
        op = match st { 0 => Op::Shl, 1 => Op::Shr, _ => Op::Sar };
        ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm)), Operand::Imm(imm5 as i64)];
        text = format!("{}, {}, {}", rname(rd), rname(rm), fmtImm(imm5 as i64));
    } else if top == 3 {
        let isSub = (hw >> 9) & 1 != 0;
        let isImm = (hw >> 10) & 1 != 0;
        let rn = (hw >> 3) & 7;
        let rd = hw & 7;
        let third = (hw >> 6) & 7;
        mnemonic = if isSub { "subs".into() } else { "adds".into() };
        op = if isSub { Op::Sub } else { Op::Add };
        let thirdOp = if isImm { Operand::Imm(third as i64) } else { Operand::Reg(rname(third)) };
        text = format!("{}, {}, {}", rname(rd), rname(rn), if isImm { fmtImm(third as i64) } else { rname(third) });
        ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rn)), thirdOp];
    } else if (hw & 0xe000) == 0x2000 {
        let sub = (hw >> 11) & 3;
        let rd = (hw >> 8) & 7;
        let imm8 = hw & 0xff;
        mnemonic = ["movs", "cmps", "adds", "subs"][sub as usize].into();
        ops = vec![Operand::Reg(rname(rd)), Operand::Imm(imm8 as i64)];
        text = format!("{}, {}", rname(rd), fmtImm(imm8 as i64));
        op = match sub { 0 => Op::Mov, 1 => Op::Cmp, 2 => Op::Add, _ => Op::Sub };
    } else if (hw & 0xfc00) == 0x4000 {
        let sub = (hw >> 6) & 15;
        let rm = (hw >> 3) & 7;
        let rd = hw & 7;
        let names = ["ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors", "tst", "negs", "cmp", "cmn", "orrs", "muls", "bics", "mvns"];
        mnemonic = names[sub as usize].into();
        op = match sub { 0 => Op::And, 1 => Op::Xor, 2 => Op::Shl, 3 => Op::Shr, 4 => Op::Sar, 8 => Op::Test, 10 => Op::Cmp, 12 => Op::Or, 13 => Op::Mul, _ => Op::Other };
        let isTest = sub == 8 || sub == 10 || sub == 11;
        ops = if isTest { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))] } else if sub == 9 { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))] } else { vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))] };
        text = format!("{}, {}", rname(rd), rname(rm));
    } else if (hw & 0xfc00) == 0x4400 {
        let sub = (hw >> 8) & 3;
        let rd = (hw & 7) | ((hw >> 4) & 8);
        let rm = (hw >> 3) & 15;

        match sub {
            0 => {
                mnemonic = "add".into();
                op = Op::Add;
                ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
                text = format!("{}, {}", rname(rd), rname(rm));
            }
            1 => {
                mnemonic = "cmp".into();
                op = Op::Cmp;
                ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
                text = format!("{}, {}", rname(rd), rname(rm));
            }
            2 => {
                mnemonic = "mov".into();
                op = Op::Mov;
                ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
                text = format!("{}, {}", rname(rd), rname(rm));
            }
            _ => {
                let isLink = (hw >> 7) & 1 != 0;
                let rm = rm & !1;
                mnemonic = if isLink { "blx".into() } else { "bx".into() };
                if isLink {
                    op = Op::Call;
                    flow = Flow::Call;
                } else {
                    op = if rm == 14 { Op::Ret } else { Op::Jmp };
                    flow = if rm == 14 { Flow::Ret } else { Flow::Indirect };
                }
                ops = vec![Operand::Reg(rname(rm))];
                text = rname(rm);
            }
        }
    } else if (hw & 0xf800) == 0x4800 {
        let rt = (hw >> 8) & 7;
        let imm = ((hw & 0xff) * 4) as i64;
        let base = (address.wrapping_add(4)) & !3;
        let abs = base.wrapping_add(imm as u64);
        mnemonic = "ldr".into();
        op = Op::Mov;
        ops = vec![Operand::Reg(rname(rt)), Operand::Mem(MemRef { base: None, index: None, scale: 1, disp: abs as i64, size: 4, seg: None, abs: Some(abs) })];
        text = format!("{}, 0x{:x}", rname(rt), abs);
        memAddr = Some(abs);
    } else if (hw & 0xf000) == 0x5000 {
        let sub = (hw >> 9) & 7;
        let rm = (hw >> 6) & 7;
        let rn = (hw >> 3) & 7;
        let rt = hw & 7;
        let names = ["str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh"];
        mnemonic = names[sub as usize].into();
        op = if sub == 3 || sub == 7 { Op::Movsx } else { Op::Mov };
        let size = match sub { 0 | 4 => 4, 1 | 5 | 7 => 2, _ => 1 };
        let mem = MemRef { base: Some(rname(rn)), index: Some(rname(rm)), scale: 1, disp: 0, size, seg: None, abs: None };
        ops = if sub >= 4 { vec![Operand::Reg(rname(rt)), Operand::Mem(mem)] } else { vec![Operand::Mem(mem), Operand::Reg(rname(rt))] };
        text = format!("{}, [{}, {}]", rname(rt), rname(rn), rname(rm));
    } else if (hw & 0xe000) == 0x6000 {
        let l = (hw >> 11) & 1 != 0;
        let byte = (hw >> 12) & 1 != 0;
        let imm = ((hw >> 6) & 31) as i64 * if byte { 1 } else { 4 };
        let rn = (hw >> 3) & 7;
        let rt = hw & 7;
        let mut name = if l { "ldr".to_string() } else { "str".to_string() };
        if byte { name.push('b'); }
        mnemonic = name;
        op = Op::Mov;
        let mem = MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: imm, size: if byte { 1 } else { 4 }, seg: None, abs: None };
        ops = if l { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
        text = format!("{}, {}", rname(rt), fmtMem(&mem));
    } else if (hw & 0xf000) == 0x8000 {
        let l = (hw >> 11) & 1 != 0;
        let imm = (((hw >> 6) & 31) * 2) as i64;
        let rn = (hw >> 3) & 7;
        let rt = hw & 7;
        mnemonic = if l { "ldrh".into() } else { "strh".into() };
        op = Op::Mov;
        let mem = MemRef { base: Some(rname(rn)), index: None, scale: 1, disp: imm, size: 2, seg: None, abs: None };
        ops = if l { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
        text = format!("{}, {}", rname(rt), fmtMem(&mem));
    } else if (hw & 0xf000) == 0x9000 {
        let l = (hw >> 11) & 1 != 0;
        let rt = (hw >> 8) & 7;
        let imm = ((hw & 0xff) * 4) as i64;
        mnemonic = if l { "ldr".into() } else { "str".into() };
        op = Op::Mov;
        let mem = MemRef { base: Some("sp".into()), index: None, scale: 1, disp: imm, size: 4, seg: None, abs: None };
        ops = if l { vec![Operand::Reg(rname(rt)), Operand::Mem(mem.clone())] } else { vec![Operand::Mem(mem.clone()), Operand::Reg(rname(rt))] };
        text = format!("{}, {}", rname(rt), fmtMem(&mem));
    } else if (hw & 0xf800) == 0xa000 {
        let rd2 = (hw >> 8) & 7;
        let imm = ((hw & 0xff) * 4) as i64;

        if hw & 0x0800 == 0 {
            let abs = ((address.wrapping_add(4)) & !3).wrapping_add(imm as u64);
            mnemonic = "adr".into();
            op = Op::Lea;
            ops = vec![Operand::Reg(rname(rd2)), Operand::Imm(abs as i64)];
            text = format!("{}, 0x{:x}", rname(rd2), abs);
        } else {
            mnemonic = "add".into();
            op = Op::Add;
            ops = vec![Operand::Reg(rname(rd2)), Operand::Reg("sp".into()), Operand::Imm(imm)];
            text = format!("{}, sp, {}", rname(rd2), fmtImm(imm));
        }
    } else if (hw & 0xf600) == 0xb400 {
        let isPop = (hw >> 11) & 1 != 0;
        let list = (hw & 0xff) | if isPop { 1 << 15 } else { 1 << 14 };
        mnemonic = if isPop { "pop".into() } else { "push".into() };
        op = if isPop { Op::Pop } else { Op::Push };

        for i in 0..16 {
            if list & (1 << i) != 0 {
                ops.push(Operand::Reg(rname(i)));
            }
        }

        text = regList(list);
    } else if top == 0x1e || top == 0x1f || top == 0x1d {
        mnemonic = "thumb2".into();
    } else {
        // 0xBxxx and 0xCxxx and 0xDxxx and 0xExxx ranges
        if (hw & 0xf000) == 0xb000 {
            let sub = (hw >> 8) & 0xf;
            match sub {
                0 => {
                    let imm = ((hw & 0x7f) * 4) as i64;
                    mnemonic = if hw & 0x80 != 0 { "sub".into() } else { "add".into() };
                    op = if hw & 0x80 != 0 { Op::Sub } else { Op::Add };
                    ops = vec![Operand::Reg("sp".into()), Operand::Reg("sp".into()), Operand::Imm(imm)];
                    text = format!("sp, {}", fmtImm(imm));
                }
                1 | 9 => {
                    if (hw & 0xf500) != 0xb100 {
                        mnemonic = "thumb".into();
                    } else {
                        let isNz = sub == 9;
                        let i = (hw >> 9) & 1;
                        let imm5 = (hw >> 3) & 31;
                        let rn = hw & 7;
                        let dest = address.wrapping_add(4).wrapping_add((((i << 5) | imm5) << 1) as u64);
                        mnemonic = if isNz { "cbnz".into() } else { "cbz".into() };
                        op = Op::Jcc;
                        flow = Flow::Cond;
                        cond = Some(if isNz { Cond::Ne } else { Cond::Cxz });
                        target = Some(dest);
                        ops = vec![Operand::Reg(rname(rn)), Operand::Imm(dest as i64)];
                        text = format!("{}, 0x{:x}", rname(rn), dest);
                    }
                }
                2 => {
                    let kind = (hw >> 6) & 3;
                    let rm = (hw >> 3) & 7;
                    let rd = hw & 7;
                    let names = ["sxth", "sxtb", "uxth", "uxtb"];
                    mnemonic = names[kind as usize].into();
                    op = if kind < 2 { Op::Movsx } else { Op::Movzx };
                    ops = vec![Operand::Reg(rname(rd)), Operand::Reg(rname(rm))];
                    text = format!("{}, {}", rname(rd), rname(rm));
                }
                4 | 5 => {
                    let isPop = sub == 5;
                    let list = (hw & 0xff) | if isPop { 1 << 15 } else { 1 << 14 };
                    mnemonic = if isPop { "pop".into() } else { "push".into() };
                    op = if isPop { Op::Pop } else { Op::Push };
                    for i in 0..16 {
                        if list & (1 << i) != 0 {
                            ops.push(Operand::Reg(rname(i)));
                        }
                    }
                    text = regList(list);
                }
                0xe => {
                    mnemonic = "bkpt".into();
                    op = Op::Halt;
                    flow = Flow::Halt;
                    ops = vec![Operand::Imm((hw & 0xff) as i64)];
                    text = fmtImm((hw & 0xff) as i64);
                }
                0xf => {
                    let low = hw & 0xf;

                    if low != 0 {
                        let fc = (hw >> 4) & 0xf;

                        if fc >= 14 {
                            mnemonic = ".word".into();
                            text = format!("0x{:04x}", hw);
                        } else {
                            mnemonic = format!("it{}", condSuffix(fc));
                            cond = Some(condOf(fc));
                        }
                    } else {
                        let imm = ((hw >> 4) & 0xf) as i64;
                        mnemonic = if imm == 0 { "nop".into() } else { "hint".into() };
                        op = Op::Nop;

                        if imm != 0 {
                            ops = vec![Operand::Imm(imm)];
                            text = fmtImm(imm);
                        }
                    }
                }
                _ => {
                    mnemonic = "thumb".into();
                }
            }
        } else if (hw & 0xf000) == 0xc000 {
            let l = (hw >> 11) & 1 != 0;
            let rn = (hw >> 8) & 7;
            let list = hw & 0xff;
            mnemonic = if l { "ldmia".into() } else { "stmia".into() };
            ops = vec![Operand::Reg(rname(rn))];
            for i in 0..8 {
                if list & (1 << i) != 0 {
                    ops.push(Operand::Reg(rname(i)));
                }
            }
            text = format!("{}!, {}", rname(rn), regList(list));
        } else if (hw & 0xf000) == 0xd000 {
            let c = (hw >> 8) & 15;

            if c == 14 {
                mnemonic = "udf".into();
                op = Op::Halt;
                flow = Flow::Halt;
                ops = vec![Operand::Imm((hw & 0xff) as i64)];
                text = fmtImm((hw & 0xff) as i64);
            } else if c == 15 {
                mnemonic = "svc".into();
                op = Op::Syscall;
                ops = vec![Operand::Imm((hw & 0xff) as i64)];
                text = fmtImm((hw & 0xff) as i64);
            } else {
                let imm = sext(hw & 0xff, 8) << 1;
                let dest = address.wrapping_add(4).wrapping_add(imm as u64);
                mnemonic = format!("b{}", condSuffix(c));
                op = Op::Jcc;
                flow = Flow::Cond;
                cond = Some(condOf(c));
                target = Some(dest);
                ops = vec![Operand::Imm(dest as i64)];
                text = format!("0x{:x}", dest);
            }
        } else if (hw & 0xf800) == 0xe000 {
            let imm = sext(hw & 0x7ff, 11) << 1;
            let dest = address.wrapping_add(4).wrapping_add(imm as u64);
            mnemonic = "b".into();
            op = Op::Jmp;
            flow = Flow::Jump;
            target = Some(dest);
            ops = vec![Operand::Imm(dest as i64)];
            text = format!("0x{:x}", dest);
        }
    }

    if mnemonic == "thumb" || mnemonic == "thumb2" || mnemonic == ".word" {
        mnemonic = ".word".into();
        text = format!("0x{:04x}", hw);
        op = Op::Other;
        ops.clear();
        cond = None;
        flow = Flow::Halt;
        target = None;
        memAddr = None;
    }

    Ok(Insn {
        address,
        size: 2,
        bytes: bytes[..2].to_vec(),
        mnemonic,
        operands: text,
        op,
        ops,
        cond,
        flow,
        target,
        memAddr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arm(w: u32, addr: u64) -> Insn {
        decodeArm(&w.to_le_bytes(), addr).unwrap()
    }

    fn thumb(hw: u16, addr: u64) -> Insn {
        decodeThumb(&hw.to_le_bytes(), addr, false).unwrap()
    }

    #[test]
    fn decodesArmCore() {
        let a = arm(0xe1a00001, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("mov", "r0, r1", Op::Mov));

        let b = arm(0xe3a00005, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("mov", "r0, #5", Op::Mov));

        let c = arm(0xe0810002, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("add", "r0, r1, r2", Op::Add));

        let d = arm(0xe2400010, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("sub", "r0, r0, #0x10", Op::Sub));

        let e = arm(0xe1500001, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str(), e.op), ("cmp", "r0, r1", Op::Cmp));

        let f = arm(0xe12fff1e, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str(), f.flow), ("bx", "lr", Flow::Ret));

        let g = arm(0xeb000010, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.target, g.flow), ("bl", Some(0x1048), Flow::Call));

        let h = arm(0x0a000004, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.target, h.cond), ("beq", Some(0x1018), Some(Cond::Eq)));

        let i = arm(0xe3010234, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("movw", "r0, #0x1234"));

        let j = arm(0xe3410234, 0x1000);
        assert_eq!((j.mnemonic.as_str(), j.operands.as_str()), ("movt", "r0, #0x1234"));
    }

    #[test]
    fn decodesArmLoadsAndStack() {
        let a = arm(0xe5910010, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("ldr", "r0, [r1, #0x10]", Op::Mov));

        let b = arm(0xe58d0004, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str()), ("str", "r0, [sp, #0x4]"));

        let c = arm(0xe92d4010, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("push", "{r4, lr}", Op::Push));

        let d = arm(0xe8bd8010, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("pop", "{r4, pc}", Op::Pop));

        let e = arm(0xe59f0008, 0x1000);
        assert_eq!(e.memAddr, Some(0x1010));

        let f = arm(0xe0201293, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.op), ("mla", Op::Other));

        let g = arm(0xe0000291, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.operands.as_str(), g.op), ("mul", "r0, r1, r2", Op::Mul));
    }

    #[test]
    fn decodesThumbCore() {
        let a = thumb(0x2005, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op, a.size), ("movs", "r0, #5", Op::Mov, 2));

        let b = thumb(0x1888, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str(), b.op), ("adds", "r0, r1, r2", Op::Add));

        let c = thumb(0x4770, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.flow), ("bx", Flow::Ret));

        let d = thumb(0xb510, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("push", "{r4, lr}", Op::Push));

        let e = thumb(0xbd10, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str(), e.op), ("pop", "{r4, pc}", Op::Pop));

        let f = thumb(0x6848, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str()), ("ldr", "r0, [r1, #0x4]"));

        let g = thumb(0x4802, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.memAddr), ("ldr", Some(0x100c)));

        let h = thumb(0xd0fe, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.target, h.cond), ("beq", Some(0x1000), Some(Cond::Eq)));

        let i = thumb(0xbf00, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.op), ("nop", Op::Nop));

        let j = decodeThumb(&[0x00, 0xf0, 0x00, 0x80], 0x1000, false).unwrap();
        assert_eq!((j.mnemonic.as_str(), j.size, j.target, j.cond), ("beq.w", 4, Some(0x1004), Some(Cond::Eq)));
    }

    fn t2(hw1: u16, hw2: u16, addr: u64) -> Insn {
        let mut b = Vec::new();
        b.extend_from_slice(&hw1.to_le_bytes());
        b.extend_from_slice(&hw2.to_le_bytes());
        decodeThumb(&b, addr, false).unwrap()
    }

    #[test]
    fn decodesThumb2Branches() {
        let a = t2(0xf000, 0xf809, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.target, a.flow, a.op, a.size), ("bl", Some(0x1016), Flow::Call, Op::Call, 4));

        let b = t2(0xf000, 0xb807, 0x1004);
        assert_eq!((b.mnemonic.as_str(), b.target, b.flow, b.op), ("b.w", Some(0x1016), Flow::Jump, Op::Jmp));

        let c = t2(0xf000, 0x8005, 0x1008);
        assert_eq!((c.mnemonic.as_str(), c.target, c.flow, c.op, c.cond), ("beq.w", Some(0x1016), Flow::Cond, Op::Jcc, Some(Cond::Eq)));

        let d = t2(0xf040, 0x8003, 0x100c);
        assert_eq!((d.mnemonic.as_str(), d.target, d.cond), ("bne.w", Some(0x1016), Some(Cond::Ne)));

        let e = t2(0xf001, 0xe810, 0);
        assert_eq!((e.mnemonic.as_str(), e.target, e.flow), ("blx", Some(0x1024), Flow::Call));

        let f = t2(0xf7ff, 0xeffe, 0x1010);
        assert_eq!((f.mnemonic.as_str(), f.target), ("blx", Some(0x1010)));

        let g = arm(0x0b000010, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.target, g.flow, g.op, g.cond), ("bleq", Some(0x1048), Flow::Call, Op::Call, Some(Cond::Eq)));
    }

    #[test]
    fn decodesThumb2DataAndMemory() {
        let a = t2(0xf241, 0x2034, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str(), a.op), ("movw", "r0, #0x1234", Op::Mov));

        let b = t2(0xf2c5, 0x6078, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str()), ("movt", "r0, #0x5678"));

        let c = t2(0xeb01, 0x0002, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str(), c.op), ("add", "r0, r1, r2", Op::Add));

        let d = t2(0xebb0, 0x0f01, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str(), d.op), ("cmp", "r0, r1", Op::Cmp));

        let e = t2(0xf5b0, 0x7f80, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.operands.as_str(), e.op), ("cmp", "r0, #0x100", Op::Cmp));

        let f = t2(0xf50d, 0x7d80, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str(), f.op), ("add", "sp, sp, #0x100", Op::Add));

        let g = t2(0xf5ad, 0x7d80, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.operands.as_str(), g.op), ("sub", "sp, sp, #0x100", Op::Sub));

        let h = t2(0xea4f, 0x1051, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.operands.as_str(), h.op), ("lsr", "r0, r1, #5", Op::Shr));

        let i = t2(0xfa5f, 0xf081, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str(), i.op), ("uxtb", "r0, r1", Op::Movzx));
    }

    #[test]
    fn decodesThumb2MemoryAndStack() {
        let a = t2(0xf8d1, 0x0100, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.operands.as_str()), ("ldr", "r0, [r1, #0x100]"));

        let b = t2(0xf851, 0x0022, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.operands.as_str()), ("ldr", "r0, [r1, r2, lsl #2]"));

        let c = t2(0xf851, 0x0b04, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.operands.as_str()), ("ldr", "r0, [r1], #4"));

        let d = t2(0xf841, 0x0f04, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.operands.as_str()), ("str", "r0, [r1, #0x4]!"));

        let e = t2(0xf8df, 0x0100, 0x1000);
        assert_eq!((e.mnemonic.as_str(), e.memAddr), ("ldr", Some(0x1104)));

        let f = t2(0xe9d2, 0x0102, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.operands.as_str()), ("ldrd", "r0, r1, [r2, #0x8]"));

        let g = t2(0xe92d, 0x0ff0, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.ops.len(), g.op), ("push", 8, Op::Push));

        let h = t2(0xe8bd, 0x0ff0, 0x1000);
        assert_eq!((h.mnemonic.as_str(), h.op), ("pop", Op::Pop));

        let i = t2(0xfa91, 0xf081, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("rev.w", "r0, r1"));
    }

    #[test]
    fn decodesThumbMiscAndRejectsInvalid() {
        let a = thumb(0xb100, 0x1000);
        assert_eq!((a.mnemonic.as_str(), a.target, a.cond), ("cbz", Some(0x1004), Some(Cond::Cxz)));

        let b = thumb(0xb901, 0x1000);
        assert_eq!((b.mnemonic.as_str(), b.cond, b.operands.as_str()), ("cbnz", Some(Cond::Ne), "r1, 0x1004"));

        let c = thumb(0xb2c8, 0x1000);
        assert_eq!((c.mnemonic.as_str(), c.op), ("uxtb", Op::Movzx));

        let d = thumb(0xbf08, 0x1000);
        assert_eq!((d.mnemonic.as_str(), d.cond), ("iteq", Some(Cond::Eq)));

        let e = thumb(0xd0fe, 0x1000);
        assert_eq!(e.operands.as_str(), "0x1000");

        let f = thumb(0xe7fe, 0x1000);
        assert_eq!((f.mnemonic.as_str(), f.target, f.operands.as_str()), ("b", Some(0x1000), "0x1000"));

        let g = t2(0xffff, 0xffff, 0x1000);
        assert_eq!((g.mnemonic.as_str(), g.size, g.operands.as_str()), (".word", 4, "0xffffffff"));

        let h = t2(0xfb01, 0xf102, 0x1000);
        assert_eq!(h.mnemonic.as_str(), ".word");
        assert_eq!((g.flow, h.flow), (Flow::Halt, Flow::Halt));

        let i = thumb(0xb300, 0x1000);
        assert_eq!((i.mnemonic.as_str(), i.flow), (".word", Flow::Halt));

        let j = arm(0xf0000000, 0x1000);
        assert_eq!((j.mnemonic.as_str(), j.flow), (".word", Flow::Halt));

        assert!(decodeThumb(&[0x00, 0xf0], 0x1000, false).is_err());
    }
}

