use std::collections::{BTreeMap, HashMap};
use crate::arch::{Cond, Flow, Insn, Op, Operand, canonReg, decode};
use crate::bin::Parsed;
use crate::util::types::{EmuResult, EmuRun};
use super::Analysis;

const SENTINEL: u64 = 0xdeadbeef0000;

struct Machine<'a> {
    a: &'a Analysis,
    parsed: &'a Parsed,
    data: &'a [u8],
    arch: String,
    bits: u8,
    regs: HashMap<String, u64>,
    mem: HashMap<u64, u8>,
    zf: bool,
    cf: bool,
    sf: bool,
    of: bool,
    pf: bool,
    steps: u32,
    calls: Vec<String>,
    output: String,
    stop: Option<String>,
}

impl<'a> Machine<'a> {
    fn ptr(&self) -> u64 {
        if self.bits == 64 { 8 } else { 4 }
    }

    fn canon(&self, r: &str) -> String {
        canonReg(r, &self.arch, self.bits)
    }

    fn reg(&self, r: &str) -> u64 {
        let c = self.canon(r);

        if c == "xzr" || c == "wzr" {
            return 0;
        }

        self.regs.get(&c).copied().unwrap_or(0)
    }

    fn setReg(&mut self, r: &str, v: u64) {
        let c = self.canon(r);

        if c == "xzr" || c == "wzr" {
            return;
        }

        let old = self.regs.get(&c).copied().unwrap_or(0);
        let masked = if self.arch == "arm64" {
            if r.starts_with('w') { v & 0xffffffff } else { v }
        } else if self.arch == "x86-64" {
            match regBits(r) {
                8 => (old & !0xff) | (v & 0xff),
                16 => (old & !0xffff) | (v & 0xffff),
                32 => v & 0xffffffff,
                _ => v,
            }
        } else if self.arch == "x86" || self.arch == "arm" {
            v & 0xffffffff
        } else {
            v
        };
        self.regs.insert(c, masked);
    }

    fn readImage(&self, addr: u64, size: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(size);

        for i in 0..size {
            let a = addr.wrapping_add(i as u64);

            if let Some(b) = self.mem.get(&a) {
                out.push(*b);
                continue;
            }

            let sec = self.parsed.sectionAt(a)?;
            let delta = a - sec.address;

            if delta >= sec.rawSize {
                out.push(0);
                continue;
            }

            let pos = usize::try_from(sec.offset.saturating_add(delta)).ok()?;
            out.push(*self.data.get(pos)?);
        }

        Some(out)
    }

    fn readInt(&self, addr: u64, size: u8) -> Option<u64> {
        let n = match size { 1 => 1, 2 => 2, 4 => 4, _ => 8 };
        let bytes = self.readImage(addr, n)?;
        let mut v: u64 = 0;

        for (i, b) in bytes.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }

        Some(v)
    }

    fn writeInt(&mut self, addr: u64, size: u8, v: u64) {
        let n = match size { 1 => 1, 2 => 2, 4 => 4, _ => 8 };

        for i in 0..n {
            self.mem.insert(addr.wrapping_add(i as u64), ((v >> (8 * i)) & 0xff) as u8);
        }
    }

    fn readCstr(&self, addr: u64, max: usize) -> String {
        let mut s = String::new();

        for i in 0..max {
            let Some(b) = self.readImage(addr.wrapping_add(i as u64), 1).and_then(|v| v.first().copied()) else { break; };
            if b == 0 { break; }
            s.push(b as char);
        }

        s
    }
}

fn regBits(r: &str) -> u32 {
    match r {
        "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl" | "ah" | "bh" | "ch" | "dh"
        | "r8b" | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b" => 8,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp"
        | "r8w" | "r9w" | "r10w" | "r11w" | "r12w" | "r13w" | "r14w" | "r15w" => 16,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
        | "r8d" | "r9d" | "r10d" | "r11d" | "r12d" | "r13d" | "r14d" | "r15d" => 32,
        _ => 64,
    }
}

fn opBits(m: &Machine, op: &Operand) -> Option<u32> {
    if !matches!(m.arch.as_str(), "x86" | "x86-64") {
        return None;
    }
    match op {
        Operand::Reg(r) => Some(regBits(r).min(m.bits as u32 * 8)),
        Operand::Mem(mem) => Some(if mem.size == 0 { m.bits as u32 } else { mem.size as u32 * 8 }),
        _ => None,
    }
}

fn sext(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

pub fn emulate(data: &[u8], parsed: &Parsed, a: &Analysis, run: &EmuRun) -> EmuResult {
    let arch = parsed.arch.clone();
    let bits = parsed.bits;
    let mut m = Machine {
        a, parsed, data, arch: arch.clone(), bits, regs: HashMap::new(), mem: HashMap::new(),
        zf: false, cf: false, sf: false, of: false, pf: false, steps: 0, calls: Vec::new(), output: String::new(), stop: None,
    };

    let argRegs: Vec<String> = match arch.as_str() {
        "x86-64" => if parsed.format.starts_with("PE") { vec!["rcx".into(), "rdx".into(), "r8".into(), "r9".into()] } else { vec!["rdi".into(), "rsi".into(), "rdx".into(), "rcx".into(), "r8".into(), "r9".into()] },
        "arm64" => (0..8).map(|i| format!("x{}", i)).collect(),
        _ => Vec::new(),
    };
    let ptr = m.ptr();
    let spReg = match arch.as_str() { "x86-64" => "rsp", "x86" => "esp", _ => "sp" };
    let sp0 = 0x7fff0000u64;
    m.regs.insert(spReg.into(), sp0);

    if !argRegs.is_empty() {
        for (i, v) in run.args.iter().enumerate() {
            if let Some(r) = argRegs.get(i) {
                m.regs.insert(r.clone(), *v);
            }
        }
    } else {
        // stack args for cdecl / arm32: [sp+ptr] onwards
        let base = sp0 + if arch == "x86" { ptr } else { 0 };
        for (i, v) in run.args.iter().enumerate() {
            let addr = base + i as u64 * ptr;
            m.writeInt(addr, ptr as u8, *v);
        }
    }

    // sentinel return address
    let sentinel = if bits == 64 { SENTINEL } else { SENTINEL & 0xffff_ffff };
    m.regs.insert(spReg.into(), sp0 - ptr);
    m.writeInt(sp0 - ptr, ptr as u8, sentinel);

    let mut pc = run.start;
    let maxSteps = run.maxSteps.max(1).min(2_000_000);
    let retReg = match arch.as_str() { "arm64" => "x0".to_string(), "arm" => "r0".to_string(), "x86-64" => "rax".to_string(), _ => "eax".to_string() };

    loop {
        if pc == sentinel {
            m.stop = Some("returned".into());
            break;
        }

        if m.steps >= maxSteps {
            m.stop = Some("stepLimit".into());
            break;
        }

        if !parsed.sectionAt(pc).map(|s| s.executable).unwrap_or(false) {
            m.stop = Some("outsideCode".into());
            break;
        }

        let Some(off) = parsed.vaToOffset(pc) else {
            m.stop = Some("outsideCode".into());
            break;
        };
        let start = off as usize;

        if start >= data.len() {
            m.stop = Some("outsideCode".into());
            break;
        }

        let thumb = arch == "arm" && (pc & 1) == 1;
        let Ok(insn) = decode(&arch, bits, thumb, &data[start..], pc) else {
            m.stop = Some("decodeError".into());
            break;
        };

        m.steps += 1;
        let size = insn.size as u64;

        match execInsn(&mut m, &insn, &retReg) {
            Step::Next => {
                pc = pc.wrapping_add(size);
            }
            Step::Jump(t) => {
                pc = t;
            }
            Step::Stop(reason) => {
                m.stop = Some(reason);
                break;
            }
        }

        if m.stop.is_some() {
            break;
        }
    }

    let stopped = m.stop.clone().unwrap_or_else(|| "stepLimit".into());
    let value = m.regs.get(&retReg).copied().unwrap_or(0);

    EmuResult {
        stopped,
        steps: m.steps,
        address: pc,
        value,
        flags: BTreeMap::from([("ZF".to_string(), m.zf), ("CF".to_string(), m.cf), ("SF".to_string(), m.sf), ("OF".to_string(), m.of), ("PF".to_string(), m.pf)]),
        output: m.output,
        calls: m.calls,
    }
}

enum Step {
    Next,
    Jump(u64),
    Stop(String),
}

fn evalMem(m: &Machine, mem: &crate::arch::MemRef) -> u64 {
    if let Some(abs) = mem.abs {
        if mem.base.is_none() || mem.base.as_deref() == Some("rip") || mem.base.as_deref() == Some("pc") {
            return abs;
        }
    }

    let mut addr: u64 = 0;

    if let Some(base) = &mem.base {
        addr = m.reg(base);
    }

    if let Some(index) = &mem.index {
        addr = addr.wrapping_add(m.reg(index).wrapping_mul(mem.scale.max(1) as u64));
    }

    addr.wrapping_add(mem.disp as u64)
}

fn targetOf(m: &Machine, insn: &Insn) -> Option<u64> {
    if let Some(t) = insn.target {
        return Some(t);
    }

    let mem = insn.memory()?;
    let addr = evalMem(m, mem);
    let v = m.readInt(addr, mem.size)?;

    Some(v)
}

fn execInsn(m: &mut Machine, insn: &Insn, retReg: &str) -> Step {
    let ops = &insn.ops;

    let readOp = |m: &Machine, op: &Operand| -> u64 {
        match op {
            Operand::Reg(r) => m.reg(r),
            Operand::Imm(v) => *v as u64,
            Operand::Mem(mem) => {
                let addr = evalMem(m, mem);
                m.readInt(addr, mem.size).unwrap_or(0)
            }
        }
    };

    let writeOp = |m: &mut Machine, op: &Operand, v: u64| {
        match op {
            Operand::Reg(r) => m.setReg(r, v),
            Operand::Mem(mem) => {
                let addr = evalMem(m, mem);
                m.writeInt(addr, mem.size, v);
            }
            _ => {}
        }
    };

    let setFlags = |m: &mut Machine, a: u64, b: u64, r: u64, sub: bool, bits: u32| {
        let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let r = r & mask;
        m.zf = r == 0;
        m.sf = (r >> (bits - 1)) & 1 != 0;
        let sa = sext(a & mask, bits);
        let sb = sext(b & mask, bits);
        let sr = sext(r, bits);
        m.cf = if sub { (a & mask) < (b & mask) } else { (a as u128 + b as u128) > mask as u128 };
        m.of = if sub { (sa - sb) != sr } else { (sa + sb) != sr };
        m.pf = (r as u8).count_ones() % 2 == 0;
    };

    let cond = |m: &Machine, c: Cond| -> bool {
        match c {
            Cond::Eq => m.zf,
            Cond::Ne => !m.zf,
            Cond::Lt => m.sf != m.of,
            Cond::Le => m.zf || (m.sf != m.of),
            Cond::Gt => !m.zf && (m.sf == m.of),
            Cond::Ge => m.sf == m.of,
            Cond::B => m.cf,
            Cond::Be => m.cf || m.zf,
            Cond::A => !m.cf && !m.zf,
            Cond::Ae => !m.cf,
            Cond::S => m.sf,
            Cond::Ns => !m.sf,
            Cond::O => m.of,
            Cond::No => !m.of,
            Cond::P => m.pf,
            Cond::Np => !m.pf,
            Cond::Cxz => false,
            Cond::Al => true,
        }
    };

    let findImport = |m: &Machine, target: Option<u64>| -> Option<String> {
        let t = target?;

        if let Some(n) = m.a.importsBySlot.get(&t) {
            return Some(n.clone());
        }

        if let Some(&i) = m.a.funcsByStart.get(&t) {
            let f = &m.a.functions[i];

            if let Some(n) = &f.thunkName {
                return Some(n.clone());
            }

            if f.isThunk { return None; }
        }

        None
    };

    match insn.flow {
        Flow::Call => {
            let slotImport = insn.memAddr.and_then(|s| m.a.importsBySlot.get(&s).cloned());
            let target = if let Some(t) = insn.target {
                Some(t)
            } else if insn.memAddr.is_some() {
                None
            } else if let Some(Operand::Reg(r)) = ops.first() {
                Some(m.reg(r))
            } else if let Some(Operand::Mem(mem)) = ops.first() {
                let addr = evalMem(m, mem);
                m.readInt(addr, mem.size)
            } else {
                None
            };
            let importName = slotImport.or_else(|| target.and_then(|t| findImport(m, Some(t))));
            let name = importName.clone()
                .or_else(|| target.and_then(|t| m.a.labels.get(&t).cloned()))
                .or_else(|| target.filter(|t| m.parsed.sectionAt(*t).map(|s| s.executable).unwrap_or(false)).map(|t| format!("sub_{:x}", t)));

            if let Some(n) = name.clone() {
                m.calls.push(n.clone());

                // known library behaviors useful for emulation
                let cut = n.to_ascii_lowercase();
                let cut = cut.rsplit('!').next().unwrap_or("").to_string();

                if cut == "strlen" || cut == "lstrlena" {
                    let s = m.readCstr(m.reg(argRegOf(m, 0)), 256);
                    m.setReg(retReg, s.len() as u64);
                    return Step::Next;
                }
            }

            if importName.is_some() {
                // imported library function without a model: assume it returns 0
                m.setReg(retReg, 0);
                return Step::Next;
            }

            return match target {
                Some(t) if m.parsed.sectionAt(t).map(|s| s.executable).unwrap_or(false) => {
                    let ret = insn.next();
                    let sp = m.reg(spRegOf(m)).wrapping_sub(m.ptr());
                    m.setReg(spRegOf(m), sp);
                    m.writeInt(sp, m.ptr() as u8, ret);
                    Step::Jump(t)
                }
                _ => {
                    // unknown indirect call: treat as returning 0
                    m.setReg(retReg, 0);
                    Step::Next
                }
            };
        }
        Flow::Ret => {
            let sp = m.reg(spRegOf(m));
            let target = m.readInt(sp, m.ptr() as u8).unwrap_or(SENTINEL);
            let imm = match ops.first() {
                Some(Operand::Imm(v)) => *v as u64,
                _ => 0,
            };
            m.setReg(spRegOf(m), sp.wrapping_add(m.ptr()).wrapping_add(imm));
            return Step::Jump(target);
        }
        Flow::Jump => {
            if let Some(n) = insn.memAddr.and_then(|s| m.a.importsBySlot.get(&s).cloned()) {
                m.calls.push(n);
                return Step::Stop("tailCall".into());
            }

            return match targetOf(m, insn) {
                Some(t) => {
                    if let Some(n) = findImport(m, Some(t)) {
                        m.calls.push(n);
                        return Step::Stop("tailCall".into());
                    }

                    Step::Jump(t)
                }
                None => Step::Stop("invalidJump".into()),
            };
        }
        Flow::Cond => {
            let taken = match insn.mnemonic.as_str() {
                "cbz" => ops.first().map(|o| readOp(m, o) == 0).unwrap_or(false),
                "cbnz" => ops.first().map(|o| readOp(m, o) != 0).unwrap_or(false),
                "tbz" => ops.first().map(|o| {
                    let bit = match ops.get(1) { Some(Operand::Imm(v)) => *v as u32, _ => 0 };
                    (readOp(m, o) >> bit) & 1 == 0
                }).unwrap_or(false),
                "tbnz" => ops.first().map(|o| {
                    let bit = match ops.get(1) { Some(Operand::Imm(v)) => *v as u32, _ => 0 };
                    (readOp(m, o) >> bit) & 1 != 0
                }).unwrap_or(false),
                "jrcxz" => m.reg("rcx") == 0,
                "jecxz" => m.reg("ecx") == 0,
                "loop" | "loope" | "loopne" => {
                    let (rc, mask) = if m.arch == "x86-64" && m.bits == 64 { ("rcx", u64::MAX) } else { ("ecx", 0xffff_ffff) };
                    let v = m.reg(rc).wrapping_sub(1) & mask;
                    m.setReg(rc, v);
                    let z = if insn.mnemonic == "loope" { m.zf } else if insn.mnemonic == "loopne" { !m.zf } else { true };
                    v != 0 && z
                }
                _ => insn.cond.map(|c| cond(m, c)).unwrap_or(false),
            };

            return if taken {
                match insn.target {
                    Some(t) => Step::Jump(t),
                    None => Step::Next,
                }
            } else {
                Step::Next
            };
        }
        Flow::Halt => return Step::Stop("halt".into()),
        Flow::Indirect => {
            let target = if let Some(Operand::Reg(r)) = ops.first() { Some(m.reg(r)) } else { targetOf(m, insn) };

            if let Some(t) = target {
                if let Some(n) = findImport(m, Some(t)) {
                    m.calls.push(n);
                    return Step::Stop("tailCall".into());
                }

                if m.parsed.sectionAt(t).map(|s| s.executable).unwrap_or(false) {
                    return Step::Jump(t);
                }
            }

            return Step::Stop("indirectJump".into());
        }
        Flow::Next => {}
    }

    if insn.flow != Flow::Next {
        return Step::Next;
    }

    match insn.op {
        Op::Nop => {}
        Op::Mov | Op::Movsx | Op::Movzx => {
            if ops.len() >= 2 {
                if let Operand::Mem(mem) = &ops[0] {
                    let v = readOp(m, &ops[1]);
                    let addr = evalMem(m, mem);
                    m.writeInt(addr, mem.size, v);
                } else {
                    let mut v = readOp(m, &ops[1]);

                    if insn.op == Op::Movsx || insn.op == Op::Movzx {
                        let srcBits = match &ops[1] {
                            Operand::Reg(r) => regBits(r),
                            Operand::Mem(mem) => if mem.size == 0 { 8 } else { mem.size as u32 * 8 },
                            _ => 0,
                        };
                        if srcBits > 0 && srcBits < 64 {
                            if insn.op == Op::Movsx {
                                v = sext(v, srcBits) as u64;
                            } else {
                                v &= (1u64 << srcBits) - 1;
                            }
                        }
                    }

                    writeOp(m, &ops[0], v);
                }
            }
        }
        Op::Lea => {
            if ops.len() >= 2 {
                if let Operand::Mem(mem) = &ops[1] {
                    let addr = evalMem(m, mem);
                    writeOp(m, &ops[0], addr);
                }
            }
        }
        Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Adc | Op::Sbb => {
            if ops.len() >= 2 {
                let (a, b) = if ops.len() >= 3 { (readOp(m, &ops[1]), readOp(m, &ops[2])) } else { (readOp(m, &ops[0]), readOp(m, &ops[1])) };
                let carry = if insn.op == Op::Adc { m.cf as u64 } else if insn.op == Op::Sbb { m.cf as u64 } else { 0 };
                let r = match insn.op {
                    Op::Add | Op::Adc => a.wrapping_add(b).wrapping_add(carry),
                    Op::Sub | Op::Sbb => a.wrapping_sub(b).wrapping_sub(carry),
                    Op::And => a & b,
                    Op::Or => a | b,
                    Op::Xor => a ^ b,
                    Op::Shl => a << (b & 63),
                    Op::Shr => a >> (b & 63),
                    Op::Sar => ((a as i64) >> (b & 63)) as u64,
                    _ => 0,
                };
                let sub = matches!(insn.op, Op::Sub | Op::Sbb);
                let width = opBits(m, &ops[0]).unwrap_or(if m.bits == 64 && (m.arch == "x86-64" || m.arch == "arm64") { 64 } else { 32 });
                setFlags(m, a, b, r, sub, width);
                writeOp(m, &ops[0], r);
            }
        }
        Op::Inc | Op::Dec => {
            if let Some(op) = ops.first() {
                let a = readOp(m, op);
                let r = if insn.op == Op::Inc { a.wrapping_add(1) } else { a.wrapping_sub(1) };
                let oldCf = m.cf;
                let width = opBits(m, op).unwrap_or(if m.bits == 64 { 64 } else { 32 });
                setFlags(m, a, 1, r, insn.op == Op::Dec, width);
                m.cf = oldCf;
                writeOp(m, op, r);
            }
        }
        Op::Neg | Op::Not => {
            if let Some(op) = ops.first() {
                let a = readOp(m, op);
                let r = if insn.op == Op::Neg { 0u64.wrapping_sub(a) } else { !a };
                if insn.op == Op::Neg {
                    let width = opBits(m, op).unwrap_or(if m.bits == 64 { 64 } else { 32 });
                    setFlags(m, 0, a, r, true, width);
                }
                writeOp(m, op, r);
            }
        }
        Op::Mul | Op::Imul => {
            if ops.len() == 1 {
                let a = readOp(m, &ops[0]);
                let r = m.reg(&retReg.to_string()).wrapping_mul(a);
                m.setReg(retReg, r);
            } else if ops.len() >= 2 {
                let a = readOp(m, &ops[0]);
                let b = readOp(m, &ops[1]);
                let c = if ops.len() >= 3 { readOp(m, &ops[2]) } else { 1 };
                let r = if ops.len() >= 3 { b.wrapping_mul(c) } else { a.wrapping_mul(b) };
                writeOp(m, &ops[0], r);
            }
        }
        Op::Cmp | Op::Test => {
            if ops.len() >= 2 {
                let a = readOp(m, &ops[0]);
                let b = readOp(m, &ops[1]);
                let r = if insn.op == Op::Test { a & b } else { a.wrapping_sub(b) };
                let width = opBits(m, &ops[0]).unwrap_or(if m.bits == 64 && (m.arch == "x86-64" || m.arch == "arm64") { 64 } else { 32 });
                setFlags(m, a, b, r, insn.op == Op::Cmp, width);
            }
        }
        Op::Push => {
            if let Some(op) = ops.first() {
                let v = readOp(m, op);
                let sp = m.reg(spRegOf(m)).wrapping_sub(m.ptr());
                m.setReg(spRegOf(m), sp);
                m.writeInt(sp, m.ptr() as u8, v);
            }
        }
        Op::Pop => {
            if let Some(op) = ops.first() {
                let sp = m.reg(spRegOf(m));
                let v = m.readInt(sp, m.ptr() as u8).unwrap_or(0);
                m.setReg(spRegOf(m), sp.wrapping_add(m.ptr()));
                writeOp(m, op, v);
            }
        }
        Op::Cmov => {
            if ops.len() >= 2 {
                let c = insn.cond;
                let take = c.map(|c| cond(m, c)).unwrap_or(false);

                if take {
                    let v = readOp(m, &ops[1]);
                    writeOp(m, &ops[0], v);
                }
            }
        }
        Op::Setcc => {
            if let Some(op) = ops.first() {
                let v = insn.cond.map(|c| cond(m, c) as u64).unwrap_or(0);
                writeOp(m, op, v);
            }
        }
        Op::Xchg => {
            if ops.len() >= 2 {
                let a = readOp(m, &ops[0]);
                let b = readOp(m, &ops[1]);
                writeOp(m, &ops[0], b);
                writeOp(m, &ops[1], a);
            }
        }
        Op::Simd => {}
        Op::Div => {
            if ops.len() >= 3 {
                let a = readOp(m, &ops[1]);
                let d = readOp(m, &ops[2]).max(1);
                writeOp(m, &ops[0], a / d);
            } else if matches!(m.arch.as_str(), "x86" | "x86-64") {
                if let Some(op) = ops.first() {
                    let d = readOp(m, op).max(1);
                    let n = m.reg("rax");
                    m.setReg("rax", n / d);
                    m.setReg("rdx", n % d);
                }
            }
        }
        Op::Intrinsic => {
            match insn.mnemonic.as_str() {
                "bswap" => {
                    if let Some(op) = ops.first() {
                        let v = readOp(m, op);
                        let r = match op {
                            Operand::Reg(name) => {
                                if name.starts_with('e') { (v as u32).swap_bytes() as u64 }
                                else if name.len() >= 2 && name.ends_with('d') { (v as u32).swap_bytes() as u64 }
                                else { v.swap_bytes() }
                            }
                            _ => v.swap_bytes(),
                        };
                        writeOp(m, op, r);
                    }
                }
                "popcnt" => {
                    if ops.len() >= 2 {
                        let v = readOp(m, &ops[1]);
                        writeOp(m, &ops[0], v.count_ones() as u64);
                    }
                }
                "bsf" | "tzcnt" => {
                    if ops.len() >= 2 {
                        let v = readOp(m, &ops[1]);
                        writeOp(m, &ops[0], if v == 0 { 0 } else { v.trailing_zeros() as u64 });
                    }
                }
                "bsr" => {
                    if ops.len() >= 2 {
                        let v = readOp(m, &ops[1]);
                        let bits = opBits(m, &ops[0]).unwrap_or(64);
                        writeOp(m, &ops[0], if v == 0 { 0 } else { (bits as u64 - 1) - (v & if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }).leading_zeros() as u64 + (64 - bits) as u64 });
                    }
                }
                "lzcnt" => {
                    if ops.len() >= 2 {
                        let v = readOp(m, &ops[1]);
                        let bits = opBits(m, &ops[0]).unwrap_or(64);
                        let masked = if bits >= 64 { v } else { v & ((1u64 << bits) - 1) };
                        writeOp(m, &ops[0], if masked == 0 { bits as u64 } else { masked.leading_zeros() as u64 - (64 - bits) as u64 });
                    }
                }
                "cbw" => {
                    let v = m.reg("al");
                    m.setReg("ax", sext(v & 0xff, 8) as u16 as u64);
                }
                "cwde" => {
                    let v = m.reg("ax");
                    m.setReg("eax", sext(v & 0xffff, 16) as u32 as u64);
                }
                "cdqe" => {
                    let v = m.reg("eax");
                    m.setReg("rax", sext(v & 0xffff_ffff, 32) as u64);
                }
                "cdq" | "cqo" | "cwd" => {
                    let v = m.reg("rax") as i64;
                    m.setReg("rdx", if v < 0 { u64::MAX } else { 0 });
                }
                "clc" => m.cf = false,
                "stc" => m.cf = true,
                "cmc" => m.cf = !m.cf,
                "xchg" => {}
                "xadd" => {
                    if ops.len() >= 2 {
                        let a = readOp(m, &ops[0]);
                        let b = readOp(m, &ops[1]);
                        writeOp(m, &ops[0], a.wrapping_add(b));
                        if let Operand::Reg(r) = &ops[1] {
                            m.setReg(r, a);
                        }
                    }
                }
                "cmpxchg" => {
                    if ops.len() >= 2 {
                        let accName = if m.arch == "x86" { "eax" } else { "rax" };
                        let acc = m.reg(accName);
                        let dst = readOp(m, &ops[0]);
                        if acc == dst {
                            let src = readOp(m, &ops[1]);
                            writeOp(m, &ops[0], src);
                        } else {
                            m.setReg(accName, dst);
                        }
                    }
                }
                "xlatb" => {}
                _ => {}
            }
        }
                _ => {}
    }

    Step::Next
}

fn spRegOf(m: &Machine) -> &'static str {
    match m.arch.as_str() {
        "x86-64" => "rsp",
        "x86" => "esp",
        _ => "sp",
    }
}

fn argRegOf(m: &Machine, i: usize) -> &'static str {
    match m.arch.as_str() {
        "x86-64" => {
            if m.parsed.format.starts_with("PE") {
                ["rcx", "rdx", "r8", "r9"][i.min(3)]
            } else {
                ["rdi", "rsi", "rdx", "rcx", "r8", "r9"][i.min(5)]
            }
        }
        "arm64" => ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"][i.min(7)],
        _ => ["r0", "r1", "r2", "r3"][i.min(3)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;
    use crate::util::types::EmuRun;

    fn run(code: &[u8]) -> EmuResult {
        let s = Session::fromBytes("raw.bin", "raw.bin", code.to_vec()).unwrap();
        s.emulate(&EmuRun { start: 0, args: vec![], maxSteps: 1000 })
    }

    #[test]
    fn jrcxzTestsRcxNotZeroFlag() {
        // mov eax,1; jrcxz +5; mov eax,2; ret
        let r = run(&[0xB8, 1, 0, 0, 0, 0xE3, 0x05, 0xB8, 2, 0, 0, 0, 0xC3]);
        assert_eq!(r.stopped, "returned");
        assert_eq!(r.value, 1);
    }

    #[test]
    fn loopDecrementsRcx() {
        // mov ecx,2; loop -2; mov eax,42; ret
        let r = run(&[0xB9, 2, 0, 0, 0, 0xE2, 0xFE, 0xB8, 42, 0, 0, 0, 0xC3]);
        assert_eq!(r.stopped, "returned");
        assert_eq!(r.value, 42);
        assert_eq!(r.steps, 5);
    }

    #[test]
    fn movzxAndMovsxUseSourceWidth() {
        // mov ebx,0x1234; movzx eax,bx; ret
        let r = run(&[0xBB, 0x34, 0x12, 0, 0, 0x0F, 0xB7, 0xC3, 0xC3]);
        assert_eq!(r.value, 0x1234);
        // mov ebx,0xFFFC; movsx eax,bx; ret
        let r = run(&[0xBB, 0xFC, 0xFF, 0, 0, 0x0F, 0xBF, 0xC3, 0xC3]);
        assert_eq!(r.value, 0xffff_fffc);
    }
}
