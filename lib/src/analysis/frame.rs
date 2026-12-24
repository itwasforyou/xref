use std::collections::{HashSet, VecDeque};
use crate::arch::{Flow, Insn, MemRef, Op, Operand, canonReg};
use crate::bin::Parsed;
use super::{Frame, Function};

pub fn spReg(arch: &str, _bits: u8) -> &'static str {
    match arch {
        "x86-64" => "rsp",
        "x86" => "esp",
        "arm64" | "arm" => "sp",
        _ => "sp",
    }
}

pub fn fpReg(arch: &str, _bits: u8) -> &'static str {
    match arch {
        "x86-64" => "rbp",
        "x86" => "ebp",
        "arm64" => "x29",
        "arm" => "r11",
        _ => "fp",
    }
}

pub fn retReg(arch: &str, bits: u8) -> &'static str {
    match arch {
        "x86-64" => "rax",
        "x86" => "eax",
        "arm64" => "x0",
        "arm" => "r0",
        _ => if bits == 64 { "rax" } else { "eax" },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct StackState {
    pub sp: Option<i64>,
    pub fp: Option<i64>,
}

fn join(a: StackState, b: StackState) -> StackState {
    StackState {
        sp: if a.sp == b.sp { a.sp } else { None },
        fp: if a.fp == b.fp { a.fp } else { None },
    }
}

fn parseImmText(s: &str) -> Option<i64> {
    let t = s.trim().trim_start_matches('#').trim();

    if let Some(hex) = t.strip_prefix("-0x") {
        return i64::from_str_radix(hex, 16).ok().map(|v| -v);
    }

    if let Some(hex) = t.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16).ok();
    }

    t.parse::<i64>().ok()
}

pub fn memWriteback(insn: &Insn, arch: &str) -> Option<i64> {
    if arch != "arm64" {
        return None;
    }

    let Some(m) = insn.ops.iter().find_map(|o| if let Operand::Mem(m) = o { Some(m) } else { None }) else { return None; };
    let text = &insn.operands;

    if text.contains('!') {
        if m.disp == 0 {
            return None;
        }

        return Some(m.disp);
    }

    let pos = text.rfind("], ")?;
    let d = parseImmText(&text[pos + 3..])?;

    if d == 0 { None } else { Some(d) }
}

fn memCoord(m: &MemRef, st: StackState, arch: &str, bits: u8) -> Option<i64> {
    if m.index.is_some() {
        return None;
    }

    let base = m.base.as_ref()?;
    let b = canonReg(base, arch, bits);

    if b == spReg(arch, bits) {
        st.sp.map(|sp| sp + m.disp)
    } else if b == fpReg(arch, bits) || (arch == "arm" && (b == "r11" || b == "r7")) {
        st.fp.map(|fp| fp + m.disp)
    } else {
        None
    }
}

fn transfer(insn: &Insn, state: StackState, arch: &str, bits: u8) -> StackState {
    let sp = spReg(arch, bits);
    let fp = fpReg(arch, bits);
    let ptr: i64 = if bits == 64 { 8 } else { 4 };
    let mut st = state;
    let ops = &insn.ops;

    match arch {
        "x86-64" | "x86" => match insn.op {
            Op::Push => {
                if let Some(s) = st.sp.as_mut() {
                    *s -= ptr;
                }
            }
            Op::Pop => {
                if let Some(s) = st.sp.as_mut() {
                    *s += ptr;
                }

                // Popping rbp restores the caller's value: the frame pointer
                // delta no longer applies. Popping rsp makes sp unknown.
                if let Some(Operand::Reg(r)) = ops.first() {
                    let c = canonReg(r, arch, bits);

                    if c == fp {
                        st.fp = None;
                    } else if c == sp {
                        st.sp = None;
                    }
                }
            }
            Op::Mov => {
                if let Some(Operand::Reg(d)) = ops.get(0) {
                    let dc = canonReg(d, arch, bits);
                    let sc = match ops.get(1) {
                        Some(Operand::Reg(s)) => Some(canonReg(s, arch, bits)),
                        _ => None,
                    };

                    if dc == fp && sc.as_deref() == Some(sp) {
                        st.fp = st.sp;
                    } else if dc == sp && sc.as_deref() == Some(fp) {
                        st.sp = st.fp;
                    } else if dc == sp && sc.as_deref() != Some(sp) {
                        st.sp = None;
                    } else if dc == fp && sc.as_deref() != Some(fp) {
                        st.fp = None;
                    }
                }
            }
            Op::Lea => {
                if let (Some(Operand::Reg(d)), Some(Operand::Mem(m))) = (ops.get(0), ops.get(1)) {
                    let dc = canonReg(d, arch, bits);

                    if m.index.is_none() {
                        if let Some(base) = &m.base {
                            let bc = canonReg(base, arch, bits);
                            let value = if bc == sp {
                                st.sp.map(|s| s + m.disp)
                            } else if bc == fp {
                                st.fp.map(|f| f + m.disp)
                            } else {
                                None
                            };

                            if dc == sp {
                                st.sp = value;
                            } else if dc == fp {
                                st.fp = value;
                            }
                        } else if dc == sp || dc == fp {
                            let value = m.abs.map(|a| a as i64);

                            if dc == sp {
                                st.sp = value;
                            } else {
                                st.fp = value;
                            }
                        }
                    } else if dc == sp || dc == fp {
                        if dc == sp {
                            st.sp = None;
                        } else {
                            st.fp = None;
                        }
                    }
                }
            }
            Op::Add | Op::Sub => {
                let sign: i64 = if insn.op == Op::Add { 1 } else { -1 };

                if let Some(Operand::Reg(d)) = ops.get(0) {
                    let dc = canonReg(d, arch, bits);
                    let imm = match (ops.get(1), ops.get(2)) {
                        (Some(Operand::Imm(v)), _) => Some(*v),
                        (Some(Operand::Reg(s)), Some(Operand::Imm(v))) if canonReg(s, arch, bits) == sp || canonReg(s, arch, bits) == fp => Some(*v),
                        _ => None,
                    };
                    let base = match (ops.get(1), ops.get(2)) {
                        (Some(Operand::Reg(s)), Some(Operand::Imm(_))) => Some(canonReg(s, arch, bits)),
                        _ if ops.len() == 2 => Some(dc.clone()),
                        _ => None,
                    };

                    if let (Some(v), Some(baseReg)) = (imm, base) {
                        let delta = sign * v;

                        if dc == sp {
                            if baseReg == sp {
                                if let Some(s) = st.sp.as_mut() {
                                    *s += delta;
                                }
                            } else if baseReg == fp {
                                st.sp = st.fp.map(|f| f + delta);
                            }
                        } else if dc == fp {
                            if baseReg == sp {
                                st.fp = st.sp.map(|s| s + delta);
                            } else if baseReg == fp {
                                if let Some(f) = st.fp.as_mut() {
                                    *f += delta;
                                }
                            }
                        }
                    } else if dc == sp {
                        // `sub rsp, rax` (dynamic allocation), `and rsp, -16`
                        // and similar: the resulting sp is unknown.
                        st.sp = None;
                    } else if dc == fp {
                        st.fp = None;
                    }
                }
            }
            Op::Intrinsic | Op::Other => match insn.mnemonic.as_str() {
                "leave" => {
                    // leave = mov rsp, rbp; pop rbp
                    st.sp = st.fp.map(|f| f + ptr);
                    st.fp = None;
                }
                "enter" => {
                    if let (Some(Operand::Imm(frame)), Some(Operand::Imm(level))) = (ops.get(0), ops.get(1)) {
                        let lv = (*level as i64) & 0x1f;
                        // Level 0 pushes rbp once; level L > 0 pushes rbp, L-1
                        // frame links and the new frame pointer (L+1 pushes).
                        // rbp always points just past the first pushed rbp.
                        let pushes = if lv == 0 { 1 } else { lv + 1 };
                        let fp = st.sp.map(|s| s - ptr);
                        st.sp = st.sp.map(|s| s - ptr * pushes - *frame);
                        st.fp = fp;
                    } else {
                        st.sp = None;
                        st.fp = None;
                    }
                }
                _ => {}
            },
            Op::Xchg => {
                for op in ops {
                    if let Operand::Reg(r) = op {
                        let c = canonReg(r, arch, bits);

                        if c == sp {
                            st.sp = None;
                        } else if c == fp {
                            st.fp = None;
                        }
                    }
                }
            }
            _ => {}
        },
        "arm64" => {
            let isSpPair = matches!(insn.mnemonic.as_str(), "stp" | "ldp" | "ldpsw");

            if isSpPair {
                if let Some(Operand::Mem(m)) = ops.get(2) {
                    if let Some(base) = &m.base {
                        let bc = canonReg(base, arch, bits);

                        if bc == sp || bc == fp {
                            if let Some(delta) = memWriteback(insn, arch) {
                                if bc == sp {
                                    if let Some(s) = st.sp.as_mut() {
                                        *s += delta;
                                    }
                                } else if bc == fp {
                                    if let Some(f) = st.fp.as_mut() {
                                        *f += delta;
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                if let Some(m) = ops.iter().find_map(|o| if let Operand::Mem(m) = o { Some(m) } else { None }) {
                    if let Some(base) = &m.base {
                        let bc = canonReg(base, arch, bits);

                        if bc == sp || bc == fp {
                            if let Some(delta) = memWriteback(insn, arch) {
                                if bc == sp {
                                    if let Some(s) = st.sp.as_mut() {
                                        *s += delta;
                                    }
                                } else if let Some(f) = st.fp.as_mut() {
                                    *f += delta;
                                }
                            }
                        }
                    }
                }
            }

            match insn.op {
                Op::Mov => {
                    if let (Some(Operand::Reg(d)), Some(Operand::Reg(s))) = (ops.get(0), ops.get(1)) {
                        let dc = canonReg(d, arch, bits);
                        let sc = canonReg(s, arch, bits);

                        if dc == fp && sc == sp {
                            st.fp = st.sp;
                        } else if dc == sp && sc == fp {
                            st.sp = st.fp;
                        } else if dc == sp && sc != sp {
                            st.sp = None;
                        }
                    }
                }
                Op::Add | Op::Sub => {
                    let sign: i64 = if insn.op == Op::Add { 1 } else { -1 };

                    if let (Some(Operand::Reg(d)), Some(Operand::Reg(s)), Some(Operand::Imm(v))) = (ops.get(0), ops.get(1), ops.get(2)) {
                        let dc = canonReg(d, arch, bits);
                        let sc = canonReg(s, arch, bits);
                        let delta = sign * v;

                        if dc == sp {
                            if sc == sp {
                                if let Some(cur) = st.sp.as_mut() {
                                    *cur += delta;
                                }
                            } else if sc == fp {
                                st.sp = st.fp.map(|f| f + delta);
                            }
                        } else if dc == fp {
                            if sc == sp {
                                st.fp = st.sp.map(|s| s + delta);
                            } else if sc == fp {
                                if let Some(f) = st.fp.as_mut() {
                                    *f += delta;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        "arm" => match insn.op {
            Op::Push | Op::Pop => {
                let count = ops.iter().filter(|o| matches!(o, Operand::Reg(_))).count() as i64;
                let delta = count * 4;

                if let Some(s) = st.sp.as_mut() {
                    if insn.op == Op::Push {
                        *s -= delta;
                    } else {
                        *s += delta;
                    }
                }
            }
            Op::Mov => {
                if let (Some(Operand::Reg(d)), Some(Operand::Reg(s))) = (ops.get(0), ops.get(1)) {
                    let dc = canonReg(d, arch, bits);
                    let sc = canonReg(s, arch, bits);
                    let isFp = |c: &str| c == fp || c == "r7" || c == "r11";

                    if isFp(&dc) && sc == sp {
                        st.fp = st.sp;
                    } else if dc == sp && isFp(&sc) {
                        st.sp = st.fp;
                    } else if dc == sp && sc != sp {
                        st.sp = None;
                    } else if isFp(&dc) && sc != sp {
                        st.fp = None;
                    }
                }
            }
            Op::Add | Op::Sub => {
                let sign: i64 = if insn.op == Op::Add { 1 } else { -1 };

                if let Some(Operand::Reg(d)) = ops.get(0) {
                    let dc = canonReg(d, arch, bits);
                    let isFp = |c: &str| c == fp || c == "r7" || c == "r11";
                    let (base, imm) = match (ops.get(1), ops.get(2)) {
                        (Some(Operand::Reg(s)), Some(Operand::Imm(v))) => (Some(canonReg(s, arch, bits)), Some(*v)),
                        (Some(Operand::Imm(v)), _) => (Some(dc.clone()), Some(*v)),
                        _ => (None, None),
                    };

                    if let (Some(b), Some(v)) = (base, imm) {
                        let delta = sign * v;

                        if dc == sp {
                            if b == sp {
                                if let Some(cur) = st.sp.as_mut() {
                                    *cur += delta;
                                }
                            } else if isFp(&b) {
                                st.sp = st.fp.map(|f| f + delta);
                            }
                        } else if isFp(&dc) {
                            if b == sp {
                                st.fp = st.sp.map(|s| s + delta);
                            } else if isFp(&b) {
                                if let Some(f) = st.fp.as_mut() {
                                    *f += delta;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }

    st
}

pub fn stackTrace(f: &Function, parsed: &Parsed) -> Vec<StackState> {
    let arch = parsed.arch.as_str();
    let bits = parsed.bits;
    let n = f.blocks.len();
    let mut trace: Vec<StackState> = vec![StackState::default(); f.insns.len()];

    if n == 0 || f.insns.is_empty() {
        return trace;
    }

    let ranges: Vec<(usize, usize)> = f.blocks.iter().map(|b| {
        let s = f.insns.partition_point(|i| i.address < b.start);
        let mut e = s;

        while e < f.insns.len() && f.insns[e].address < b.end {
            e += 1;
        }

        (s, e)
    }).collect();

    let mut inStates: Vec<Option<StackState>> = vec![None; n];
    let mut outStates: Vec<Option<StackState>> = vec![None; n];
    inStates[0] = Some(StackState { sp: Some(0), fp: None });
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut queued: Vec<bool> = vec![false; n];
    queue.push_back(0);
    queued[0] = true;
    let mut guard = 0usize;

    while let Some(bi) = queue.pop_front() {
        queued[bi] = false;
        guard += 1;

        // The state lattice only loses precision (Some -> None), so the
        // worklist converges quickly; scale the guard with the block count so
        // large functions are not cut off after a fixed number of blocks.
        if guard > n * 8 + 64 {
            break;
        }

        let Some(entry) = inStates[bi] else { continue; };
        let mut st = entry;
        let (s, e) = ranges[bi];

        for insn in &f.insns[s..e] {
            let flow = insn.flow;
            st = transfer(insn, st, arch, bits);

            if matches!(flow, Flow::Ret | Flow::Halt | Flow::Indirect) {
                break;
            }
        }

        if outStates[bi] == Some(st) {
            continue;
        }

        outStates[bi] = Some(st);

        for &succ in &f.blocks[bi].succ {
            if succ >= n {
                continue;
            }

            let merged = match inStates[succ] {
                Some(prev) => join(prev, st),
                None => st,
            };

            if inStates[succ] != Some(merged) {
                inStates[succ] = Some(merged);

                if !queued[succ] {
                    queued[succ] = true;
                    queue.push_back(succ);
                }
            }
        }
    }

    for bi in 0..n {
        let mut st = inStates[bi].unwrap_or_default();
        let (s, e) = ranges[bi];

        for (k, insn) in f.insns[s..e].iter().enumerate() {
            trace[s + k] = st;
            st = transfer(insn, st, arch, bits);
        }
    }

    trace
}

fn calleeSaved(arch: &str, _bits: u8) -> Vec<String> {
    match arch {
        "x86-64" => vec!["rbx".into(), "rbp".into(), "r12".into(), "r13".into(), "r14".into(), "r15".into()],
        "x86" => vec!["ebx".into(), "ebp".into(), "esi".into(), "edi".into()],
        "arm64" => {
            let mut v: Vec<String> = (19..=28).map(|i| format!("x{}", i)).collect();
            v.push("x29".into());
            v.push("x30".into());
            v
        }
        "arm" => (4..=11).map(|i| format!("r{}", i)).collect(),
        _ => Vec::new(),
    }
}

fn argRegSetup(parsed: &Parsed, f: &Function) -> (Vec<String>, String) {
    let arch = parsed.arch.as_str();

    match arch {
        "x86-64" => {
            let msvc = parsed.format.starts_with("PE") || parsed.compiler.contains("MSVC");
            let regs: [&str; 6] = if msvc { ["rcx", "rdx", "r8", "r9", "", ""] } else { ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] };
            let list: Vec<String> = regs.iter().filter(|r| !r.is_empty()).map(|r| r.to_string()).collect();
            (list, if msvc { "msvc" } else { "sysv" }.into())
        }
        "x86" => {
            let mut conv = "cdecl";
            let hasStackArgs = f.insns.iter().any(|i| {
                if i.mnemonic != "ret" {
                    return false;
                }

                matches!(i.ops.first(), Some(Operand::Imm(v)) if *v > 0)
            });

            if hasStackArgs {
                conv = "stdcall";
            }

            (Vec::new(), conv.into())
        }
        "arm64" => ((0..8).map(|i| format!("x{}", i)).collect(), "aapcs64".into()),
        "arm" => ((0..4).map(|i| format!("r{}", i)).collect(), "aapcs".into()),
        _ => (Vec::new(), "unknown".into()),
    }
}

fn isWriteOp(op: Op) -> bool {
    matches!(op, Op::Mov | Op::Lea | Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Mul | Op::Imul | Op::Div | Op::Movsx | Op::Movzx | Op::Cmov | Op::Setcc | Op::Adrp | Op::Xchg | Op::Adc | Op::Sbb | Op::Simd | Op::Intrinsic)
}

fn allSources(op: Op) -> bool {
    matches!(op, Op::Cmp | Op::Test | Op::Push | Op::Call | Op::Jmp | Op::Jcc | Op::Ret | Op::Halt)
}

pub fn analyze(f: &Function, parsed: &Parsed) -> Frame {
    let arch = parsed.arch.as_str();
    let bits = parsed.bits;
    let pointer: u64 = if bits == 64 { 8 } else { 4 };
    let ptr = pointer as i64;
    let trace = stackTrace(f, parsed);
    let (paramRegs, conv) = argRegSetup(parsed, f);
    let sp = spReg(arch, bits);
    let fp = fpReg(arch, bits);
    let argBase: i64 = match arch {
        "x86-64" => if conv == "msvc" { 0x28 } else { ptr },
        "x86" => ptr,
        _ => 0,
    };
    // Signature recovery caps at 32 parameters. A stack coordinate beyond that
    // window is a computed/junk displacement, not an incoming stack argument.
    // The window is exclusive of the limit and leaves room for the register
    // parameters, so every stack slot in it maps to a declared parameter.
    let argSlots = (32 - paramRegs.len() as i64).max(1);
    let argLimit = argBase + argSlots * ptr;
    let mut frame = Frame {
        paramRegs: paramRegs.clone(),
        callingConv: conv.clone(),
        ptrSize: pointer as u8,
        argBase,
        spReg: sp.to_string(),
        fpReg: fp.to_string(),
        ..Frame::default()
    };

    let mut framePtr = false;
    let mut armFp = false;

    for st in &trace {
        if st.fp.is_some() {
            framePtr = true;
        }
    }

    if arch == "arm" {
        let useR7 = f.insns.iter().any(|i| {
            matches!(i.op, Op::Mov | Op::Add) && matches!(i.ops.get(0), Some(Operand::Reg(r)) if canonReg(r, arch, bits) == "r7")
                && i.ops.iter().skip(1).any(|o| matches!(o, Operand::Reg(r) if canonReg(r, arch, bits) == "sp"))
        });

        if useR7 {
            armFp = true;
        }
    }

    let regName = if arch == "x86-64" { "rbp" } else if arch == "x86" { "ebp" } else if arch == "arm64" { "x29" } else if armFp { "r7" } else { "r11" };
    let fpRegName = regName.to_string();

    let savedSet = calleeSaved(arch, bits);
    let mut saved: Vec<String> = Vec::new();
    let mut savedSlots: Vec<i64> = Vec::new();
    let mut stackSize: i64 = 0;

    for (k, insn) in f.insns.iter().enumerate() {
        let st = trace.get(k).copied().unwrap_or_default();

        if let Some(s) = st.sp {
            if s < 0 && -s > stackSize {
                stackSize = -s;
            }
        }

        if let Some(s) = st.fp {
            if s < 0 && -s > stackSize {
                stackSize = -s;
            }
        }

        match arch {
            "x86-64" | "x86" => {
                if insn.op == Op::Push {
                    if let Some(Operand::Reg(r)) = insn.ops.first() {
                        let c = canonReg(r, arch, bits);

                        if c != sp {
                            if let Some(s) = st.sp {
                                if !savedSlots.contains(&(s - ptr)) {
                                    savedSlots.push(s - ptr);
                                }
                            }
                        }

                        if savedSet.contains(&c) && c != fp && !saved.contains(&c) {
                            saved.push(c.clone());
                        }
                    }
                } else if insn.op == Op::Mov {
                    if let (Some(Operand::Mem(m)), Some(Operand::Reg(r))) = (insn.ops.first(), insn.ops.get(1)) {
                        let c = canonReg(r, arch, bits);

                        if savedSet.contains(&c) {
                            if let Some(coord) = memCoord(m, st, arch, bits) {
                                if coord < 0 {
                                    if !saved.contains(&c) && c != fp {
                                        saved.push(c.clone());
                                    }

                                    if !savedSlots.contains(&coord) {
                                        savedSlots.push(coord);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "arm64" => {
                let isStore = insn.mnemonic == "stp" || insn.mnemonic == "str" || insn.mnemonic == "stur";

                if isStore {
                    let mut regs: Vec<String> = Vec::new();

                    for op in &insn.ops {
                        match op {
                            Operand::Reg(r) => regs.push(canonReg(r, arch, bits)),
                            Operand::Mem(m) => {
                                if let Some(coord) = memCoord(m, st, arch, bits) {
                                    if coord < 0 && !savedSlots.contains(&coord) {
                                        savedSlots.push(coord);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    for c in regs {
                        if savedSet.contains(&c) && c != fp && c != "x30" && !saved.contains(&c) {
                            saved.push(c);
                        }
                    }
                }
            }
            "arm" => {
                if insn.op == Op::Push {
                    for op in &insn.ops {
                        if let Operand::Reg(r) = op {
                            let c = canonReg(r, arch, bits);

                            if savedSet.contains(&c) && !saved.contains(&c) {
                                saved.push(c);
                            }
                        }
                    }

                    if let Some(s) = st.sp {
                        let cnt = insn.ops.iter().filter(|o| matches!(o, Operand::Reg(_))).count() as i64;
                        savedSlots.push(s - cnt * 4);
                    }
                }
            }
            _ => {}
        }
    }

    let ret = retReg(arch, bits);
    let mut defined: HashSet<String> = HashSet::new();
    let mut usedArg: Vec<String> = Vec::new();
    let mut writesRet = false;
    let mut tailJmp = false;
    let mut hasRet = false;
    let mut localOffsets: Vec<i64> = Vec::new();
    let mut stackArgMax: i64 = -1;

    for (k, insn) in f.insns.iter().enumerate() {
        let writes = isWriteOp(insn.op) || insn.op == Op::Other;
        let writeOp = writes || insn.op == Op::Pop;
        let firstIsReg = matches!(insn.ops.first(), Some(Operand::Reg(_)));
        let destIdx = if writeOp && firstIsReg { Some(0usize) } else { None };
        let memDest = writeOp && matches!(insn.ops.first(), Some(Operand::Mem(_)));
        let allSrc = allSources(insn.op) || insn.op == Op::Cmp;
        let selfZero = insn.ops.len() == 2 && matches!(insn.op, Op::Xor | Op::Sub) && match (&insn.ops[0], &insn.ops[1]) {
            (Operand::Reg(a), Operand::Reg(b)) => canonReg(a, arch, bits) == canonReg(b, arch, bits),
            _ => false,
        };
        let st = trace.get(k).copied().unwrap_or_default();

        for (oi, op) in insn.ops.iter().enumerate() {
            match op {
                Operand::Reg(r) => {
                    let c = canonReg(r, arch, bits);
                    let readModify = matches!(insn.op, Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Simd | Op::Intrinsic)
                        || ((arch == "x86-64" || arch == "x86") && insn.ops.len() <= 2 && matches!(insn.op, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul | Op::Imul | Op::Div | Op::Adc | Op::Sbb));
                    let mut isSource = allSrc || insn.op == Op::Xchg || destIdx.map(|d| oi != d).unwrap_or(true) || (destIdx == Some(oi) && readModify);

                    if selfZero && oi < 2 {
                        isSource = false;
                    }

                    if insn.op == Op::Cmov && destIdx == Some(oi) {
                        isSource = true;
                    }

                    if insn.op == Op::Push || insn.op == Op::Pop {
                        isSource = insn.op == Op::Push;
                    }

                    if isSource && paramRegs.contains(&c) && !defined.contains(&c) && !usedArg.contains(&c) {
                        usedArg.push(c.clone());
                    }

                    if destIdx == Some(oi) {
                        defined.insert(c.clone());

                        if c == ret && !f.insns.is_empty() {
                            writesRet = true;
                        }
                    }
                }
                Operand::Mem(m) => {
                    for part in [&m.base, &m.index].into_iter().flatten() {
                        let c = canonReg(part, arch, bits);

                        if paramRegs.contains(&c) && !defined.contains(&c) && !usedArg.contains(&c) {
                            usedArg.push(c.clone());
                        }
                    }

                    if let Some(coord) = memCoord(m, st, arch, bits) {
                        if coord >= argBase && coord < argLimit {
                            // Writes into the caller-provided argument area are
                            // spills/scratch, not incoming arguments.
                            if !memDest && insn.op != Op::Lea && coord > stackArgMax {
                                stackArgMax = coord;
                            }
                        } else if coord < 0 && !savedSlots.contains(&coord) {
                            if !localOffsets.contains(&coord) {
                                localOffsets.push(coord);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if insn.flow == Flow::Call {
            writesRet = true;
        }

        if insn.flow == Flow::Ret {
            hasRet = true;
        }

        if insn.flow == Flow::Jump {
            if let Some(t) = insn.target {
                if t < f.start || t >= f.end {
                    tailJmp = true;
                }
            }
        }
    }

    // A tail jump only implies a return value when there is no plain `ret`
    // path (thunks). Otherwise it is typically a noreturn helper such as
    // __report_gsfailure and the ret path returns void.
    if tailJmp && !hasRet {
        writesRet = true;
    }

    let stackArgs: u32 = if stackArgMax >= argBase { ((stackArgMax - argBase) / ptr + 1) as u32 } else { 0 };
    let mut maxIdx: i32 = -1;

    for r in &usedArg {
        if let Some(k) = paramRegs.iter().position(|x| x == r) {
            if k as i32 > maxIdx {
                maxIdx = k as i32;
            }
        }
    }

    let regCount = paramRegs.len() as u32;
    let params = if stackArgs > 0 { regCount + stackArgs } else { ((maxIdx + 1).max(0) as u32).min(regCount) };
    let nRegParams = if stackArgs > 0 { regCount } else { params.min(regCount) };
    frame.params = params.min(32);
    frame.nRegParams = nRegParams;
    frame.paramRegsUsed = usedArg;
    frame.paramNames = (1..=frame.params).map(|i| format!("a{}", i)).collect();
    frame.stackSize = stackSize.max(0) as u64;
    frame.savedRegs = saved;
    frame.usesFramePtr = framePtr;
    frame.frameReg = if framePtr { fpRegName } else if arch == "x86-64" || arch == "x86" { sp.to_string() } else { "sp".into() };
    frame.returnsValue = writesRet;

    localOffsets.sort_by(|a, b| b.cmp(a));
    frame.locals = localOffsets.iter().map(|c| frame.localName(*c)).collect();
    frame.offsets = localOffsets;
    let retType = if writesRet { "int64_t" } else { "void" };
    let plist: Vec<String> = frame.paramNames.iter().map(|p| format!("int64_t {}", p)).collect();
    frame.signature = format!("{} {}({})", retType, f.name, plist.join(", "));
    frame
}

#[cfg(test)]
mod tests {
    use crate::session::Session;

    fn rawSession(bytes: &[u8]) -> Session {
        Session::fromBytes("raw.bin", "raw.bin", bytes.to_vec()).unwrap()
    }

    fn analyzeBytes(bytes: &[u8]) -> crate::analysis::Analysis {
        let mut parsed = crate::bin::parse(bytes).unwrap();
        parsed.symbols.push(crate::bin::Symbol { name: "entry".into(), address: 0, size: bytes.len() as u64, kind: "func".into(), source: "entry".into() });
        crate::analysis::Analysis::build(bytes, &parsed, &[])
    }

    #[test]
    fn tracksFramelessStackAndCallingConv() {
        // sub rsp,0x10; mov [rsp+8],edi; mov eax,[rsp+8]; add rsp,0x10; ret
        let code: Vec<u8> = vec![0x48, 0x83, 0xec, 0x10, 0x89, 0x7c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x10, 0xc3];
        let s = rawSession(&code);
        assert_eq!(s.view().arch, "x86-64");
        let a = analyzeBytes(&code);
        let f = &a.functions[0];
        assert!(!f.frame.usesFramePtr);
        assert_eq!(f.frame.stackSize, 0x10);
        assert!(f.frame.offsets.contains(&-8), "{:?}", f.frame.offsets);
        assert_eq!(f.frame.params, 1);
        assert!(f.frame.returnsValue);
        assert_eq!(f.frame.callingConv, "sysv");
    }

    #[test]
    fn detectsLeafAndCallOnlyReturns() {
        // mov rax, rdi; ret
        let leaf: Vec<u8> = vec![0x48, 0x89, 0xf8, 0xc3];
        let a = analyzeBytes(&leaf);
        let f = &a.functions[0];
        assert!(f.frame.returnsValue, "leaf return was lost");
        assert!(f.frame.signature.starts_with("int64_t"), "{}", f.frame.signature);
        let parsed = crate::bin::parse(&leaf).unwrap();
        let p = crate::analysis::decompile::decompile(&a, f, &parsed);
        assert!(p.code.starts_with("int64_t "), "{}", p.code);
        assert!(p.code.contains("return a1;"), "{}", p.code);

        // call +0x10 (outside this 6-byte function); ret
        let callRet: Vec<u8> = vec![0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3];
        let a = analyzeBytes(&callRet);
        let f = &a.functions[0];
        assert!(f.frame.returnsValue, "call return was lost");
        let parsed = crate::bin::parse(&callRet).unwrap();
        let p = crate::analysis::decompile::decompile(&a, f, &parsed);
        assert!(p.code.starts_with("int64_t "), "{}", p.code);
        assert!(p.code.contains("= sub_15();"), "{}", p.code);
        assert!(p.code.contains("return t1;"), "{}", p.code);

        // jmp +0x10 (tail call outside this 5-byte function)
        let tail: Vec<u8> = vec![0xe9, 0x10, 0x00, 0x00, 0x00];
        let a = analyzeBytes(&tail);
        assert!(a.functions[0].frame.returnsValue, "tail call return was lost");
        let parsed = crate::bin::parse(&tail).unwrap();
        let p = crate::analysis::decompile::decompile(&a, &a.functions[0], &parsed);
        assert!(p.code.starts_with("int64_t "), "{}", p.code);
        assert!(p.code.contains("return sub_15();"), "{}", p.code);
    }

    #[test]
    fn detectsStdcallAndSavedRegs() {
        // push ebp; mov ebp,esp; push ebx; mov eax,[ebp+8]; pop ebx; pop ebp; ret 4
        let code: Vec<u8> = vec![0x55, 0x89, 0xe5, 0x53, 0x8b, 0x45, 0x08, 0x5b, 0x5d, 0xc2, 0x04, 0x00];
        let s = rawSession(&code);
        assert_eq!(s.view().arch, "x86");
        let a = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.callingConv, "stdcall");
        assert!(f.frame.savedRegs.contains(&"ebx".to_string()), "{:?}", f.frame.savedRegs);
        assert!(f.frame.usesFramePtr);
        assert_eq!(f.frame.stackSize, 8);
        assert!(f.frame.offsets.is_empty(), "{:?}", f.frame.offsets);
    }
}
