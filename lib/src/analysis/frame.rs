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
                        st.sp = None;
                    } else if dc == fp {
                        st.fp = None;
                    }
                }
            }
            Op::Intrinsic | Op::Other => match insn.mnemonic.as_str() {
                "leave" => {
                    st.sp = st.fp.map(|f| f + ptr);
                    st.fp = None;
                }
                "enter" => {
                    if let (Some(Operand::Imm(frame)), Some(Operand::Imm(level))) = (ops.get(0), ops.get(1)) {
                        let lv = (*level as i64) & 0x1f;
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

fn calleeSaved(arch: &str, _bits: u8, callingConv: &str) -> Vec<String> {
    match arch {
        "x86-64" => {
            let mut v: Vec<String> = vec!["rbx".into(), "rbp".into(), "r12".into(), "r13".into(), "r14".into(), "r15".into()];
            if callingConv == "msvc" {
                v.push("rsi".into());
                v.push("rdi".into());
                for i in 6..=15 {
                    v.push(format!("xmm{}", i));
                }
            }
            v
        }
        "x86" => vec!["ebx".into(), "ebp".into(), "esi".into(), "edi".into()],
        "arm64" => {
            let mut v: Vec<String> = (19..=28).map(|i| format!("x{}", i)).collect();
            v.push("x29".into());
            v.push("x30".into());
            for i in 8..=15 {
                v.push(format!("v{}", i));
            }
            v
        }
        "arm" => (4..=11).map(|i| format!("r{}", i)).collect(),
        _ => Vec::new(),
    }
}

fn x86_64Msvc(parsed: &Parsed) -> bool {
    parsed.format.starts_with("PE") || parsed.compiler.contains("MSVC")
}

fn argRegSetup(parsed: &Parsed, f: &Function) -> (Vec<String>, String) {
    let arch = parsed.arch.as_str();

    match arch {
        "x86-64" => {
            let msvc = x86_64Msvc(parsed);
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

fn dest_reg_index(insn: &Insn, arch: &str) -> Option<usize> {
    if (arch == "x86" || arch == "x86-64")
        && (matches!(insn.op, Op::Div) || (matches!(insn.op, Op::Mul | Op::Imul) && insn.ops.len() == 1))
    {
        return None;
    }

    let writes = isWriteOp(insn.op) || insn.op == Op::Other || insn.op == Op::Pop;

    if writes && matches!(insn.ops.first(), Some(Operand::Reg(_))) { Some(0) } else { None }
}

fn dest_is_read_modify(insn: &Insn, arch: &str) -> bool {
    matches!(insn.op, Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Cmov | Op::Xchg | Op::Simd | Op::Intrinsic)
        || ((arch == "x86" || arch == "x86-64")
            && insn.ops.len() == 2
            && matches!(insn.op, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul | Op::Imul | Op::Adc | Op::Sbb))
}

fn reg_pair_self_zero(insn: &Insn, arch: &str, bits: u8) -> bool {
    insn.ops.len() == 2
        && matches!(insn.op, Op::Xor | Op::Sub)
        && match (&insn.ops[0], &insn.ops[1]) {
            (Operand::Reg(a), Operand::Reg(b)) => canonReg(a, arch, bits) == canonReg(b, arch, bits),
            _ => false,
        }
}

fn operand_reads(insn: &Insn, oi: usize, destIdx: Option<usize>, selfZero: bool, arch: &str) -> bool {
    if selfZero && oi < 2 {
        return false;
    }

    if insn.op == Op::Push {
        return true;
    }

    if insn.op == Op::Pop {
        return false;
    }

    if insn.op == Op::Xchg {
        return true;
    }

    if allSources(insn.op) || insn.op == Op::Cmp {
        return true;
    }

    if destIdx == Some(oi) {
        dest_is_read_modify(insn, arch)
    } else {
        true
    }
}

fn register_width(name: &str, arch: &str, bits: u8) -> u8 {
    let n = name.trim_start_matches('%');

    if arch == "x86" || arch == "x86-64" {
        match n {
            "al" | "cl" | "dl" | "bl" | "ah" | "ch" | "dh" | "bh" | "sil" | "dil" | "bpl" | "spl" => 1,
            "ax" | "cx" | "dx" | "bx" | "sp" | "bp" | "si" | "di" => 2,
            "eax" | "ecx" | "edx" | "ebx" | "esp" | "ebp" | "esi" | "edi" => 4,
            s if s.starts_with('r') && s.ends_with('d') => 4,
            s if s.starts_with('r') && s.ends_with('w') => 2,
            s if s.starts_with('r') && s.ends_with('b') => 1,
            s if s.starts_with('r') => 8,
            _ => if bits == 64 { 8 } else { 4 },
        }
    } else if arch == "arm64" {
        if n.starts_with('w') { 4 } else { 8 }
    } else if arch == "arm" {
        4
    } else {
        if bits == 64 { 8 } else { 4 }
    }
}

struct RetEffects {
    writes: bool,
    scratchWrite: bool,
    writeWidth: u8,
    storeReadWidth: Option<u8>,
}

fn ret_effects(insn: &Insn, arch: &str, bits: u8, ret: &str) -> RetEffects {
    let destIdx = dest_reg_index(insn, arch);
    let selfZero = reg_pair_self_zero(insn, arch, bits);
    let mut writes = false;
    let mut writeWidth = 0u8;
    let memDest = (isWriteOp(insn.op) || insn.op == Op::Other || insn.op == Op::Xchg)
        && matches!(insn.ops.first(), Some(Operand::Mem(_)));
    let mut storeReadWidth: Option<u8> = None;

    for (oi, op) in insn.ops.iter().enumerate() {
        match op {
            Operand::Reg(r) => {
                let c = canonReg(r, arch, bits);

                if c != ret {
                    continue;
                }

                let isWrite = destIdx == Some(oi) || insn.op == Op::Xchg;
                let isRead = operand_reads(insn, oi, destIdx, selfZero, arch);

                if isWrite {
                    writes = true;
                    let w = register_width(r, arch, bits);
                    if w > writeWidth { writeWidth = w; }
                }

                if isRead && (memDest || insn.op == Op::Push) && !isWrite {
                    let w = register_width(r, arch, bits);
                    storeReadWidth = Some(storeReadWidth.map_or(w, |cur| cur.min(w)));
                }
            }
            _ => {}
        }
    }

    if insn.flow == Flow::Call {
        writes = true;
        writeWidth = writeWidth.max(if bits == 64 { 8 } else { 4 });
    }

    if arch == "x86-64" || arch == "x86" {
        let ptr = if bits == 64 { 8 } else { 4 };
        let acc = canonReg(if bits == 64 { "rax" } else { "eax" }, arch, bits);
        let high = canonReg(if bits == 64 { "rdx" } else { "edx" }, arch, bits);
        let m = insn.mnemonic.as_str();

        if insn.op == Op::Div && insn.ops.len() == 1 {
            if ret == acc || ret == high {
                writes = true;
                writeWidth = writeWidth.max(ptr);
            }
        } else if matches!(insn.op, Op::Mul | Op::Imul) && insn.ops.len() == 1 {
            if ret == high || ret == acc {
                writes = true;
                writeWidth = writeWidth.max(ptr);
            }
        } else if insn.op == Op::Syscall {
            if ret == acc {
                writes = true;
                writeWidth = writeWidth.max(ptr);
            }
        } else if matches!(m, "cdqe" | "cwde" | "cbw") {
            if ret == acc {
                writes = true;
                writeWidth = writeWidth.max(import_width(m, ptr));
            }
        } else if matches!(m, "cdq" | "cqo" | "cwd") {
            if ret == high {
                writes = true;
                writeWidth = writeWidth.max(ptr);
            }
        } else if matches!(m, "rdtsc" | "rdtscp" | "cpuid" | "xgetbv") {
            if ret == acc || ret == high {
                writes = true;
                writeWidth = writeWidth.max(ptr);
            }
        } else if m.starts_with("lods") {
            if ret == acc {
                writes = true;
                writeWidth = writeWidth.max(if m.ends_with('b') { 1 } else if m.ends_with('w') { 2 } else { 4 });
            }
        }
    }

    let scratchWrite = writes && insn.op == Op::Pop;
    RetEffects { writes, scratchWrite, writeWidth, storeReadWidth }
}

fn import_width(mnemonic: &str, ptr: u8) -> u8 {
    match mnemonic {
        "cbw" => 2,
        "cwde" => 4,
        _ => ptr,
    }
}

fn detect_returns_value(f: &Function, arch: &str, bits: u8) -> bool {
    let ret = canonReg(retReg(arch, bits), arch, bits);
    let n = f.blocks.len();

    if n == 0 {
        let mut need = false;
        let mut pendingStore: Option<u8> = None;
        let mut anyReturn = false;

        for insn in f.insns.iter().rev() {
            if insn.flow == Flow::Ret {
                need = true;
                pendingStore = None;
                continue;
            }

            if insn.flow == Flow::Halt {
                need = false;
                pendingStore = None;
                continue;
            }

            let eff = ret_effects(insn, arch, bits, &ret);

            if eff.writes {
                if need && !eff.scratchWrite && !pendingStore.map_or(false, |w| w < eff.writeWidth) {
                    anyReturn = true;
                }
                need = false;
                pendingStore = None;
            } else if need {
                if let Some(w) = eff.storeReadWidth {
                    pendingStore = Some(pendingStore.map_or(w, |cur| cur.min(w)));
                }
            }
        }

        return anyReturn;
    }

    let ranges: Vec<(usize, usize)> = f.blocks.iter().map(|b| {
        let s = f.insns.partition_point(|i| i.address < b.start);
        let mut e = s;
        while e < f.insns.len() && f.insns[e].address < b.end { e += 1; }
        (s, e)
    }).collect();
    let blockHasRet: Vec<bool> = ranges.iter().map(|&(s, e)| f.insns[s..e].iter().any(|i| i.flow == Flow::Ret)).collect();
    let blockEndsHalt: Vec<bool> = ranges.iter().map(|&(s, e)| f.insns[s..e].last().map(|i| i.flow == Flow::Halt).unwrap_or(false)).collect();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (bi, b) in f.blocks.iter().enumerate() {
        for &s in &b.succ {
            if s < n && !preds[s].contains(&bi) {
                preds[s].push(bi);
            }
        }
    }

    let mut needIn = vec![false; n];
    let mut inQueue = vec![true; n];
    let mut queue: VecDeque<usize> = (0..n).collect();
    let mut anyReturn = false;

    while let Some(bi) = queue.pop_front() {
        inQueue[bi] = false;
        let mut need = !blockEndsHalt[bi]
            && (blockHasRet[bi] || f.blocks[bi].succ.iter().any(|&s| s < n && needIn[s]));
        let mut pendingStore: Option<u8> = None;
        let (s, e) = ranges[bi];

        for insn in f.insns[s..e].iter().rev() {
            if insn.flow == Flow::Ret {
                need = true;
                pendingStore = None;
                continue;
            }

            if insn.flow == Flow::Halt {
                need = false;
                pendingStore = None;
                continue;
            }

            let eff = ret_effects(insn, arch, bits, &ret);

            if eff.writes {
                if need && !eff.scratchWrite && !pendingStore.map_or(false, |w| w < eff.writeWidth) {
                    anyReturn = true;
                }
                need = false;
                pendingStore = None;
            } else if need {
                if let Some(w) = eff.storeReadWidth {
                    pendingStore = Some(pendingStore.map_or(w, |cur| cur.min(w)));
                }
            }
        }

        if need && !needIn[bi] {
            needIn[bi] = true;
            for &p in &preds[bi] {
                if !inQueue[p] {
                    inQueue[p] = true;
                    queue.push_back(p);
                }
            }
        }
    }

    anyReturn
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FpParamUse {
    pub reg: String,
    pub slot: Option<u32>,
    pub fpIndex: u32,
    pub width: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FpAbi {
    pub callingConv: String,
    pub paramRegs: Vec<String>,
    pub used: Vec<FpParamUse>,
    pub usedSlots: Vec<u32>,
    pub maxSlotPlusOne: u32,
    pub returnsFp: bool,
    pub returnWidth: u8,
    pub returnReg: Option<String>,
}

fn mnemonicBase(mnemonic: &str) -> &str {
    let m = mnemonic.trim();
    for p in ["lock ", "rep ", "repne ", "repe ", "repnz ", "repz "] {
        if let Some(rest) = m.strip_prefix(p) {
            return rest.trim();
        }
    }
    m
}

fn stripVexV(m: &str) -> &str {
    if let Some(rest) = m.strip_prefix('v') {
        if rest.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
            return rest;
        }
    }
    m
}

fn fpVecRef(name: &str, arch: &str) -> Option<(usize, String, u8)> {
    let n = name.trim_start_matches('%');

    if arch == "x86-64" || arch == "x86" {
        for p in ["xmm", "ymm", "zmm"] {
            if let Some(rest) = n.strip_prefix(p) {
                if let Ok(idx) = rest.parse::<usize>() {
                    if idx < 32 {
                        return Some((idx, format!("xmm{}", idx), 0));
                    }
                }
            }
        }
        return None;
    }

    if arch == "arm64" {
        let mut ch = n.chars();
        let prefix = ch.next()?;
        let rest: String = ch.collect();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() { return None; }
        let idx = digits.parse::<usize>().ok()?;
        if idx >= 32 { return None; }
        let w = match prefix {
            's' => 4,
            'd' => 8,
            'q' | 'v' => 0,
            _ => return None,
        };
        return Some((idx, format!("v{}", idx), w));
    }

    None
}

fn fpParamRegs(parsed: &Parsed, conv: &str) -> Vec<String> {
    match parsed.arch.as_str() {
        "x86-64" => {
            let n = if conv == "msvc" { 4 } else { 8 };
            (0..n).map(|i| format!("xmm{}", i)).collect()
        }
        "arm64" => (0..8).map(|i| format!("v{}", i)).collect(),
        _ => Vec::new(),
    }
}

fn fpSelfOperand(insn: &Insn, oi: usize, arch: &str) -> bool {
    let m = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let base = stripVexV(&m);
    const SELF_OPS: &[&str] = &[
        "pxor", "xorps", "xorpd", "subps", "subpd", "psubb", "psubw", "psubd", "psubq",
        "psubusb", "psubusw", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq",
        "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq",
    ];
    if !SELF_OPS.contains(&base) { return false; }
    let regs: Vec<String> = insn.ops.iter().filter_map(|o| {
        if let Operand::Reg(r) = o { fpVecRef(r, arch).map(|(_, c, _)| c) } else { None }
    }).collect();
    if regs.len() < 2 { return false; }
    let isVex = mnemonicBase(&insn.mnemonic).starts_with('v');
    if isVex && regs.len() >= 3 {
        if regs[1] == regs[2] {
            return oi >= 1 || regs[0] == regs[1];
        }
        return false;
    }
    regs[0] == regs[1]
}

fn fpDestIndex(insn: &Insn) -> Option<usize> {
    let base = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let b = stripVexV(&base);
    if b.starts_with("comi") || b.starts_with("ucomi") || b.starts_with("ptest")
        || b.starts_with("vtest") || b.starts_with("cmpss") || b.starts_with("cmpsd")
        || b.starts_with("cmpps") || b.starts_with("cmppd")
        || base.starts_with("fcmp") || base.starts_with("fccmp") || base.starts_with("ftst")
    {
        return None;
    }
    let writes = isWriteOp(insn.op) || insn.op == Op::Other || insn.op == Op::Pop;
    if writes && matches!(insn.ops.first(), Some(Operand::Reg(_))) { Some(0) } else { None }
}

fn fpDestReadModify(insn: &Insn, arch: &str) -> bool {
    let base = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let b = stripVexV(&base);
    if matches!(b,
        "movss" | "movsd" | "movaps" | "movapd" | "movups" | "movupd" | "movdqa" | "movdqu"
        | "movntps" | "movntpd" | "movntdq" | "movd" | "movq" | "fmov")
    {
        return false;
    }
    if b.starts_with("cvt") || b.starts_with("fcvt") || b.starts_with("scvtf") || b.starts_with("ucvtf") {
        return false;
    }
    if arch == "arm64" {
        if base.starts_with('f') && !base.starts_with("fml") {
            return false;
        }
    } else if arch == "x86-64" || arch == "x86" {
        let vex = base.starts_with('v') && base.as_bytes().get(1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false);
        let fma = b.starts_with("fmadd") || b.starts_with("fmsub") || b.starts_with("fnmadd") || b.starts_with("fnmsub");
        if (vex && insn.ops.len() >= 3 && !fma)
            || matches!(b, "sqrtss" | "sqrtsd" | "rcpss" | "rsqrtss" | "roundss" | "roundsd")
        {
            return false;
        }
    }
    dest_is_read_modify(insn, arch)
}

fn fpAccessWidth(insn: &Insn, oi: usize, arch: &str) -> u8 {
    let m = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let base = stripVexV(&m);
    if base == "cvtss2sd" { return if oi == 0 { 8 } else { 4 }; }
    if base == "cvtsd2ss" { return if oi == 0 { 4 } else { 8 }; }
    if base.contains("ss2si") { return if oi == 0 { 0 } else { 4 }; }
    if base.contains("sd2si") { return if oi == 0 { 0 } else { 8 }; }
    if base.contains("si2ss") { return if oi == 0 { 4 } else { 0 }; }
    if base.contains("si2sd") { return if oi == 0 { 8 } else { 0 }; }
    if base == "movd" { return 4; }
    if base == "movq" { return 8; }
    if base.ends_with("ss") { return 4; }
    if base.ends_with("sd") { return 8; }
    if arch == "arm64" {
        let fpMnemonic = m.starts_with('f') || matches!(base,
            "scvtf" | "ucvtf" | "fcvt" | "fmov" | "frinta" | "frinti" | "frintm" | "frintn" | "frintp" | "frintx" | "frintz"
            | "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtns" | "fcvtnu" | "fcvtps" | "fcvtpu");
        if fpMnemonic {
            if let Some(Operand::Reg(r)) = insn.ops.get(oi) {
                if let Some((_, _, w)) = fpVecRef(r, arch) {
                    return w;
                }
            }
        }
    }
    0
}

fn fpScalarWriteWidth(insn: &Insn, arch: &str) -> u8 {
    let m = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let b = stripVexV(&m);
    if b.starts_with("comi") || b.starts_with("ucomi") || b.starts_with("cmpss")
        || b.starts_with("cmpsd") || b.starts_with("cmpps") || b.starts_with("cmppd")
        || b.starts_with("ptest") || b.starts_with("vtest")
    {
        return 0;
    }
    if arch == "arm64" {
        if m.starts_with("fcmp") || m.starts_with("fccmp") || m.starts_with("ftst") {
            return 0;
        }
        let fpMnemonic = m.starts_with('f') || matches!(b,
            "scvtf" | "ucvtf" | "fcvt" | "fmov" | "ldr" | "ldp" | "ldur" | "ld1"
            | "frinta" | "frinti" | "frintm" | "frintn" | "frintp" | "frintx" | "frintz"
            | "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtns" | "fcvtnu" | "fcvtps" | "fcvtpu");
        if fpMnemonic {
            if let Some(Operand::Reg(r)) = insn.ops.first() {
                if let Some((_, _, w)) = fpVecRef(r, arch) {
                    return w;
                }
            }
        }
        return 0;
    }
    if b == "movss" { return 4; }
    if b == "movsd" { return 8; }
    if b.ends_with("ss") { return 4; }
    if b.ends_with("sd") { return 8; }
    0
}

#[derive(Clone, Copy)]
enum FpRetDef {
    Scalar(u8),
    Gpr,
    Clobber,
}

fn fpRetDef(insn: &Insn, arch: &str, bits: u8, retCanon: &str, gprRet: &str) -> Option<FpRetDef> {
    if insn.flow == Flow::Call {
        return Some(FpRetDef::Clobber);
    }
    let base = mnemonicBase(&insn.mnemonic).to_ascii_lowercase();
    let b = stripVexV(&base);
    if b.starts_with("comi") || b.starts_with("ucomi") || b.starts_with("ptest")
        || b.starts_with("vtest") || b.starts_with("cmpss") || b.starts_with("cmpsd")
        || b.starts_with("cmpps") || b.starts_with("cmppd")
        || base.starts_with("fcmp") || base.starts_with("fccmp") || base.starts_with("ftst")
    {
        return None;
    }
    let writes = isWriteOp(insn.op) || insn.op == Op::Other || insn.op == Op::Pop;
    if !writes { return None; }
    let gpr = ret_effects(insn, arch, bits, gprRet);
    let gprDef = gpr.writes && !gpr.scratchWrite;
    let Some(Operand::Reg(d)) = insn.ops.first() else { return None; };
    let Some((_, canon, _)) = fpVecRef(d, arch) else {
        let readsRet = insn.ops.iter().skip(1).any(|op| match op {
            Operand::Reg(r) => fpVecRef(r, arch).map(|(_, c, _)| c == retCanon).unwrap_or(false),
            _ => false,
        });
        let consumes = b.ends_with("2si") || matches!(b, "movd" | "movq") || b.starts_with("movmsk")
            || (arch == "arm64" && (base.starts_with("fcvt") || base == "fmov"));
        if readsRet && consumes {
            return Some(FpRetDef::Clobber);
        }
        return if gprDef { Some(FpRetDef::Gpr) } else { None };
    };
    if canon != retCanon {
        return if gprDef { Some(FpRetDef::Gpr) } else { None };
    }
    let w = fpScalarWriteWidth(insn, arch);
    if w > 0 { Some(FpRetDef::Scalar(w)) } else { Some(FpRetDef::Clobber) }
}

fn detectFpReturn(f: &Function, arch: &str, bits: u8, retCanon: &str) -> (bool, u8) {
    let n = f.blocks.len();
    let gprRet = canonReg(retReg(arch, bits), arch, bits);
    let mut any = false;
    let mut maxW = 0u8;

    if n == 0 {
        let mut need = false;
        for insn in f.insns.iter().rev() {
            if insn.flow == Flow::Ret { need = true; continue; }
            if insn.flow == Flow::Halt { need = false; continue; }
            if let Some(def) = fpRetDef(insn, arch, bits, retCanon, &gprRet) {
                if need {
                    if let FpRetDef::Scalar(w) = def {
                        any = true;
                        if w > maxW { maxW = w; }
                    }
                }
                need = false;
            }
        }
        return (any, maxW);
    }

    let ranges: Vec<(usize, usize)> = f.blocks.iter().map(|b| {
        let s = f.insns.partition_point(|i| i.address < b.start);
        let mut e = s;
        while e < f.insns.len() && f.insns[e].address < b.end { e += 1; }
        (s, e)
    }).collect();
    let blockHasRet: Vec<bool> = ranges.iter().map(|&(s, e)| f.insns[s..e].iter().any(|i| i.flow == Flow::Ret)).collect();
    let blockEndsHalt: Vec<bool> = ranges.iter().map(|&(s, e)| f.insns[s..e].last().map(|i| i.flow == Flow::Halt).unwrap_or(false)).collect();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (bi, b) in f.blocks.iter().enumerate() {
        for &s in &b.succ {
            if s < n && !preds[s].contains(&bi) {
                preds[s].push(bi);
            }
        }
    }
    let mut needIn = vec![false; n];
    let mut inQueue = vec![true; n];
    let mut queue: VecDeque<usize> = (0..n).collect();

    while let Some(bi) = queue.pop_front() {
        inQueue[bi] = false;
        let mut need = !blockEndsHalt[bi]
            && (blockHasRet[bi] || f.blocks[bi].succ.iter().any(|&s| s < n && needIn[s]));
        let (s, e) = ranges[bi];
        for insn in f.insns[s..e].iter().rev() {
            if insn.flow == Flow::Ret { need = true; continue; }
            if insn.flow == Flow::Halt { need = false; continue; }
            if let Some(def) = fpRetDef(insn, arch, bits, retCanon, &gprRet) {
                if need {
                    if let FpRetDef::Scalar(w) = def {
                        any = true;
                        if w > maxW { maxW = w; }
                    }
                }
                need = false;
            }
        }
        if need && !needIn[bi] {
            needIn[bi] = true;
            for &p in &preds[bi] {
                if !inQueue[p] {
                    inQueue[p] = true;
                    queue.push_back(p);
                }
            }
        }
    }
    let _ = bits;
    (any, maxW)
}

pub fn fpAbi(f: &Function, parsed: &Parsed) -> FpAbi {
    let arch = parsed.arch.as_str();
    let bits = parsed.bits;
    let conv = if arch == "x86-64" {
        if x86_64Msvc(parsed) { "msvc" } else { "sysv" }
    } else if arch == "arm64" {
        "aapcs64"
    } else {
        ""
    };
    let paramRegs = fpParamRegs(parsed, conv);
    let mut out = FpAbi { callingConv: conv.to_string(), paramRegs: paramRegs.clone(), ..Default::default() };
    let (retCanon, retName) = match arch {
        "x86-64" => ("xmm0", "xmm0"),
        "arm64" => ("v0", "v0"),
        _ => ("", ""),
    };
    if !retCanon.is_empty() {
        let (returnsFp, returnWidth) = detectFpReturn(f, arch, bits, retCanon);
        out.returnsFp = returnsFp;
        out.returnWidth = if returnsFp { returnWidth } else { 0 };
        out.returnReg = if returnsFp { Some(retName.to_string()) } else { None };
    }
    if paramRegs.is_empty() { return out; }

    let mut used = vec![false; paramRegs.len()];
    let mut widths = vec![0u8; paramRegs.len()];
    let mut defined: HashSet<String> = HashSet::new();

    for insn in &f.insns {
        let destIdx = fpDestIndex(insn);
        for (oi, op) in insn.ops.iter().enumerate() {
            let Operand::Reg(r) = op else { continue; };
            let Some((idx, canon, _)) = fpVecRef(r, arch) else { continue; };
            if idx >= paramRegs.len() || paramRegs[idx] != canon { continue; }
            if defined.contains(&canon) { continue; }
            if destIdx == Some(oi) && !fpDestReadModify(insn, arch) { continue; }
            if fpSelfOperand(insn, oi, arch) { continue; }
            let hint = fpAccessWidth(insn, oi, arch);
            if hint == 0 { continue; }
            used[idx] = true;
            if hint > widths[idx] { widths[idx] = hint; }
        }
        if let Some(Operand::Reg(r)) = insn.ops.first() {
            if let Some((_, canon, _)) = fpVecRef(r, arch) {
                if fpDestIndex(insn).is_some() {
                    defined.insert(canon);
                }
            }
        }
        if insn.flow == Flow::Call {
            for r in &paramRegs {
                defined.insert(r.clone());
            }
        }
    }

    let gprUsed = gprParamEvidence(f, parsed);
    for i in 0..paramRegs.len() {
        if !used[i] { continue; }
        if conv == "msvc" && i < gprUsed.len() && gprUsed[i] { continue; }
        let slot = if arch == "x86-64" && conv == "msvc" { Some(i as u32) } else { None };
        if let Some(s) = slot {
            out.usedSlots.push(s);
            if s + 1 > out.maxSlotPlusOne { out.maxSlotPlusOne = s + 1; }
        }
        out.used.push(FpParamUse { reg: paramRegs[i].clone(), slot, fpIndex: i as u32, width: widths[i] });
    }
    out
}

fn gprParamEvidence(f: &Function, parsed: &Parsed) -> [bool; 4] {
    let mut used = [false; 4];
    if parsed.arch != "x86-64" || !x86_64Msvc(parsed) { return used; }
    let args = ["rcx", "rdx", "r8", "r9"];
    let mut defined: HashSet<String> = HashSet::new();
    for insn in &f.insns {
        let destIdx = dest_reg_index(insn, "x86-64");
        let selfZero = reg_pair_self_zero(insn, "x86-64", 64);
        for (oi, op) in insn.ops.iter().enumerate() {
            let Operand::Reg(r) = op else { continue; };
            let c = canonReg(r, "x86-64", 64);
            let Some(pos) = args.iter().position(|x| *x == c) else { continue; };
            if defined.contains(&c) || selfZero { continue; }
            if destIdx == Some(oi) && !dest_is_read_modify(insn, "x86-64") { continue; }
            used[pos] = true;
        }
        if let Some(di) = destIdx {
            if let Some(Operand::Reg(r)) = insn.ops.get(di) {
                defined.insert(canonReg(r, "x86-64", 64));
            }
        }
        if insn.flow == Flow::Call {
            for r in args { defined.insert(r.to_string()); }
        }
    }
    used
}

pub fn paramCountHint(f: &Function, parsed: &Parsed) -> u32 {
    let fp = fpAbi(f, parsed);
    let base = f.frame.params;
    match (parsed.arch.as_str(), fp.callingConv.as_str()) {
        ("x86-64", "msvc") => base.max(fp.maxSlotPlusOne),
        ("x86-64", "sysv") | ("arm64", _) => (base + fp.used.len() as u32).min(32),
        _ => base,
    }
}

fn isVaStartName(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.contains("va_start") || l.contains("vastart")
}

pub fn usesVarargs(f: &Function, parsed: &Parsed) -> bool {
    let mut vaSlots: Vec<u64> = Vec::new();
    let mut vaAddrs: Vec<u64> = Vec::new();
    for imp in &parsed.imports {
        if isVaStartName(&imp.name) {
            vaSlots.push(imp.address);
            vaAddrs.push(imp.address);
        }
    }
    for sym in &parsed.symbols {
        if isVaStartName(&sym.name) {
            vaAddrs.push(sym.address);
        }
    }
    if !vaAddrs.is_empty() || !vaSlots.is_empty() {
        for insn in &f.insns {
            if insn.flow != Flow::Call { continue; }
            if let Some(t) = insn.target {
                if vaAddrs.iter().any(|a| *a == t) { return true; }
            }
            for op in &insn.ops {
                match op {
                    Operand::Mem(m) => {
                        if let Some(a) = m.abs {
                            if vaSlots.iter().any(|s| *s == a) { return true; }
                        }
                    }
                    Operand::Imm(v) => {
                        if vaAddrs.iter().any(|a| *a as i64 == *v) { return true; }
                    }
                    _ => {}
                }
            }
        }
    }

    if parsed.arch == "x86-64" && x86_64Msvc(parsed) {
        let trace = stackTrace(f, parsed);
        let gprArgs = ["rcx", "rdx", "r8", "r9"];
        let mut defined: HashSet<String> = HashSet::new();
        let mut homed: HashSet<usize> = HashSet::new();
        let mut slots: HashSet<i64> = HashSet::new();

        for (k, insn) in f.insns.iter().enumerate() {
            if insn.op == Op::Mov {
                if let (Some(Operand::Mem(m)), Some(Operand::Reg(r))) = (insn.ops.get(0), insn.ops.get(1)) {
                    let c = canonReg(r, "x86-64", 64);
                    if let Some(pos) = gprArgs.iter().position(|x| *x == c) {
                        if !defined.contains(&c) {
                            if let Some(st) = trace.get(k).copied() {
                                if let Some(coord) = memCoord(m, st, "x86-64", 64) {
                                    if coord >= 8 && coord < 0x28 && (coord - 8) % 8 == 0 {
                                        homed.insert(pos);
                                        slots.insert(coord);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(di) = dest_reg_index(insn, "x86-64") {
                if let Some(Operand::Reg(r)) = insn.ops.get(di) {
                    defined.insert(canonReg(r, "x86-64", 64));
                }
            }
            if insn.op == Op::Xchg {
                for op in &insn.ops {
                    if let Operand::Reg(r) = op {
                        defined.insert(canonReg(r, "x86-64", 64));
                    }
                }
            }
            if insn.flow == Flow::Call {
                for r in gprArgs {
                    defined.insert(r.to_string());
                }
            }
        }
        if homed.len() == 4 && slots.len() >= 4 {
            return true;
        }
    }
    false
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

    let savedSet = calleeSaved(arch, bits, &conv);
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
                    let mut store_coord: Option<i64> = None;

                    for op in &insn.ops {
                        match op {
                            Operand::Reg(r) => regs.push(canonReg(r, arch, bits)),
                            Operand::Mem(m) => {
                                if let Some(coord) = memCoord(m, st, arch, bits) {
                                    store_coord = Some(coord);
                                }
                            }
                            _ => {}
                        }
                    }

                    if regs.iter().any(|c| savedSet.contains(c)) {
                        if let Some(coord) = store_coord {
                            if coord < 0 && !savedSlots.contains(&coord) {
                                savedSlots.push(coord);
                            }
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

    let mut defined: HashSet<String> = HashSet::new();
    let mut usedArg: Vec<String> = Vec::new();
    let mut tailJmp = false;
    let mut tailIndirect = false;
    let mut hasRet = false;
    let mut localOffsets: Vec<i64> = Vec::new();
    let mut localReads: Vec<(i64, u8)> = Vec::new();
    let mut stackArgMax: i64 = -1;

    for (k, insn) in f.insns.iter().enumerate() {
        let writes = isWriteOp(insn.op) || insn.op == Op::Other;
        let writeOp = writes || insn.op == Op::Pop;
        let destIdx = dest_reg_index(insn, arch);
        let memDest = writeOp && matches!(insn.ops.first(), Some(Operand::Mem(_)));
        let selfZero = reg_pair_self_zero(insn, arch, bits);
        let st = trace.get(k).copied().unwrap_or_default();

        for (oi, op) in insn.ops.iter().enumerate() {
            match op {
                Operand::Reg(r) => {
                    let c = canonReg(r, arch, bits);
                    let isSource = operand_reads(insn, oi, destIdx, selfZero, arch);

                    if isSource && paramRegs.contains(&c) && !defined.contains(&c) && !usedArg.contains(&c) {
                        usedArg.push(c.clone());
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
                            if !memDest && insn.op != Op::Lea && coord > stackArgMax {
                                stackArgMax = coord;
                            }
                        } else if coord < 0 && !savedSlots.contains(&coord) {
                            if !localOffsets.contains(&coord) {
                                localOffsets.push(coord);
                            }
                        }
                    }

                    let isRead = if insn.op == Op::Lea {
                        true
                    } else if memDest && oi == 0 {
                        dest_is_read_modify(insn, arch)
                    } else {
                        operand_reads(insn, oi, destIdx, selfZero, arch)
                    };

                    if isRead {
                        if let Some(coord) = memCoord(m, st, arch, bits) {
                            if coord < 0 && !savedSlots.contains(&coord) {
                                let size = if m.size == 0 { ptr as u8 } else { m.size };
                                if !localReads.iter().any(|&(c, sz)| c == coord && sz == size) {
                                    localReads.push((coord, size));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(di) = destIdx {
            if let Some(Operand::Reg(r)) = insn.ops.get(di) {
                defined.insert(canonReg(r, arch, bits));
            }
        }

        if insn.op == Op::Xchg {
            for op in &insn.ops {
                if let Operand::Reg(r) = op {
                    defined.insert(canonReg(r, arch, bits));
                }
            }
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
        if insn.flow == Flow::Indirect {
            let throughImport = insn.ops.first().and_then(|o| if let Operand::Mem(m) = o { m.abs } else { None })
                .map(|a| parsed.imports.iter().any(|i| i.address == a)).unwrap_or(false);
            let thunk = f.blocks.len() <= 1 && f.insns.len() <= 2;
            if throughImport || thunk {
                tailIndirect = true;
            }
        }
    }

    let tailCall = tailJmp || tailIndirect;
    let returnsValue = detect_returns_value(f, arch, bits) || (tailCall && !hasRet);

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
    frame.savedSlots = savedSlots;
    frame.usesFramePtr = framePtr;
    frame.frameReg = if framePtr { fpRegName } else if arch == "x86-64" || arch == "x86" { sp.to_string() } else { "sp".into() };
    frame.returnsValue = returnsValue;

    localOffsets.sort_by(|a, b| b.cmp(a));
    frame.locals = localOffsets.iter().map(|c| frame.localName(*c)).collect();
    frame.offsets = localOffsets;
    frame.localReads = localReads;
    let retType = if returnsValue { "int64_t" } else { "void" };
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
        analyzeBytesAs(bytes, None)
    }

    fn analyzeBytesAs(bytes: &[u8], format: Option<&str>) -> crate::analysis::Analysis {
        let mut parsed = crate::bin::parse(bytes).unwrap();
        if let Some(f) = format {
            parsed.format = f.to_string();
        }
        parsed.symbols.push(crate::bin::Symbol { name: "entry".into(), address: 0, size: bytes.len() as u64, kind: "func".into(), source: "entry".into() });
        crate::analysis::Analysis::build(bytes, &parsed, &[])
    }

    #[test]
    fn tracksFramelessStackAndCallingConv() {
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
        let leaf: Vec<u8> = vec![0x48, 0x89, 0xf8, 0xc3];
        let a = analyzeBytes(&leaf);
        let f = &a.functions[0];
        assert!(f.frame.returnsValue, "leaf return was lost");
        assert!(f.frame.signature.starts_with("int64_t"), "{}", f.frame.signature);
        let parsed = crate::bin::parse(&leaf).unwrap();
        let p = crate::analysis::decompile::decompile(&a, f, &parsed);
        assert!(p.code.starts_with("int64_t "), "{}", p.code);
        assert!(p.code.contains("return a1;"), "{}", p.code);

        let callRet: Vec<u8> = vec![0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3];
        let a = analyzeBytes(&callRet);
        let f = &a.functions[0];
        assert!(f.frame.returnsValue, "call return was lost");
        let parsed = crate::bin::parse(&callRet).unwrap();
        let p = crate::analysis::decompile::decompile(&a, f, &parsed);
        assert!(p.code.starts_with("int64_t "), "{}", p.code);
        assert!(p.code.contains("= sub_15();"), "{}", p.code);
        assert!(p.code.contains("return t1;"), "{}", p.code);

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

    #[test]
    fn recognizesMsvcCalleeSavedRegisters() {
        let code: Vec<u8> = vec![0x56, 0x57, 0x89, 0xc8, 0x5f, 0x5e, 0xc3];
        let msvc = analyzeBytesAs(&code, Some("PE64"));
        let f = &msvc.functions[0];
        assert_eq!(f.frame.callingConv, "msvc");
        assert!(f.frame.savedRegs.contains(&"rsi".to_string()), "{:?}", f.frame.savedRegs);
        assert!(f.frame.savedRegs.contains(&"rdi".to_string()), "{:?}", f.frame.savedRegs);

        let sysv = analyzeBytes(&code);
        let g = &sysv.functions[0];
        assert_eq!(g.frame.callingConv, "sysv");
        assert!(!g.frame.savedRegs.contains(&"rsi".to_string()), "{:?}", g.frame.savedRegs);
        assert!(!g.frame.savedRegs.contains(&"rdi".to_string()), "{:?}", g.frame.savedRegs);
    }

    #[test]
    fn countsSubregisterOnlyParameterUse() {
        let code: Vec<u8> = vec![0x0f, 0xb6, 0xd2, 0xc3];
        let a = analyzeBytesAs(&code, Some("PE64"));
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 2, "frame={:?}", f.frame.paramRegsUsed);
        assert!(f.frame.paramRegsUsed.contains(&"rdx".to_string()), "{:?}", f.frame.paramRegsUsed);

        let clobbered: Vec<u8> = vec![0x31, 0xd2, 0x0f, 0xb6, 0xd2, 0xc3];
        let b = analyzeBytesAs(&clobbered, Some("PE64"));
        assert_eq!(b.functions[0].frame.params, 0, "frame={:?}", b.functions[0].frame.paramRegsUsed);
    }

    #[test]
    fn rejectsScratchWritesAsReturnValues() {
        let scratchStore: Vec<u8> = vec![0x0f, 0xb6, 0xc2, 0x88, 0x01, 0xc3];
        let a = analyzeBytes(&scratchStore);
        let f = &a.functions[0];
        assert!(!f.frame.returnsValue, "scratch store marked as return value");
        assert!(f.frame.signature.starts_with("void "), "{}", f.frame.signature);
        let parsed = crate::bin::parse(&scratchStore).unwrap();
        let p = crate::analysis::decompile::decompile(&a, f, &parsed);
        assert!(p.code.contains("return;"), "{}", p.code);

        let popScratch: Vec<u8> = vec![0x50, 0x58, 0xc3];
        let b = analyzeBytes(&popScratch);
        assert!(!b.functions[0].frame.returnsValue, "pop rax marked as return value");

        let callScratch: Vec<u8> = vec![0xe8, 0x10, 0x00, 0x00, 0x00, 0x88, 0x01, 0xc3];
        let c = analyzeBytes(&callScratch);
        assert!(!c.functions[0].frame.returnsValue, "stored call result marked as return value");
    }

    #[test]
    fn keepsRealReturnValuesAcrossReadsAndFullStores() {
        let fullStore: Vec<u8> = vec![0x89, 0xd0, 0x89, 0x01, 0xc3];
        let a = analyzeBytes(&fullStore);
        assert!(a.functions[0].frame.returnsValue, "full-width store lost return value");

        let readThenRet: Vec<u8> = vec![0x83, 0xc0, 0x01, 0x83, 0xf8, 0x0a, 0xc3];
        let b = analyzeBytes(&readThenRet);
        assert!(b.functions[0].frame.returnsValue, "value used by cmp lost return status");
    }

    fn abiOf(code: &[u8], format: Option<&str>) -> (crate::analysis::Analysis, crate::bin::Parsed) {
        let mut parsed = crate::bin::parse(code).unwrap();
        if let Some(f) = format {
            parsed.format = f.to_string();
        }
        parsed.symbols.push(crate::bin::Symbol { name: "entry".into(), address: 0, size: code.len() as u64, kind: "func".into(), source: "entry".into() });
        let a = crate::analysis::Analysis::build(code, &parsed, &[]);
        (a, parsed)
    }

    #[test]
    fn recoversFpParameterSlotsAndWidths() {
        let code = [0x66, 0x49, 0x0f, 0x7e, 0xc8, 0xc3];
        let (a, parsed) = abiOf(&code, Some("PE64"));
        let f = &a.functions[0];
        assert_eq!(f.frame.callingConv, "msvc");
        let fp = super::fpAbi(f, &parsed);
        assert_eq!(fp.paramRegs, vec!["xmm0", "xmm1", "xmm2", "xmm3"]);
        assert_eq!(fp.used.len(), 1, "{fp:?}");
        assert_eq!(fp.used[0].reg, "xmm1");
        assert_eq!(fp.used[0].slot, Some(1));
        assert_eq!(fp.used[0].fpIndex, 1);
        assert_eq!(fp.used[0].width, 8);
        assert_eq!(fp.usedSlots, vec![1]);
        assert_eq!(fp.maxSlotPlusOne, 2);
        assert!(!fp.returnsFp);
        assert_eq!(super::paramCountHint(f, &parsed), 2);

        let addsd = [0xf2, 0x0f, 0x58, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&addsd, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.usedSlots, vec![0, 1], "{fp:?}");
        assert_eq!(fp.used.iter().map(|u| u.width).collect::<Vec<_>>(), vec![8, 8]);

        let addss = [0xf3, 0x0f, 0x58, 0xd0, 0xc3];
        let (a, parsed) = abiOf(&addss, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.usedSlots, vec![0, 2], "{fp:?}");
        assert_eq!(fp.used.iter().map(|u| u.width).collect::<Vec<_>>(), vec![4, 4]);

        let (a, parsed) = abiOf(&addsd, None);
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.callingConv, "sysv");
        assert_eq!(fp.used.iter().map(|u| (u.fpIndex, u.slot)).collect::<Vec<_>>(), vec![(0, None), (1, None)]);
        assert_eq!(fp.maxSlotPlusOne, 0);

        let zeroIdiom = [0x0f, 0x57, 0xc9, 0xf2, 0x0f, 0x58, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&zeroIdiom, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.usedSlots, vec![0], "{fp:?}");

        let afterCall = [0xe8, 0x10, 0x00, 0x00, 0x00, 0xf2, 0x0f, 0x58, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&afterCall, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(fp.used.is_empty(), "{fp:?}");

        let packed = [0x66, 0x0f, 0xfe, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&packed, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(fp.used.is_empty(), "packed SIMD typed as FP parameters: {fp:?}");

        let vmulsd = [0xc5, 0xf3, 0x59, 0xc2, 0xc3];
        let (a, parsed) = abiOf(&vmulsd, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.used.iter().map(|u| u.reg.as_str()).collect::<Vec<_>>(), vec!["xmm1", "xmm2"], "{fp:?}");

        let sqrtss = [0xf3, 0x0f, 0x51, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&sqrtss, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert_eq!(fp.used.iter().map(|u| (u.reg.as_str(), u.width)).collect::<Vec<_>>(), vec![("xmm1", 4)], "{fp:?}");
    }

    #[test]
    fn recoversFloatingPointReturnWidth() {
        let load = [0xf2, 0x0f, 0x10, 0x01, 0xc3];
        let (a, parsed) = abiOf(&load, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(fp.returnsFp, "{fp:?}");
        assert_eq!(fp.returnWidth, 8);
        assert_eq!(fp.returnReg.as_deref(), Some("xmm0"));

        let addss = [0xf3, 0x0f, 0x58, 0xc1, 0xc3];
        let (a, parsed) = abiOf(&addss, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(fp.returnsFp, "{fp:?}");
        assert_eq!(fp.returnWidth, 4);

        let xor = [0x66, 0x0f, 0xef, 0xc0, 0xc3];
        let (a, parsed) = abiOf(&xor, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(!fp.returnsFp, "{fp:?}");

        let rawMove = [0x66, 0x49, 0x0f, 0x6e, 0xc0, 0xc3];
        let (a, parsed) = abiOf(&rawMove, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(!fp.returnsFp, "{fp:?}");

        let intReturn = [0xf3, 0x0f, 0x58, 0xc1, 0xf3, 0x0f, 0x2c, 0xc0, 0xc3];
        let (a, parsed) = abiOf(&intReturn, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(!fp.returnsFp, "FP value consumed by integer conversion: {fp:?}");

        let clobbered = [0xf2, 0x0f, 0x10, 0x01, 0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3];
        let (a, parsed) = abiOf(&clobbered, Some("PE64"));
        let fp = super::fpAbi(&a.functions[0], &parsed);
        assert!(!fp.returnsFp, "{fp:?}");
    }

    #[test]
    fn detectsMsvcVariadicPrologueAndVaStart() {
        let homed = [
            0x48, 0x89, 0x4c, 0x24, 0x08,
            0x48, 0x89, 0x54, 0x24, 0x10,
            0x4c, 0x89, 0x44, 0x24, 0x18,
            0x4c, 0x89, 0x4c, 0x24, 0x20,
            0xc3,
        ];
        let (a, parsed) = abiOf(&homed, Some("PE64"));
        assert!(super::usesVarargs(&a.functions[0], &parsed));

        let partial = [
            0x48, 0x89, 0x4c, 0x24, 0x08,
            0x48, 0x89, 0x54, 0x24, 0x10,
            0xc3,
        ];
        let (a, parsed) = abiOf(&partial, Some("PE64"));
        assert!(!super::usesVarargs(&a.functions[0], &parsed));

        let callVa = [0xff, 0x15, 0xfa, 0x0f, 0x00, 0x00, 0xc3];
        let (a, mut parsed) = abiOf(&callVa, Some("PE64"));
        parsed.imports.push(crate::util::types::Import {
            module: "vcruntime".into(),
            name: "__va_start".into(),
            address: 0x1000,
            ordinal: None,
        });
        assert!(super::usesVarargs(&a.functions[0], &parsed));
    }

    #[test]
    fn detectsIndirectTailCallThunks() {
        let jmpImport = [0xff, 0x25, 0xfa, 0x0f, 0x00, 0x00];
        let mut parsed = crate::bin::parse(&jmpImport).unwrap();
        parsed.format = "PE64".into();
        parsed.symbols.push(crate::bin::Symbol { name: "entry".into(), address: 0, size: jmpImport.len() as u64, kind: "func".into(), source: "entry".into() });
        parsed.imports.push(crate::util::types::Import {
            module: "kernel32".into(),
            name: "TestImport".into(),
            address: 0x1000,
            ordinal: None,
        });
        let a = crate::analysis::Analysis::build(&jmpImport, &parsed, &[]);
        assert!(a.functions[0].frame.returnsValue, "import jump thunk lost return status");

        let jmpReg = [0xff, 0xe0];
        let a = analyzeBytesAs(&jmpReg, Some("PE64"));
        assert!(a.functions[0].frame.returnsValue, "register jump thunk lost return status");
    }
}
