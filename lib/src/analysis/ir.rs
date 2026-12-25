use std::collections::BTreeSet;
use crate::arch::{Cond, Flow, Insn, MemRef, Op, Operand, canonReg};
use crate::bin::Parsed;
use super::{Block, Function};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpUnOp {
    Sqrt,
    Abs,
    Neg,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Const(u64),
    Sp,
    Param(u32),
    StackArg(i64),
    Local(i64),
    Global(u64),
    Str(u64),
    Deref(Box<Expr>, u8),
    FpMem(Box<Expr>),
    Reg(String),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Shl(Box<Expr>, Box<Expr>),
    Shr(Box<Expr>, Box<Expr>),
    Sar(Box<Expr>, Box<Expr>),
    Rol(Box<Expr>, Box<Expr>),
    Ror(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    BitNot(Box<Expr>),
    Neg(Box<Expr>),
    Zx(Box<Expr>),
    Sx(Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Cmp(&'static str, Box<Expr>, Box<Expr>),
    Trunc(u8, Box<Expr>),
    Div(bool, Box<Expr>, Box<Expr>),
    Mod(bool, Box<Expr>, Box<Expr>),
    FpBin(FpBinOp, u8, Box<Expr>, Box<Expr>),
    FpUn(FpUnOp, u8, Box<Expr>),
    FpConv(u8, Box<Expr>),
    FpFromInt { fp_w: u8, int_w: u8, signed: bool, inner: Box<Expr> },
    FpToInt { int_w: u8, signed: bool, trunc: bool, inner: Box<Expr> },
    FpConst(u8, u64),
    Call(String, Vec<Expr>),
    CallIndirect(Box<Expr>, Vec<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum LVal {
    Frame(i64),
    Global(u64),
    Mem(Expr, u8),
    Named(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    Assign(LVal, Expr),
    Call(String, Vec<Expr>),
    CallIndirect(Box<Expr>, Vec<Expr>),
    Return(Option<Expr>),
    If(Expr, Vec<Stmt>),
    Opaque(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    Return,
    Stop,
    Jump(usize),
    Cond(Expr, Option<usize>, Option<usize>),
    Switch(Expr, Vec<(u64, usize)>, Option<usize>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrBinOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Mul,
    Imul,
    Div,
    Adc,
    Sbb,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrUnOp {
    Neg,
    Not,
    Inc,
    Dec,
    Zx,
    Sx,
    Bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrOp {
    Nop,
    Move,
    Address,
    Arith(IrBinOp),
    Unary(IrUnOp),
    Compare,
    Test,
    Load,
    Store,
    Push,
    Pop,
    Select,
    Call,
    Jump,
    CondJump,
    Return,
    Halt,
    Syscall,
    System,
    Simd(String),
    Intrinsic(String),
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct IrMem {
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u8,
    pub disp: i64,
    pub size: u8,
    pub segment: Option<String>,
    pub absolute: Option<u64>,
    pub stackOffset: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrOperand {
    Reg(String),
    Imm(i64),
    Mem(IrMem),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowInfo {
    Next,
    Jump(u64),
    Cond { cond: Option<Cond>, target: Option<u64> },
    Call { target: Option<u64>, indirect: bool },
    Return,
    Halt,
    Indirect { target: Option<u64> },
}

#[derive(Clone, Debug)]
pub struct ArchDetail {
    pub arch: String,
    pub mnemonic: String,
    pub operands: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct IrInsn {
    pub address: u64,
    pub size: u32,
    pub op: IrOp,
    pub operands: Vec<IrOperand>,
    pub flow: FlowInfo,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub memReads: Vec<IrMem>,
    pub memWrites: Vec<IrMem>,
    pub stackReads: Vec<(i64, u8)>,
    pub stackWrites: Vec<(i64, u8)>,
    pub arch: ArchDetail,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockFlow {
    pub liveIn: BTreeSet<String>,
    pub liveOut: BTreeSet<String>,
    pub useRegs: BTreeSet<String>,
    pub defRegs: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackAccess {
    pub offset: i64,
    pub size: u8,
    pub write: bool,
    pub address: u64,
}

#[derive(Clone, Debug)]
pub struct IrBlock {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<IrInsn>,
    pub succ: Vec<usize>,
    pub term: String,
    pub flow: BlockFlow,
}

#[derive(Clone, Debug)]
pub struct IrFunction {
    pub start: u64,
    pub name: String,
    pub arch: String,
    pub bits: u8,
    pub insns: usize,
    pub blocks: Vec<IrBlock>,
    pub stackAccesses: Vec<StackAccess>,
    pub stackVars: Vec<i64>,
    pub calls: Vec<u64>,
}

fn mapOp(op: Op, mnemonic: &str) -> IrOp {
    match op {
        Op::Nop => IrOp::Nop,
        Op::Mov => IrOp::Move,
        Op::Lea | Op::Adrp => IrOp::Address,
        Op::Add => IrOp::Arith(IrBinOp::Add),
        Op::Sub => IrOp::Arith(IrBinOp::Sub),
        Op::And => IrOp::Arith(IrBinOp::And),
        Op::Or => IrOp::Arith(IrBinOp::Or),
        Op::Xor => IrOp::Arith(IrBinOp::Xor),
        Op::Shl => IrOp::Arith(IrBinOp::Shl),
        Op::Shr => IrOp::Arith(IrBinOp::Shr),
        Op::Sar => IrOp::Arith(IrBinOp::Sar),
        Op::Rol => IrOp::Arith(IrBinOp::Rol),
        Op::Ror => IrOp::Arith(IrBinOp::Ror),
        Op::Mul => IrOp::Arith(IrBinOp::Mul),
        Op::Imul => IrOp::Arith(IrBinOp::Imul),
        Op::Div => IrOp::Arith(IrBinOp::Div),
        Op::Adc => IrOp::Arith(IrBinOp::Adc),
        Op::Sbb => IrOp::Arith(IrBinOp::Sbb),
        Op::Inc => IrOp::Unary(IrUnOp::Inc),
        Op::Dec => IrOp::Unary(IrUnOp::Dec),
        Op::Neg => IrOp::Unary(IrUnOp::Neg),
        Op::Not => IrOp::Unary(IrUnOp::Not),
        Op::Movsx => IrOp::Unary(IrUnOp::Sx),
        Op::Movzx => IrOp::Unary(IrUnOp::Zx),
        Op::Cmp => IrOp::Compare,
        Op::Test => IrOp::Test,
        Op::Push => IrOp::Push,
        Op::Pop => IrOp::Pop,
        Op::Cmov => IrOp::Select,
        Op::Setcc => IrOp::Unary(IrUnOp::Bool),
        Op::Call => IrOp::Call,
        Op::Jmp => IrOp::Jump,
        Op::Jcc => IrOp::CondJump,
        Op::Ret => IrOp::Return,
        Op::Halt => IrOp::Halt,
        Op::Syscall => IrOp::Syscall,
        Op::Simd => IrOp::Simd(mnemonic.to_string()),
        Op::Intrinsic => IrOp::Intrinsic(mnemonic.to_string()),
        Op::Xchg | Op::Other => IrOp::Other(mnemonic.to_string()),
    }
}

fn isWriteOp(op: Op) -> bool {
    matches!(op, Op::Mov | Op::Lea | Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Mul | Op::Imul | Op::Div | Op::Movsx | Op::Movzx | Op::Cmov | Op::Setcc | Op::Adrp | Op::Xchg | Op::Adc | Op::Sbb | Op::Pop | Op::Simd | Op::Intrinsic)
}

fn binIsReadModify(op: Op) -> bool {
    matches!(op, Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul | Op::Imul | Op::Adc | Op::Sbb)
}

fn toMem(m: &MemRef, stackOffset: Option<i64>) -> IrMem {
    IrMem {
        base: m.base.clone(),
        index: m.index.clone(),
        scale: m.scale,
        disp: m.disp,
        size: m.size,
        segment: m.seg.clone(),
        absolute: m.abs,
        stackOffset,
    }
}

fn convertOperand(op: &Operand, arch: &str, bits: u8, stackOffset: Option<i64>) -> IrOperand {
    match op {
        Operand::Reg(r) => IrOperand::Reg(canonReg(r, arch, bits)),
        Operand::Imm(v) => IrOperand::Imm(*v),
        Operand::Mem(m) => IrOperand::Mem(toMem(m, stackOffset)),
    }
}

pub fn stackAccesses(f: &Function, parsed: &Parsed) -> (Vec<StackAccess>, Vec<i64>) {
    let arch = parsed.arch.as_str();
    let bits = parsed.bits;
    let pointer: u8 = if bits == 64 { 8 } else { 4 };
    let spReg = super::frame::spReg(arch, bits);
    let fpReg = super::frame::fpReg(arch, bits);
    let trace = super::frame::stackTrace(f, parsed);
    let mut allStack: Vec<StackAccess> = Vec::new();

    for (k, insn) in f.insns.iter().enumerate() {
        let st = trace.get(k).copied().unwrap_or_default();

        if matches!(insn.op, Op::Lea | Op::Adrp) {
            continue;
        }
        let isXchg = insn.op == Op::Xchg;
        let isMemRmw = isXchg || binIsReadModify(insn.op) || matches!(insn.op, Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Cmov | Op::Simd | Op::Intrinsic);

        for (idx, operand) in insn.ops.iter().enumerate() {
            let Operand::Mem(m) = operand else { continue; };
            if m.index.is_some() { continue; }
            let Some(base) = m.base.as_ref() else { continue; };
            let b = canonReg(base, arch, bits);
            let coord = if b == spReg {
                st.sp.map(|sp| sp + m.disp)
            } else if b == fpReg {
                st.fp.map(|fp| fp + m.disp)
            } else {
                None
            };
            let Some(c) = coord else { continue; };
            let sz = if m.size == 0 { pointer } else { m.size };
            let isDst = idx == 0 && isWriteOp(insn.op) && !matches!(insn.op, Op::Cmp | Op::Test);
            let memWr = isDst || isXchg;
            let memRd = !isDst || isMemRmw;

            if memRd {
                allStack.push(StackAccess { offset: c, size: sz, write: false, address: insn.address });
            }
            if memWr {
                allStack.push(StackAccess { offset: c, size: sz, write: true, address: insn.address });
            }
        }
        match insn.op {
            Op::Push => {
                if let Some(sp) = st.sp {
                    allStack.push(StackAccess { offset: sp - pointer as i64, size: pointer, write: true, address: insn.address });
                }
            }
            Op::Pop => {
                if let Some(sp) = st.sp {
                    allStack.push(StackAccess { offset: sp, size: pointer, write: false, address: insn.address });
                }
            }
            _ => {}
        }
    }

    allStack.sort_by_key(|s| (s.offset, s.address));
    allStack.dedup_by_key(|s| (s.offset, s.address, s.write));

    let mut stackVars: Vec<i64> = allStack.iter()
        .filter(|s| !f.frame.isArgCoord(s.offset) && s.offset < 0)
        .map(|s| s.offset)
        .collect();

    stackVars.sort_by(|a, b| b.cmp(a));
    stackVars.dedup();
    (allStack, stackVars)
}

pub fn instructionIr(insn: &Insn, parsed: &Parsed, stack: (Option<i64>, Option<i64>)) -> IrInsn {
    let arch = parsed.arch.as_str();
    let bits = parsed.bits;
    let spReg = super::frame::spReg(arch, bits);
    let fpReg = super::frame::fpReg(arch, bits);
    let op = mapOp(insn.op, &insn.mnemonic);
    let mut reads: BTreeSet<String> = BTreeSet::new();
    let mut writes: BTreeSet<String> = BTreeSet::new();
    let mut memReads: Vec<IrMem> = Vec::new();
    let mut memWrites: Vec<IrMem> = Vec::new();
    let mut stackReads: Vec<(i64, u8)> = Vec::new();
    let mut stackWrites: Vec<(i64, u8)> = Vec::new();
    let mut coords: Vec<Option<i64>> = Vec::with_capacity(insn.ops.len());
    let isPushPop = matches!(insn.op, Op::Push | Op::Pop);
    let isBin = binIsReadModify(insn.op);
    let isXchg = insn.op == Op::Xchg;
    let isMemRmw = isXchg || isBin || matches!(insn.op, Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Cmov | Op::Simd | Op::Intrinsic);
    let ptrSize: u8 = if bits == 64 { 8 } else { 4 };

    for (k, operand) in insn.ops.iter().enumerate() {
        let first = k == 0;
        let mut coord: Option<i64> = None;

        if let Operand::Mem(m) = operand {
            if m.index.is_none() {
                if let Some(base) = &m.base {
                    let b = canonReg(base, arch, bits);

                    if b == spReg {
                        if let Some(sp) = stack.0 {
                            coord = Some(sp + m.disp);
                        }
                    } else if b == fpReg {
                        if let Some(fp) = stack.1 {
                            coord = Some(fp + m.disp);
                        }
                    }
                }
            }
        }

        coords.push(coord);

        match operand {
            Operand::Reg(r) => {
                let c = canonReg(r, arch, bits);
                let isDst = first && isWriteOp(insn.op);

                if isXchg {
                    reads.insert(c.clone());
                    writes.insert(c.clone());
                } else if isPushPop {
                    if insn.op == Op::Push {
                        reads.insert(c.clone());
                    } else {
                        writes.insert(c.clone());
                    }
                } else if isDst {
                    let readsDst = insn.op == Op::Cmov || (isBin && insn.ops.len() <= 2) || matches!(insn.op, Op::Inc | Op::Dec | Op::Neg | Op::Not | Op::Simd | Op::Intrinsic);

                    if readsDst {
                        reads.insert(c.clone());
                    }

                    writes.insert(c.clone());
                } else {
                    reads.insert(c.clone());
                }

            }
            Operand::Imm(_) => {}
            Operand::Mem(mem) => {
                if let Some(base) = &mem.base {
                    reads.insert(canonReg(base, arch, bits));
                }

                if let Some(index) = &mem.index {
                    reads.insert(canonReg(index, arch, bits));
                }

                let isLea = matches!(insn.op, Op::Lea | Op::Adrp);
                let isDst = first && isWriteOp(insn.op) && !matches!(insn.op, Op::Cmp | Op::Test);

                if !isLea {
                    let irMem = toMem(mem, coord);
                    let sz = if irMem.size == 0 { ptrSize } else { irMem.size };
                    let memWr = isDst || isXchg;
                    let memRd = !isDst || isMemRmw;

                    if memRd {
                        memReads.push(irMem.clone());

                        if let Some(c) = coord {
                            stackReads.push((c, sz));
                        }
                    }

                    if memWr {
                        memWrites.push(irMem);

                        if let Some(c) = coord {
                            stackWrites.push((c, sz));
                        }
                    }
                }
            }
        }
    }

    if isPushPop {
        reads.insert(spReg.to_string());
        writes.insert(spReg.to_string());
    }

    match insn.op {
        Op::Push => {
            if let Some(sp) = stack.0 {
                stackWrites.push((sp - ptrSize as i64, ptrSize));
            }
        }
        Op::Pop => {
            if let Some(sp) = stack.0 {
                stackReads.push((sp, ptrSize));
            }
        }
        Op::Xchg => {
        }
        _ => {}
    }

    if matches!(insn.flow, Flow::Call) {
        reads.insert(spReg.to_string());
    }

    let flow = match insn.flow {
        Flow::Next => FlowInfo::Next,
        Flow::Jump => match insn.target {
            Some(t) => FlowInfo::Jump(t),
            None => FlowInfo::Indirect { target: None },
        },
        Flow::Cond => FlowInfo::Cond { cond: insn.cond, target: insn.target },
        Flow::Call => FlowInfo::Call { target: insn.target, indirect: insn.target.is_none() },
        Flow::Ret => FlowInfo::Return,
        Flow::Halt => FlowInfo::Halt,
        Flow::Indirect => FlowInfo::Indirect { target: insn.target },
    };

    let hasMem = insn.ops.iter().any(|o| matches!(o, Operand::Mem(_)));
    let irOp = if insn.op == Op::Mov && hasMem {
        if matches!(insn.ops.first(), Some(Operand::Mem(_))) {
            IrOp::Store
        } else {
            IrOp::Load
        }
    } else {
        op
    };

    IrInsn {
        address: insn.address,
        size: insn.size,
        op: irOp,
        operands: insn.ops.iter().enumerate().map(|(k, o)| convertOperand(o, arch, bits, coords.get(k).copied().flatten())).collect(),
        flow,
        reads,
        writes,
        memReads,
        memWrites,
        stackReads,
        stackWrites,
        arch: ArchDetail {
            arch: arch.to_string(),
            mnemonic: insn.mnemonic.clone(),
            operands: insn.operands.clone(),
            bytes: insn.bytes.clone(),
        },
    }
}

impl IrFunction {
    pub fn fromFunction(f: &Function, parsed: &Parsed, blocks: &[Block]) -> IrFunction {
        let trace = super::frame::stackTrace(f, parsed);
        let mut outBlocks: Vec<IrBlock> = Vec::with_capacity(blocks.len());
        let mut allStack: Vec<StackAccess> = Vec::new();
        let mut insnCount = 0usize;
        let mut calls: Vec<u64> = Vec::new();

        for b in blocks {
            let startIdx = f.insns.partition_point(|i| i.address < b.start);
            let mut irInsns: Vec<IrInsn> = Vec::new();
            let mut k = startIdx;
            let mut useRegs: BTreeSet<String> = BTreeSet::new();
            let mut defRegs: BTreeSet<String> = BTreeSet::new();

            while k < f.insns.len() && f.insns[k].address < b.end {
                let insn = &f.insns[k];
                let st = trace.get(k).copied().unwrap_or_default();
                let ir = instructionIr(insn, parsed, (st.sp, st.fp));

                for &(c, sz) in &ir.stackReads {
                    allStack.push(StackAccess { offset: c, size: sz, write: false, address: insn.address });
                }

                for &(c, sz) in &ir.stackWrites {
                    allStack.push(StackAccess { offset: c, size: sz, write: true, address: insn.address });
                }

                if insn.flow == Flow::Call {
                    if let Some(t) = insn.target {
                        if !calls.contains(&t) {
                            calls.push(t);
                        }
                    }
                }

                for r in &ir.reads {
                    if !defRegs.contains(r) {
                        useRegs.insert(r.clone());
                    }
                }

                for r in &ir.writes {
                    defRegs.insert(r.clone());
                }

                irInsns.push(ir);
                insnCount += 1;
                k += 1;
            }

            outBlocks.push(IrBlock {
                start: b.start,
                end: b.end,
                insns: irInsns,
                succ: b.succ.clone(),
                term: b.term.clone(),
                flow: BlockFlow { liveIn: BTreeSet::new(), liveOut: BTreeSet::new(), useRegs, defRegs },
            });
        }

        let n = outBlocks.len();
        let mut liveIn: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
        let mut liveOut: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
        let mut changed = true;
        let mut guard = 0;

        while changed && guard < 200 {
            changed = false;
            guard += 1;

            for bi in (0..n).rev() {
                let mut out: BTreeSet<String> = BTreeSet::new();

                for &s in &outBlocks[bi].succ {
                    if s < n {
                        out.extend(liveIn[s].iter().cloned());
                    }
                }

                let bf = outBlocks[bi].flow.clone();
                let mut input = bf.useRegs.clone();
                input.extend(out.iter().filter(|r| !bf.defRegs.contains(*r)).cloned());

                if out != liveOut[bi] || input != liveIn[bi] {
                    liveOut[bi] = out;
                    liveIn[bi] = input;
                    changed = true;
                }
            }
        }

        for bi in 0..n {
            outBlocks[bi].flow.liveIn = liveIn[bi].clone();
            outBlocks[bi].flow.liveOut = liveOut[bi].clone();
        }

        allStack.sort_by_key(|s| (s.offset, s.address));
        allStack.dedup_by_key(|s| (s.offset, s.address, s.write));
        let mut stackVars: Vec<i64> = allStack.iter().filter(|s| !f.frame.isArgCoord(s.offset) && s.offset < 0).map(|s| s.offset).collect();
        stackVars.sort_by(|a, b| b.cmp(a));
        stackVars.dedup();

        IrFunction {
            start: f.start,
            name: f.name.clone(),
            arch: parsed.arch.clone(),
            bits: parsed.bits,
            insns: insnCount,
            blocks: outBlocks,
            stackAccesses: allStack,
            stackVars,
            calls,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::session::Session;

    fn rawSession(bytes: &[u8]) -> Session {
        Session::fromBytes("raw.bin", "raw.bin", bytes.to_vec()).unwrap()
    }

    #[test]
    fn buildsInstructionIrAndDataFlow() {
        let code: Vec<u8> = vec![
            0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0x89, 0xfa, 0x01, 0xd0, 0x89, 0xc1, 0x5d, 0xc3,
        ];
        let s = rawSession(&code);
        let a = s.analysis();
        let ir = a.irAt(0).expect("ir");
        assert_eq!(ir.arch, "x86-64");
        assert!(ir.insns >= 8, "{}", ir.insns);
        assert!(ir.blocks.len() >= 1);
        let entry = &ir.blocks[0];
        let mov = entry.insns.iter().find(|i| i.arch.mnemonic == "mov" && i.writes.contains("rax")).expect("write rax");
        assert!(!mov.reads.is_empty());
        let add = entry.insns.iter().find(|i| i.arch.mnemonic == "add").expect("add");
        assert!(add.reads.contains("rax") && add.reads.contains("rdx"));
        assert!(add.writes.contains("rax"));
        assert!(entry.flow.liveOut.contains("rax") || entry.flow.liveIn.contains("rdi"));
    }

    #[test]
    fn tracksStackVariablesInIr() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3];
        let s = rawSession(&code);
        let a = s.analysis();
        let ir = a.irAt(0).expect("ir");
        assert!(ir.stackAccesses.iter().any(|s| s.offset == -12 && s.write), "{:?}", ir.stackAccesses);
        assert!(ir.stackAccesses.iter().any(|s| s.offset == -12 && !s.write));
        assert!(ir.stackAccesses.iter().all(|s| s.offset != -12 || s.size == 4), "{:?}", ir.stackAccesses);
        assert!(ir.stackVars.contains(&-12), "{:?}", ir.stackVars);
        assert!(a.functions[0].frame.offsets.contains(&-12), "{:?}", a.functions[0].frame.offsets);

        let insns = &ir.blocks[0].insns;
        let store = insns.iter().find(|i| i.arch.mnemonic == "mov" && i.arch.operands.contains("[rbp-0x4]") && i.arch.operands.starts_with("dword")).expect("stack store");
        assert_eq!((store.memReads.len(), store.memWrites.len()), (0, 1));
        let load = insns.iter().find(|i| i.arch.mnemonic == "mov" && i.arch.operands.starts_with("eax")).expect("stack load");
        assert_eq!((load.memReads.len(), load.memWrites.len()), (1, 0));
    }

    #[test]
    fn lightweightStackAccessesMatchIrFunction() {
        let code: Vec<u8> = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x83, 0x45, 0xfc, 0x01,
            0x8b, 0x45, 0xfc, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
        ];
        let s = rawSession(&code);
        let a = s.analysis();
        let ir = a.irAt(0).expect("ir");
        let (accesses, vars) = super::stackAccesses(&a.functions[0], s.parsed());
        assert!(!accesses.is_empty());
        assert_eq!(accesses, ir.stackAccesses);
        assert_eq!(vars, ir.stackVars);
        assert!(accesses.iter().any(|s| s.offset == -12 && s.write && s.size == 4), "{:?}", accesses);
        assert!(accesses.iter().any(|s| s.offset == -12 && !s.write && s.size == 4), "{:?}", accesses);
    }

    #[test]
    fn recordsReadModifyWriteMemoryAccess() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0x45, 0xfc, 0x01, 0x5d, 0xc3];
        let s = rawSession(&code);
        let a = s.analysis();
        let ir = a.irAt(0).expect("ir");
        let add = ir.blocks[0].insns.iter().find(|i| i.arch.mnemonic == "add").expect("add");
        assert_eq!((add.memReads.len(), add.memWrites.len()), (1, 1));
        assert_eq!((add.memReads[0].size, add.memWrites[0].size), (4, 4));
        assert!(add.memReads[0].stackOffset.is_some() && add.memReads[0].stackOffset == add.memWrites[0].stackOffset);
        let at = add.memReads[0].stackOffset.unwrap();
        assert!(ir.stackAccesses.iter().any(|s| s.offset == at && !s.write && s.size == 4), "{:?}", ir.stackAccesses);
        assert!(ir.stackAccesses.iter().any(|s| s.offset == at && s.write && s.size == 4), "{:?}", ir.stackAccesses);
    }
}
