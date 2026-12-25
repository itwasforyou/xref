use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use crate::arch::{Cond, Flow, Insn, MemRef, Op, Operand, canonReg};
use crate::bin::Parsed;
use crate::util::types::{PseudoBlock, PseudoCase, PseudoField, PseudoGlobal, PseudoResult, PseudoSignature, PseudoStmt, PseudoStruct, PseudoTiming, PseudoUnsupported, PseudoVar};
use super::{Analysis, Function};

use super::ir::{Expr, LVal, Stmt, Term, FpBinOp, FpUnOp};
use super::frame;
mod emit;
mod expr;
mod graph;
mod mapping;
mod print;
pub mod validate;
mod types;
mod usage;

use self::emit::{computeLoops, insertLabels, PseudoEmit};
use self::usage::{countUsesExprName, substExpr};
use self::mapping::assignStatementIds;
use self::print::{collectUnsupported, renderStmts};
use self::types::{intTypeName, scalarTypeName};


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlagKind {
    Cmp,
    FpCmp,
    Test,
    Add,
    Sub,
    Logic,
    IncDec,
    Other,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct State {
    regs: HashMap<String, Expr>,
    spDelta: i64,
    fpDelta: Option<i64>,
    stack: Vec<Expr>,
    lastCmp: Option<(Expr, Expr, bool)>,
    lastFlag: Option<FlagKind>,
    lastCmpWidth: u8,
    stackKnown: bool,
    outSlots: HashMap<i64, Expr>,
    clobbered: HashSet<String>,
}

#[derive(Clone, Debug)]
enum Place {
    Abs(u64),
    Coord(i64),
    Expr(Expr),
}

#[derive(Clone, Debug)]
struct TrackedStmt {
    stmt: Stmt,
    addr: Option<u64>,
    addrs: Vec<u64>,
    block: usize,
}

impl TrackedStmt {
    fn new(stmt: Stmt, addr: Option<u64>, block: usize) -> TrackedStmt {
        let addrs = addr.into_iter().collect();
        TrackedStmt { stmt, addr, addrs, block }
    }

    fn mergeAddrs(&mut self, more: &[u64]) {
        for a in more {
            if !self.addrs.contains(a) {
                self.addrs.push(*a);
            }
        }

        if self.addr.is_none() {
            self.addr = self.addrs.first().copied();
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ArrayType {
    elemSize: u8,
    len: usize,
}

#[derive(Clone, Debug, Default)]
struct VarType {
    typeName: String,
    size: u8,
    pointer: bool,
    signed: bool,
    array: Option<ArrayType>,
    fields: Vec<(i64, u8)>,
}

#[derive(Clone, Debug, Default)]
struct GlobalUse {
    size: u8,
    pointerElem: Option<u8>,
    signed: bool,
    fields: BTreeMap<i64, u8>,
    structName: Option<String>,
    isPointer: bool,
    isString: bool,
    addrs: BTreeSet<u64>,
}

#[derive(Clone, Debug, Default)]
struct ParsedName {
    name: String,
    ret: Option<String>,
    params: Vec<String>,
}

fn splitTopLevel(s: &str, sep: char) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;

    for ch in s.chars() {
        match ch {
            '<' | '(' | '[' => { depth += 1; cur.push(ch); }
            '>' | ')' | ']' => { depth -= 1; cur.push(ch); }
            _ if ch == sep && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }

    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }

    out
}

fn parseDemangled(f: &Function) -> ParsedName {
    let source = f.demangled.clone().unwrap_or_else(|| f.name.clone());
    let mut out = ParsedName { name: source.clone(), ret: None, params: Vec::new() };

    if source.ends_with(')') {
        let chars: Vec<char> = source.chars().collect();
        let mut depth = 0i32;
        let mut open: Option<usize> = None;

        for i in (0..chars.len()).rev() {
            match chars[i] {
                ')' => depth += 1,
                '(' => {
                    depth -= 1;

                    if depth == 0 {
                        open = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }

        if let Some(i) = open {
            let prefix: String = chars[..i].iter().collect();
            let args: String = chars[i + 1..chars.len() - 1].iter().collect();
            let mut name = prefix.clone();
            let mut depth = 0i32;
            let mut lastSpace: Option<usize> = None;

            for (k, ch) in prefix.char_indices() {
                match ch {
                    '<' | '(' | '[' => depth += 1,
                    '>' | ')' | ']' => depth -= 1,
                    c if c.is_whitespace() && depth == 0 => lastSpace = Some(k),
                    _ => {}
                }
            }

            if let Some(k) = lastSpace {
                let left = prefix[..k].trim();
                let right = prefix[k..].trim();
                let beforeOperator = left.ends_with("operator");

                if beforeOperator && right.split_whitespace().count() > 0 {
                    name = format!("{} {}", left, right);
                } else if !left.is_empty() && right.contains("::") && right != "operator" {
                    out.ret = Some(left.to_string());
                    name = right.to_string();
                } else if !left.is_empty() && looksLikeType(left) {
                    out.ret = Some(left.to_string());
                    name = right.to_string();
                }
            }

            let ret = leftOfOperator(&prefix);

            if out.ret.is_none() && ret.is_some() {
                out.ret = ret;
            }

            let trimmed = args.trim();

            if !trimmed.is_empty() && trimmed != "void" {
                out.params = splitTopLevel(trimmed, ',');
            }

            out.name = name.trim().to_string();
        }
    }

    if out.name.is_empty() {
        out.name = source;
    }

    out
}

fn leftOfOperator(prefix: &str) -> Option<String> {
    let idx = prefix.find("operator")?;

    if idx == 0 {
        return None;
    }

    let before = prefix[..idx].trim_end();

    if !before.ends_with("::") {
        return None;
    }

    let head = before[..before.len() - 2].trim_end();
    let cut = head.rfind(char::is_whitespace)?;
    Some(head[..cut].trim().to_string())
}

fn looksLikeType(s: &str) -> bool {
    let first = s.split_whitespace().next().unwrap_or("").trim_end_matches('*');
    if matches!(first, "void" | "int" | "unsigned" | "signed" | "char" | "short" | "long" | "bool" | "float" | "double" | "size_t" | "ssize_t" | "struct" | "class" | "enum" | "const" | "volatile" | "__int64" | "__int32" | "_Bool" | "wchar_t" | "auto" | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "int8_t" | "int16_t" | "int32_t" | "int64_t" | "uintptr_t" | "intptr_t" | "ptrdiff_t" | "DWORD" | "WORD" | "BYTE" | "QWORD" | "BOOL" | "HANDLE" | "LPVOID" | "HRESULT") {
        return true;
    }
    let startsUpper = first.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false);
    let typedefLike = first.len() > 2 && first.ends_with("_t") && first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    startsUpper || typedefLike || s.contains('*') || s.contains('<') || s.contains("::")
}

#[derive(Clone, Debug, Default)]
struct RunOut {
    statements: Vec<PseudoStmt>,
    lifted: u32,
    usedTemps: Vec<String>,
    usedLocals: Vec<i64>,
    notes: Vec<String>,
}

#[derive(Clone)]
pub struct DecompileOptions {
    pub maxTimeMs: u64,
    pub maxBlocks: usize,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        DecompileOptions { maxTimeMs: 5000, maxBlocks: 16000, cancel: None }
    }
}

pub fn decompile(a: &Analysis, f: &Function, parsed: &Parsed) -> PseudoResult {
    decompileWith(a, f, parsed, &DecompileOptions::default())
}

pub fn decompileWith(a: &Analysis, f: &Function, parsed: &Parsed, opts: &DecompileOptions) -> PseudoResult {
    let mut d = Decomp::new(a, f, parsed, opts.clone());

    if f.blocks.is_empty() || f.insns.is_empty() {
        let displayName = d.displayName.clone();
        let mut timing = PseudoTiming::default();
        timing.totalUs = d.started.elapsed().as_micros() as u64;
        timing.blocks = f.blocks.len() as u32;
        let mut res = PseudoResult { address: f.start, name: displayName.clone(), total: f.insns.len() as u32, note: Some("no decoded instructions".into()), warnings: vec!["no decoded instructions".into()], timing, ..PseudoResult::default() };
        res.code = format!("// {}\n// No control flow information available.\n", displayName);
        return res;
    }

    d.run()
}

struct Decomp<'a> {
    a: &'a Analysis,
    f: &'a Function,
    parsed: &'a Parsed,
    arch: String,
    bits: u8,
    ptr: i64,
    argRegs: Vec<String>,
    nRegParams: u32,
    argBase: i64,
    spReg: String,
    fpReg: Option<String>,
    savedRegs: Vec<String>,
    temps: u32,
    tempNames: HashSet<String>,
    tempExprs: HashMap<String, Expr>,
    lifted: u32,
    cur: Vec<TrackedStmt>,
    curAddr: u64,
    curBlock: usize,
    st: State,
    notes: Vec<String>,
    displayName: String,
    parsedSig: ParsedName,
    paramNames: Vec<String>,
    methodThis: bool,
    methodClass: Option<String>,
    returnType: String,
    lastCmpAddr: Option<u64>,
    localSizes: HashMap<i64, u8>,
    localRefs: HashMap<i64, BTreeSet<u64>>,
    paramRefs: HashMap<u32, BTreeSet<u64>>,
    tempRefs: HashMap<String, BTreeSet<u64>>,
    localPointer: HashMap<i64, u8>,
    tempPointer: HashMap<String, u8>,
    tempFields: HashMap<String, BTreeMap<i64, u8>>,
    paramPointer: HashMap<u32, u8>,
    fpParamPointer: HashMap<u32, u8>,
    paramFields: HashMap<u32, BTreeMap<i64, u8>>,
    localSigned: HashSet<i64>,
    localUnsigned: HashSet<i64>,
    paramSigned: HashSet<u32>,
    paramUnsigned: HashSet<u32>,
    paramSizes: HashMap<u32, u8>,
    paramFull: HashSet<u32>,
    paramScalarInt: HashSet<u32>,
    paramRegMap: HashMap<String, u32>,
    paramRegNames: HashMap<u32, String>,
    fpParamRegs: Vec<(String, u32)>,
    fpParamWidths: HashMap<u32, u8>,
    fpReturnWidth: u8,
    fpReturnReg: Option<String>,
    narrowDepth: usize,
    fpDepth: usize,
    tempSigned: HashSet<String>,
    tempUnsigned: HashSet<String>,
    sxDepth: usize,
    fieldSigned: HashSet<(i64, u8)>,
    fieldUnsigned: HashSet<(i64, u8)>,
    callReturnTypes: HashMap<String, VarType>,
    fpCallReturns: HashMap<String, u8>,
    structs: BTreeMap<String, PseudoStruct>,
    arrayBases: HashMap<i64, ArrayType>,
    arrayIndexed: HashSet<i64>,
    arrayMaxOffset: HashMap<i64, i64>,
    fieldAccesses: HashMap<i64, BTreeMap<i64, u8>>,
    localTypes: HashMap<i64, VarType>,
    paramTypes: HashMap<u32, VarType>,
    tempTypes: HashMap<String, VarType>,
    globalUses: BTreeMap<u64, GlobalUse>,
    blockTermAddrs: Vec<Option<u64>>,
    blockCondAddrs: Vec<Vec<u64>>,
    opts: DecompileOptions,
    started: Instant,
    truncatedReason: Option<String>,
    timing: PseudoTiming,
}

impl<'a> Decomp<'a> {
    fn new(a: &'a Analysis, f: &'a Function, parsed: &'a Parsed, opts: DecompileOptions) -> Decomp<'a> {
        let arch = parsed.arch.clone();
        let ptr: i64 = if parsed.bits == 64 { 8 } else { 4 };
        let argRegs = f.frame.paramRegs.clone();
        let parsedSig = parseDemangled(f);
        let hintCount = parsedSig.params.len() as u32;
        let nRegParams = if f.frame.nRegParams > 0 || f.frame.paramRegsUsed.is_empty() {
            f.frame.nRegParams.min(argRegs.len() as u32)
        } else {
            argRegs.len().min(f.frame.params.max(hintCount) as usize) as u32
        };
        let nRegParams = if nRegParams == 0 && hintCount > 0 { argRegs.len().min(hintCount as usize) as u32 } else { nRegParams };
        let argBase: i64 = if f.frame.ptrSize != 0 || f.frame.argBase != 0 {
            f.frame.argBase
        } else if arch == "arm64" || arch == "arm" {
            0
        } else if f.frame.callingConv == "msvc" {
            0x28
        } else {
            ptr
        };
        let spReg = if !f.frame.spReg.is_empty() { f.frame.spReg.clone() } else { frame::spReg(&arch, parsed.bits).to_string() };
        let fpReg = if f.frame.usesFramePtr && !f.frame.frameReg.is_empty() { Some(f.frame.frameReg.clone()) } else { None };
        let savedRegs = f.frame.savedRegs.clone();
        let displayName = if !parsedSig.name.is_empty() {
            parsedSig.name.clone()
        } else if !f.name.is_empty() {
            f.name.clone()
        } else {
            format!("sub_{:x}", f.start)
        };
        let methodVtable = a.vtables.iter().find(|v| v.methods.contains(&f.start));
        let methodThis = methodVtable.is_some();
        let methodClass = methodVtable.and_then(|v| v.className.clone());
        let mut nParams = (f.frame.params as usize).max(parsedSig.params.len()).min(32);
        let fp = frame::fpAbi(f, parsed);
        let msvc = arch == "x86-64" && (f.frame.callingConv == "msvc" || fp.callingConv == "msvc");
        let mut fpParamRegs: Vec<(String, u32)> = Vec::new();
        let mut fpParamWidths: HashMap<u32, u8> = HashMap::new();
        let mut fpSlots: HashSet<u32> = HashSet::new();

        if msvc {
            for u in &fp.used {
                if let Some(slot) = u.slot {
                    fpSlots.insert(slot);
                    let w = if u.width == 4 { 4 } else { 8 };
                    fpParamWidths.insert(slot, w);
                    fpParamRegs.push((u.reg.clone(), slot));
                }
            }
        } else {
            let mut used = fp.used.clone();
            used.sort_by_key(|u| u.fpIndex);
            let base = nParams;
            for (k, u) in used.iter().enumerate() {
                let idx = (base + k) as u32;
                let w = if u.width == 4 { 4 } else { 8 };
                fpParamWidths.insert(idx, w);
                fpParamRegs.push((u.reg.clone(), idx));
            }
        }
        if let Some(m) = fpParamWidths.keys().max().copied() {
            nParams = nParams.max(m as usize + 1);
        }
        nParams = nParams.min(32);
        let mut paramRegMap: HashMap<String, u32> = HashMap::new();
        let mut paramRegNames: HashMap<u32, String> = HashMap::new();
        for (i, r) in argRegs.iter().enumerate() {
            if msvc && fpSlots.contains(&(i as u32)) { continue; }
            let c = canonReg(r, &arch, parsed.bits);
            paramRegMap.insert(c, i as u32);
            paramRegNames.entry(i as u32).or_insert_with(|| r.clone());
        }
        for (reg, idx) in &fpParamRegs {
            let c = canonReg(reg, &arch, parsed.bits);
            paramRegMap.insert(c, *idx);
            paramRegNames.insert(*idx, reg.clone());
        }
        let mut paramNames: Vec<String> = (0..nParams).map(|i| {
            if i < f.frame.paramNames.len() {
                f.frame.paramNames[i].clone()
            } else {
                format!("a{}", i + 1)
            }
        }).collect();

        if methodThis && !paramNames.is_empty() {
            paramNames[0] = "this".into();
        }

        let blockTermAddrs: Vec<Option<u64>> = f.blocks.iter().map(|b| {
            let idx = f.insns.partition_point(|i| i.address < b.end);
            if idx > 0 && f.insns[idx - 1].address >= b.start && f.insns[idx - 1].address < b.end {
                Some(f.insns[idx - 1].address)
            } else {
                Some(b.start)
            }
        }).collect();
        let blockCondAddrs: Vec<Vec<u64>> = vec![Vec::new(); f.blocks.len()];
        Decomp {
            a, f, parsed, arch, bits: parsed.bits, ptr, argRegs, nRegParams, argBase, spReg, fpReg, savedRegs,
            temps: 0, tempNames: HashSet::new(), tempExprs: HashMap::new(), lifted: 0, cur: Vec::new(), curAddr: f.start, curBlock: 0,
            st: State::default(), notes: Vec::new(), displayName, parsedSig, paramNames, methodThis, methodClass,
            returnType: String::new(), lastCmpAddr: None, localSizes: HashMap::new(), localRefs: HashMap::new(), paramRefs: HashMap::new(),
            tempRefs: HashMap::new(), localPointer: HashMap::new(), tempPointer: HashMap::new(), tempFields: HashMap::new(), paramPointer: HashMap::new(), fpParamPointer: HashMap::new(), paramFields: HashMap::new(),
            localSigned: HashSet::new(), localUnsigned: HashSet::new(), paramSigned: HashSet::new(), paramUnsigned: HashSet::new(), paramSizes: HashMap::new(), paramFull: HashSet::new(), paramScalarInt: HashSet::new(), paramRegMap, paramRegNames, fpParamRegs, fpParamWidths, fpReturnWidth: if fp.returnsFp { if fp.returnWidth == 4 { 4 } else { 8 } } else { 0 }, fpReturnReg: fp.returnReg.clone(), narrowDepth: 0, fpDepth: 0, tempSigned: HashSet::new(), tempUnsigned: HashSet::new(), sxDepth: 0, fieldSigned: HashSet::new(), fieldUnsigned: HashSet::new(), callReturnTypes: HashMap::new(), fpCallReturns: HashMap::new(), structs: BTreeMap::new(),
            arrayBases: HashMap::new(), arrayIndexed: HashSet::new(), arrayMaxOffset: HashMap::new(), fieldAccesses: HashMap::new(),
            localTypes: HashMap::new(), paramTypes: HashMap::new(), tempTypes: HashMap::new(), globalUses: BTreeMap::new(), blockTermAddrs, blockCondAddrs,
            opts, started: Instant::now(), truncatedReason: None, timing: PseudoTiming::default(),
        }
    }

    fn budgetExpired(&mut self) -> bool {
        if self.opts.cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            if self.truncatedReason.is_none() { self.truncatedReason = Some("cancelled".into()); }
            return true;
        }

        if self.opts.maxTimeMs > 0 && self.started.elapsed().as_millis() as u64 > self.opts.maxTimeMs {
            if self.truncatedReason.is_none() { self.truncatedReason = Some(format!("time budget ({} ms) exceeded", self.opts.maxTimeMs)); }
            return true;
        }

        false
    }

    fn truncate(&mut self, reason: &str) {
        if self.truncatedReason.is_none() {
            self.truncatedReason = Some(reason.to_string());
        }
    }

    fn run(&mut self) -> PseudoResult {
        let n = self.f.blocks.len();
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];

        for (i, b) in self.f.blocks.iter().enumerate() {
            for &s in &b.succ {
                if s < n && !preds[s].contains(&i) {
                    preds[s].push(i);
                }
            }
        }

        let order = self.rpo(&preds);
        let mut pos: Vec<usize> = vec![usize::MAX; n];

        for (k, &b) in order.iter().enumerate() {
            pos[b] = k;
        }

        let mut hasBack = false;

        for (i, b) in self.f.blocks.iter().enumerate() {
            for &s in &b.succ {
                if s < n && i < n && pos[i] != usize::MAX && pos[s] != usize::MAX && pos[s] <= pos[i] {
                    hasBack = true;
                }
            }
        }

        let mut workBlocks = n;
        if self.opts.maxBlocks > 0 && n > self.opts.maxBlocks {
            workBlocks = self.opts.maxBlocks;
            self.truncatedReason = Some(format!("block budget: {} of {} blocks analyzed", workBlocks, n));
        }
        let maxPasses = if hasBack { 7 } else { 1 };
        let mut outStates: Vec<Option<State>> = vec![None; n];
        let mut inStates: Vec<Option<State>> = vec![None; n];
        let mut stmtsOut: Vec<Vec<TrackedStmt>> = vec![Vec::new(); n];
        let mut terms: Vec<Term> = vec![Term::Stop; n];
        let mut phis: Vec<Vec<(String, String)>> = vec![Vec::new(); n];
        let mut blockLifted: Vec<u32> = vec![0; n];
        let initial = self.initialState();
        let liftStart = Instant::now();
        let mut passesRun = 0u32;
        let mut dirty: Vec<bool> = vec![true; n];
        let mut outChanged: Vec<bool> = vec![false; n];

        for pass in 0..maxPasses {
            passesRun = pass as u32 + 1;
            let mut changed = false;

            outChanged.fill(false);
            for &bi in &order {
                if bi >= workBlocks || !dirty[bi] { continue; }
                if self.budgetExpired() { break; }
                let mut predStates: Vec<State> = Vec::new();
                let mut missing = false;

                for &p in &preds[bi] {
                    if p == bi {
                        if pass > 0 {
                            match &outStates[p] {
                                Some(s) => predStates.push(s.clone()),
                                None => missing = true,
                            }
                        }
                        continue;
                    }

                    match &outStates[p] {
                        Some(s) => predStates.push(s.clone()),
                        None => missing = true,
                    }
                }

                if bi == 0 {
                    predStates.push(initial.clone());
                }

                let inState = if predStates.is_empty() {
                    if bi == 0 { initial.clone() } else { State::default() }
                } else if predStates.len() == 1 && (!missing || pass == 0) {
                    predStates[0].clone()
                } else {
                    let list = predStates;
                    let mut inS = mergeStatesRefs(&list);
                    let mut regSet: BTreeSet<String> = BTreeSet::new();

                    for st in &list {
                        for k in st.regs.keys() {
                            regSet.insert(k.clone());
                        }
                    }

                    for reg in regSet {
                        let differs = missing || list.iter().any(|s| s.regs.get(&reg) != list[0].regs.get(&reg));

                        if differs {
                            let existing = phis[bi].iter().find(|(r, _)| *r == reg).map(|(_, t)| t.clone());
                            let t = match existing {
                                Some(t) => t,
                                None => {
                                    let t = self.newTemp();
                                    phis[bi].push((reg.clone(), t.clone()));
                                    t
                                }
                            };
                            inS.regs.insert(reg, Expr::Reg(t));
                        } else if let Some(v) = list[0].regs.get(&reg) {
                            inS.regs.insert(reg, v.clone());
                        }
                    }

                    inS
                };

                if pass > 0 {
                    if let Some(prev) = inStates[bi].as_ref() {
                        if *prev == inState { continue; }
                    }
                }

                inStates[bi] = Some(inState.clone());
                let before = self.lifted;
                let (stmts, term, out) = self.liftBlock(bi, inState);
                blockLifted[bi] = self.lifted - before;
                stmtsOut[bi] = stmts;
                terms[bi] = term;
                outStates[bi] = Some(out);
                outChanged[bi] = true;
                changed = true;
            }

            if !changed || self.budgetExpired() { break; }

            dirty.fill(false);
            for bi in 0..workBlocks {
                if outChanged[bi] {
                    for &s in &self.f.blocks[bi].succ {
                        if s < workBlocks {
                            dirty[s] = true;
                        }
                    }
                }
            }
        }

        self.lifted = blockLifted.iter().sum();
        self.timing.passes = passesRun;
        self.timing.blocks = n as u32;
        self.timing.liftUs = liftStart.elapsed().as_micros() as u64;

        let phiStart = Instant::now();
        let mut edgeOut: Vec<HashMap<usize, Vec<TrackedStmt>>> = vec![HashMap::new(); n];

        for bi in 0..n {
            if bi & 127 == 0 && self.budgetExpired() { break; }
            let mut succs: Vec<usize> = Vec::new();

            match &terms[bi] {
                Term::Jump(t) => succs.push(*t),
                Term::Cond(_, t, f) => {
                    if let Some(x) = t { succs.push(*x); }
                    if let Some(x) = f { succs.push(*x); }
                }
                Term::Switch(_, cases, d) => {
                    for &(_, x) in cases { if !succs.contains(&x) { succs.push(x); } }
                    if let Some(x) = d { if !succs.contains(x) { succs.push(*x); } }
                }
                _ => {}
            }

            let Some(out) = outStates[bi].as_ref() else { continue; };

            for s in succs {
                let mut pairs: Vec<(String, Expr)> = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();

                for (reg, phi) in &phis[s] {
                    if !seen.insert(reg.clone()) {
                        continue;
                    }

                    let v = out.regs.get(reg).cloned().unwrap_or_else(|| Expr::Reg(reg.clone()));

                    if v == Expr::Reg(phi.clone()) {
                        continue;
                    }

                    pairs.push((phi.clone(), v));
                }

                if !pairs.is_empty() {
                    let ordered = self.orderPhiAssignments(pairs, self.blockTermAddrs[bi], bi);
                    edgeOut[bi].insert(s, ordered);
                }
            }
        }

        self.timing.phiUs = phiStart.elapsed().as_micros() as u64;

        let ipStart = Instant::now();
        let ipdom = if self.budgetExpired() { vec![None; n] } else { self.computeIpdoms(&terms) };
        self.timing.ipdomUs = ipStart.elapsed().as_micros() as u64;

        let simplifyStart = Instant::now();
        let mut usedTempSet: HashSet<String> = HashSet::new();
        let mut unusedEdgeTemps: HashSet<String> = HashSet::new();

        if !self.budgetExpired() {
            let live = self.computeLiveTemps(&stmtsOut, &edgeOut, &terms);

            for stmts in stmtsOut.iter_mut() {
                self.cleanupDeadVec(stmts, &live);
            }
            self.cleanupDeadEdge(&mut edgeOut, &live);

            for _round in 0..3 {
                unusedEdgeTemps.clear();
                self.collectEdgeTemps(&edgeOut, &mut unusedEdgeTemps);

                if self.budgetExpired() || !self.inlineTemps(&mut stmtsOut, &edgeOut, &mut terms, &unusedEdgeTemps) {
                    break;
                }
            }
        }
        self.timing.simplifyUs = simplifyStart.elapsed().as_micros() as u64;

        usedTempSet.clear();
        self.collectAllTemps(&stmtsOut, &terms, &mut usedTempSet);
        self.collectEdgeTemps(&edgeOut, &mut usedTempSet);
        let mut usedTemps: Vec<String> = self.tempNames.iter().filter(|t| usedTempSet.contains(*t)).cloned().collect();
        usedTemps.sort_by_key(|t| t[1..].parse::<u32>().unwrap_or(0));

        let usageStart = Instant::now();
        if !self.budgetExpired() {
            self.analyzeUsage(&stmtsOut, &edgeOut, &terms);
        }
        self.timing.usageUs = usageStart.elapsed().as_micros() as u64;

        let typesStart = Instant::now();
        if !self.budgetExpired() {
            self.inferTypes(&stmtsOut, &edgeOut, &terms);
        }
        self.timing.typesUs = typesStart.elapsed().as_micros() as u64;

        let mut localSet: HashSet<i64> = HashSet::new();

        for stmts in &stmtsOut {
            for s in stmts {
                self.collectLocalsStmt(&s.stmt, &mut localSet);
            }
        }

        for map in &edgeOut {
            for list in map.values() {
                for s in list {
                    self.collectLocalsStmt(&s.stmt, &mut localSet);
                }
            }
        }

        localSet.extend(self.localRefs.keys().copied());
        let mut usedLocals: Vec<i64> = localSet.into_iter().filter(|c| !self.isArgCoord(*c)).collect();
        usedLocals.sort_by(|a, b| b.cmp(a));

        let loopsStart = Instant::now();
        let loops = computeLoops(&terms, n);
        let loopHeaders: HashSet<usize> = loops.iter().map(|l| l.header).collect();
        let mut loopAt: HashMap<usize, usize> = HashMap::new();

        for (i, lp) in loops.iter().enumerate() {
            loopAt.insert(lp.header, i);
        }
        self.timing.loopsUs = loopsStart.elapsed().as_micros() as u64;

        let loopDone = vec![false; loops.len()];
        let mut statements: Vec<PseudoStmt> = Vec::new();

        let emitStart = Instant::now();
        {
            let mut ctx = PseudoEmit {
                d: self, stmts: &stmtsOut, terms: &terms, edges: &edgeOut, ipdom: &ipdom,
                visited: vec![false; n], loops, loopAt, loopDone, activeLoops: Vec::new(), steps: 0,
            };
            ctx.emitFrom(0, &[], &mut statements, 0);

            fn collect_targets(stmts: &[PseudoStmt], out: &mut Vec<usize>) {
                for s in stmts {
                    if s.kind == "goto" {
                        if let Some(b) = s.targetBlock { out.push(b); }
                    }
                    collect_targets(&s.children, out);
                    collect_targets(&s.elseChildren, out);
                    for c in &s.cases { collect_targets(&c.statements, out); }
                }
            }

            for _round in 0..64 {
                let mut targets: Vec<usize> = Vec::new();
                collect_targets(&statements, &mut targets);
                targets.retain(|&b| b < n && !ctx.visited[b]);
                targets.sort_unstable();
                targets.dedup();
                if targets.is_empty() { break; }
                let mut progress = false;

                for b in targets {
                    if ctx.visited[b] { continue; }
                    let start = ctx.d.f.blocks.get(b).map(|x| x.start).unwrap_or(0);
                    statements.push(PseudoStmt {
                        kind: "label".to_string(), text: format!("loc_{:x}:", start), address: Some(start),
                        addresses: vec![start], block: Some(b), blockStart: Some(start), ..Default::default()
                    });
                    ctx.emitFrom(b, &[], &mut statements, 0);
                    progress = true;
                }

                if !progress { break; }
            }
        }
        self.timing.emitUs = emitStart.elapsed().as_micros() as u64;

        if let Some(entryPhis) = phis.get(0) {
            let mut preheader: Vec<PseudoStmt> = Vec::new();
            for (reg, phi) in entryPhis {
                if !usedTemps.iter().any(|t| t == phi) {
                    continue;
                }
                let init = initial.regs.get(reg).cloned().unwrap_or_else(|| Expr::Reg(reg.clone()));
                preheader.push(PseudoStmt {
                    kind: "assign".to_string(),
                    text: format!("{} = {};", phi, self.pp(&init, 0)),
                    address: Some(self.f.start),
                    addresses: vec![self.f.start],
                    block: Some(0),
                    blockStart: Some(self.f.start),
                    ..Default::default()
                });
            }
            if !preheader.is_empty() {
                preheader.extend(statements);
                statements = preheader;
            }
        }

        let buildStart = Instant::now();
        let needed = self.gotoBlocksFrom(statements.as_slice());

        insertLabels(&mut statements, &needed, &self.f.blocks);
        let mut nextId = 0u32;
        let mut blockIds: HashMap<usize, Vec<u32>> = HashMap::new();
        assignStatementIds(&mut statements, &self.f.blocks, &mut nextId, &mut blockIds);
        let blocks = self.buildBlocks(&loopHeaders, &blockIds);
        self.timing.buildUs = buildStart.elapsed().as_micros() as u64;
        self.buildResult(RunOut { statements, lifted: self.lifted, usedTemps, usedLocals, notes: self.notes.clone() }, blocks)
    }

    fn gotoBlocksFrom(&self, statements: &[PseudoStmt]) -> HashSet<usize> {
        fn walk(stmts: &[PseudoStmt], out: &mut HashSet<usize>) {
            for s in stmts {
                if s.kind == "goto" {
                    if let Some(b) = s.targetBlock {
                        out.insert(b);
                    }
                }

                walk(&s.children, out);
                walk(&s.elseChildren, out);

                for c in &s.cases {
                    walk(&c.statements, out);
                }
            }
        }

        let mut out = HashSet::new();
        walk(statements, &mut out);
        out
    }

    fn orderPhiAssignments(&mut self, mut pairs: Vec<(String, Expr)>, addr: Option<u64>, block: usize) -> Vec<TrackedStmt> {
        let n = pairs.len();
        let mut out: Vec<TrackedStmt> = Vec::with_capacity(n);
        let mut remaining = vec![true; n];
        let mut guard = 0;

        loop {
            guard += 1;

            if guard > n * 4 + 8 {
                break;
            }

            let mut pick: Option<usize> = None;

            for i in 0..n {
                if !remaining[i] {
                    continue;
                }

                let mut readByOther = false;

                for j in 0..n {
                    if !remaining[j] || j == i {
                        continue;
                    }

                    let mut uses = 0;
                    countUsesExprName(&pairs[j].1, &pairs[i].0, &mut uses);

                    if uses > 0 {
                        readByOther = true;
                        break;
                    }
                }

                if !readByOther {
                    pick = Some(i);
                    break;
                }
            }

            if let Some(i) = pick {
                remaining[i] = false;
                let stmt = Stmt::Assign(LVal::Named(pairs[i].0.clone()), pairs[i].1.clone());
                out.push(TrackedStmt::new(stmt, addr, block));
                continue;
            }

            let Some(i) = (0..n).find(|i| remaining[*i]) else { break; };
            let target = pairs[i].0.clone();
            let tmp = self.newTemp();
            let stmt = Stmt::Assign(LVal::Named(tmp.clone()), Expr::Reg(target.clone()));
            out.push(TrackedStmt::new(stmt, addr, block));

            for j in 0..n {
                if remaining[j] {
                    pairs[j].1 = substExpr(&pairs[j].1, &target, &Expr::Reg(tmp.clone()));
                }
            }
        }

        out
    }

    fn rpo(&self, _preds: &[Vec<usize>]) -> Vec<usize> {
        let n = self.f.blocks.len();
        let mut seen = vec![false; n];
        let mut post = Vec::new();
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        seen[0] = true;

        while let Some((b, i)) = stack.pop() {
            let succ = &self.f.blocks[b].succ;

            if i < succ.len() {
                stack.push((b, i + 1));
                let s = succ[i];

                if s < n && !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                post.push(b);
            }
        }

        post.reverse();

        for i in 0..n {
            if !seen[i] {
                post.push(i);
            }
        }

        post
    }

    fn computeIpdoms(&self, terms: &[Term]) -> Vec<Option<usize>> {
        let n = terms.len();
        let exit = n;
        let total = n + 1;
        let mut succ: Vec<Vec<usize>> = vec![Vec::new(); total];

        for (i, t) in terms.iter().enumerate() {
            let mut list: Vec<usize> = Vec::new();

            match t {
                Term::Jump(x) => { if *x < n { list.push(*x); } }
                Term::Cond(_, a, b) => {
                    if let Some(x) = a { if *x < n && !list.contains(x) { list.push(*x); } }
                    if let Some(x) = b { if *x < n && !list.contains(x) { list.push(*x); } }
                }
                Term::Switch(_, cases, d) => {
                    for &(_, x) in cases { if x < n && !list.contains(&x) { list.push(x); } }
                    if let Some(x) = d { if *x < n && !list.contains(x) { list.push(*x); } }
                }
                _ => {}
            }

            if list.is_empty() {
                list.push(exit);
            }

            succ[i] = list;
        }

        let mut rsucc: Vec<Vec<usize>> = vec![Vec::new(); total];
        let mut rpreds: Vec<Vec<usize>> = vec![Vec::new(); total];

        for i in 0..n {
            for &s in &succ[i] {
                if s < total && !rsucc[s].contains(&i) {
                    rsucc[s].push(i);
                    rpreds[i].push(s);
                }
            }
        }

        let info = graph::dominators(total, exit, &rsucc, &rpreds);
        let mut out: Vec<Option<usize>> = vec![None; n];

        for b in 0..n {
            if info.reach[b] {
                if let Some(x) = info.idom[b] {
                    if x != exit && x != b {
                        out[b] = Some(x);
                    }
                }
            }
        }

        out
    }

    pub(super) fn exprDepth(e: &Expr) -> u32 {
        let mut maxd = 0u32;
        let mut stack: Vec<(&Expr, u32)> = vec![(e, 1)];

        while let Some((x, d)) = stack.pop() {
            if d > maxd { maxd = d; }
            if maxd > 64 { break; }
            match x {
                Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => stack.push((a, d + 1)),
                Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
                    stack.push((a, d + 1));
                    stack.push((b, d + 1));
                }
                Expr::Cond(a, b, c) => {
                    stack.push((a, d + 1));
                    stack.push((b, d + 1));
                    stack.push((c, d + 1));
                }
                Expr::Call(_, args) => {
                    for a in args { stack.push((a, d + 1)); }
                }
                Expr::CallIndirect(target, args) => {
                    stack.push((target, d + 1));
                    for a in args { stack.push((a, d + 1)); }
                }
                _ => {}
            }
        }

        maxd
    }

    pub(super) fn exprNodes(e: &Expr, cap: usize) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&Expr> = vec![e];

        while let Some(x) = stack.pop() {
            count += 1;
            if count > cap { break; }
            match x {
                Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => stack.push(a),
                Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
                Expr::Cond(a, b, c) => {
                    stack.push(a);
                    stack.push(b);
                    stack.push(c);
                }
                Expr::Call(_, args) => {
                    for a in args { stack.push(a); }
                }
                Expr::CallIndirect(target, args) => {
                    stack.push(target);
                    for a in args { stack.push(a); }
                }
                _ => {}
            }
        }

        count
    }

    fn materialize(&mut self, e: Expr) -> Expr {
        if Decomp::exprDepth(&e) > 6 || Decomp::exprNodes(&e, 40) > 32 {
            let t = self.newTemp();
            self.tempExprs.insert(t.clone(), e.clone());
            let stmt = Stmt::Assign(LVal::Named(t.clone()), e);
            self.push(stmt);
            Expr::Reg(t)
        } else {
            e
        }
    }

    fn newTemp(&mut self) -> String {
        self.temps += 1;
        let t = format!("t{}", self.temps);
        self.tempNames.insert(t.clone());
        t
    }

    fn push(&mut self, s: Stmt) {
        let addr = if self.curAddr != 0 { Some(self.curAddr) } else { self.f.blocks.get(self.curBlock).map(|b| b.start) };
        self.cur.push(TrackedStmt::new(s, addr, self.curBlock));
    }

    fn localName(&self, c: i64) -> String {
        self.f.frame.localName(c)
    }

    fn cleanSymbol(name: &str) -> String {
        if let Some(i) = name.rfind('!') {
            let short = &name[i + 1..];

            if !short.is_empty() {
                return short.to_string();
            }
        }

        name.to_string()
    }

    fn stringAt(&self, addr: u64) -> Option<&str> {
        if let Some(s) = self.a.stringsAt.get(&addr) {
            return Some(s);
        }

        let pos = self.a.stringRanges.partition_point(|r| r.0 <= addr);

        if pos > 0 {
            let (s, e, v) = &self.a.stringRanges[pos - 1];

            if addr > *s && addr < *e {
                return Some(v);
            }
        }

        None
    }

    fn globalName(&self, addr: u64) -> String {
        if let Some(name) = self.a.labels.get(&addr) {
            if !name.contains('!') && !name.starts_with('"') {
                return name.clone();
            }
        }

        if let Some(v) = self.a.vtables.iter().find(|v| v.address == addr) {
            return v.name.clone();
        }

        if let Some(c) = self.a.classes.iter().find(|c| c.address == addr) {
            return format!("typeinfo_{}", c.name.replace("::", "_"));
        }

        if let Some(name) = self.a.importsBySlot.get(&addr) {
            return Decomp::cleanSymbol(name);
        }

        if let Some(r) = self.a.relocs.iter().find(|r| r.address == addr) {
            if let Some(name) = &r.symbol {
                return Decomp::cleanSymbol(name);
            }
        }

        if self.stringAt(addr).is_some() {
            return format!("str_{:x}", addr);
        }

        if self.parsed.sectionAt(addr).is_some() {
            format!("data_{:x}", addr)
        } else {
            format!("0x{:x}", addr)
        }
    }

    fn isArgCoord(&self, c: i64) -> bool {
        self.f.frame.isArgCoord(c)
    }

    fn stackArgName(&self, c: i64) -> String {
        self.f.frame.stackArgName(c)
    }

    fn paramName(&self, i: u32) -> String {
        self.paramNames.get(i as usize).cloned().unwrap_or_else(|| self.f.frame.paramName(i))
    }

    pub(super) fn paramIndexOf(&self, e: &Expr) -> Option<u32> {
        match e {
            Expr::Param(i) => Some(*i),
            Expr::StackArg(c) => {
                if self.f.frame.isArgCoord(*c) {
                    let idx = self.f.frame.stackArgIndex(*c);
                    if idx < self.paramNames.len() {
                        return Some(idx as u32);
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub(super) fn paramExprName(&self, e: &Expr) -> Option<String> {
        match e {
            Expr::Param(i) => Some(self.paramName(*i)),
            Expr::StackArg(c) => Some(self.stackArgName(*c)),
            _ => None,
        }
    }

    fn canon(&self, r: &str) -> String {
        canonReg(r, &self.arch, self.bits)
    }

    fn isSp(&self, c: &str) -> bool {
        c == self.spReg || c == "sp" && self.arch.starts_with("arm")
    }

    fn isFpReg(&self, c: &str) -> bool {
        match self.arch.as_str() {
            "x86-64" => c == "rbp",
            "x86" => c == "ebp",
            "arm64" => c == "x29",
            _ => self.fpReg.as_deref() == Some(c) || c == "r11" || c == "r7",
        }
    }

    fn isFp(&self, c: &str) -> bool {
        self.isFpReg(c) && self.st.fpDelta.is_some()
    }

    fn isSavedOnly(&self, c: &str) -> bool {
        c == "xzr" || c == "x29" || c == "x30" || c == "lr" || c == "pc" || self.savedRegs.iter().any(|s| s == c) || self.isFp(c)
    }

    fn retReg(&self) -> String {
        frame::retReg(&self.arch, self.bits).to_string()
    }

    fn clobbered(&self) -> Vec<String> {
        let msvc = self.f.frame.callingConv == "msvc";
        let (list, ret): (&[&str], &str) = match self.arch.as_str() {
            "x86-64" if msvc => (&["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"], "rax"),
            "x86-64" => (&["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"], "rax"),
            "x86" => (&["eax", "ecx", "edx"], "eax"),
            "arm64" => (&["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30"], "x0"),
            _ => (&["r0", "r1", "r2", "r3", "r12", "lr"], "r0"),
        };
        list.iter().filter(|r| **r != ret).map(|r| r.to_string()).collect()
    }

    fn initialState(&self) -> State {
        let mut st = State::default();

        for (i, r) in self.f.frame.paramRegs.iter().enumerate() {
            if let Some(name) = self.paramRegNames.get(&(i as u32)) {
                if name != r {
                    continue;
                }
            }
            if (i as u32) < self.nRegParams {
                st.regs.insert(self.canon(r), Expr::Param(i as u32));
            }
        }
        for (reg, idx) in &self.fpParamRegs {
            st.regs.insert(self.canon(reg), Expr::Param(*idx));
        }

        st.stackKnown = true;
        st
    }

    fn isVectorRegName(name: &str) -> bool {
        let n = name.trim_start_matches('%');
        if n.starts_with("xmm") || n.starts_with("ymm") || n.starts_with("zmm") || n.starts_with("mm") || n.starts_with("st") {
            return true;
        }
        let mut ch = n.chars();
        if let Some(c) = ch.next() {
            if matches!(c, 'q' | 'd' | 's' | 'v') && ch.clone().next().map(|x| x.is_ascii_digit()).unwrap_or(false) {
                return ch.all(|x| x.is_ascii_digit());
            }
        }
        false
    }

    fn wrapForWidth(&self, e: Expr, w: u8) -> Expr {
        if w == 0 || w >= self.ptr as u8 || w > 8 {
            e
        } else {
            Decomp::mkTrunc(w, e)
        }
    }

    fn stripTrunc(e: &Expr) -> &Expr {
        match e {
            Expr::Trunc(_, inner) => Decomp::stripTrunc(inner),
            _ => e,
        }
    }

    fn readReg(&self, r: &str) -> Expr {
        let raw = r.trim_start_matches('%');
        let c = self.canon(r);

        if c == "xzr" { return Expr::Const(0); }
        if self.isSp(&c) { return Expr::Sp; }

        if self.arch == "x86-64" || self.arch == "x86" {
            let parent = match (raw, self.bits >= 64) {
                ("ah", true) => Some("rax"), ("ch", true) => Some("rcx"),
                ("dh", true) => Some("rdx"), ("bh", true) => Some("rbx"),
                ("ah", false) => Some("eax"), ("ch", false) => Some("ecx"),
                ("dh", false) => Some("edx"), ("bh", false) => Some("ebx"),
                _ => None,
            };
            if let Some(parent) = parent {
                let base = self.readReg(parent);
                return Decomp::mkTrunc(1, Decomp::mkShift(Expr::Shr, base, Expr::Const(8)));
            }
        }

        if let Some(e) = self.st.regs.get(&c) {
            if Self::isVectorRegName(raw) {
                return e.clone();
            }
            let w = Self::regWidth(raw);
            if w == 0 || w >= self.ptr as u8 {
                return e.clone();
            }
            if let Expr::Trunc(ew, _) = e {
                if *ew <= w {
                    return e.clone();
                }
            }
            return Decomp::mkTrunc(w, e.clone());
        }

        if Self::isVectorRegName(raw) {
            return Expr::Reg(c);
        }

        if !self.st.clobbered.contains(&c) {
            if let Some(&i) = self.paramRegMap.get(&c) {
                if (i as usize) < self.paramNames.len() && i < 32 {
                    let p = Expr::Param(i);
                    if Self::isVectorRegName(raw) {
                        return p;
                    }
                    let w = Self::regWidth(raw);
                    return if w == 0 || w >= self.ptr as u8 { p } else { Decomp::mkTrunc(w, p) };
                }
            }
        }

        Expr::Reg(c)
    }

    fn setRegW(&mut self, d: &str, e: Expr, width: u8) {
        let c = self.canon(d);

        if self.isSp(&c) || c == "xzr" {
            return;
        }

        let raw = d.trim_start_matches('%');
        let vec = Self::isVectorRegName(raw);
        let w = if width != 0 { width } else { Self::regWidth(raw) };
        let e = if vec { e } else { self.wrapForWidth(e, w) };
        let e = self.materialize(e);
        let e = if !vec && w > 0 && w < 4 && (self.arch == "x86-64" || self.arch == "x86") {
            let high = matches!(raw, "ah" | "ch" | "dh" | "bh");
            if high {
                let parent = match (raw, self.bits >= 64) {
                    ("ah", true) => "rax", ("ch", true) => "rcx", ("dh", true) => "rdx", ("bh", true) => "rbx",
                    ("ah", false) => "eax", ("ch", false) => "ecx", ("dh", false) => "edx", ("bh", false) => "ebx",
                    _ => unreachable!(),
                };
                let base = self.st.regs.get(&c).cloned().unwrap_or_else(|| self.readReg(parent));
                let cleared = Decomp::mkAnd(base, Expr::Const(!0xff00u64));
                let byte = Decomp::mkTrunc(1, e);
                let shifted = Expr::Shl(Box::new(byte), Box::new(Expr::Const(8)));
                Decomp::mkOr(cleared, shifted)
            } else {
                let mask = (1u64 << (w as u32 * 8)) - 1;
                let old = self.st.regs.get(&c).cloned().unwrap_or_else(|| Expr::Reg(c.clone()));
                let cleared = Decomp::mkAnd(old, Expr::Const(!mask));
                Decomp::mkOr(cleared, e)
            }
        } else {
            e
        };
        self.st.clobbered.insert(c.clone());
        self.st.regs.insert(c, e);
    }

    fn setReg(&mut self, d: &str, e: Expr) {
        self.setRegW(d, e, 0);
    }

    fn operandWidth(&self, op: &Operand) -> u8 {
        match op {
            Operand::Reg(r) => Self::regWidth(r),
            Operand::Mem(m) => m.size,
            Operand::Imm(_) => 0,
        }
    }

    fn memBaseExpr(&self, m: &MemRef) -> Expr {
        self.memBaseExprMode(m, true)
    }

    fn memBaseExprMode(&self, m: &MemRef, useFrame: bool) -> Expr {
        let mut e: Option<Expr> = None;

        if let Some(base) = &m.base {
            let b = self.canon(base);

            if self.isSp(&b) {
                e = Some(if useFrame && self.st.stackKnown { Expr::Local(self.st.spDelta) } else { Expr::Sp });
            } else if self.isFp(&b) {
                e = Some(match if useFrame { self.st.fpDelta } else { None } {
                    Some(d) => Expr::Local(d),
                    None => self.readReg(base),
                });
            } else {
                e = Some(self.readReg(base));
            }
        }

        if let Some(index) = &m.index {
            let idx = self.readReg(index);
            let scaled = if m.scale > 1 { Decomp::mkMul(idx, Expr::Const(m.scale as u64)) } else { idx };
            e = Some(match e {
                Some(x) => Decomp::mkAdd(x, scaled),
                None => scaled,
            });
        }

        if m.disp != 0 {
            e = Some(match e {
                Some(x) => Decomp::mkAdd(x, Expr::Const(m.disp as u64)),
                None => Expr::Const(m.disp as u64),
            });
        }

        e.unwrap_or(Expr::Const(0))
    }

    fn memPlace(&self, m: &MemRef) -> Place {
        if let Some(base) = &m.base {
            let b = self.canon(base);

            if b == "rip" || b == "pc" {
                if let Some(abs) = m.abs {
                    return Place::Abs(abs);
                }
            }
        }

        if m.base.is_none() && m.index.is_none() {
            if let Some(abs) = m.abs {
                return Place::Abs(abs);
            }

            let a = m.disp as u64;

            if a != 0 && self.parsed.sectionAt(a).is_some() {
                return Place::Abs(a);
            }
        }

        if let Some(base) = &m.base {
            let b = self.canon(base);

            if m.index.is_none() {
                if self.isSp(&b) {
                    if self.st.stackKnown {
                        let c = self.st.spDelta + m.disp;

                        if c < self.argBase || self.isArgCoord(c) {
                            return Place::Coord(c);
                        }

                        return Place::Expr(self.memBaseExprMode(m, false));
                    }

                    return Place::Expr(self.memBaseExpr(m));
                }

                if self.isFp(&b) {
                    if let Some(d) = self.st.fpDelta {
                        let c = d + m.disp;

                        if c < self.argBase || self.isArgCoord(c) {
                            return Place::Coord(c);
                        }

                        return Place::Expr(self.memBaseExprMode(m, false));
                    }
                }
            }

            if let Some(Expr::Const(c)) = self.st.regs.get(&b) {
                if m.index.is_none() {
                    let a = c.wrapping_add(m.disp as u64);

                    if self.parsed.sectionAt(a).is_some() {
                        return Place::Abs(a);
                    }

                    return Place::Expr(Expr::Const(a));
                }
            }
        }

        Place::Expr(self.memBaseExpr(m))
    }

    fn memRead(&mut self, m: &MemRef) -> Expr {
        match self.memPlace(m) {
            Place::Coord(c) => {
                if self.isArgCoord(c) {
                    Expr::StackArg(c)
                } else {
                    self.st.outSlots.remove(&c);
                    Expr::Deref(Box::new(Expr::Local(c)), m.size)
                }
            }
            Place::Abs(a) => {
                if self.stringAt(a).is_some() {
                    Expr::Str(a)
                } else {
                    Expr::Deref(Box::new(Expr::Global(a)), m.size)
                }
            }
            Place::Expr(e) => Expr::Deref(Box::new(e), m.size),
        }
    }

    fn memAddrForLea(&mut self, m: &MemRef) -> Expr {
        match self.memPlace(m) {
            Place::Coord(c) => {
                if self.isArgCoord(c) {
                    Expr::StackArg(c)
                } else {
                    self.st.outSlots.remove(&c);
                    Expr::Local(c)
                }
            }
            Place::Abs(a) => {
                if self.stringAt(a).is_some() {
                    Expr::Str(a)
                } else {
                    Expr::Global(a)
                }
            }
            Place::Expr(e) => e,
        }
    }

    fn checkAndMaterializeCallArgs(&mut self, args: Vec<Expr>) -> Vec<Expr> {
        args.into_iter().map(|e| self.materialize(e)).collect()
    }

    fn callArgs(&mut self, callee: Option<usize>, indirect: Option<&Expr>) -> Vec<Expr> {
        let maxArgs = 32usize;
        let mut args: Vec<Expr> = Vec::new();
        let known = callee.and_then(|i| {
            let ft = &self.a.functions[i];
            if ft.isThunk {
                if let Some(t) = ft.thunkTarget {
                    return self.a.funcsByStart.get(&t).map(|&j| &self.a.functions[j]).filter(|g| !g.isThunk);
                }
                if let Some(n) = &ft.thunkName {
                    let want = Decomp::cleanSymbol(n);
                    if let Some(g) = self.a.functions.iter().find(|g| {
                        !g.isThunk && (g.name == want || g.name == *n || parseDemangled(g).name == want || g.demangled.as_deref() == Some(n.as_str()))
                    }) {
                        return Some(g);
                    }
                }
                if ft.frame.params > 0 { Some(ft) } else { None }
            } else {
                Some(ft)
            }
        });

        if self.arch == "x86" {
            let want = known.map(|ft| {
                let hint = parseDemangled(ft).params.len();
                (ft.frame.params as usize).max(hint).max(1)
            }).unwrap_or(maxArgs);
            while let Some(e) = self.st.stack.pop() {
                args.push(e);
                if args.len() >= want.min(maxArgs) { break; }
            }
            if indirect.is_some() && args.last() == indirect {
                args.pop();
            }
            return self.checkAndMaterializeCallArgs(args);
        }

        let regSlots = self.argRegs.len();
        let (regWant, totalWant) = match known {
            Some(ft) => {
                let hint = parseDemangled(ft).params.len();
                let total = (ft.frame.params as usize).max(hint).min(maxArgs);
                let regs = if total == 0 {
                    0
                } else if ft.frame.nRegParams > 0 {
                    (ft.frame.nRegParams as usize).min(regSlots)
                } else {
                    regSlots.min(total)
                };
                (regs, total)
            }
            None => (regSlots, regSlots),
        };
        let mut untouched: Vec<bool> = Vec::new();

        for k in 0..regWant.min(regSlots) {
            let r = self.argRegs[k].clone();
            let e = self.readReg(&r);
            let isUntouched = match &e {
                Expr::Reg(n) if *n == r => true,
                Expr::Param(i) if *i == k as u32 && (*i as usize) < self.nRegParams as usize => true,
                _ => false,
            };
            if known.is_none() && isUntouched && matches!(&e, Expr::Reg(_)) {
                break;
            }
            args.push(e);
            untouched.push(isUntouched);
        }

        if known.is_none() {
            while !args.is_empty() && *untouched.last().unwrap_or(&false) {
                if indirect.is_some() && args.last() == indirect {
                    args.pop();
                    untouched.pop();
                    continue;
                }
                let last = args.last().unwrap();
                let prev = if args.len() >= 2 { Some(&args[args.len() - 2]) } else { None };
                let prevLocal = prev.map(|p| {
                    let sp = Decomp::stripTrunc(p);
                    matches!(sp, Expr::Local(_)) || matches!(sp, Expr::Deref(inner, _) if matches!(inner.as_ref(), Expr::Local(_)))
                }).unwrap_or(false);
                let prevSame = prev.map(|p| Decomp::stripTrunc(p) == Decomp::stripTrunc(last)).unwrap_or(false);
                let keepParam = matches!(last, Expr::Param(_)) && !prevSame && !prevLocal;
                if keepParam {
                    break;
                }

                args.pop();
                untouched.pop();
            }
        }

        let mut stack_need = if known.is_some() {
            totalWant.saturating_sub(args.len())
        } else {
            maxArgs.saturating_sub(args.len())
        };
        if stack_need > 0 && self.st.stackKnown {
            let msvc = self.f.frame.callingConv == "msvc" && self.arch == "x86-64";
            let base = if msvc { self.st.spDelta.wrapping_add(0x20) } else { self.st.spDelta };
            let ptr = self.ptr;
            let mut k = 0i64;
            while stack_need > 0 {
                let coord = base.wrapping_add(k * ptr);
                if self.f.frame.overlapsLocalRead(coord, ptr) { break; }
                let Some(v) = self.st.outSlots.get(&coord).cloned() else { break; };
                args.push(v);
                stack_need -= 1;
                k += 1;
            }
        }

        while stack_need > 0 {
            let Some(e) = self.st.stack.pop() else { break; };
            if known.is_none() && matches!(&e, Expr::Reg(_)) {
                continue;
            }
            args.push(e);
            stack_need -= 1;

            if args.len() >= maxArgs {
                break;
            }
        }

        if indirect.is_some() && args.last() == indirect {
            args.pop();
        }
        self.checkAndMaterializeCallArgs(args)
    }

    fn callNameAt(&self, t: u64) -> String {
        if let Some(&i) = self.a.funcsByStart.get(&t) {
            let ft = &self.a.functions[i];

            if let Some(n) = &ft.thunkName {
                return Decomp::cleanSymbol(n);
            }

            if let Some(n) = &ft.demangled {
                let parsed = parseDemangled(ft);
                if !parsed.name.is_empty() {
                    return parsed.name;
                }

                return n.clone();
            }
        }

        if let Some(n) = self.a.labels.get(&t) {
            return Decomp::cleanSymbol(n);
        }

        if let Some(n) = self.a.importsBySlot.get(&t) {
            return Decomp::cleanSymbol(n);
        }

        format!("sub_{:x}", t)
    }

    fn memCallName(&self, slot: u64) -> Option<String> {
        if let Some(n) = self.a.importsBySlot.get(&slot) {
            return Some(Decomp::cleanSymbol(n));
        }

        if let Some(n) = self.a.labels.get(&slot) {
            return Some(Decomp::cleanSymbol(n));
        }

        if let Some(r) = self.a.relocs.iter().find(|r| r.address == slot) {
            if let Some(name) = &r.symbol {
                return Some(Decomp::cleanSymbol(name));
            }
        }

        self.vtableMethod(slot, 0)
    }

    fn vtableMethod(&self, vaddr: u64, off: i64) -> Option<String> {
        if off < 0 { return None; }
        let vt = self.a.vtables.iter().find(|v| v.address == vaddr)?;
        let ptr = self.ptr.max(1) as usize;
        let idx = (off as usize) / ptr;
        let name = vt.methodNames.get(idx).cloned().filter(|n| !n.is_empty()).or_else(|| {
            vt.methods.get(idx).map(|a| self.callNameAt(*a))
        })?;
        if name.is_empty() { return None; }
        Some(match &vt.className {
            Some(c) if !c.is_empty() => format!("{}::{}", c, name),
            _ => name,
        })
    }

    fn classMethod(&self, class: &str, off: i64) -> Option<String> {
        if off < 0 { return None; }
        let vt = self.a.vtables.iter().find(|v| v.className.as_deref() == Some(class))?;
        let ptr = self.ptr.max(1) as usize;
        let idx = (off as usize) / ptr;
        let name = vt.methodNames.get(idx).cloned().filter(|n| !n.is_empty()).or_else(|| {
            vt.methods.get(idx).map(|a| self.callNameAt(*a))
        })?;
        if name.is_empty() { return None; }
        Some(if name.contains("::") { name } else { format!("{}::{}", class, name) })
    }

    fn vtableTarget(&self, inner: &Expr) -> Option<String> {
        let (base, off) = match inner {
            Expr::Add(a, b) => {
                if let Some(off) = constI64(b) { (a.as_ref(), off) }
                else if let Some(off) = constI64(a) { (b.as_ref(), off) }
                else { return None; }
            }
            other => (other, 0),
        };
        match base {
            Expr::Global(v) => self.vtableMethod(*v, off),
            Expr::Deref(inner, _) => match inner.as_ref() {
                Expr::Global(v) | Expr::Str(v) => self.vtableMethod(*v, off),
                Expr::Param(0) if self.methodThis => self.methodClass.as_ref().and_then(|c| self.classMethod(c, off)),
                _ => None,
            },
            _ => None,
        }
    }

    fn isSkipCall(name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        let cut = n.rsplit('!').next().unwrap_or(&n);
        cut == "__security_check_cookie" || cut == "__chkstk" || cut == "_chkstk" || cut == "___chkstk_ms" || cut == "__stack_chk_fail" || cut == "__stack_chk_fail_local"
    }

    fn doCall(&mut self, insn: &Insn) {
        enum CallTarget {
            Direct(String),
            Indirect(Expr),
        }
        let target = if let Some(t) = insn.target {
            CallTarget::Direct(self.callNameAt(t))
        } else if let Some(slot) = insn.memAddr {
            match self.memCallName(slot) {
                Some(name) => CallTarget::Direct(name),
                None => CallTarget::Indirect(Expr::Deref(Box::new(Expr::Global(slot)), self.ptr as u8)),
            }
        } else if let Some(Operand::Reg(r)) = insn.ops.first() {
            let e = self.readReg(r);
            let vname = match &e { Expr::Deref(inner, _) => self.vtableTarget(inner), _ => None };
            match vname {
                Some(name) => CallTarget::Direct(name),
                None => CallTarget::Indirect(e),
            }
        } else if let Some(Operand::Mem(m)) = insn.ops.first() {
            let e = self.memRead(m);
            let vname = match &e { Expr::Deref(inner, _) => self.vtableTarget(inner), _ => None };
            match vname {
                Some(name) => CallTarget::Direct(name),
                None => CallTarget::Indirect(e),
            }
        } else {
            CallTarget::Direct("sub_unknown".into())
        };
        let name = match &target {
            CallTarget::Direct(name) => Some(name.clone()),
            CallTarget::Indirect(_) => None,
        };
        let indirectTarget = match &target {
            CallTarget::Direct(_) => None,
            CallTarget::Indirect(e) => Some(e.clone()),
        };

        if let Some(name) = &name {
            if Decomp::isSkipCall(name) {
                return;
            }
        }

        let callee = insn.target.and_then(|t| self.a.funcsByStart.get(&t).copied());
        let calleeFpRetWidth = callee.and_then(|ci| {
            let fpa = frame::fpAbi(&self.a.functions[ci], self.parsed);
            if fpa.returnsFp { Some(if fpa.returnWidth == 4 { 4u8 } else { 8u8 }) } else { None }
        });
        let condExpr = if insn.cond.is_some() { Some(self.makeCondExpr(insn)) } else { None };
        let args = self.callArgs(callee, indirectTarget.as_ref());

        for r in self.clobbered() {
            let c = self.canon(&r);
            self.st.regs.remove(&c);
            self.st.clobbered.insert(c);
        }
        let vecClobber: Vec<String> = if self.arch == "arm64" {
            (0..32).filter(|i| !(8..=15).contains(i)).map(|i| format!("v{}", i)).collect()
        } else if self.arch == "x86-64" || self.arch == "x86" {
            let n = if self.arch == "x86-64" && self.f.frame.callingConv == "msvc" { 6 } else { 16 };
            (0..n).map(|i| format!("xmm{}", i)).collect()
        } else {
            Vec::new()
        };
        for c in vecClobber {
            self.st.regs.remove(&c);
            self.st.clobbered.insert(c);
        }

        let ret = self.retReg();
        let retc = self.canon(&ret);
        self.st.regs.remove(&retc);
        self.st.clobbered.insert(retc.clone());
        self.st.lastCmp = None;
        self.st.lastFlag = None;
        self.st.lastCmpWidth = 0;
        self.lastCmpAddr = None;
        self.st.outSlots.clear();

        if let (Some(w), Some(n)) = (calleeFpRetWidth, name.as_ref()) { self.fpCallReturns.insert(n.clone(), w); }
        let callExpr = match target {
            CallTarget::Direct(n) => Expr::Call(n, args),
            CallTarget::Indirect(t) => Expr::CallIndirect(Box::new(t), args),
        };
        if let Some(c) = condExpr {
            let t = self.newTemp();
            let call = Stmt::Assign(LVal::Named(t), callExpr);
            self.push(Stmt::If(c, vec![call]));
        } else {
            let t = self.newTemp();
            self.push(Stmt::Assign(LVal::Named(t.clone()), callExpr));
            self.st.regs.insert(retc, Expr::Reg(t.clone()));
            if calleeFpRetWidth.is_some() {
                let fr = if self.arch == "arm64" { "v0" } else { "xmm0" };
                self.st.regs.insert(fr.to_string(), Expr::Reg(t));
            }
        }
    }

    fn liftBlock(&mut self, bi: usize, inState: State) -> (Vec<TrackedStmt>, Term, State) {
        let f = self.f;
        let b = &f.blocks[bi];
        self.st = inState;
        self.cur = Vec::new();
        self.curBlock = bi;
        self.lastCmpAddr = None;
        let insns = &f.insns;
        let startIdx = insns.partition_point(|i| i.address < b.start);
        let mut k = startIdx;
        let mut term = Term::Stop;
        let mut fellThrough = true;

        while k < insns.len() && insns[k].address < b.end {
            let insn = &insns[k];
            k += 1;
            self.lifted += 1;
            self.curAddr = insn.address;
            let flow = insn.flow;

            match flow {
                Flow::Cond => {
                    term = self.condTerm(insn);
                    fellThrough = false;
                    break;
                }
                Flow::Jump => {
                    term = self.jumpTerm(insn);
                    fellThrough = false;
                    break;
                }
                Flow::Ret => {
                    self.doRet();
                    term = Term::Return;
                    fellThrough = false;
                    break;
                }
                Flow::Halt => {
                    term = Term::Stop;
                    fellThrough = false;
                    break;
                }
                Flow::Indirect => {
                    term = self.indirectTerm(insn);
                    fellThrough = false;
                    break;
                }
                Flow::Call => {
                    self.step(insn);
                    self.doCall(insn);
                    let isLast = k >= insns.len() || insns[k].address >= b.end;

                    if isLast {
                        let noret = insn.target.map(|t| self.isNoReturnTarget(t)).unwrap_or(false) || insn.memAddr.map(|s| self.a.importsBySlot.get(&s).map(|n| super::isNoReturnName(n)).unwrap_or(false)).unwrap_or(false);

                        if noret {
                            term = Term::Stop;
                            fellThrough = false;
                        }
                    }
                }
                Flow::Next => self.step(insn),
            }
        }

        if fellThrough && term_is_stop(&term) {
            if bi + 1 < f.blocks.len() && f.blocks[bi + 1].start == b.end {
                term = Term::Jump(bi + 1);
            }
        }

        (std::mem::take(&mut self.cur), term, self.st.clone())
    }

    fn isNoReturnTarget(&self, t: u64) -> bool {
        if let Some(&i) = self.a.funcsByStart.get(&t) {
            let ft = &self.a.functions[i];

            if let Some(n) = &ft.thunkName {
                return super::isNoReturnName(n);
            }
        }

        self.a.labels.get(&t).map(|n| super::isNoReturnName(n)).unwrap_or(false)
    }

    fn blockAt(&self, addr: u64) -> Option<usize> {
        let pos = self.f.blocks.partition_point(|b| b.start < addr);

        if pos < self.f.blocks.len() && self.f.blocks[pos].start == addr {
            Some(pos)
        } else {
            None
        }
    }

    fn condTerm(&mut self, insn: &Insn) -> Term {
        let cond = self.makeCondExpr(insn);
        let t = insn.target.and_then(|t| self.blockAt(t));
        let f2 = self.blockAt(insn.next());
        let usesFlags = !matches!(insn.mnemonic.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz");
        let mut addrs: Vec<u64> = Vec::new();

        if usesFlags {
            if let Some(a) = self.lastCmpAddr {
                addrs.push(a);
            }
        }
        if !addrs.contains(&insn.address) {
            addrs.push(insn.address);
        }
        if let Some(slot) = self.blockCondAddrs.get_mut(self.curBlock) {
            *slot = addrs;
        }
        if let Some(taken) = Decomp::staticCond(&cond) {
            let chosen = if taken { t } else { f2 };
            if let Some(b) = chosen {
                return Term::Jump(b);
            }
        }
        Term::Cond(cond, t, f2)
    }

    fn jumpTerm(&mut self, insn: &Insn) -> Term {
        if let Some(t) = insn.target {
            if let Some(tb) = self.blockAt(t) {
                return Term::Jump(tb);
            }

            let name = self.callNameAt(t);
            let callee = self.a.funcsByStart.get(&t).copied();
            let args = self.callArgs(callee, None);
            self.st.lastCmp = None;
            self.lastCmpAddr = None;

            for r in self.clobbered() {
                self.st.regs.remove(&r);
            }

            if self.f.frame.returnsValue {
                self.push(Stmt::Return(Some(Expr::Call(name, args))));
            } else {
                self.push(Stmt::Call(name, args));
            }

            return Term::Stop;
        }

        if let Some(slot) = insn.memAddr {
            let name = self.memCallName(slot);
            let args = self.callArgs(None, None);
            self.st.lastCmp = None;
            self.lastCmpAddr = None;
            let call = match name {
                Some(name) => Expr::Call(name, args),
                None => Expr::CallIndirect(Box::new(Expr::Deref(Box::new(Expr::Global(slot)), self.ptr as u8)), args),
            };

            if self.f.frame.returnsValue {
                self.push(Stmt::Return(Some(call)));
            } else {
                match call {
                    Expr::Call(name, args) => self.push(Stmt::Call(name, args)),
                    Expr::CallIndirect(target, args) => self.push(Stmt::CallIndirect(target, args)),
                    _ => {}
                }
            }

            return Term::Stop;
        }

        Term::Stop
    }

    fn scaleIndex(e: &Expr, scale: u64) -> Option<Expr> {
        match e {
            Expr::Mul(a, b) => {
                if constI64(b) == Some(scale as i64) { Some(*a.clone()) }
                else if constI64(a) == Some(scale as i64) { Some(*b.clone()) }
                else { None }
            }
            Expr::Shl(a, b) => {
                let sh = constI64(b)?;
                if sh >= 0 && (1u64 << (sh as u32)) == scale { Some(*a.clone()) } else { None }
            }
            _ => None,
        }
    }

    fn jumpTableIndex(&self, e: &Expr, seen: &mut HashSet<String>, depth: u32) -> Option<Expr> {
        if depth > 16 { return None; }

        match e {
            Expr::Reg(t) if self.tempNames.contains(t) => {
                if !seen.insert(t.clone()) { return None; }
                let out = self.tempExprs.get(t).and_then(|x| self.jumpTableIndex(x, seen, depth + 1));
                seen.remove(t);
                out
            }
            Expr::Add(a, b) | Expr::Sub(a, b) => self.jumpTableIndex(a, seen, depth + 1).or_else(|| self.jumpTableIndex(b, seen, depth + 1)),
            Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) => self.jumpTableIndex(a, seen, depth + 1),
            Expr::Deref(inner, 4) => {
                if let Expr::Add(a, b) = inner.as_ref() {
                    if let Some(x) = Decomp::scaleIndex(a, 4) { return Some(x); }
                    if let Some(x) = Decomp::scaleIndex(b, 4) { return Some(x); }
                }
                None
            }
            _ => None,
        }
    }

    fn hasIndexedTarget(&self, e: &Expr, seen: &mut HashSet<String>, depth: u32) -> bool {
        if depth > 16 {
            return false;
        }

        match e {
            Expr::Reg(t) if self.tempNames.contains(t) => {
                if !seen.insert(t.clone()) {
                    return false;
                }
                let found = self.tempExprs.get(t).map(|x| self.hasIndexedTarget(x, seen, depth + 1)).unwrap_or(false);
                seen.remove(t);
                found
            }
            Expr::Mul(a, b) | Expr::Shl(a, b) => !matches!((a.as_ref(), b.as_ref()), (Expr::Const(_), Expr::Const(_))),
            Expr::Add(a, b) | Expr::Sub(a, b) => self.hasIndexedTarget(a, seen, depth + 1) || self.hasIndexedTarget(b, seen, depth + 1),
            Expr::Deref(a, _) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) => self.hasIndexedTarget(a, seen, depth + 1),
            _ => false,
        }
    }

    fn indirectTerm(&mut self, insn: &Insn) -> Term {
        let target = match insn.ops.first() {
            Some(Operand::Reg(r)) => Some(self.readReg(r)),
            Some(Operand::Mem(m)) => Some(self.memRead(m)),
            _ => None,
        };
        if let Some(cases) = self.a.jumpTable(insn.address) {
            if let Some(e) = target.as_ref() {
                if let Some(idx) = self.jumpTableIndex(e, &mut HashSet::new(), 0) {
                    let mut mapped: Vec<(u64, usize)> = Vec::new();
                    let mut ok = cases.len() >= 2;
                    for &(val, addr) in cases {
                        match self.blockAt(addr) {
                            Some(bi) => mapped.push((val, bi)),
                            None => { ok = false; break; }
                        }
                    }
                    if ok {
                        return Term::Switch(idx, mapped, None);
                    }
                }
            }
        }
        if target.as_ref().map(|e| self.hasIndexedTarget(e, &mut HashSet::new(), 0)).unwrap_or(false) {
            let detail = format!("indirect branch at 0x{:x}: {} {}", insn.address, insn.mnemonic, insn.operands);
            if !self.notes.contains(&detail) {
                self.notes.push(detail.clone());
            }
            self.push(Stmt::Opaque(format!("/* unsupported instruction: {} */", detail)));
            return Term::Stop;
        }
        if let Some(target) = target {
            let args = self.callArgs(None, Some(&target));
            let vname = match &target { Expr::Deref(inner, _) => self.vtableTarget(inner), _ => None };

            if let Some(name) = vname {
                if self.f.frame.returnsValue {
                    self.push(Stmt::Return(Some(Expr::Call(name, args))));
                } else {
                    self.push(Stmt::Call(name, args));
                }
            } else if self.f.frame.returnsValue {
                self.push(Stmt::Return(Some(Expr::CallIndirect(Box::new(target), args))));
            } else {
                self.push(Stmt::CallIndirect(Box::new(target), args));
            }
        }

        Term::Stop
    }

    fn doRet(&mut self) {
        if self.fpReturnWidth > 0 {
            let r = self.fpReturnReg.clone().unwrap_or_else(|| if self.arch == "arm64" { "v0".into() } else { "xmm0".into() });
            let e = self.readReg(&r);
            let cr = self.canon(&r);
            let untracked = match &e {
                Expr::Reg(n) => self.canon(n) == cr,
                _ => false,
            };
            if !untracked {
                let e = self.materialize(e);
                self.push(Stmt::Return(Some(e)));
                return;
            }
        }
        if self.f.frame.returnsValue {
            let r = self.retReg();
            let e = self.readReg(&r);
            let cr = self.canon(&r);
            let untracked = match &e {
                Expr::Reg(n) => self.canon(n) == cr,
                Expr::Trunc(_, inner) => matches!(inner.as_ref(), Expr::Reg(n) if self.canon(n) == cr),
                _ => false,
            };
            if !untracked {
                let e = self.materialize(e);
                self.push(Stmt::Return(Some(e)));
                return;
            }
        }
        self.push(Stmt::Return(None));
    }

    fn flagFallback(c: Cond) -> Expr {
        let suffix = crate::arch::Cond::armSuffix(c);
        let clean: String = suffix.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }).collect();
        Expr::Reg(format!("flag_{}", clean))
    }

    fn flagEquation(c: Cond, lhs: Expr, rhs: Expr) -> Option<Expr> {
        match c {
            Cond::Eq => Some(Expr::Cmp("==", Box::new(lhs), Box::new(rhs))),
            Cond::Ne => Some(Expr::Cmp("!=", Box::new(lhs), Box::new(rhs))),
            _ => None,
        }
    }

    fn flagSignedCompare(c: Cond, a: Expr, b: Expr) -> Option<Expr> {
        let op = match c { Cond::Lt => "<", Cond::Le => "<=", Cond::Gt => ">", Cond::Ge => ">=", _ => return None };
        Some(Expr::Cmp(op, Box::new(a), Box::new(b)))
    }

    fn flagUnsignedCompare(c: Cond, a: Expr, b: Expr) -> Option<Expr> {
        let op = match c { Cond::B => "u<", Cond::Be => "u<=", Cond::A => "u>", Cond::Ae => "u>=", _ => return None };
        Some(Expr::Cmp(op, Box::new(a), Box::new(b)))
    }

    fn flagSignTest(&self, c: Cond, res: Expr) -> Option<Expr> {
        match c {
            Cond::S => Some(Expr::Cmp("<", Box::new(res), Box::new(Expr::Const(0)))),
            Cond::Ns => Some(Expr::Cmp(">=", Box::new(res), Box::new(Expr::Const(0)))),
            _ => None,
        }
    }

    fn makeCondExpr(&self, insn: &Insn) -> Expr {
        match insn.mnemonic.as_str() {
            "cbz" | "cbnz" => {
                if let Some(Operand::Reg(r)) = insn.ops.first() {
                    let e = self.readReg(r);
                    let op = if insn.mnemonic == "cbz" { "==" } else { "!=" };
                    return Expr::Cmp(op, Box::new(e), Box::new(Expr::Const(0)));
                }
            }
            "tbz" | "tbnz" => {
                if let (Some(Operand::Reg(r)), Some(Operand::Imm(b))) = (insn.ops.get(0), insn.ops.get(1)) {
                    let e = self.readReg(r);
                    let masked = Decomp::mkAnd(e, Expr::Const(1u64 << ((*b as u32) & 63)));
                    let op = if insn.mnemonic == "tbz" { "==" } else { "!=" };
                    return Expr::Cmp(op, Box::new(masked), Box::new(Expr::Const(0)));
                }
            }
            "jecxz" | "jrcxz" => {
                let r = if insn.mnemonic == "jecxz" { "ecx" } else { "rcx" };
                return Expr::Cmp("==", Box::new(self.readReg(r)), Box::new(Expr::Const(0)));
            }
            _ => {}
        }

        let Some(c) = insn.cond else {
            return Expr::Reg("flag_unknown".into());
        };

        if c == Cond::Al {
            return Expr::Const(1);
        }

        let Some(kind) = self.st.lastFlag else {
            return Decomp::flagFallback(c);
        };
        let Some((x, y, _isTest)) = self.st.lastCmp.clone() else {
            return Decomp::flagFallback(c);
        };
        let w = if self.st.lastCmpWidth == 0 { self.ptr as u8 } else { self.st.lastCmpWidth };

        match kind {
            FlagKind::Cmp | FlagKind::Test => {
                let masked = if kind == FlagKind::Test { Decomp::mkAnd(x.clone(), y.clone()) } else { x.clone() };
                let cmp_rhs = if kind == FlagKind::Test { Expr::Const(0) } else { y.clone() };
                if let Some(e) = Decomp::flagEquation(c, masked.clone(), cmp_rhs) {
                    return e;
                }
                let res = if kind == FlagKind::Test {
                    masked
                } else {
                    self.wrapForWidth(Decomp::mkSub(x.clone(), y.clone()), w)
                };
                if let Some(e) = self.flagSignTest(c, res.clone()) {
                    return e;
                }
                if kind == FlagKind::Cmp {
                    if c == Cond::S || c == Cond::Ns { return Decomp::flagFallback(c); }
                    if let Some(e) = Decomp::flagSignedCompare(c, x.clone(), y.clone()) { return e; }
                    if let Some(e) = Decomp::flagUnsignedCompare(c, x.clone(), y.clone()) { return e; }
                } else {
                    match c {
                        Cond::Lt => return Expr::Cmp("<", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::Le => return Expr::Cmp("<=", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::Gt => return Expr::Cmp(">", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::Ge => return Expr::Cmp(">=", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::A => return Expr::Cmp("!=", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::Be => return Expr::Cmp("==", Box::new(res), Box::new(Expr::Const(0))),
                        Cond::Ae => return Expr::Const(1),
                        Cond::B => return Expr::Const(0),
                        _ => {}
                    }
                }
            }
            FlagKind::Sub => {
                if let Some(e) = Decomp::flagEquation(c, x.clone(), y.clone()) {
                    return e;
                }
                let res = self.wrapForWidth(Decomp::mkSub(x.clone(), y.clone()), w);
                if let Some(e) = self.flagSignTest(c, res) {
                    return e;
                }
                if let Some(e) = Decomp::flagSignedCompare(c, x.clone(), y.clone()) { return e; }
                if let Some(e) = Decomp::flagUnsignedCompare(c, x.clone(), y.clone()) { return e; }
            }
            FlagKind::Add => {
                let res = x;
                let lhs = y;
                if let Some(e) = Decomp::flagEquation(c, res.clone(), Expr::Const(0)) { return e; }
                if let Some(e) = self.flagSignTest(c, res.clone()) { return e; }
                if let Some(e) = Decomp::flagUnsignedCompare(c, res, lhs) { return e; }
            }
            FlagKind::Logic => {
                let res = x;
                if let Some(e) = Decomp::flagEquation(c, res.clone(), Expr::Const(0)) { return e; }
                if let Some(e) = self.flagSignTest(c, res.clone()) { return e; }
                match c {
                    Cond::Lt => return Expr::Cmp("<", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::Le => return Expr::Cmp("<=", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::Gt => return Expr::Cmp(">", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::Ge => return Expr::Cmp(">=", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::A => return Expr::Cmp("!=", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::Be => return Expr::Cmp("==", Box::new(res), Box::new(Expr::Const(0))),
                    Cond::Ae => return Expr::Const(1),
                    Cond::B => return Expr::Const(0),
                    _ => {}
                }
            }
            FlagKind::IncDec => {
                let res = x;
                if let Some(e) = Decomp::flagEquation(c, res.clone(), Expr::Const(0)) { return e; }
                if let Some(e) = self.flagSignTest(c, res) { return e; }
            }
            FlagKind::FpCmp => {
                if let Some(e) = Decomp::flagEquation(c, x.clone(), y.clone()) { return e; }
                let op = match c {
                    Cond::Lt | Cond::B => "<",
                    Cond::Le | Cond::Be => "<=",
                    Cond::Gt | Cond::A => ">",
                    Cond::Ge | Cond::Ae => ">=",
                    _ => return Decomp::flagFallback(c),
                };
                return Expr::Cmp(op, Box::new(x), Box::new(y));
            }
            FlagKind::Other => {}
        }

        Decomp::flagFallback(c)
    }

    fn negate(e: &Expr) -> Expr {
        match e {
            Expr::Cmp(op, a, b) => {
                let inv = match *op {
                    "==" => "!=",
                    "!=" => "==",
                    "<" => ">=",
                    ">=" => "<",
                    ">" => "<=",
                    "<=" => ">",
                    "u<" => "u>=",
                    "u>=" => "u<",
                    "u>" => "u<=",
                    "u<=" => "u>",
                    _ => "!",
                };

                if inv == "!" {
                    Expr::Not(Box::new(e.clone()))
                } else {
                    Expr::Cmp(inv, a.clone(), b.clone())
                }
            }
            _ => Expr::Not(Box::new(e.clone())),
        }
    }

    fn doCmp(&mut self, insn: &Insn) {
        if insn.ops.len() < 2 {
            return;
        }

        let a = self.evalOperand(&insn.ops[0]);
        let b = self.evalOperand(&insn.ops[1]);
        let isTest = insn.op == Op::Test;
        let mut w = self.operandWidth(&insn.ops[0]);
        if w == 0 { w = self.operandWidth(&insn.ops[1]); }
        if w == 0 || w > 8 { w = self.ptr as u8; }
        self.st.lastCmp = Some((a, b, isTest));
        self.st.lastFlag = Some(if isTest { FlagKind::Test } else { FlagKind::Cmp });
        self.st.lastCmpWidth = w;
        self.lastCmpAddr = Some(self.curAddr);
    }

    fn evalOperand(&mut self, op: &Operand) -> Expr {
        match op {
            Operand::Reg(r) => self.readReg(r),
            Operand::Imm(v) => Expr::Const(*v as u64),
            Operand::Mem(m) => self.memRead(m),
        }
    }

    fn evalFpOperand(&mut self, op: &Operand) -> Expr {
        match op {
            Operand::Mem(m) => Expr::FpMem(Box::new(self.memRead(m))),
            _ => self.evalOperand(op),
        }
    }

    fn emitStore(&mut self, mem: &MemRef, val: Expr) {
        self.emitStoreEx(mem, val, false);
    }

    fn emitStoreFp(&mut self, mem: &MemRef, val: Expr) {
        self.emitStoreEx(mem, val, true);
    }

    fn emitStoreEx(&mut self, mem: &MemRef, val: Expr, fpMem: bool) {
        let place = self.memPlace(mem);
        let outgoing = self.isOutgoingStackStore(mem);
        if let Expr::Reg(r) = &val {
            let c = self.canon(r);

            if self.isSavedOnly(&c) && c != "xzr" {
                if let Place::Coord(coord) = &place {
                    if self.f.frame.savedSlots.contains(coord) {
                        return;
                    }
                }
            }
        }

        let val = self.materialize(val);

        match place {
            Place::Coord(c) => {
                if outgoing && c < self.argBase && !self.isArgCoord(c) {
                    self.st.outSlots.insert(c, val.clone());
                } else {
                    self.st.outSlots.remove(&c);
                }
                if self.isArgCoord(c) {
                    let name = self.stackArgName(c);
                    self.push(Stmt::Assign(LVal::Named(name), val));
                } else if c >= 0 && c < self.argBase && self.argBase > 0 && (self.arch == "x86-64" || self.arch == "x86") {
                } else {
                    self.push(Stmt::Assign(LVal::Frame(c), val));
                }
            }
            Place::Abs(a) => {
                self.push(Stmt::Assign(LVal::Global(a), val));
            }
            Place::Expr(e) => {
                let e = if fpMem { Expr::FpMem(Box::new(e)) } else { e };
                let e = self.materialize(e);
                self.push(Stmt::Assign(LVal::Mem(e, mem.size), val));
            }
        }
    }

    fn isOutgoingStackStore(&self, mem: &MemRef) -> bool {
        if !self.st.stackKnown || mem.index.is_some() || mem.disp < 0 {
            return false;
        }
        let Some(base) = &mem.base else { return false; };
        self.canon(base) == self.spReg
    }

    fn assignDst(&mut self, dst: &Operand, val: Expr) {
        let w = self.operandWidth(dst);
        self.assignDstW(dst, val, w);
    }

    fn assignFpDst(&mut self, dst: &Operand, val: Expr) {
        match dst {
            Operand::Reg(r) => self.setRegW(r, val, 0),
            Operand::Mem(m) => self.emitStoreFp(m, val),
            _ => {}
        }
    }

    fn assignDstW(&mut self, dst: &Operand, val: Expr, width: u8) {
        match dst {
            Operand::Reg(r) => self.setRegW(r, val, width),
            Operand::Mem(m) => {
                let w = if width != 0 { width } else { m.size };
                let v = self.wrapForWidth(val, w);
                self.emitStore(m, v);
            }
            _ => {}
        }
    }

    fn step(&mut self, insn: &Insn) {
        let m = insn.mnemonic.as_str();
        let arch = self.arch.clone();

        if insn.op == Op::Adrp {
            if let (Some(Operand::Reg(d)), Some(Operand::Imm(v))) = (insn.ops.get(0), insn.ops.get(1)) {
                let c = self.canon(d);
                self.st.regs.insert(c, Expr::Const(*v as u64));
            }

            return;
        }

        if m == "adr" {
            if let (Some(Operand::Reg(d)), Some(Operand::Imm(v))) = (insn.ops.get(0), insn.ops.get(1)) {
                let c = self.canon(d);
                self.st.regs.insert(c, Expr::Const(*v as u64));
            }

            return;
        }

        if m == "movz" || m == "movn" || m == "movk" {
            if let Some(Operand::Reg(d)) = insn.ops.get(0) {
                let v = match insn.ops.get(1) { Some(Operand::Imm(v)) => *v as u64, _ => 0 };
                let c = self.canon(d);
                let val = match m {
                    "movn" => Expr::Const(!v),
                    "movk" => {
                        let hw = if v != 0 { (63 - v.leading_zeros()) / 16 } else { 0 };
                        let mask = 0xffffu64 << (hw * 16);
                        let old = self.st.regs.get(&c).cloned().unwrap_or(Expr::Reg(c.clone()));
                        Decomp::mkOr(Decomp::mkAnd(old, Expr::Const(!mask)), Expr::Const(v & mask))
                    }
                    _ => Expr::Const(v),
                };
                self.setReg(d, val);
            }

            return;
        }

        if arch == "arm64" && (m == "stp" || m == "ldp" || m == "ldpsw") {
            self.doPair(insn);
            self.arm64Writeback(insn);
            return;
        }

        let res: Option<Expr> = match insn.op {
            Op::Mov => self.doMov(insn),
            Op::Lea => {
                if let (Some(Operand::Reg(d)), Some(Operand::Mem(mem))) = (insn.ops.get(0), insn.ops.get(1)) {
                    let e = self.memAddrForLea(mem);
                    let c = self.canon(d);
                    let noIndex = mem.index.is_none();
                    let baseSp = noIndex && mem.base.as_ref().map(|b| self.isSp(&self.canon(b))).unwrap_or(false);
                    let baseFp = noIndex && mem.base.as_ref().map(|b| self.isFp(&self.canon(b))).unwrap_or(false);

                    if self.isFpReg(&c) {
                        if baseSp && self.st.stackKnown {
                            self.st.fpDelta = Some(self.st.spDelta.wrapping_add(mem.disp));
                            self.st.regs.remove(&c);
                        } else if baseFp {
                            self.st.fpDelta = self.st.fpDelta.map(|f| f.wrapping_add(mem.disp));
                            self.st.regs.remove(&c);
                        } else {
                            self.st.fpDelta = None;
                            self.setReg(d, e);
                        }
                    } else if self.isSp(&c) {
                        if baseSp && self.st.stackKnown {
                            self.st.spDelta = self.st.spDelta.wrapping_add(mem.disp);
                        } else if baseFp {
                            if let Some(fp) = self.st.fpDelta {
                                self.st.spDelta = fp.wrapping_add(mem.disp);
                                self.st.stackKnown = true;
                            } else {
                                self.st.stackKnown = false;
                                self.st.spDelta = 0;
                            }
                        } else {
                            self.st.stackKnown = false;
                            self.st.spDelta = 0;
                        }
                    } else {
                        self.setReg(d, e);
                    }
                }
                None
            }
            Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul | Op::Imul => self.doBin(insn),
            Op::Inc | Op::Dec | Op::Neg | Op::Not => self.doUn(insn),
            Op::Movsx | Op::Movzx => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let e = self.evalOperand(s);
                    let sw = self.operandWidth(s);
                    let sw = if sw == 0 { self.ptr as u8 } else { sw };
                    let ne = if insn.op == Op::Movsx { Decomp::mkSx(e, sw) } else { Decomp::mkZx(e, sw) };
                    self.assignDst(d, ne);
                }
                None
            }
            Op::Cmp | Op::Test => {
                self.doCmp(insn);
                None
            }
            Op::Push => {
                self.doPush(insn);
                None
            }
            Op::Pop => {
                self.doPop(insn);
                None
            }
            Op::Cmov => {
                self.doCmov(insn);
                None
            }
            Op::Setcc => {
                self.doSetcc(insn);
                None
            }
            Op::Xchg => {
                self.doXchg(insn);
                None
            }
            Op::Div => {
                self.doDiv(insn);
                None
            }
            Op::Adc | Op::Sbb => {
                if let Some(Operand::Reg(r)) = insn.ops.first() {
                    let c = self.canon(r);
                    self.st.regs.remove(&c);
                }
                None
            }
            Op::Syscall => {
                self.push(Stmt::Call("syscall".into(), Vec::new()));
                None
            }
            Op::Nop | Op::Adrp => None,
            Op::Simd => { self.doSimd(insn); None }
            Op::Intrinsic => { self.doIntrinsic(insn); None }
            Op::Other => self.doOther(insn),
            Op::Call | Op::Jmp | Op::Jcc | Op::Ret | Op::Halt => None,
        };

        let _ = res;

        if arch == "arm64" {
            self.arm64Writeback(insn);
        }
    }

    fn arm64Writeback(&mut self, insn: &Insn) {
        if insn.op == Op::Adrp || insn.mnemonic == "adr" { return; }

        let Some(m) = insn.ops.iter().find_map(|o| if let Operand::Mem(m) = o { Some(m) } else { None }) else { return; };
        let Some(base) = &m.base else { return; };
        let b = self.canon(base);

        if !self.isSp(&b) && !self.isFp(&b) {
            return;
        }

        if let Some(d) = frame::memWriteback(insn, &self.arch) {
            if self.isSp(&b) {
                if self.st.stackKnown {
                    self.st.spDelta += d;
                }
            } else if let Some(fp) = self.st.fpDelta.as_mut() {
                *fp += d;
            }
        }
    }

    fn doPair(&mut self, insn: &Insn) {
        let isLoad = insn.mnemonic != "stp";
        let ops = &insn.ops;

        if let (Some(Operand::Reg(a)), Some(Operand::Reg(b)), Some(Operand::Mem(mem))) = (ops.get(0), ops.get(1), ops.get(2)) {
            let ca = self.canon(a);
            let cb = self.canon(b);
            let stride = if mem.size > 0 { mem.size as i64 } else { self.ptr };
            let mut mem2 = mem.clone();
            mem2.disp = mem.disp + stride;

            if isLoad {
                if self.isSavedOnly(&ca) || ca.starts_with('d') || ca.starts_with('s') || ca.starts_with('q') {
                    self.st.regs.remove(&ca);
                } else {
                    let v = self.memRead(mem);
                    self.setReg(a, v);
                }

                if self.isSavedOnly(&cb) || cb.starts_with('d') || cb.starts_with('s') || cb.starts_with('q') {
                    self.st.regs.remove(&cb);
                } else {
                    let v = self.memRead(&mem2);
                    self.setReg(b, v);
                }
            } else {
                let v = self.readReg(a);
                self.emitStore(mem, v);
                let v2 = self.readReg(b);
                self.emitStore(&mem2, v2);
            }
        }
    }

    fn doMov(&mut self, insn: &Insn) -> Option<Expr> {
        let ops = &insn.ops;

        match (ops.get(0), ops.get(1)) {
            (Some(Operand::Reg(d)), Some(src)) => {
                let c = self.canon(d);
                let vectorDst = Self::isVectorRegName(d.trim_start_matches('%'));

                if self.isSp(&c) {
                    let kept = match src {
                        Operand::Reg(s) => {
                            let sc = self.canon(s);
                            if self.isSp(&sc) {
                                true
                            } else if self.isFp(&sc) {
                                if let Some(fp) = self.st.fpDelta {
                                    self.st.spDelta = fp;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };

                    if !kept {
                        self.st.stackKnown = false;
                        self.st.spDelta = 0;
                    }

                    return None;
                }

                if self.isFpReg(&c) {
                    if let Operand::Reg(s) = src {
                        if self.isSp(&self.canon(s)) {
                            if self.st.stackKnown {
                                self.st.fpDelta = Some(self.st.spDelta);
                                self.st.regs.remove(&c);
                            } else {
                                self.st.fpDelta = None;
                                self.setReg(d, Expr::Sp);
                            }

                            return None;
                        }
                    }

                    if self.st.fpDelta.is_some() {
                        self.st.fpDelta = None;
                    }
                }

                let m = insn.mnemonic.as_str();
                let src_vec = matches!(src, Operand::Reg(r) if Self::isVectorRegName(r.trim_start_matches('%')));
                let src_gpr = matches!(src, Operand::Reg(r) if !Self::isVectorRegName(r.trim_start_matches('%')));
                let xfer = match m {
                    "movd" | "vmovd" => Some("movd"),
                    "movq" | "vmovq" => Some("movq"),
                    _ => None,
                };
                let e = if vectorDst {
                    let inner = match src {
                        Operand::Mem(mem) => Expr::FpMem(Box::new(self.memRead(mem))),
                        _ => self.evalOperand(src),
                    };
                    if src_gpr { if let Some(name) = xfer { Expr::Call(name.into(), vec![inner]) } else { inner } } else { inner }
                } else {
                    let inner = self.evalOperand(src);
                    if src_vec { if let Some(name) = xfer { Expr::Call(name.into(), vec![inner]) } else { inner } } else { inner }
                };

                if matches!(c.as_str(), "xzr" | "x29" | "x30" | "lr" | "pc") {
                    self.st.regs.remove(&c);
                    return None;
                }

                self.setReg(d, e);
                None
            }
            (Some(Operand::Mem(mem)), Some(src)) => {
                let v = self.evalOperand(src);
                let fpStore = matches!(src, Operand::Reg(r) if Self::isVectorRegName(r.trim_start_matches('%')));
                if fpStore {
                    self.emitStoreFp(mem, v);
                } else {
                    self.emitStore(mem, v);
                }
                None
            }
            (Some(Operand::Reg(_)), None) => None,
            _ => None,
        }
    }

    fn doBin(&mut self, insn: &Insn) -> Option<Expr> {
        let ops = &insn.ops;
        let op = insn.op;

        if ops.is_empty() {
            return None;
        }

        if matches!(op, Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror) && ops.len() == 1 {
            let dst = &ops[0];
            let old = match dst {
                Operand::Reg(r) => self.readReg(r),
                Operand::Mem(m) => self.memRead(m),
                _ => return None,
            };
            let res = self.applyShift(op, old, Expr::Const(1));
            self.assignDst(dst, res);
            return None;
        }

        if matches!(op, Op::Mul | Op::Imul) && ops.len() == 1 {
            return self.doMulOne(insn);
        }

        if ops.len() < 2 {
            return None;
        }

        if let Operand::Reg(d) = &ops[0] {
            let dc = self.canon(d);

            if self.isSp(&dc) {
                if self.st.stackKnown {
                    let delta: Option<i64> = if matches!(op, Op::Add | Op::Sub) {
                        match ops.get(1) {
                            Some(Operand::Imm(v)) => Some(*v),
                            Some(Operand::Reg(s)) if self.isSp(&self.canon(s)) => match ops.get(2) {
                                Some(Operand::Imm(v)) => Some(*v),
                                _ => None,
                            },
                            Some(Operand::Reg(s)) => match self.st.regs.get(&self.canon(s)) {
                                Some(Expr::Const(v)) => Some(*v as i64),
                                _ => None,
                            },
                            _ => None,
                        }
                    } else {
                        None
                    };

                    match (op, delta) {
                        (Op::Add, Some(v)) => self.st.spDelta = self.st.spDelta.wrapping_add(v),
                        (Op::Sub, Some(v)) => self.st.spDelta = self.st.spDelta.wrapping_sub(v),
                        _ => {
                            self.st.stackKnown = false;
                            self.st.spDelta = 0;
                        }
                    }
                }

                return None;
            }

            if self.isFpReg(&dc) {
                if op == Op::Add && ops.len() >= 3 && self.st.fpDelta.is_none() && self.st.stackKnown {
                    if let (Operand::Reg(s), Operand::Imm(v)) = (&ops[1], &ops[2]) {
                        if self.isSp(&self.canon(s)) {
                            self.st.fpDelta = Some(self.st.spDelta + *v);
                            return None;
                        }
                    }
                }

                if self.isFp(&dc) {
                    let form = match (ops.get(1), ops.get(2)) {
                        (Some(Operand::Imm(v)), _) => Some((dc.clone(), *v)),
                        (Some(Operand::Reg(s)), Some(Operand::Imm(v))) => {
                            let sc = self.canon(s);

                            if sc == dc {
                                Some((dc.clone(), *v))
                            } else if self.isSp(&sc) {
                                Some((sc, *v))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };

                    match (op, form) {
                        (Op::Add, Some((base, v))) => {
                            if base == dc {
                                if let Some(fp) = self.st.fpDelta.as_mut() { *fp = fp.wrapping_add(v); }
                            } else if self.st.stackKnown {
                                self.st.fpDelta = Some(self.st.spDelta.wrapping_add(v));
                            } else {
                                self.st.fpDelta = None;
                            }
                        }
                        (Op::Sub, Some((base, v))) if base == dc => {
                            if let Some(fp) = self.st.fpDelta.as_mut() { *fp = fp.wrapping_sub(v); }
                        }
                        (Op::Add | Op::Sub, _) => self.st.fpDelta = None,
                        _ => {}
                    }

                    return None;
                }
            }
        }

        let (a, b) = if ops.len() >= 3 {
            (self.evalOperand(&ops[1]), self.evalOperand(&ops[2]))
        } else {
            let old = match &ops[0] {
                Operand::Reg(r) => self.readReg(r),
                Operand::Mem(m) => self.memRead(m),
                _ => return None,
            };
            (old, self.evalOperand(&ops[1]))
        };

        let mut dst_w = self.operandWidth(&ops[0]);
        if dst_w == 0 { dst_w = self.operandWidth(&ops[1]); }
        if dst_w == 0 || dst_w > 8 { dst_w = self.ptr as u8; }

        let b = match (op, &b) {
            (Op::Add | Op::Sub, Expr::Const(v)) if dst_w > 0 && dst_w < 8 && (*v & (1u64 << (dst_w as u32 * 8 - 1))) != 0 => {
                let bits = dst_w as u32 * 8;
                let sv = ((*v << (64 - bits)) as i64) >> (64 - bits);
                Expr::Const(sv as u64)
            }
            _ => b,
        };
        let a_for_flags = a.clone();
        let b_for_flags = b.clone();
        let res = match op {
            Op::Add => Decomp::mkAdd(a, b.clone()),
            Op::Sub => Decomp::mkSub(a, b.clone()),
            Op::And | Op::Or | Op::Xor => {
                let r = match op {
                    Op::And => Decomp::mkAnd(a, b),
                    Op::Or => Decomp::mkOr(a, b),
                    _ => Decomp::mkXor(a, b),
                };
                r
            }
            Op::Mul | Op::Imul => Decomp::mkMul(a, b),
            Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror => self.applyShift(op, a, b),
            _ => return None,
        };
        let resWrapped = self.wrapForWidth(res.clone(), dst_w);

        self.assignDst(&ops[0], res.clone());

        let writesFlags = if self.arch == "x86-64" || self.arch == "x86" {
            !matches!(op, Op::Rol | Op::Ror)
        } else {
            insn.mnemonic.ends_with('s')
        };

        if writesFlags {
            let (pair, kind) = match op {
                Op::Add => ((resWrapped, a_for_flags, false), FlagKind::Add),
                Op::Sub => ((a_for_flags, b_for_flags, false), FlagKind::Sub),
                Op::And | Op::Or | Op::Xor => ((resWrapped, Expr::Const(0), false), FlagKind::Logic),
                Op::Shl | Op::Shr | Op::Sar => ((resWrapped, Expr::Const(0), false), FlagKind::Logic),
                _ => ((resWrapped, Expr::Const(0), false), FlagKind::Other),
            };
            self.st.lastCmp = Some(pair);
            self.st.lastFlag = Some(kind);
            self.st.lastCmpWidth = dst_w;
            self.lastCmpAddr = Some(self.curAddr);
        }

        Some(res)
    }

    fn doMulOne(&mut self, insn: &Insn) -> Option<Expr> {
        let dst = insn.ops.first()?;
        let mut w = self.operandWidth(dst);
        if w == 0 || w > 8 { w = self.ptr as u8; }
        let src = match dst {
            Operand::Mem(m) => self.memRead(m),
            _ => self.evalOperand(dst),
        };
        let low = self.readReg(&Decomp::subregName("rax", w));
        let prod = Decomp::mkMul(low.clone(), src.clone());
        let signed = insn.op == Op::Imul;
        let hi_name = if signed { "mulhi_s" } else { "mulhi_u" };
        let hi = Expr::Call(format!("{}{}", hi_name, w as u32 * 8), vec![low, src]);
        self.setRegW("rax", prod, w);
        self.setRegW("rdx", hi, w);
        self.st.lastCmp = None;
        self.st.lastFlag = None;
        self.lastCmpAddr = None;
        None
    }

    fn subregName(base: &str, w: u8) -> String {
        match base {
            "rax" => match w { 1 => "al".into(), 2 => "ax".into(), 4 => "eax".into(), _ => "rax".into() },
            "rdx" => match w { 1 => "dl".into(), 2 => "dx".into(), 4 => "edx".into(), _ => "rdx".into() },
            "rcx" => match w { 1 => "cl".into(), 2 => "cx".into(), 4 => "ecx".into(), _ => "rcx".into() },
            "rbx" => match w { 1 => "bl".into(), 2 => "bx".into(), 4 => "ebx".into(), _ => "rbx".into() },
            "rsi" => match w { 1 => "sil".into(), 2 => "si".into(), 4 => "esi".into(), _ => "rsi".into() },
            "rdi" => match w { 1 => "dil".into(), 2 => "di".into(), 4 => "edi".into(), _ => "rdi".into() },
            s if s.len() >= 2 && s.starts_with('r') && s[1..].chars().all(|c| c.is_ascii_digit()) => {
                let suf = if w == 1 { "b" } else if w == 2 { "w" } else if w == 4 { "d" } else { "" };
                format!("{}{}", s, suf)
            }
            _ => base.to_string(),
        }
    }

    fn doDiv(&mut self, insn: &Insn) -> Option<Expr> {
        let m = insn.mnemonic.as_str();
        let signed = m.starts_with('i') || m.starts_with("sdiv");

        if self.arch == "x86-64" || self.arch == "x86" {
            let op = insn.ops.first()?;
            let mut w = self.operandWidth(op);
            if w == 0 || w > 8 { w = self.ptr as u8; }
            let divisor = match op {
                Operand::Mem(mem) => self.memRead(mem),
                other => self.evalOperand(other),
            };
            let low = self.readReg(&Decomp::subregName("rax", w));
            let high_name = if w == 1 { "ah".to_string() } else { Decomp::subregName("rdx", w) };
            let high = self.readReg(&high_name);
            let dividend = if signed || matches!(&high, Expr::Const(0)) {
                low
            } else if w < 8 {
                Decomp::mkOr(Decomp::mkShift(Expr::Shl, high, Expr::Const(w as u64 * 8)), low)
            } else {
                low
            };
            let q = Expr::Div(signed, Box::new(dividend.clone()), Box::new(divisor.clone()));
            let r = Expr::Mod(signed, Box::new(dividend), Box::new(divisor));
            if w == 1 {
                let old = self.st.regs.get("rax").cloned().unwrap_or_else(|| Expr::Reg("rax".into()));
                let cleared = Decomp::mkAnd(old, Expr::Const(!0xffffu64));
                let qb = Decomp::mkTrunc(1, q);
                let rb = Decomp::mkShift(Expr::Shl, Decomp::mkTrunc(1, r), Expr::Const(8));
                let merged = Decomp::mkOr(Decomp::mkOr(cleared, qb), rb);
                self.st.clobbered.insert("rax".into());
                self.st.regs.insert("rax".into(), merged);
            } else {
                self.setRegW("rax", q, w);
                self.setRegW("rdx", r, w);
            }
            self.st.lastCmp = None;
            self.st.lastFlag = None;
            self.lastCmpAddr = None;
            return None;
        }

        if insn.ops.len() >= 3 {
            let a = self.evalOperand(&insn.ops[1]);
            let b = self.evalOperand(&insn.ops[2]);
            let res = Expr::Div(signed, Box::new(a), Box::new(b));
            self.assignDst(&insn.ops[0], res);
            self.st.lastCmp = None;
            self.st.lastFlag = None;
            self.lastCmpAddr = None;
        }
        None
    }

    fn applyShift(&self, op: Op, a: Expr, b: Expr) -> Expr {
        match op {
            Op::Shl => Decomp::mkShift(Expr::Shl, a, b),
            Op::Shr => Decomp::mkShift(Expr::Shr, a, b),
            Op::Sar => Decomp::mkShift(Expr::Sar, a, b),
            Op::Rol | Op::Ror => {
                if constI64(&b) == Some(0) {
                    return a;
                }
                if op == Op::Rol { Expr::Rol(Box::new(a), Box::new(b)) } else { Expr::Ror(Box::new(a), Box::new(b)) }
            }
            _ => Expr::Ror(Box::new(a), Box::new(b)),
        }
    }

    fn doUn(&mut self, insn: &Insn) -> Option<Expr> {
        let dst = insn.ops.first()?;
        let old = match dst {
            Operand::Reg(r) => self.readReg(r),
            Operand::Mem(m) => self.memRead(m),
            _ => return None,
        };
        let res = match insn.op {
            Op::Inc => Decomp::mkAdd(old, Expr::Const(1)),
            Op::Dec => Decomp::mkSub(old, Expr::Const(1)),
            Op::Neg => Expr::Neg(Box::new(old)),
            Op::Not => Expr::BitNot(Box::new(old)),
            _ => return None,
        };
        let mut dst_w = self.operandWidth(dst);
        if dst_w == 0 || dst_w > 8 { dst_w = self.ptr as u8; }
        let resWrapped = self.wrapForWidth(res.clone(), dst_w);
        self.assignDst(dst, res.clone());

        let writesFlags = if insn.op == Op::Not {
            false
        } else if self.arch == "x86-64" || self.arch == "x86" {
            true
        } else {
            insn.mnemonic.ends_with('s')
        };

        if writesFlags {
            self.st.lastCmp = Some((resWrapped, Expr::Const(0), false));
            self.st.lastFlag = Some(if matches!(insn.op, Op::Inc | Op::Dec) { FlagKind::IncDec } else { FlagKind::Logic });
            self.st.lastCmpWidth = dst_w;
            self.lastCmpAddr = Some(self.curAddr);
        }

        Some(res)
    }

    fn doPush(&mut self, insn: &Insn) {
        if self.st.stackKnown {
            self.st.spDelta -= self.ptr;
        }

        if let Some(Operand::Reg(r)) = insn.ops.first() {
            let c = self.canon(r);

            if self.isSavedOnly(&c) || self.isSp(&c) || self.isFpReg(&c) {
                return;
            }
        }

        let v = match insn.ops.first() {
            Some(op) => self.evalOperand(op),
            None => return,
        };
        let v = self.materialize(v);
        self.st.stack.push(v);
    }

    fn doPop(&mut self, insn: &Insn) {
        if self.st.stackKnown {
            self.st.spDelta += self.ptr;
        }

        if let Some(Operand::Reg(r)) = insn.ops.first() {
            let c = self.canon(r);

            if self.isSavedOnly(&c) || self.isSp(&c) {
                if self.isFpReg(&c) {
                    self.st.fpDelta = None;
                }

                if self.isSp(&c) {
                    self.st.stackKnown = false;
                    self.st.spDelta = 0;
                }

                self.st.regs.remove(&c);
                return;
            }

            let v = self.st.stack.pop().unwrap_or(Expr::Reg(c));
            self.setReg(r, v);
        }
    }

    fn doCmov(&mut self, insn: &Insn) {
        if insn.ops.len() < 2 {
            return;
        }

        if self.arch == "arm64" && insn.ops.len() >= 3 {
            let Some(dst) = insn.ops.first() else { return; };
            if insn.cond.is_none() {
                return;
            }
            let cond = self.makeCondExpr(insn);
            let whenTrue = self.evalOperand(&insn.ops[1]);
            let whenFalse = self.evalOperand(&insn.ops[2]);
            self.assignDst(dst, Decomp::mkCond(cond, whenTrue, whenFalse));
            return;
        }

        let src = self.evalOperand(&insn.ops[1]);
        let dst = &insn.ops[0];
        let old = match dst {
            Operand::Reg(r) => self.readReg(r),
            Operand::Mem(m) => self.memRead(m),
            _ => return,
        };
        if insn.cond.is_none() {
            return;
        }

        let cond = self.makeCondExpr(insn);
        self.assignDst(dst, Decomp::mkCond(cond, src, old));
    }

    fn doSetcc(&mut self, insn: &Insn) {
        let Some(dst) = insn.ops.first() else { return; };
        if insn.cond.is_none() {
            return;
        }

        let cond = self.makeCondExpr(insn);
        self.assignDst(dst, Decomp::mkCond(cond, Expr::Const(1), Expr::Const(0)));
    }

    fn doXchg(&mut self, insn: &Insn) {
        if insn.ops.len() < 2 {
            return;
        }

        for op in &insn.ops {
            if let Operand::Reg(r) = op {
                let c = self.canon(r);

                if self.isSp(&c) {
                    self.st.stackKnown = false;
                    self.st.spDelta = 0;
                } else if self.isFpReg(&c) {
                    self.st.fpDelta = None;
                }
            }
        }

        match (&insn.ops[0], &insn.ops[1]) {
            (Operand::Reg(a), Operand::Reg(b)) => {
                let ea = self.readReg(a);
                let eb = self.readReg(b);
                self.setReg(a, eb);
                self.setReg(b, ea);
            }
            (Operand::Reg(a), Operand::Mem(m)) | (Operand::Mem(m), Operand::Reg(a)) => {
                let ea = self.readReg(a);
                let em = self.memRead(m);
                self.emitStore(m, ea);
                self.setReg(a, em);
            }
            _ => {}
        }
    }

    fn doOther(&mut self, insn: &Insn) -> Option<Expr> {
        let m = insn.mnemonic.as_str();

        if m.starts_with("set") && insn.ops.len() == 1 {
            if let Some(Operand::Reg(d)) = insn.ops.first() {
                let c = self.canon(d);
                self.st.regs.remove(&c);
            }

            return None;
        }

        if m.starts_with("cmov") && insn.ops.len() == 2 {
            return None;
        }

        if m.starts_with('v') && !m.starts_with("vex") && insn.ops.iter().any(|o| matches!(o, Operand::Reg(r) if Self::isVectorRegName(r))) {
            self.doSimd(insn);
            return None;
        }

        if m == "uxtb" || m == "uxth" || m == "uxtw" {
            if let (Some(Operand::Reg(d)), Some(Operand::Reg(s))) = (insn.ops.get(0), insn.ops.get(1)) {
                let e = self.readReg(s);
                let w = match m { "uxtb" => 1, "uxth" => 2, _ => 4 };
                let e = Decomp::mkZx(e, w);
                self.setReg(d, e);
            }

            return None;
        }

        if m == "sxtb" || m == "sxth" || m == "sxtw" {
            if let (Some(Operand::Reg(d)), Some(Operand::Reg(s))) = (insn.ops.get(0), insn.ops.get(1)) {
                let e = self.readReg(s);
                let w = match m { "sxtb" => 1, "sxth" => 2, _ => 4 };
                let e = Decomp::mkSx(e, w);
                self.setReg(d, e);
            }

            return None;
        }

        if m == "csel" || m == "csinc" || m == "csinv" || m == "csneg" || m == "csetm" {
            if let (Some(Operand::Reg(d)), Some(trueOp), Some(falseOp)) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                let cond = self.makeCondExpr(insn);
                let ea = self.evalOperand(trueOp);
                let eb = self.evalOperand(falseOp);
                let whenFalse = match m {
                    "csinc" => Decomp::mkAdd(eb, Expr::Const(1)),
                    "csinv" => Expr::BitNot(Box::new(eb)),
                    "csneg" => Expr::Neg(Box::new(eb)),
                    _ => eb,
                };
                self.setReg(d, Decomp::mkCond(cond, ea, whenFalse));
            }

            return None;
        }

        if m == "cinc" || m == "cinv" || m == "cneg" {
            if let (Some(Operand::Reg(d)), Some(Operand::Reg(s))) = (insn.ops.get(0), insn.ops.get(1)) {
                let cond = self.makeCondExpr(insn);
                let ea = self.readReg(s);
                let whenFalse = match m {
                    "cinc" => Decomp::mkAdd(ea.clone(), Expr::Const(1)),
                    "cinv" => Expr::BitNot(Box::new(ea.clone())),
                    _ => Expr::Neg(Box::new(ea.clone())),
                };
                self.setReg(d, Decomp::mkCond(cond, ea, whenFalse));
            }

            return None;
        }

        if insn.op == Op::Other {
            self.unsupportedNote(insn);
        }

        None
    }

    fn unsupportedNote(&mut self, insn: &Insn) {
        if let Some(Operand::Reg(d)) = insn.ops.first() {
            let c = self.canon(d);

            if !self.isSp(&c) && !self.isSavedOnly(&c) {
                self.st.regs.remove(&c);
            }
        }

        let detail = if insn.operands.is_empty() { insn.mnemonic.clone() } else { format!("{} {}", insn.mnemonic, insn.operands) };

        if !self.notes.contains(&detail) {
            self.notes.push(detail.clone());
        }

        self.push(Stmt::Opaque(format!("/* unsupported instruction: {} */", detail)));
    }

    fn simdCompare(m: &str) -> bool {
        matches!(m, "comiss" | "ucomiss" | "comisd" | "ucomisd" | "vcomiss" | "vucomiss" | "vcomisd" | "vucomisd")
    }

    fn simdNoResult(m: &str) -> bool {
        matches!(m, "ptest" | "vptest" | "vtestps" | "vtestpd" | "maskmovdqu" | "vmaskmovdqu" | "maskmovq"
            | "pcmpestri" | "vpcmpestri" | "pcmpestrm" | "vpcmpestrm" | "pcmpistri" | "vpcmpistri" | "pcmpistrm" | "vpcmpistrm")
    }

    fn simdUnary(m: &str) -> bool {
        let n = m.strip_prefix('v').unwrap_or(m);
        matches!(n,
            "sqrtps" | "sqrtpd" | "sqrtss" | "sqrtsd" | "rsqrtps" | "rsqrtss" | "rcpps" | "rcpss"
            | "cvtps2pd" | "cvtpd2ps" | "cvtss2sd" | "cvtsd2ss" | "cvtdq2ps" | "cvtps2dq" | "cvttps2dq"
            | "cvtpd2dq" | "cvttpd2dq" | "cvtdq2pd" | "cvtsi2ss" | "cvtsi2sd"
            | "movmskps" | "movmskpd" | "pmovmskb" | "pshufd" | "pshufhw" | "pshuflw" | "pshufw" | "pshufb"
            | "pabsb" | "pabsw" | "pabsd" | "phminposuw"
            | "pmovsxbw" | "pmovsxbd" | "pmovsxbq" | "pmovsxwd" | "pmovsxwq" | "pmovsxdq"
            | "pmovzxbw" | "pmovzxbd" | "pmovzxbq" | "pmovzxwd" | "pmovzxwq" | "pmovzxdq"
            | "vbroadcastss" | "vbroadcastsd" | "vbroadcastf128"
            | "roundps" | "roundpd" | "roundss" | "roundsd" | "aesimc" | "aeskeygenassist"
            | "movsldup" | "movddup" | "movshdup" | "lddqu" | "movntdqa")
    }

    fn regWidth(name: &str) -> u8 {
        let n = name.trim_start_matches('%');
        if n.starts_with("xmm") || n.starts_with("q") || n.starts_with("v") && n[1..].chars().all(|c| c.is_ascii_digit()) {
            if n.starts_with("xmm") || n.starts_with('q') || n.starts_with('v') { return 16; }
        }
        if n.starts_with("ymm") || n.starts_with("zmm") {
            return if n.starts_with("ymm") { 32 } else { 64 };
        }
        if n.starts_with("st") || n.starts_with("mm") {
            return 8;
        }
        if let Some(rest) = n.strip_prefix('w') {
            if rest.chars().all(|c| c.is_ascii_digit()) {
                return 4;
            }
        }
        if let Some(rest) = n.strip_prefix('x') {
            if rest.chars().all(|c| c.is_ascii_digit()) {
                return 8;
            }
        }
        if let Some(rest) = n.strip_prefix('s') {
            if rest.chars().all(|c| c.is_ascii_digit()) {
                return 4;
            }
        }
        if let Some(rest) = n.strip_prefix('d') {
            if rest.chars().all(|c| c.is_ascii_digit()) {
                return 8;
            }
        }
        match n {
            "al" | "bl" | "cl" | "dl" | "ah" | "ch" | "dh" | "bh" | "sil" | "dil" | "bpl" | "spl" => 1,
            "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 2,
            "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => 4,
            s if s.ends_with('b') => 1,
            s if s.ends_with('w') => 2,
            s if s.ends_with('d') => 4,
            _ => 8,
        }
    }

    fn simdBase(m: &str) -> &str {
        if let Some(rest) = m.strip_prefix('v') {
            if rest.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
                return rest;
            }
        }
        m
    }

    fn doSimd(&mut self, insn: &Insn) {
        let m = insn.mnemonic.as_str();

        if Decomp::simdCompare(m) {
            if insn.ops.len() >= 2 {
                let a = self.evalFpOperand(&insn.ops[0]);
                let b = self.evalFpOperand(&insn.ops[1]);
                self.st.lastCmp = Some((a, b, false));
                self.st.lastFlag = Some(FlagKind::FpCmp);
                self.st.lastCmpWidth = if m.ends_with("ss") { 4 } else { 8 };
                self.lastCmpAddr = Some(self.curAddr);
            }
            return;
        }

        if insn.ops.is_empty() {
            return;
        }

        if Decomp::simdNoResult(m) {
            let args: Vec<Expr> = insn.ops.iter().map(|o| self.evalFpOperand(o)).collect();
            self.st.lastCmp = None;
            self.push(Stmt::Call(m.to_string(), args));
            return;
        }

        let isVex = m.starts_with('v');
        let base = Decomp::simdBase(m);
        let dst = &insn.ops[0];

        let fpW = if base.ends_with("ss") { 4u8 } else if base.ends_with("sd") { 8u8 } else { 0 };
        let binOp = match base {
            "addss" | "addsd" => Some(FpBinOp::Add),
            "subss" | "subsd" => Some(FpBinOp::Sub),
            "mulss" | "mulsd" => Some(FpBinOp::Mul),
            "divss" | "divsd" => Some(FpBinOp::Div),
            "minss" | "minsd" => Some(FpBinOp::Min),
            "maxss" | "maxsd" => Some(FpBinOp::Max),
            _ => None,
        };
        if let Some(op) = binOp {
            if fpW > 0 && insn.ops.len() >= 2 {
                let (a, b) = if isVex && insn.ops.len() >= 3 {
                    (self.evalFpOperand(&insn.ops[1]), self.evalFpOperand(&insn.ops[2]))
                } else {
                    (self.evalFpOperand(&insn.ops[0]), self.evalFpOperand(&insn.ops[1]))
                };
                self.assignDst(dst, Expr::FpBin(op, fpW, Box::new(a), Box::new(b)));
                return;
            }
        }

        if matches!(base, "sqrtss" | "sqrtsd") && insn.ops.len() >= 2 {
            let srcOp = if isVex && insn.ops.len() >= 3 { &insn.ops[2] } else { &insn.ops[1] };
            let src = self.evalFpOperand(srcOp);
            let w = if base == "sqrtss" { 4 } else { 8 };
            self.assignDst(dst, Expr::FpUn(FpUnOp::Sqrt, w, Box::new(src)));
            return;
        }

        if base == "cvtss2sd" && insn.ops.len() >= 2 {
            let srcOp = if isVex && insn.ops.len() >= 3 { &insn.ops[2] } else { &insn.ops[1] };
            let src = self.evalFpOperand(srcOp);
            self.assignDst(dst, Expr::FpConv(8, Box::new(src)));
            return;
        }
        if base == "cvtsd2ss" && insn.ops.len() >= 2 {
            let srcOp = if isVex && insn.ops.len() >= 3 { &insn.ops[2] } else { &insn.ops[1] };
            let src = self.evalFpOperand(srcOp);
            self.assignDst(dst, Expr::FpConv(4, Box::new(src)));
            return;
        }
        if matches!(base, "cvtsi2ss" | "cvtsi2sd") && insn.ops.len() >= 2 {
            let srcOp = if isVex && insn.ops.len() >= 3 { &insn.ops[2] } else { &insn.ops[1] };
            let sw = self.operandWidth(srcOp);
            let int_w = if sw == 4 { 4 } else { 8 };
            let fp_w = if base == "cvtsi2ss" { 4 } else { 8 };
            let src = self.evalOperand(srcOp);
            self.assignDst(dst, Expr::FpFromInt { fp_w, int_w, signed: true, inner: Box::new(src) });
            return;
        }
        if matches!(base, "movss" | "movsd") && insn.ops.len() >= 2 {
            let srcOp = if isVex && insn.ops.len() >= 3 { &insn.ops[2] } else { &insn.ops[1] };
            if matches!(srcOp, Operand::Reg(_)) && matches!(dst, Operand::Reg(_)) {
                let src = self.evalOperand(srcOp);
                self.assignDst(dst, src);
                return;
            }
        }

        if matches!(base, "xorps" | "xorpd" | "pxor") && insn.ops.len() >= 2 {
            let regs: Vec<&str> = insn.ops.iter().filter_map(|o| if let Operand::Reg(r) = o { Some(r.as_str()) } else { None }).collect();
            let same = if isVex && regs.len() >= 3 { regs[1] == regs[2] } else if regs.len() >= 2 { regs[0] == regs[1] } else { false };
            if same {
                let e = match base {
                    "xorps" => Expr::FpConst(4, 0),
                    "xorpd" => Expr::FpConst(8, 0),
                    _ => Expr::Const(0),
                };
                self.assignDst(dst, e);
                return;
            }
        }

        let unary = Decomp::simdUnary(m);
        let mut args: Vec<Expr> = Vec::new();

        if !isVex && !unary && insn.ops.len() >= 2 {
            args.push(self.evalFpOperand(dst));
        }

        for op in &insn.ops[1..] {
            args.push(self.evalFpOperand(op));
        }

        let call = Expr::Call(m.to_string(), args);
        if matches!(dst, Operand::Mem(_)) {
            self.assignFpDst(dst, call);
        } else {
            self.assignDst(dst, call);
        }
    }

    fn stringOp(&mut self, base: &str, isRep: bool, kind: u8) {
        let w: u64 = match base.as_bytes().last() {
            Some(b'b') => 1,
            Some(b'w') => 2,
            Some(b'd') => 4,
            _ => 8,
        };
        let rdi = self.readReg("rdi");
        let rsi = self.readReg("rsi");
        let rcx = self.readReg("rcx");
        let step = Expr::Const(w);

        match kind {
            0 => {
                if isRep {
                    self.push(Stmt::Call("memcpy".into(), vec![rdi.clone(), rsi.clone(), rcx.clone()]));
                    let bytes = Decomp::mkMul(rcx.clone(), step);
                    self.setReg("rdi", Decomp::mkAdd(rdi, bytes.clone()));
                    self.setReg("rsi", Decomp::mkAdd(rsi, bytes));
                    self.setReg("rcx", Expr::Const(0));
                } else {
                    self.push(Stmt::Call(base.to_string(), vec![rdi.clone(), rsi.clone()]));
                    self.setReg("rdi", Decomp::mkAdd(rdi, step.clone()));
                    self.setReg("rsi", Decomp::mkAdd(rsi, step));
                }
            }
            1 => {
                let val = self.readReg("rax");
                if isRep {
                    self.push(Stmt::Call("memset".into(), vec![rdi.clone(), val, rcx.clone()]));
                    let bytes = Decomp::mkMul(rcx.clone(), step);
                    self.setReg("rdi", Decomp::mkAdd(rdi, bytes));
                    self.setReg("rcx", Expr::Const(0));
                } else {
                    self.push(Stmt::Call(base.to_string(), vec![rdi.clone(), val]));
                    self.setReg("rdi", Decomp::mkAdd(rdi, step));
                }
            }
            2 => {
                if isRep {
                    self.push(Stmt::Call(base.to_string(), vec![rsi.clone(), rcx.clone()]));
                    let bytes = Decomp::mkMul(rcx.clone(), step);
                    self.setReg("rsi", Decomp::mkAdd(rsi, bytes));
                    self.setReg("rcx", Expr::Const(0));
                } else {
                    self.setReg("rax", Expr::Call(base.to_string(), vec![rsi.clone()]));
                    self.setReg("rsi", Decomp::mkAdd(rsi, step));
                }
            }
            3 => {
                self.st.lastCmp = None;
                let args = if isRep { vec![rdi.clone(), rcx.clone()] } else { vec![rdi.clone()] };
                self.push(Stmt::Call(base.to_string(), args));
                if isRep {
                    let bytes = Decomp::mkMul(rcx.clone(), step);
                    self.setReg("rdi", Decomp::mkAdd(rdi, bytes));
                    self.setReg("rcx", Expr::Const(0));
                } else {
                    self.setReg("rdi", Decomp::mkAdd(rdi, step));
                }
            }
            _ => {
                self.st.lastCmp = None;
                let args = if isRep { vec![rdi.clone(), rsi.clone(), rcx.clone()] } else { vec![rdi.clone(), rsi.clone()] };
                self.push(Stmt::Call(base.to_string(), args));
                if isRep {
                    let bytes = Decomp::mkMul(rcx.clone(), step);
                    self.setReg("rdi", Decomp::mkAdd(rdi, bytes.clone()));
                    self.setReg("rsi", Decomp::mkAdd(rsi, bytes));
                    self.setReg("rcx", Expr::Const(0));
                } else {
                    self.setReg("rdi", Decomp::mkAdd(rdi, step.clone()));
                    self.setReg("rsi", Decomp::mkAdd(rsi, step));
                }
            }
        }
    }

    fn doIntrinsic(&mut self, insn: &Insn) {
        let m = insn.mnemonic.as_str();
        let base = m.strip_prefix("rep ").or_else(|| m.strip_prefix("repne ")).unwrap_or(m);
        let isRep = base != m;

        match base {
            "cvttss2si" | "vcvttss2si" | "cvttsd2si" | "vcvttsd2si"
            | "cvtss2si" | "vcvtss2si" | "cvtsd2si" | "vcvtsd2si" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let src = self.evalOperand(s);
                    let dst_w = match d { Operand::Reg(r) => Self::regWidth(r), Operand::Mem(m) => m.size, _ => 8 };
                    let int_w = if dst_w == 4 { 4 } else { 8 };
                    let trunc = base.contains("cvtt");
                    self.assignDst(d, Expr::FpToInt { int_w, signed: true, trunc, inner: Box::new(src) });
                }
            }
            "movmskps" | "vmovmskps" | "movmskpd" | "vmovmskpd" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let src = self.evalFpOperand(s);
                    let name = if base.ends_with("ps") { "movmskps" } else { "movmskpd" };
                    self.assignDst(d, Expr::Call(name.to_string(), vec![src]));
                }
            }
            "pextrw" | "vpextrw" | "pmovmskb" | "vpmovmskb" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let src = self.evalFpOperand(s);
                    let mut args = vec![src];

                    if let Some(imm) = insn.ops.get(2) {
                        args.push(self.evalOperand(imm));
                    }

                    let name = if base.contains("pextrw") { "pextrw" } else { "pmovmskb" };
                    self.assignDst(d, Expr::Call(name.to_string(), args));
                }
            }
            "maskmovq" | "maskmovdqu" | "vmaskmovdqu" => {
                let args: Vec<Expr> = insn.ops.iter().map(|o| self.evalFpOperand(o)).collect();
                self.st.lastCmp = None;
                self.push(Stmt::Call(base.to_string(), args));
            }
            "bswap" => {
                if let Some(Operand::Reg(r)) = insn.ops.first() {
                    let w = Self::regWidth(r);
                    let e = self.readReg(r);
                    self.setReg(r, Expr::Call(format!("bswap{}", w * 8), vec![e]));
                }
            }
            "popcnt" | "bsf" | "bsr" | "tzcnt" | "lzcnt" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let e = self.evalOperand(s);
                    let w = match d { Operand::Reg(r) => Self::regWidth(r), _ => 8 };
                    let call = Expr::Call(format!("{}{}", base, w * 8), vec![e]);
                    self.assignDst(d, call);
                }
            }
            "andn" | "bzhi" | "pext" | "pdep" | "shlx" | "shrx" | "sarx" => {
                if let (Some(d), Some(a), Some(b)) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                    let ea = self.evalOperand(a);
                    let eb = self.evalOperand(b);
                    self.assignDst(d, Expr::Call(base.to_string(), vec![ea, eb]));
                }
            }
            "blsr" | "blsmsk" | "blsi" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let e = self.evalOperand(s);
                    self.assignDst(d, Expr::Call(base.to_string(), vec![e]));
                }
            }
            "mulx" => {
                if let (Some(d1), Some(d2), Some(s)) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                    let edx = self.readReg("rdx");
                    let es = self.evalOperand(s);
                    let prod = Expr::Call("mulx".into(), vec![edx, es]);
                    self.assignDst(d2, Expr::Call("mulx_lo".into(), vec![prod.clone()]));
                    self.assignDst(d1, Expr::Call("mulx_hi".into(), vec![prod]));
                }
            }
            "rorx" => {
                if let (Some(d), Some(s), Some(c)) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                    let es = self.evalOperand(s);
                    let ec = self.evalOperand(c);
                    self.assignDst(d, Expr::Ror(Box::new(es), Box::new(ec)));
                }
            }
            "bt" | "bts" | "btr" | "btc" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let ed = self.evalOperand(d);
                    let es = self.evalOperand(s);
                    if base == "bt" {
                        self.st.lastCmp = None;
                        self.push(Stmt::Call("bt".into(), vec![ed, es]));
                    } else {
                        self.assignDst(d, Expr::Call(base.to_string(), vec![ed, es]));
                    }
                }
            }
            "shld" | "shrd" => {
                if let (Some(d), Some(s), Some(c)) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                    let ed = self.evalOperand(d);
                    let es = self.evalOperand(s);
                    let ec = self.evalOperand(c);
                    self.assignDst(d, Expr::Call(base.to_string(), vec![ed, es, ec]));
                }
            }
            "cmpxchg" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let accName = if self.arch == "x86" { "eax" } else { "rax" };
                    let acc = self.readReg(accName);
                    let old = self.evalOperand(d);
                    let src = self.evalOperand(s);
                    let w = match d { Operand::Reg(r) => Self::regWidth(r), _ => 0 };
                    let mask = if w == 4 { Expr::Const(0xffff_ffff) } else { Expr::Const(u64::MAX) };
                    let accM = Decomp::mkAnd(acc, mask.clone());
                    let oldM = Decomp::mkAnd(old.clone(), mask);
                    let cond = Expr::Cmp("==", Box::new(oldM), Box::new(accM));
                    self.assignDst(d, Decomp::mkCond(cond, src, old.clone()));
                    self.setReg(accName, old);
                }
            }
            "xadd" => {
                if let (Some(d), Some(s)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let old = self.evalOperand(d);
                    let src = self.evalOperand(s);
                    let sum = Decomp::mkAdd(old.clone(), src);
                    if let Operand::Reg(r) = s {
                        self.setReg(r, old);
                    }
                    self.assignDst(d, sum);
                }
            }
            "cmpxchg8b" | "cmpxchg16b" => {
                let e = match insn.ops.first() {
                    Some(o) => self.evalOperand(o),
                    None => Expr::Const(0),
                };
                self.push(Stmt::Call(base.to_string(), vec![e]));
                for r in ["rax", "rbx", "rcx", "rdx"] { self.st.regs.remove(r); }
            }
            "cdqe" | "cwde" | "cbw" => {
                let w = if base == "cbw" { 8 } else if base == "cwde" { 16 } else { 32 };
                let e = self.readReg("rax");
                self.setReg("rax", Expr::Call(format!("sext{}", w), vec![e]));
            }
            "cdq" | "cqo" | "cwd" => {
                let w = if base == "cwd" { 16 } else if base == "cdq" { 32 } else { 64 };
                let e = self.readReg("rax");
                let hi = if w == 64 {
                    Expr::Sar(Box::new(e), Box::new(Expr::Const(63)))
                } else {
                    Expr::Sar(Box::new(Expr::Call(format!("sext{}", w), vec![e])), Box::new(Expr::Const(w - 1)))
                };
                self.setReg("rdx", hi);
            }
            "clc" | "stc" | "cmc" | "cld" | "std" | "cli" | "sti" | "clts" => {
                if matches!(base, "clc" | "stc" | "cmc") {
                    self.st.lastCmp = None;
                }
                self.push(Stmt::Call(base.to_string(), Vec::new()));
            }
            "lahf" => {
                self.push(Stmt::Assign(LVal::Named("ah".into()), Expr::Call("lahf".into(), Vec::new())));
                self.st.lastCmp = None;
            }
            "sahf" => {
                self.push(Stmt::Call("sahf".into(), vec![Expr::Reg("ah".into())]));
                self.st.lastCmp = None;
            }
            "rdtsc" | "rdtscp" => {
                let name = if base == "rdtsc" { "__rdtsc" } else { "__rdtscp" };
                self.setReg("rax", Expr::Call(name.into(), Vec::new()));
                self.st.regs.remove("rdx");
                if base == "rdtscp" { self.st.regs.remove("rcx"); }
            }
            "cpuid" => {
                let leaf = self.readReg("rax");
                self.push(Stmt::Call("__cpuid".into(), vec![leaf]));
                for r in ["rax", "rbx", "rcx", "rdx"] { self.st.regs.remove(r); }
                self.st.lastCmp = None;
            }
            "xgetbv" => {
                let idx = self.readReg("rcx");
                self.setReg("rax", Expr::Call("xgetbv".into(), vec![idx]));
                self.st.regs.remove("rdx");
            }
            "xsetbv" => {
                let eax = self.readReg("rax");
                let edx = self.readReg("rdx");
                let ecx = self.readReg("rcx");
                self.push(Stmt::Call("xsetbv".into(), vec![ecx, eax, edx]));
            }
            "rdrand" | "rdseed" | "rdfsbase" | "rdgsbase" => {
                if let Some(d) = insn.ops.first() {
                    let w = match d { Operand::Reg(r) => Self::regWidth(r), _ => 8 };
                    self.assignDst(d, Expr::Call(format!("{}{}", base, w * 8), Vec::new()));
                }
            }
            "wrfsbase" | "wrgsbase" => {
                if let Some(s) = insn.ops.first() {
                    let e = self.evalOperand(s);
                    self.push(Stmt::Call(base.to_string(), vec![e]));
                }
            }
            "monitor" => {
                let args = vec![self.readReg("rax"), self.readReg("rcx"), self.readReg("rdx")];
                self.push(Stmt::Call("monitor".into(), args));
            }
            "mwait" => {
                let args = vec![self.readReg("rax"), self.readReg("rcx")];
                self.push(Stmt::Call("mwait".into(), args));
            }
            "in" => {
                if let (Some(d), Some(p)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let port = self.evalOperand(p);
                    let w = match d { Operand::Reg(r) => Self::regWidth(r), _ => 4 };
                    self.assignDst(d, Expr::Call(format!("in{}", w * 8), vec![port]));
                }
            }
            "out" => {
                if let (Some(p), Some(v)) = (insn.ops.get(0), insn.ops.get(1)) {
                    let port = self.evalOperand(p);
                    let val = self.evalOperand(v);
                    let w = match v { Operand::Reg(r) => Self::regWidth(r), _ => 4 };
                    self.push(Stmt::Call(format!("out{}", w * 8), vec![port, val]));
                }
            }
            "insb" | "insw" | "insd" | "outsb" | "outsw" | "outsd" => {
                self.push(Stmt::Call(m.to_string(), Vec::new()));
                self.st.regs.remove("rdi");
                self.st.regs.remove("rsi");
                if isRep { self.st.regs.remove("rcx"); }
            }
            "movsb" | "movsw" | "movsd" | "movsq" => self.stringOp(base, isRep, 0),
            "stosb" | "stosw" | "stosd" | "stosq" => self.stringOp(base, isRep, 1),
            "lodsb" | "lodsw" | "lodsd" | "lodsq" => self.stringOp(base, isRep, 2),
            "scasb" | "scasw" | "scasd" | "scasq" => self.stringOp(base, isRep, 3),
            "cmpsb" | "cmpsw" | "cmpsd" | "cmpsq" => self.stringOp(base, isRep, 4),
            "enter" => {
                if let (Some(Operand::Imm(frame)), Some(Operand::Imm(level))) = (insn.ops.get(0), insn.ops.get(1)) {
                    let ptr = self.ptr;
                    let lv = (*level as i64) & 0x1f;
                    let fpReg = if self.arch == "x86" { "ebp" } else { "rbp" };
                    let pushes = if lv == 0 { 1 } else { lv + 1 };

                    if lv != 0 {
                        self.push(Stmt::Call("enter".into(), vec![Expr::Const(*frame as u64), Expr::Const(lv as u64)]));
                    }

                    if self.st.stackKnown {
                        let fp = self.st.spDelta.wrapping_sub(ptr);
                        self.st.spDelta = self.st.spDelta.wrapping_sub(pushes * ptr);
                        self.st.fpDelta = Some(fp);
                        self.st.spDelta = self.st.spDelta.wrapping_sub(*frame);
                    } else {
                        self.st.fpDelta = None;
                    }
                    self.st.regs.remove(fpReg);
                    return;
                }
                self.unsupportedNote(insn);
            }
            "leave" => {
                match self.st.fpDelta.take() {
                    Some(fp) => {
                        self.st.spDelta = fp.wrapping_add(self.ptr);
                        self.st.stackKnown = true;
                    }
                    None => {
                        self.st.stackKnown = false;
                        self.st.spDelta = 0;
                    }
                }
                self.st.regs.remove(if self.arch == "x86" { "ebp" } else { "rbp" });
            }
            "ldmxcsr" | "stmxcsr" | "clflush" | "sldt" | "str" | "lldt" | "ltr" | "verr" | "verw" => {
                let args: Vec<Expr> = insn.ops.iter().map(|o| self.evalOperand(o)).collect();
                self.push(Stmt::Call(base.to_string(), args));
            }
            _ => self.unsupportedNote(insn),
        }
    }

    fn buildResult(&mut self, runOut: RunOut, blocks: Vec<PseudoBlock>) -> PseudoResult {
        let mut params: Vec<PseudoVar> = Vec::new();

        for i in 0..self.paramNames.len() {
            let iu = i as u32;
            let vt = self.paramTypes.get(&iu).cloned().unwrap_or_default();
            let register = self.paramRegNames.get(&iu).cloned().or_else(|| {
                if i < self.f.frame.paramRegs.len() && (iu < self.nRegParams || self.f.frame.nRegParams > 0) {
                    self.f.frame.paramRegs.get(i).cloned()
                } else {
                    None
                }
            });
            let stackOffset = if register.is_none() && i >= self.nRegParams as usize {
                Some(self.argBase + (i - self.nRegParams as usize) as i64 * self.ptr)
            } else {
                None
            };
            let refs: Vec<u64> = self.paramRefs.get(&iu).map(|s| s.iter().copied().collect()).unwrap_or_default();
            params.push(PseudoVar {
                name: self.paramNames[i].clone(),
                kind: "param".into(),
                typeName: if vt.typeName.is_empty() { "int64_t".into() } else { vt.typeName.clone() },
                stackOffset,
                register,
                size: if vt.size == 0 { self.ptr as u8 } else { vt.size },
                references: refs,
            });
        }

        let mut locals: Vec<PseudoVar> = Vec::new();

        for c in &runOut.usedLocals {
            if let Some(vt) = self.localTypes.get(c) {
                let refs: Vec<u64> = self.localRefs.get(c).map(|s| s.iter().copied().collect()).unwrap_or_default();
                let declType = if let Some(arr) = &vt.array {
                    let elem = if vt.typeName.contains('*') { scalarTypeName(arr.elemSize) } else { vt.typeName.clone() };
                    format!("{}[{}]", elem, arr.len)
                } else if !vt.fields.is_empty() && !vt.pointer {
                    "anonymous struct".to_string()
                } else {
                    vt.typeName.clone()
                };
                locals.push(PseudoVar {
                    name: self.localName(*c),
                    kind: "local".into(),
                    typeName: declType,
                    stackOffset: Some(*c),
                    register: None,
                    size: vt.size,
                    references: refs,
                });
            }
        }

        for t in &runOut.usedTemps {
            let vt = self.tempTypes.get(t);
            let typeName = vt.map(|v| v.typeName.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| "int64_t".to_string());
            let size = vt.map(|v| v.size).filter(|s| *s > 0).unwrap_or(self.ptr as u8);
            let refs: Vec<u64> = self.tempRefs.get(t).map(|s| s.iter().copied().collect()).unwrap_or_default();
            locals.push(PseudoVar {
                name: t.clone(),
                kind: "temp".into(),
                typeName,
                stackOffset: None,
                register: None,
                size,
                references: refs,
            });
        }

        let mut globals: Vec<PseudoGlobal> = Vec::new();

        for (a, g) in &self.globalUses {
            let isString = g.isString && self.stringAt(*a).is_some();
            let typeName = if isString {
                "const char *".to_string()
            } else if let Some(sname) = &g.structName {
                if g.isPointer { format!("{} *", sname) } else { sname.clone() }
            } else if let Some(elem) = g.pointerElem {
                if elem == 0 || elem > 8 { "void *".to_string() } else { format!("{} *", intTypeName(elem, g.signed)) }
            } else if g.size > 0 {
                intTypeName(if g.size > 8 { self.ptr as u8 } else { g.size }, g.signed)
            } else {
                "uint8_t".to_string()
            };
            let refs: Vec<u64> = g.addrs.iter().copied().collect();
            let size = if let Some(sname) = &g.structName {
                if g.isPointer { self.ptr as u8 } else { self.structs.get(sname).map(|s| s.size.clamp(0, 255) as u8).unwrap_or(g.size) }
            } else if g.size > 0 { g.size } else { 0 };
            globals.push(PseudoGlobal {
                name: if isString { format!("str_{:x}", a) } else { self.globalName(*a) },
                address: *a,
                typeName,
                size,
                isString,
                references: refs,
            });
        }

        let paramList: Vec<String> = params.iter().map(|p| format!("{} {}", p.typeName, p.name)).collect();
        let retType = if self.returnType.is_empty() {
            if self.f.frame.returnsValue { "int64_t".to_string() } else { "void".to_string() }
        } else {
            self.returnType.clone()
        };
        let sigText = format!("{} {}({})", retType, self.displayName, paramList.join(", "));
        let signature = PseudoSignature {
            name: self.displayName.clone(),
            returnType: retType,
            callingConv: self.f.frame.callingConv.clone(),
            text: sigText.clone(),
            params: params.clone(),
        };

        let mut out = String::new();
        out.push_str(&sigText);
        out.push_str("\n{\n");
        let mut declCount = 0usize;

        for c in &runOut.usedLocals {
            if let Some(vt) = self.localTypes.get(c) {
                out.push_str("    ");
                out.push_str(&self.localDecl(*c, vt));
                out.push('\n');
                declCount += 1;
            }
        }

        if !runOut.usedTemps.is_empty() {
            let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();

            for t in &runOut.usedTemps {
                let ty = self.tempTypes.get(t).map(|v| v.typeName.clone()).unwrap_or_else(|| "int64_t".into());
                grouped.entry(ty).or_default().push(t.clone());
            }

            for (ty, names) in grouped {
                let mut cur = format!("    {} ", ty);
                let mut first = true;

                for name in &names {
                    let piece = if first { name.clone() } else { format!(", {}", name) };

                    if !first && cur.len() + piece.len() > 100 {
                        out.push_str(&cur);
                        out.push_str(",\n");
                        cur = format!("    {}", name);
                    } else {
                        cur.push_str(&piece);
                    }

                    first = false;
                }

                cur.push_str(";\n");
                out.push_str(&cur);
                declCount += 1;
            }
        }

        if declCount > 0 {
            out.push('\n');
        }

        renderStmts(&runOut.statements, 1, &mut out);
        if let Some(reason) = &self.truncatedReason {
            out.push_str(&format!("    // analysis truncated: {}\n", reason));
        }
        out.push_str("}\n");

        let mut unsupported: Vec<PseudoUnsupported> = Vec::new();
        collectUnsupported(&runOut.statements, &mut unsupported);
        let mut warnings: Vec<String> = Vec::new();

        for n in &runOut.notes {
            warnings.push(format!("unsupported instruction: {}", n));
        }

        let mut note = if runOut.notes.is_empty() { None } else { Some(format!("unsupported instructions: {}", runOut.notes.join("; "))) };

        if let Some(reason) = &self.truncatedReason {
            let msg = format!("analysis truncated: {}", reason);
            warnings.push(msg.clone());
            note = Some(match note {
                Some(n) => format!("{}; {}", n, msg),
                None => msg,
            });
        }

        let mut timing = self.timing.clone();
        timing.totalUs = self.started.elapsed().as_micros() as u64;
        let truncated = self.truncatedReason.is_some();

        PseudoResult {
            address: self.f.start,
            name: self.displayName.clone(),
            code: out,
            lifted: runOut.lifted,
            total: self.f.insns.len() as u32,
            note,
            signature,
            params,
            locals,
            globals,
            structs: self.structs.values().cloned().collect(),
            statements: runOut.statements,
            blocks,
            unsupported,
            warnings,
            truncated,
            timing,
        }
    }
}

fn constI64(e: &Expr) -> Option<i64> {
    if let Expr::Const(v) = e {
        Some(*v as i64)
    } else {
        None
    }
}

fn scaleOf(e: &Expr) -> Option<u64> {
    match e {
        Expr::Mul(a, b) => {
            if let (Expr::Const(v), _) = (a.as_ref(), b.as_ref()) {
                Some(*v)
            } else if let Expr::Const(v) = b.as_ref() {
                Some(*v)
            } else {
                None
            }
        }
        Expr::Shl(_, b) => constI64(b).and_then(|v| if (0..8).contains(&v) { Some(1u64 << (v as u32)) } else { None }),
        _ => None,
    }
}

fn term_is_stop(t: &Term) -> bool {
    matches!(t, Term::Stop)
}

fn mergeStatesRefs(list: &[State]) -> State {
    if list.is_empty() {
        return State::default();
    }

    let first = &list[0];
    let mut out = first.clone();
    out.regs = first.regs.iter().filter(|(k, v)| list[1..].iter().all(|s| s.regs.get(*k) == Some(*v))).map(|(k, v)| (k.clone(), v.clone())).collect();
    out.stack = Vec::new();
    out.lastCmp = None;
    out.lastFlag = None;
    out.lastCmpWidth = 0;
    out.outSlots = first.outSlots.iter().filter(|(k, v)| list[1..].iter().all(|s| s.outSlots.get(*k) == Some(*v))).map(|(k, v)| (k.clone(), v.clone())).collect();
    out.clobbered = list.iter().flat_map(|s| s.clobbered.iter().cloned()).collect();
    let spAgree = first.stackKnown && list[1..].iter().all(|s| s.stackKnown && s.spDelta == first.spDelta);
    out.stackKnown = spAgree;
    out.spDelta = if spAgree { first.spDelta } else { 0 };
    out.fpDelta = if list[1..].iter().all(|s| s.fpDelta == first.fpDelta) { first.fpDelta } else { None };
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::frame;

    fn analyzeBytes(bytes: &[u8]) -> (Analysis, Parsed) {
        let mut parsed = crate::bin::parse(bytes).unwrap();
        parsed.symbols.push(crate::bin::Symbol { name: "entry".into(), address: 0, size: bytes.len() as u64, kind: "func".into(), source: "entry".into() });
        let a = Analysis::build(bytes, &parsed, &[]);
        (a, parsed)
    }

    fn pseudo(bytes: &[u8]) -> PseudoResult {
        let (a, parsed) = analyzeBytes(bytes);
        let f = &a.functions[0];
        decompile(&a, f, &parsed)
    }

    #[test]
    fn liveTempsAreComputedTransitively() {
        let code: Vec<u8> = vec![0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let mut d = Decomp::new(&a, f, &parsed, DecompileOptions::default());
        let t1 = d.newTemp();
        let t2 = d.newTemp();
        let t3 = d.newTemp();
        let t4 = d.newTemp();
        let t5 = d.newTemp();
        let t6 = d.newTemp();
        let mut stmtsOut: Vec<Vec<TrackedStmt>> = vec![vec![
            TrackedStmt::new(Stmt::Assign(LVal::Named(t1.clone()), Expr::Add(Box::new(Expr::Reg("a1".into())), Box::new(Expr::Const(1)))), None, 0),
            TrackedStmt::new(Stmt::Assign(LVal::Named(t2.clone()), Expr::Mul(Box::new(Expr::Reg(t1.clone())), Box::new(Expr::Const(2)))), None, 0),
            TrackedStmt::new(Stmt::Assign(LVal::Named(t3.clone()), Expr::Reg(t2.clone())), None, 0),
            TrackedStmt::new(Stmt::Assign(LVal::Named(t4.clone()), Expr::Add(Box::new(Expr::Reg(t1.clone())), Box::new(Expr::Const(9)))), None, 0),
            TrackedStmt::new(Stmt::Assign(LVal::Named(t5.clone()), Expr::Call("x".into(), vec![Expr::Reg(t4.clone())])), None, 0),
            TrackedStmt::new(Stmt::Assign(LVal::Named(t6.clone()), Expr::Call("x".into(), vec![Expr::Reg(t4.clone())])), None, 0),
        ]];
        let edgeOut: Vec<HashMap<usize, Vec<TrackedStmt>>> = vec![HashMap::new()];
        let terms = vec![Term::Return];
        let live = d.computeLiveTemps(&stmtsOut, &edgeOut, &terms);
        assert!(live.contains(&t1) && live.contains(&t4), "{:?}", live);
        assert!(!live.contains(&t2) && !live.contains(&t3) && !live.contains(&t5) && !live.contains(&t6), "{:?}", live);

        for list in stmtsOut.iter_mut() {
            d.cleanupDeadVec(list, &live);
        }
        let remaining = &stmtsOut[0];
        assert_eq!(remaining.len(), 4, "{:?}", remaining);
        assert!(remaining.iter().all(|t| !matches!(&t.stmt, Stmt::Assign(LVal::Named(n), _) if d.tempNames.contains(n) && n != &t1 && n != &t4)), "{:?}", remaining);
        assert_eq!(remaining.iter().filter(|t| matches!(&t.stmt, Stmt::Call(n, _) if n == "x")).count(), 2, "{:?}", remaining);
    }

    #[test]
    fn preservesLegitimateStackArguments() {
        let code: Vec<u8> = vec![0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 7, "{}", f.frame.signature);
        assert_eq!(f.frame.nRegParams, 6);
        let p = decompile(&a, f, &parsed);
        assert!(p.code.contains("return a7;"), "{}", p.code);
        assert_eq!(p.signature.params.len(), 7);
    }

    #[test]
    fn stackArgPointerArithmeticIsNotAnotherArgument() {
        let code: Vec<u8> = vec![0x48, 0x8b, 0x44, 0x24, 0x08, 0x8b, 0x40, 0x10, 0xc3];
        let p = pseudo(&code);
        assert!(p.code.contains("a7[4]"), "{}", p.code);
        assert!(!p.code.contains("arg_"), "{}", p.code);
        assert!(!p.code.contains("a8"), "{}", p.code);
    }

    #[test]
    fn conflictingStackDeltasDoNotRecoverStackArguments() {
        let code: Vec<u8> = vec![
            0x48, 0x85, 0xff, 0x74, 0x06, 0x48, 0x83, 0xec, 0x20, 0xeb, 0x04, 0x48, 0x83, 0xec, 0x30,
            0x48, 0x8b, 0x44, 0x24, 0x60, 0xc3,
        ];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 1, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(p.code.contains("rsp + 0x60"), "{}", p.code);
        assert!(!p.code.contains("arg_"), "{}", p.code);
        assert_eq!(p.signature.params.len(), 1);
    }

    #[test]
    fn agreeingStackDeltasPreserveStackArgumentsThroughMerges() {
        let code: Vec<u8> = vec![
            0x48, 0x85, 0xff, 0x74, 0x06, 0x48, 0x83, 0xec, 0x20, 0xeb, 0x04, 0x48, 0x83, 0xec, 0x20,
            0x48, 0x8b, 0x44, 0x24, 0x30, 0xc3,
        ];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 8, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(p.code.contains("return a8;"), "{}", p.code);
    }

    #[test]
    fn dynamicStackAllocationDoesNotCreateStackArguments() {
        let code: Vec<u8> = vec![
            0x48, 0x29, 0xcc, 0x48, 0x8d, 0xac, 0x24, 0x80, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x85, 0x00, 0x02,
            0x00, 0x00, 0xc3,
        ];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 4, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(!p.code.contains("arg_"), "{}", p.code);
        assert!(!p.code.contains("a5"), "{}", p.code);
        assert!(p.code.contains("rsp + 0x280"), "{}", p.code);
    }

    #[test]
    fn farDisplacementIsNotAStackArgument() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x85, 0x00, 0x20, 0x00, 0x00, 0x5d, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(!p.code.contains("arg_"), "{}", p.code);
        assert!(p.code.contains("0x2000"), "{}", p.code);
    }

    #[test]
    fn unreachableBlockUsesUnknownStackState() {
        let mut code: Vec<u8> = vec![0xeb, 0x0e];
        code.extend(std::iter::repeat(0x90).take(14));
        code.extend_from_slice(&[0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x03, 0x84, 0x24, 0x30, 0x01, 0x00, 0x00, 0xc3]);
        let (a, parsed) = analyzeBytes(&code);
        let mut f = a.functions[0].clone();
        assert_eq!(f.blocks.len(), 2, "blocks={:?}", f.blocks.iter().map(|b| (b.start, b.end, b.succ.clone())).collect::<Vec<_>>());
        f.blocks[0].succ.clear();
        f.edges.clear();
        f.frame = frame::analyze(&f, &parsed);
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        let p = decompile(&a, &f, &parsed);
        assert!(!p.code.contains("arg_"), "{}", p.code);
        assert!(!p.code.contains("a7"), "{}", p.code);
        assert!(p.code.contains("rsp + 8"), "{}", p.code);
        assert!(p.code.contains("rsp + 0x130"), "{}", p.code);
    }

    #[test]
    fn leaRspWithIndexInvalidatesStackState() {
        let code: Vec<u8> = vec![0x48, 0x8d, 0x24, 0xfc, 0x48, 0x8b, 0x44, 0x24, 0x30, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let p = decompile(&a, f, &parsed);
        assert_eq!(f.frame.params, 1, "{}", f.frame.signature);
        assert_eq!(p.signature.params.len(), 1);
        assert!(!p.code.contains("arg_") && !p.code.contains("a7"), "{}", p.code);
        assert!(p.code.contains("rsp + 0x30"), "{}", p.code);
    }

    #[test]
    fn movRspFromRegisterInvalidatesStackState() {
        let code: Vec<u8> = vec![0x48, 0x89, 0xc4, 0x48, 0x8b, 0x44, 0x24, 0x30, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let p = decompile(&a, f, &parsed);
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        assert!(!p.code.contains("arg_") && !p.code.contains("a7"), "{}", p.code);
        assert!(p.code.contains("rsp + 0x30"), "{}", p.code);
    }

    #[test]
    fn xchgRspInvalidatesStackState() {
        let code: Vec<u8> = vec![0x48, 0x94, 0x48, 0x8b, 0x44, 0x24, 0x30, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let p = decompile(&a, f, &parsed);
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        assert!(!p.code.contains("arg_") && !p.code.contains("a7"), "{}", p.code);
        assert!(p.code.contains("rsp + 0x30"), "{}", p.code);
    }

    #[test]
    fn leaRbpFromGeneralRegisterClearsFramePointer() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x28, 0x48, 0x8b, 0x45, 0x30, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let p = decompile(&a, f, &parsed);
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        assert!(!p.code.contains("arg_") && !p.code.contains("a11"), "{}", p.code);
        assert!(p.code.contains("rax + 0x30"), "{}", p.code);
    }

    #[test]
    fn leaRbpRelativeToFramePointerKeepsLocals() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x6d, 0xf0, 0x48, 0x8b, 0x45, 0x10, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        let p = decompile(&a, f, &parsed);
        assert_eq!(f.frame.params, 0, "{}", f.frame.signature);
        assert!(p.code.contains("var_8"), "{}", p.code);
        assert!(!p.code.contains("arg_") && !p.code.contains("a7"), "{}", p.code);
    }

    #[test]
    fn leaveRestoresStackPointerForArguments() {
        let code: Vec<u8> = vec![0x55, 0x48, 0x89, 0xe5, 0xc9, 0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 7, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(p.code.contains("return a7;"), "{}", p.code);
        assert!(!p.code.contains("arg_"), "{}", p.code);
    }

    #[test]
    fn loopBackEdgeKeepsCarriedUpdates() {
        let code: Vec<u8> = vec![0x31, 0xc0, 0x31, 0xd2, 0x01, 0xd0, 0xff, 0xc2, 0x39, 0xca, 0x72, 0xf8, 0xc3];
        let p = pseudo(&code);
        assert!(!p.code.contains("goto"), "{}", p.code);
        assert!(p.code.contains("while"), "{}", p.code);
        assert!(p.code.contains("t2 = t2 + t1"), "{}", p.code);
        assert!(p.code.contains("t1 = t1 + 1"), "{}", p.code);
    }

    #[test]
    fn algebraOnRepeatedLoadsSimplifies() {
        let p = pseudo(&[0x8b, 0x01, 0x8b, 0x11, 0x31, 0xd0, 0xc3]);
        assert!(p.code.contains("return 0;"), "{}", p.code);
        assert!(!p.code.contains("^"), "{}", p.code);
        let p = pseudo(&[0x8b, 0x01, 0x21, 0xc0, 0xc3]);
        assert!(p.code.contains("return"), "{}", p.code);
        assert!(!p.code.contains("&"), "{}", p.code);
    }

    #[test]
    fn constantCmovAndBranchFold() {
        let code: Vec<u8> = vec![
            0xb8, 0x05, 0x00, 0x00, 0x00, 0x83, 0xf8, 0x05, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xba, 0x02, 0x00,
            0x00, 0x00, 0x0f, 0x44, 0xca, 0x89, 0xc8, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(p.code.contains("return 2;"), "{}", p.code);
        assert!(!p.code.contains("?"), "{}", p.code);
        let code: Vec<u8> = vec![
            0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xf8, 0x01, 0x74, 0x07, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xeb,
            0x00, 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(p.code.contains("return 3;"), "{}", p.code);
        assert!(!p.code.contains("return 2"), "{}", p.code);
        assert!(!p.code.contains("if"), "{}", p.code);
    }

    #[test]
    fn tempPointerRecoversStructFields() {
        let code: Vec<u8> = vec![
            0x48, 0x89, 0xc8, 0x48, 0xc1, 0xc0, 0x07, 0x48, 0x01, 0xc8, 0x48, 0xc1, 0xc0, 0x0b, 0x48, 0x01,
            0xc8, 0x48, 0xc1, 0xc0, 0x0d, 0x48, 0x01, 0xc8, 0x8b, 0x50, 0x10, 0x03, 0x50, 0x20, 0x89, 0xd0, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(p.code.contains("t1->f_10"), "{}", p.code);
        assert!(p.code.contains("t1->f_20"), "{}", p.code);
        assert!(p.code.contains("struct_"), "{}", p.code);
        assert!(p.code.contains("* t1;"), "{}", p.code);
    }

    #[test]
    fn signedConstantComparisonsAreNotFoldedIncorrectly() {
        let code: Vec<u8> = vec![
            0xb8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xf8, 0xff, 0x7c, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb,
            0x05, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(p.code.contains("if"), "{}", p.code);
        assert!(p.code.contains("t1 = 1;") && p.code.contains("t1 = 2;"), "{}", p.code);
        let code: Vec<u8> = vec![
            0xb8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xf8, 0xff, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xba, 0x02, 0x00,
            0x00, 0x00, 0x0f, 0x4c, 0xca, 0x89, 0xc8, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(p.code.contains("?"), "{}", p.code);
        assert!(!p.code.contains("return 2;"), "{}", p.code);
    }

    #[test]
    fn loopWithDistinctLatchKeepsCarriedUpdates() {
        let code: Vec<u8> = vec![0x31, 0xc0, 0x01, 0xc8, 0xeb, 0x00, 0xff, 0xc9, 0x85, 0xc9, 0x75, 0xf6, 0xc3];
        let p = pseudo(&code);
        assert!(!p.code.contains("goto"), "{}", p.code);
        assert!(p.code.contains("do {") && p.code.contains("while (1)"), "{}", p.code);
        assert!(p.code.contains("t1 = t1 + t2"), "{}", p.code);
        assert!(p.code.contains("t2 = t2 - 1"), "{}", p.code);
        assert!(p.code.contains("return"), "{}", p.code);
    }

    #[test]
    fn negativeOffsetTempIsNotPromotedToStruct() {
        let code: Vec<u8> = vec![
            0x48, 0x89, 0xc8, 0x48, 0xc1, 0xc0, 0x07, 0x48, 0x01, 0xc8, 0x48, 0xc1, 0xc0, 0x0b, 0x48, 0x01,
            0xc8, 0x48, 0xc1, 0xc0, 0x0d, 0x48, 0x01, 0xc8, 0x8b, 0x50, 0xf8, 0x03, 0x50, 0xf0, 0x89, 0xd0, 0xc3,
        ];
        let p = pseudo(&code);
        assert!(!p.code.contains("struct_"), "{}", p.code);
        assert!(!p.code.contains("->f_"), "{}", p.code);
        assert!(p.code.contains("uint32_t * t1;"), "{}", p.code);
    }

    #[test]
    fn enterNestedFrameSetsFramePointerAndStackDelta() {
        let code: Vec<u8> = vec![0xc8, 0x20, 0x00, 0x02, 0x48, 0x8b, 0x45, 0x10, 0x48, 0x03, 0x44, 0x24, 0x40, 0xc3];
        let (a, parsed) = analyzeBytes(&code);
        let f = &a.functions[0];
        assert_eq!(f.frame.params, 7, "{}", f.frame.signature);
        let p = decompile(&a, f, &parsed);
        assert!(p.code.contains("a7 + a7"), "{}", p.code);
        assert!(!p.code.contains("a8") && !p.code.contains("arg_"), "{}", p.code);
    }
}
