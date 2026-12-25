pub mod decompile;
pub mod demangle;
pub mod emulate;
pub mod frame;
pub mod ir;
pub mod rt;
pub mod scan;
pub mod sig;
pub mod strings;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Instant;
use crate::arch::{Cond, Flow, Insn, Op, Operand, canonReg, decode};
use crate::bin::Parsed;
use crate::util::types::*;

#[derive(Clone, Default)]
pub struct Block {
    pub start: u64,
    pub end: u64,
    pub succ: Vec<usize>,
    pub term: String,
}

#[derive(Clone, Default)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub kind: String,
    pub label: Option<String>,
}

#[derive(Clone, Default)]
pub struct Ann {
    pub comment: Option<String>,
    pub symbol: Option<String>,
    pub target: Option<u64>,
}

#[derive(Clone, Default)]
pub struct Frame {
    pub stackSize: u64,
    pub savedRegs: Vec<String>,
    pub savedSlots: Vec<i64>,
    pub paramRegs: Vec<String>,
    pub paramRegsUsed: Vec<String>,
    pub params: u32,
    pub paramNames: Vec<String>,
    pub locals: Vec<String>,
    pub offsets: Vec<i64>,
    pub localReads: Vec<(i64, u8)>,
    pub usesFramePtr: bool,
    pub frameReg: String,
    pub returnsValue: bool,
    pub callingConv: String,
    pub signature: String,
    pub ptrSize: u8,
    pub argBase: i64,
    pub nRegParams: u32,
    pub spReg: String,
    pub fpReg: String,
}

impl Frame {
    pub fn localName(&self, coord: i64) -> String {
        if coord < 0 {
            format!("var_{:x}", -coord)
        } else {
            format!("loc_{:x}", coord)
        }
    }

    pub fn paramName(&self, i: u32) -> String {
        self.paramNames.get(i as usize).cloned().unwrap_or_else(|| format!("a{}", i + 1))
    }

    pub fn isArgCoord(&self, coord: i64) -> bool {
        let ptr = if self.ptrSize == 0 { 8 } else { self.ptrSize as i64 };
        let slots = (32 - self.paramRegs.len() as i64).max(1);
        coord >= self.argBase && coord < self.argBase + slots * ptr
    }

    pub fn stackArgIndex(&self, coord: i64) -> usize {
        let ptr = if self.ptrSize == 0 { 8 } else { self.ptrSize as i64 };
        let k = ((coord - self.argBase) / ptr).max(0) as usize;
        self.paramRegs.len() + k
    }

    pub fn stackArgName(&self, coord: i64) -> String {
        let idx = self.stackArgIndex(coord);

        if idx < self.paramNames.len() {
            self.paramNames[idx].clone()
        } else {
            format!("arg_{:x}", coord)
        }
    }

    pub fn overlapsLocalRead(&self, coord: i64, size: i64) -> bool {
        let ptr = if self.ptrSize == 0 { 8 } else { self.ptrSize as i64 };
        let hi = coord.saturating_add(size.max(1));

        self.localReads.iter().any(|&(c, sz)| {
            let w = if sz == 0 { ptr } else { sz as i64 };
            c < hi && coord < c.saturating_add(w)
        })
    }
}

#[derive(Clone)]
pub struct Function {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub demangled: Option<String>,
    pub source: String,
    pub isEntry: bool,
    pub isExport: bool,
    pub isThunk: bool,
    pub thunkTarget: Option<u64>,
    pub thunkName: Option<String>,
    pub section: String,
    pub insns: Vec<Insn>,
    pub blocks: Vec<Block>,
    pub edges: Vec<Edge>,
    pub tails: Vec<u64>,
    pub calls: Vec<u64>,
    pub callers: Vec<u64>,
    pub annots: HashMap<u64, Ann>,
    pub frame: Frame,
    pub noReturn: bool,
    pub library: bool,
    pub complexity: u32,
}

pub struct Analysis {
    pub functions: Vec<Function>,
    pub owner: HashMap<u64, usize>,
    pub funcsByStart: BTreeMap<u64, usize>,
    pub xrefs: Vec<Xref>,
    pub xrefsTo: HashMap<u64, Vec<usize>>,
    pub labels: HashMap<u64, String>,
    pub importsBySlot: HashMap<u64, String>,
    pub stringsAt: HashMap<u64, String>,
    pub stringRanges: Vec<(u64, u64, String)>,
    pub stats: Stats,
    pub entry: u64,
    pub vtables: Vec<VTable>,
    pub classes: Vec<RttiClass>,
    pub relocs: Vec<Reloc>,
    pub callGraph: CallGraph,
    pub hasRtti: bool,
    pub arch: String,
    pub bits: u8,
    pub xrefsByFrom: HashMap<u64, Vec<usize>>,
    pub xrefsByFromFunc: HashMap<u64, Vec<usize>>,
    pub funcXrefs: Vec<u32>,
    pub insnByAddr: HashMap<u64, (usize, usize)>,
    pub blockByAddr: HashMap<u64, (usize, usize)>,
    jumpTables: HashMap<u64, Vec<(u64, u64)>>,
    parsed: Parsed,
    fnCache: std::sync::Mutex<Option<Vec<FunctionInfo>>>,
    pub timing: AnalysisTiming,
}

pub fn importLabel(imp: &Import) -> String {
    if imp.module.is_empty() || imp.module == "external" {
        imp.name.clone()
    } else {
        format!("{}!{}", imp.module, imp.name)
    }
}

pub fn isNoReturnName(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let cut = n.rsplit('!').next().unwrap_or(&n);
    const NAMES: [&str; 25] = [
        "exitprocess", "exitthread", "terminatethread", "terminateprocess", "raiseexception", "abort", "longjmp", "_longjmp",
        "exit", "_exit", "_exit_group", "quick_exit", "thrd_exit", "pthread_exit", "__stack_chk_fail", "__stack_chk_fail_local",
        "__assert_fail", "__assert_rtn", "_unwind_resume", "__cxa_throw", "__cxa_rethrow", "rust_begin_unwind", "panic", "errx", "verrx",
    ];

    NAMES.contains(&cut) || cut.starts_with("panic_") || cut.contains("fatal") || cut == "err"
}


fn truncate(value: &str, max: usize) -> String {
    let clean: String = value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();

    if clean.chars().count() <= max {
        clean
    } else {
        format!("{}...", clean.chars().take(max).collect::<String>())
    }
}

fn sectionAt<'a>(parsed: &'a Parsed, addr: u64) -> Option<&'a Section> {
    parsed.sectionAt(addr)
}

fn isExec(parsed: &Parsed, addr: u64) -> bool {
    parsed.isExecutable(addr)
}

#[derive(Clone, Default)]
struct Seed {
    name: Option<String>,
    source: String,
    isExport: bool,
    isEntry: bool,
    hintEnd: Option<u64>,
}

struct Discover<'a> {
    data: &'a [u8],
    parsed: &'a Parsed,
    imports: &'a HashMap<u64, String>,
    cache: HashMap<u64, String>,
    seeds: BTreeMap<u64, Seed>,
    seedSet: HashSet<u64>,
    ranges: HashMap<u64, u64>,
    owner: HashMap<u64, usize>,
    funcs: Vec<Function>,
    thumb: HashSet<u64>,
    frontier: VecDeque<u64>,
    queued: HashSet<u64>,
    noReturnPeek: HashMap<u64, bool>,
}

impl<'a> Discover<'a> {
    fn new(data: &'a [u8], parsed: &'a Parsed, imports: &'a HashMap<u64, String>) -> Discover<'a> {
        let mut d = Discover {
            data, parsed, imports, cache: HashMap::new(), seeds: BTreeMap::new(), seedSet: HashSet::new(), ranges: HashMap::new(),
            owner: HashMap::new(), funcs: Vec::new(), thumb: HashSet::new(), frontier: VecDeque::new(), queued: HashSet::new(), noReturnPeek: HashMap::new(),
        };

        for &(s, e) in &parsed.pdata {
            if e > s && isExec(parsed, s) {
                d.ranges.insert(s, e);
                d.addSeed(s, None, "pdata", false, false);
            }
        }

        for &(s, e) in &parsed.ehFrame {
            if e > s && isExec(parsed, s) && e - s <= 0x100000 {
                d.ranges.entry(s).or_insert(e);
                d.addSeed(s, None, "ehframe", false, false);
            }
        }

        for sym in &parsed.symbols {
            if sym.kind != "func" {
                continue;
            }

            if sym.name.starts_with('$') || sym.name.starts_with(".L") {
                continue;
            }

            let mut addr = sym.address;
            let mut thumb = false;

            if parsed.arch == "arm" && addr & 1 == 1 {
                addr &= !1;
                thumb = true;
            }

            if !isExec(parsed, addr) {
                continue;
            }

            if thumb {
                d.thumb.insert(addr);
            }

            d.addSeed(addr, Some(sym.name.clone()), &sym.source, false, false);

            if sym.size > 0 {
                d.ranges.entry(addr).or_insert(addr.saturating_add(sym.size));

                if let Some(seed) = d.seeds.get_mut(&addr) {
                    if seed.hintEnd.is_none() {
                        seed.hintEnd = Some(addr.saturating_add(sym.size));
                    }
                }
            }
        }

        for exp in &parsed.exports {
            if exp.forward.is_some() {
                continue;
            }

            let mut addr = exp.address;

            if parsed.arch == "arm" && addr & 1 == 1 {
                addr &= !1;
                d.thumb.insert(addr);
            }

            if isExec(parsed, addr) {
                d.addSeed(addr, Some(exp.name.clone()), "export", true, false);
            }
        }

        if parsed.entry != 0 {
            let mut addr = parsed.entry;
            let mut thumb = false;

            if parsed.arch == "arm" && addr & 1 == 1 {
                addr &= !1;
                thumb = true;
            }

            if isExec(parsed, addr) {
                if thumb {
                    d.thumb.insert(addr);
                }

                d.addSeed(addr, None, "entry", false, true);

                if let Some(seed) = d.seeds.get_mut(&addr) {
                    if seed.name.is_none() {
                        seed.name = Some("entry".into());
                    }
                }
            }
        }

        d
    }

    fn addSeed(&mut self, addr: u64, name: Option<String>, source: &str, isExport: bool, isEntry: bool) {
        self.seedSet.insert(addr);
        let seed = self.seeds.entry(addr).or_default();

        if seed.source.is_empty() {
            seed.source = source.to_string();
        }

        if let Some(n) = name {
            let weak = seed.name.is_none() || seed.source == "pdata" || seed.source == "ehframe" || seed.name.as_deref() == Some("entry");

            if weak {
                seed.name = Some(n);
            }
        }

        seed.isExport |= isExport;
        seed.isEntry |= isEntry;
    }

    fn isThumb(&self, start: u64) -> bool {
        self.parsed.arch == "arm" && self.thumb.contains(&start)
    }

    fn decodeAt(&self, addr: u64, thumb: bool) -> Result<Insn, String> {
        let sec = sectionAt(self.parsed, addr).ok_or("No section.")?;
        let delta = addr - sec.address;

        if delta >= sec.rawSize {
            return Err("Unmapped.".into());
        }

        let off = (sec.offset + delta) as usize;
        let end = (sec.offset + sec.rawSize).min(self.data.len() as u64) as usize;

        if off >= end {
            return Err("Unmapped.".into());
        }

        decode(&self.parsed.arch, self.parsed.bits, thumb, &self.data[off..end], addr)
    }

    fn peekTarget(&self, t: u64) -> Option<String> {
        let mut addr = t;
        let thumb = self.thumb.contains(&t);

        for _ in 0..4 {
            let Ok(insn) = self.decodeAt(addr, thumb) else { return None; };

            match insn.op {
                Op::Nop => addr = insn.next(),
                Op::Jmp => {
                    if let Some(slot) = insn.memAddr {
                        if let Some(name) = self.imports.get(&slot) {
                            return Some(name.clone());
                        }
                    }

                    if let Some(dest) = insn.target {
                        if let Some(name) = self.imports.get(&dest) {
                            return Some(name.clone());
                        }

                        if dest != t {
                            if let Ok(i2) = self.decodeAt(dest, thumb) {
                                if i2.op == Op::Jmp {
                                    if let Some(slot) = i2.memAddr {
                                        if let Some(name) = self.imports.get(&slot) {
                                            return Some(name.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }

                    return None;
                }
                _ => return None,
            }
        }

        None
    }

    fn isNoReturnTarget(&mut self, t: u64) -> bool {
        if let Some(name) = self.imports.get(&t) {
            return isNoReturnName(name);
        }

        if self.seedSet.contains(&t) || self.ranges.contains_key(&t) {
            return false;
        }

        if let Some(&v) = self.noReturnPeek.get(&t) {
            return v;
        }

        let v = match self.peekTarget(t) {
            Some(name) => {
                self.cache.insert(t, name.clone());
                isNoReturnName(&name)
            }
            None => false,
        };
        self.noReturnPeek.insert(t, v);
        v
    }

    fn overlapsInsn(insns: &BTreeMap<u64, Insn>, t: u64) -> bool {
        match insns.range(..t).next_back() {
            Some((_, prev)) => t < prev.next(),
            None => false,
        }
    }

    fn decodeFunction(&mut self, start: u64, hintEnd: Option<u64>) -> (BTreeMap<u64, Insn>, Vec<u64>) {
        let thumb = self.isThumb(start);
        let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
        let mut work: VecDeque<u64> = VecDeque::new();
        let mut leaders: HashSet<u64> = HashSet::new();
        let mut tails: Vec<u64> = Vec::new();
        work.push_back(start);
        leaders.insert(start);

        while let Some(first) = work.pop_front() {
            let mut addr = first;
            let mut steps = 0usize;

            loop {
                steps += 1;

                if steps > 200000 {
                    break;
                }

                if let Some(end) = hintEnd {
                    if addr < start || addr >= end {
                        break;
                    }
                }

                if !isExec(self.parsed, addr) || insns.contains_key(&addr) || self.owner.contains_key(&addr) {
                    break;
                }

                if addr != start && (self.seedSet.contains(&addr) || (hintEnd.is_none() && self.ranges.contains_key(&addr))) {
                    break;
                }

                let Ok(insn) = self.decodeAt(addr, thumb) else { break; };
                let next = insn.next();

                if (addr + 1..next).any(|x| leaders.contains(&x) || self.seedSet.contains(&x)) {
                    break;
                }

                let flow = insn.flow;
                let target = insn.target;
                let memAddr = insn.memAddr;

                insns.insert(addr, insn);

                match flow {
                    Flow::Next => addr = next,
                    Flow::Cond => {
                        if let Some(t) = target {
                            let inside = t >= start && hintEnd.map(|e| t < e).unwrap_or(true);

                            if inside && isExec(self.parsed, t) {
                                if !insns.contains_key(&t) && !Self::overlapsInsn(&insns, t) && leaders.insert(t) {
                                    work.push_back(t);
                                }
                            } else if !inside {
                                tails.push(t);
                            }
                        }

                        addr = next;
                    }
                    Flow::Call => {
                        let mut stops = false;

                        if let Some(t) = target {
                            if t != start && isExec(self.parsed, t) && !self.seedSet.contains(&t) && !self.owner.contains_key(&t) && !self.ranges.contains_key(&t) && self.queued.insert(t) {
                                self.frontier.push_back(t);
                            }

                            stops = self.isNoReturnTarget(t);
                        } else if let Some(slot) = memAddr {
                            if let Some(name) = self.imports.get(&slot) {
                                stops = isNoReturnName(name);
                            }
                        }

                        if stops {
                            break;
                        }

                        addr = next;
                    }
                    Flow::Jump => {
                        let mut fall = true;

                        if let Some(t) = target {
                            if t == next {
                                addr = next;
                                fall = false;
                            } else {
                                let intra = if let Some(end) = hintEnd {
                                    t >= start && t < end
                                } else if t != start && (self.seedSet.contains(&t) || self.owner.contains_key(&t) || self.ranges.contains_key(&t)) {
                                    false
                                } else if insns.contains_key(&t) || leaders.contains(&t) {
                                    true
                                } else {
                                    t > start && t - start <= 0x10000
                                };

                                if intra {
                                    if isExec(self.parsed, t) && !insns.contains_key(&t) && !Self::overlapsInsn(&insns, t) && leaders.insert(t) {
                                        work.push_back(t);
                                    }
                                } else {
                                    tails.push(t);
                                }
                            }
                        }

                        if fall {
                            break;
                        }
                    }
                    Flow::Indirect => {
                        let prior: Vec<&Insn> = insns.range(..addr).rev().take(JUMP_TABLE_LOOKBACK).map(|(_, i)| i).collect::<Vec<_>>().into_iter().rev().collect();

                        if let Some(cases) = detectJumpTable(&prior, insns.get(&addr).unwrap(), self.parsed, self.data, &|t| {
                            if insns.contains_key(&t) { return true; }
                            if t < start { return false; }
                            if let Some(end) = hintEnd { if t >= end { return false; } }
                            isExec(self.parsed, t) && !self.seedSet.contains(&t) && !self.owner.contains_key(&t)
                        }) {
                            for &(_, t) in &cases {
                                if isExec(self.parsed, t) && !insns.contains_key(&t) && !Self::overlapsInsn(&insns, t) && leaders.insert(t) {
                                    work.push_back(t);
                                }
                            }
                        }
                        break;
                    }
                    Flow::Ret | Flow::Halt => break,
                }
            }
        }

        (insns, tails)
    }

    fn addFunction(&mut self, start: u64, hintEnd: Option<u64>, seed: Seed, source: &str) -> bool {
        if self.owner.contains_key(&start) || self.funcs.iter().any(|f| f.start == start) {
            return false;
        }

        let (insns, tails) = self.decodeFunction(start, hintEnd);

        if insns.is_empty() {
            return false;
        }

        let idx = self.funcs.len();
        let end = insns.values().map(|i| i.next()).max().unwrap_or(start);
        let section = self.parsed.sectionName(start);
        let addrs: Vec<u64> = insns.keys().copied().collect();
        let insnVec: Vec<Insn> = insns.into_values().collect();

        for a in addrs {
            self.owner.insert(a, idx);
        }

        let src = if seed.source.is_empty() { source.to_string() } else { seed.source.clone() };
        self.funcs.push(Function {
            start, end, name: seed.name.unwrap_or_default(), demangled: None, source: src, isEntry: seed.isEntry, isExport: seed.isExport,
            isThunk: false, thunkTarget: None, thunkName: None, section, insns: insnVec, blocks: Vec::new(), edges: Vec::new(), tails,
            calls: Vec::new(), callers: Vec::new(), annots: HashMap::new(), frame: Frame::default(), noReturn: false, library: false, complexity: 0,
        });
        true
    }

    fn run(mut self) -> Self {
        let mut order: VecDeque<u64> = self.seeds.keys().copied().collect();

        loop {
            while let Some(start) = order.pop_front() {
                if self.owner.contains_key(&start) {
                    continue;
                }

                let seed = self.seeds.get(&start).cloned().unwrap_or_default();
                let hintEnd = seed.hintEnd.or_else(|| self.ranges.get(&start).copied());
                self.addFunction(start, hintEnd, seed, "call");
            }

            if self.frontier.is_empty() {
                break;
            }

            while let Some(t) = self.frontier.pop_front() {
                if !self.owner.contains_key(&t) {
                    order.push_back(t);
                }
            }
        }

        self.scanPrologues();
        self
    }

    fn scanPrologues(&mut self) {
        let arch = self.parsed.arch.as_str();

        if !matches!(arch, "x86-64" | "x86" | "arm64" | "arm") {
            return;
        }

        let mut cands: Vec<u64> = Vec::new();

        for sec in &self.parsed.sections {
            if !sec.executable || sec.kind == "header" || sec.rawSize < 4 {
                continue;
            }

            let Ok(start) = usize::try_from(sec.offset) else { continue; };
            let end = usize::try_from(sec.offset.saturating_add(sec.rawSize)).unwrap_or(usize::MAX).min(self.data.len());

            if end <= start {
                continue;
            }

            let bytes = &self.data[start..end];

            if arch == "x86-64" || arch == "x86" {
                let step = if arch == "x86-64" { 1 } else { 4 };

                for off in (0..bytes.len().saturating_sub(3)).step_by(step) {
                    let aligned = sec.address.wrapping_add(off as u64) % 16 == 0;
                    let pat = &bytes[off..];
                    let hit = if arch == "x86-64" {
                        pat.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) || (aligned && pat.starts_with(&[0x55, 0x48, 0x89, 0xe5]))
                    } else {
                        pat.starts_with(&[0xf3, 0x0f, 0x1e, 0xfb]) || (aligned && (pat.starts_with(&[0x55, 0x89, 0xe5]) || pat.starts_with(&[0x55, 0x8b, 0xec])))
                    };

                    if hit {
                        cands.push(sec.address.wrapping_add(off as u64));
                    }
                }
            } else if arch == "arm64" {
                for off in (0..bytes.len().saturating_sub(3)).step_by(4) {
                    let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
                    let stp = (w & 0xffc07fff) == 0xa9807bfd && (w & 0x00200000) != 0;
                    let sub = (w & 0xff8003ff) == 0xd10003ff && (w >> 10) & 0xfff > 0;

                    if stp || sub {
                        cands.push(sec.address.wrapping_add(off as u64));
                    }
                }
            } else if arch == "arm" {
                let thumb = !self.thumb.is_empty() || (self.parsed.entry & 1) == 1;

                if !thumb {
                    for off in (0..bytes.len().saturating_sub(3)).step_by(4) {
                        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);

                        if (w >> 28) == 0xe && (w & 0x0fff0000) == 0x092d0000 && (w & 0x4000) != 0 {
                            cands.push(sec.address.wrapping_add(off as u64));
                        }
                    }
                }
            }
        }

        let mut added = 0usize;

        for addr in cands {
            if added >= 2000 {
                break;
            }

            if self.owner.contains_key(&addr) || self.seedSet.contains(&addr) {
                continue;
            }

            let seed = Seed { name: None, source: "prologue".into(), isExport: false, isEntry: false, hintEnd: None };

            let (insns, tails) = self.decodeFunction(addr, None);

            if insns.len() < 3 {
                continue;
            }

            let end = insns.values().map(|i| i.next()).max().unwrap_or(addr);

            if end - addr > 0x20000 {
                continue;
            }

            let hasRet = insns.values().any(|i| i.flow == Flow::Ret || i.flow == Flow::Halt);

            if !hasRet && tails.is_empty() {
                continue;
            }

            let idx = self.funcs.len();
            let section = self.parsed.sectionName(addr);
            let addrs: Vec<u64> = insns.keys().copied().collect();
            let insnVec: Vec<Insn> = insns.into_values().collect();

            for a in addrs {
                self.owner.insert(a, idx);
            }

            self.funcs.push(Function {
                start: addr, end, name: String::new(), demangled: None, source: seed.source, isEntry: false, isExport: false,
                isThunk: false, thunkTarget: None, thunkName: None, section, insns: insnVec, blocks: Vec::new(), edges: Vec::new(), tails,
                calls: Vec::new(), callers: Vec::new(), annots: HashMap::new(), frame: Frame::default(), noReturn: false, library: false, complexity: 0,
            });
            added += 1;
        }
    }
}

fn condLabel(last: &Insn) -> Option<String> {
    Some(format!("{} {}", last.mnemonic, last.operands).trim().to_string())
}

fn readTableU32(data: &[u8], parsed: &Parsed, addr: u64) -> Option<u32> {
    let bytes = parsed.read(data, addr, 4)?;
    if bytes.len() < 4 { return None; }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

const JUMP_TABLE_LOOKBACK: usize = 32;
const MAX_JUMP_TABLE_CASES: usize = 16384;
const MAX_FALLBACK_TABLE_CASES: usize = 4096;

fn immediateOperand(insn: &Insn) -> Option<i64> {
    insn.ops.iter().find_map(|op| if let Operand::Imm(v) = op { Some(*v) } else { None })
}

fn guardTableLen(prior: &[&Insn], jmpAddr: u64, parsed: &Parsed) -> Option<usize> {
    let brIdx = prior.iter().rposition(|i| i.flow == Flow::Cond)?;

    if prior[brIdx + 1..].iter().any(|i| i.isTerminator()) {
        return None;
    }

    let br = prior[brIdx];
    let cond = br.cond?;
    let target = br.target.unwrap_or(0);
    let takenIsDispatch = br.target.is_some() && target > br.next() && target <= jmpAddr;
    let inclusive = match (cond, takenIsDispatch) {
        (Cond::A, false) | (Cond::Gt, false) | (Cond::Be, true) | (Cond::Le, true) => true,
        (Cond::Ae, false) | (Cond::Ge, false) | (Cond::B, true) | (Cond::Lt, true) => false,
        _ => return None,
    };
    let mut i = brIdx;

    while i > 0 {
        i -= 1;
        let p = prior[i];

        if p.isTerminator() {
            break;
        }

        let bound = match p.op {
            Op::Cmp => {
                let imm = immediateOperand(p)?;
                if inclusive { imm.checked_add(1)? } else { imm }
            }
            Op::Sub => {
                let Some(Operand::Reg(dst)) = p.ops.first() else { return None; };
                let dc = canonReg(dst, &parsed.arch, parsed.bits);
                if matches!(dc.as_str(), "rsp" | "rbp" | "esp" | "ebp") { return None; }
                let Some(Operand::Imm(imm)) = p.ops.get(1) else { return None; };
                if inclusive { imm.checked_add(1)? } else { *imm }
            }
            Op::Add | Op::And | Op::Or | Op::Xor | Op::Test | Op::Inc | Op::Dec | Op::Neg | Op::Not
            | Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul | Op::Imul | Op::Div | Op::Adc | Op::Sbb => return None,
            _ => continue,
        };

        if bound < 2 || bound > MAX_JUMP_TABLE_CASES as i64 {
            return None;
        }

        return Some(bound as usize);
    }

    None
}

struct CaseCoverage {
    insns: BTreeMap<u64, u64>,
    targets: HashSet<u64>,
}

impl CaseCoverage {
    fn new() -> CaseCoverage {
        CaseCoverage { insns: BTreeMap::new(), targets: HashSet::new() }
    }

    fn accepts(&mut self, parsed: &Parsed, data: &[u8], target: u64) -> bool {
        if self.targets.contains(&target) {
            return true;
        }
        if self.insns.contains_key(&target) {
            self.targets.insert(target);
            return true;
        }
        if let Some((_, &next)) = self.insns.range(..target).next_back() {
            if target < next {
                return false;
            }
        }
        let mut addr = target;
        let mut added: Vec<(u64, u64)> = Vec::new();

        for step in 0..24 {
            if step > 0 {
                if self.insns.contains_key(&addr) || added.iter().any(|&(s, _)| s == addr) {
                    break;
                }
            }
            if let Some((_, &next)) = self.insns.range(..addr).next_back() {
                if addr < next {
                    return false;
                }
            }
            if added.iter().any(|&(s, e)| addr > s && addr < e) {
                return false;
            }
            let Some(bytes) = parsed.read(data, addr, 15) else {
                if step == 0 { return false; }
                break;
            };
            let Ok(insn) = decode("x86-64", 64, false, &bytes, addr) else {
                if step == 0 { return false; }
                break;
            };
            let next = insn.next();
            if next <= addr {
                if step == 0 { return false; }
                break;
            }
            if self.insns.range(addr..next).next().is_some() {
                return false;
            }
            if added.iter().any(|&(s, e)| s != addr && addr < e && s < next) {
                return false;
            }
            added.push((addr, next));
            if matches!(insn.flow, Flow::Ret | Flow::Halt | Flow::Jump | Flow::Cond | Flow::Indirect) {
                break;
            }
            addr = next;
        }

        for (s, e) in added {
            self.insns.insert(s, e);
        }
        self.targets.insert(target);
        true
    }
}

fn readJumpTable(parsed: &Parsed, data: &[u8], table: u64, limit: usize, valid: &dyn Fn(u64) -> bool, requireAll: bool) -> Option<Vec<(u64, u64)>> {
    if requireAll {
        if let Some(section) = parsed.sectionAt(table) {
            let end = section.address.saturating_add(section.size);
            let need = (limit as u64).saturating_mul(4);
            if table.saturating_add(need) > end {
                return None;
            }
        }
    }
    let mut cases: Vec<(u64, u64)> = Vec::new();
    let mut coverage = CaseCoverage::new();

    for idx in 0..limit as u64 {
        let Some(raw) = readTableU32(data, parsed, table.wrapping_add(idx * 4)) else { break; };
        let off = raw as i32 as i64;
        let target = table.wrapping_add(off as u64);

        if !valid(target) || !coverage.accepts(parsed, data, target) {
            if requireAll { return None; }
            break;
        }
        cases.push((idx, target));
    }

    if requireAll && cases.len() != limit {
        return None;
    }
    if cases.len() < 2 {
        return None;
    }
    Some(cases)
}

fn detectJumpTable(prior: &[&Insn], insn: &Insn, parsed: &Parsed, data: &[u8], valid: &dyn Fn(u64) -> bool) -> Option<Vec<(u64, u64)>> {
    if parsed.arch != "x86-64" || insn.flow != Flow::Indirect { return None; }
    let Operand::Reg(jr) = insn.ops.first()? else { return None; };
    let jreg = canonReg(jr, &parsed.arch, parsed.bits);
    let mut table: Option<u64> = None;

    for ai in (0..prior.len()).rev() {
        let a = prior[ai];
        if a.isTerminator() { break; }
        if a.op != Op::Add { continue; }
        let Some(Operand::Reg(dst)) = a.ops.first() else { continue; };
        if canonReg(dst, &parsed.arch, parsed.bits) != jreg { continue; }
        let mut loaded: Vec<String> = vec![jreg.clone()];
        if let Some(Operand::Reg(src)) = a.ops.get(1) {
            let c = canonReg(src, &parsed.arch, parsed.bits);
            if !loaded.contains(&c) {
                loaded.push(c);
            }
        }

        'candidates: for lreg in loaded {
            for bi in (0..ai).rev() {
                let b = prior[bi];
                if b.isTerminator() || b.flow == Flow::Call { break; }
                if !matches!(b.op, Op::Movsx | Op::Movzx) { continue; }
                let Some(Operand::Reg(bd)) = b.ops.first() else { continue; };
                if canonReg(bd, &parsed.arch, parsed.bits) != lreg { continue; }
                let Some(Operand::Mem(m)) = b.ops.get(1) else { continue; };
                if m.size != 4 || m.scale != 4 { continue; }
                let Some(base) = &m.base else { continue; };
                let base = canonReg(base, &parsed.arch, parsed.bits);

                for ci in (0..bi).rev() {
                    let c = prior[ci];
                    if c.isTerminator() || c.flow == Flow::Call { break; }
                    if !matches!(c.op, Op::Lea | Op::Mov) { continue; }
                    let Some(Operand::Reg(ld)) = c.ops.first() else { continue; };
                    if canonReg(ld, &parsed.arch, parsed.bits) != base { continue; }
                    let baseValue = if c.op == Op::Lea {
                        c.memAddr
                    } else {
                        match c.ops.get(1) {
                            Some(Operand::Imm(v)) => Some(*v as u64),
                            _ => None,
                        }
                    };
                    if let Some(t) = baseValue {
                        table = Some(t.wrapping_add(m.disp as u64));
                        break 'candidates;
                    }
                }
            }
        }
        if table.is_some() { break; }
    }
    let table = table?;

    if let Some(len) = guardTableLen(prior, insn.address, parsed) {
        if let Some(cases) = readJumpTable(parsed, data, table, len, valid, true) {
            return Some(cases);
        }
        return readJumpTable(parsed, data, table, len, valid, false);
    }
    readJumpTable(parsed, data, table, MAX_FALLBACK_TABLE_CASES, valid, false)
}

fn recoverJumpTables(funcs: &[Function], parsed: &Parsed, data: &[u8]) -> HashMap<u64, Vec<(u64, u64)>> {
    let mut out: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    if parsed.arch != "x86-64" { return out; }
    for f in funcs {
        let decoded: HashSet<u64> = f.insns.iter().map(|i| i.address).collect();

        for (i, insn) in f.insns.iter().enumerate() {
            if insn.flow != Flow::Indirect { continue; }
            let prior: Vec<&Insn> = f.insns[i.saturating_sub(JUMP_TABLE_LOOKBACK)..i].iter().collect();
            let start = f.start;
            let end = f.end;
            if let Some(cases) = detectJumpTable(&prior, insn, parsed, data, &|t| t >= start && t < end && decoded.contains(&t)) {
                out.insert(insn.address, cases);
            }
        }
    }
    out
}

fn buildBlocks(f: &mut Function, noReturn: &HashSet<u64>, jumpTables: &HashMap<u64, Vec<(u64, u64)>>) {
    let insns = &f.insns;

    if insns.is_empty() {
        return;
    }

    let idxByAddr: HashMap<u64, usize> = insns.iter().enumerate().map(|(i, x)| (x.address, i)).collect();
    let mut leaders: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    leaders.insert(f.start);

    for insn in insns.iter() {
        let next = insn.next();

        if let Some(cases) = jumpTables.get(&insn.address) {
            for &(_, t) in cases {
                if idxByAddr.contains_key(&t) {
                    leaders.insert(t);
                }
            }
        }

        match insn.flow {
            Flow::Cond => {
                if let Some(t) = insn.target {
                    if idxByAddr.contains_key(&t) {
                        leaders.insert(t);
                    }
                }

                if idxByAddr.contains_key(&next) {
                    leaders.insert(next);
                }
            }
            Flow::Jump => {
                if let Some(t) = insn.target {
                    if idxByAddr.contains_key(&t) {
                        leaders.insert(t);
                    }
                }
            }
            Flow::Ret | Flow::Halt | Flow::Indirect => {
                if idxByAddr.contains_key(&next) {
                    leaders.insert(next);
                }
            }
            Flow::Call => {
                let stops = insn.target.map(|t| noReturn.contains(&t)).unwrap_or(false) || insn.memAddr.map(|s| noReturn.contains(&s)).unwrap_or(false);

                if stops && idxByAddr.contains_key(&next) {
                    leaders.insert(next);
                }
            }
            Flow::Next => {}
        }
    }

    let leaderList: Vec<u64> = leaders.into_iter().collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut blockOf: HashMap<u64, usize> = HashMap::new();
    let mut lastIdx: Vec<usize> = Vec::new();

    for &lStart in &leaderList {
        let Some(&startIdx) = idxByAddr.get(&lStart) else { continue; };
        let mut k = startIdx;
        let mut end;

        loop {
            let insn = &insns[k];
            let next = insn.next();
            end = next;
            let stops = match insn.flow {
                Flow::Cond | Flow::Jump | Flow::Ret | Flow::Halt | Flow::Indirect => true,
                Flow::Call => insn.target.map(|t| noReturn.contains(&t)).unwrap_or(false) || insn.memAddr.map(|s| noReturn.contains(&s)).unwrap_or(false),
                Flow::Next => false,
            };
            let nextLeader = leaderList.binary_search(&next).is_ok();
            let gap = k + 1 >= insns.len() || insns[k + 1].address != next;

            if stops || nextLeader || gap {
                break;
            }

            k += 1;
        }

        let bi = blocks.len();
        blockOf.insert(lStart, bi);
        blocks.push(Block { start: lStart, end, succ: Vec::new(), term: String::new() });
        lastIdx.push(k);
    }

    let mut edges: Vec<Edge> = Vec::new();

    for bi in 0..blocks.len() {
        let last = &insns[lastIdx[bi]];
        let next = last.next();
        let mut succ: Vec<usize> = Vec::new();
        let add = |to: usize, kind: &str, label: Option<String>, edges: &mut Vec<Edge>, succ: &mut Vec<usize>| {
            edges.push(Edge { from: bi, to, kind: kind.to_string(), label });
            succ.push(to);
        };

        match last.flow {
            Flow::Cond => {
                if let Some(t) = last.target {
                    if let Some(&tb) = blockOf.get(&t) {
                        add(tb, "true", condLabel(last), &mut edges, &mut succ);
                    }
                }

                if let Some(&fb) = blockOf.get(&next) {
                    add(fb, "false", None, &mut edges, &mut succ);
                }
            }
            Flow::Jump => {
                if let Some(t) = last.target {
                    if let Some(&tb) = blockOf.get(&t) {
                        add(tb, "jump", None, &mut edges, &mut succ);
                    }
                }
            }
            Flow::Call => {
                let stops = last.target.map(|t| noReturn.contains(&t)).unwrap_or(false) || last.memAddr.map(|s| noReturn.contains(&s)).unwrap_or(false);

                if !stops {
                    if let Some(&fb) = blockOf.get(&next) {
                        add(fb, "fall", None, &mut edges, &mut succ);
                    }
                }
            }
            Flow::Next => {
                if let Some(&fb) = blockOf.get(&next) {
                    add(fb, "fall", None, &mut edges, &mut succ);
                }
            }
            Flow::Indirect => {
                if let Some(cases) = jumpTables.get(&last.address) {
                    for &(val, t) in cases {
                        if let Some(&tb) = blockOf.get(&t) {
                            add(tb, "switch", Some(val.to_string()), &mut edges, &mut succ);
                        }
                    }
                }
            }
            Flow::Ret | Flow::Halt => {}
        }

        blocks[bi].succ = succ;
        blocks[bi].term = if last.operands.is_empty() { last.mnemonic.clone() } else { format!("{} {}", last.mnemonic, last.operands) };
    }

    f.complexity = if blocks.is_empty() { 0 } else { (edges.len() as i64 - blocks.len() as i64 + 2).max(1) as u32 };
    f.blocks = blocks;
    f.edges = edges;
}

impl Analysis {
    pub(crate) fn jumpTable(&self, addr: u64) -> Option<&[(u64, u64)]> {
        self.jumpTables.get(&addr).map(|v| v.as_slice())
    }

    pub fn build(data: &[u8], parsed: &Parsed, strings: &[StringItem]) -> Analysis {
        let buildStart = Instant::now();
        let mut timing = AnalysisTiming::default();
        let relocs = scan::parseRelocations(data, parsed);
        let mut importsBySlot: HashMap<u64, String> = parsed.imports.iter().map(|i| (i.address, importLabel(i))).collect();

        for r in &relocs {
            if r.kind.ends_with("JUMP_SLOT") {
                if let Some(sym) = &r.symbol {
                    importsBySlot.entry(r.address).or_insert_with(|| symbolLabel(parsed, sym));
                }
            }
        }
        let mut stringsAt: HashMap<u64, String> = HashMap::new();
        let mut stringRanges: Vec<(u64, u64, String)> = Vec::new();

        for s in strings {
            let preview = truncate(&s.value, 80);
            stringsAt.entry(s.address).or_insert_with(|| preview.clone());
            let bytes = if s.encoding == "utf-16le" { s.value.chars().count() as u64 * 2 } else { s.value.len() as u64 };
            stringRanges.push((s.address, s.address.saturating_add(bytes.max(1)), preview));
        }

        let discoverStart = Instant::now();
        let mut d = Discover::new(data, parsed, &importsBySlot).run();
        timing.discoverMs = discoverStart.elapsed().as_millis() as u64;
        let namingStart = Instant::now();
        let thunks = std::mem::take(&mut d.cache);
        let mut funcs = std::mem::take(&mut d.funcs);
        let mut symNames: HashMap<u64, String> = HashMap::new();
        let mut exportSet: HashSet<u64> = HashSet::new();

        for sym in &parsed.symbols {
            let a = if parsed.arch == "arm" { sym.address & !1 } else { sym.address };
            symNames.entry(a).or_insert_with(|| sym.name.clone());
        }

        for exp in &parsed.exports {
            let a = if parsed.arch == "arm" { exp.address & !1 } else { exp.address };
            exportSet.insert(a);
            symNames.entry(a).or_insert_with(|| exp.name.clone());
        }

        for (a, name) in &thunks {
            symNames.entry(*a).or_insert_with(|| name.clone());
        }

        for f in funcs.iter_mut() {
            if f.name.is_empty() {
                f.name = symNames.get(&f.start).cloned().unwrap_or_else(|| format!("sub_{:x}", f.start));
            }

            f.isExport = f.isExport || exportSet.contains(&f.start);

            if let Some(dm) = demangle::demangle(&f.name) {
                if dm != f.name {
                    f.demangled = Some(dm);
                }
            }
        }

        let mut importThunks: HashMap<u64, String> = HashMap::new();
        let mut pendingTargets: Vec<(usize, u64)> = Vec::new();

        for i in 0..funcs.len() {
            let mut lastJmp: Option<Insn> = None;
            let mut ok = true;

            for (k, insn) in funcs[i].insns.iter().enumerate() {
                if k + 1 == funcs[i].insns.len() {
                    if insn.op == Op::Jmp {
                        lastJmp = Some(insn.clone());
                    } else {
                        ok = false;
                    }

                    break;
                }

                if insn.op != Op::Nop {
                    ok = false;
                    break;
                }
            }

            if !ok {
                continue;
            }

            let Some(jmp) = lastJmp else { continue; };

            if let Some(slot) = jmp.memAddr {
                if let Some(name) = importsBySlot.get(&slot) {
                    funcs[i].isThunk = true;
                    funcs[i].library = true;
                    funcs[i].thunkName = Some(name.clone());
                    funcs[i].name = name.clone();
                    funcs[i].demangled = None;
                    importThunks.insert(funcs[i].start, name.clone());
                    continue;
                }
            }

            if let Some(t) = jmp.target {
                if t != funcs[i].start {
                    funcs[i].isThunk = true;
                    funcs[i].thunkTarget = Some(t);
                    pendingTargets.push((i, t));
                }
            }
        }

        let mut funcsByStart: BTreeMap<u64, usize> = BTreeMap::new();

        for (i, f) in funcs.iter().enumerate() {
            funcsByStart.insert(f.start, i);
        }

        for (i, t) in pendingTargets {
            if let Some(ti) = funcsByStart.get(&t).copied() {
                let name = funcs[ti].thunkName.clone().unwrap_or_else(|| funcs[ti].name.clone());
                funcs[i].thunkName = Some(name.clone());
                funcs[i].name = name.clone();
                funcs[i].demangled = funcs[ti].demangled.clone();
                funcs[i].library = funcs[ti].library;
                importThunks.insert(funcs[i].start, name);
            }
        }

        let mut noReturn: HashSet<u64> = HashSet::new();

        for imp in &parsed.imports {
            if isNoReturnName(&importLabel(imp)) {
                noReturn.insert(imp.address);
            }
        }

        for f in funcs.iter() {
            if let Some(name) = &f.thunkName {
                if isNoReturnName(name) {
                    noReturn.insert(f.start);
                }
            }
        }

        for i in 0..funcs.len() {
            let callsExit = funcs[i].insns.iter().any(|insn| {
                if insn.flow != Flow::Call {
                    return false;
                }

                let hitTarget = insn.target.map(|t| noReturn.contains(&t)).unwrap_or(false);
                let hitSlot = insn.memAddr.map(|t| noReturn.contains(&t)).unwrap_or(false);
                hitTarget || hitSlot
            });

            if callsExit && !funcs[i].insns.iter().any(|insn| insn.flow == Flow::Ret) {
                noReturn.insert(funcs[i].start);
                funcs[i].noReturn = true;
            }
        }

        if matches!(parsed.arch.as_str(), "x86" | "x86-64") {
            sig::identify(&mut funcs);
        }

        stringRanges.sort_by_key(|r| r.0);

        let mut labels: HashMap<u64, String> = HashMap::new();

        for f in &funcs {
            let name = f.demangled.clone().unwrap_or_else(|| f.name.clone());
            labels.insert(f.start, name);
        }

        for (a, name) in &symNames {
            if !labels.contains_key(a) {
                let name = importThunks.get(a).cloned().unwrap_or_else(|| name.clone());
                labels.insert(*a, demangle::demangle(&name).unwrap_or(name));
            }
        }

        for (slot, name) in &importsBySlot {
            labels.entry(*slot).or_insert_with(|| name.clone());
        }

        for r in &relocs {
            if let Some(sym) = &r.symbol {
                labels.entry(r.address).or_insert_with(|| symbolLabel(parsed, sym));
            }
        }

        for (a, s) in &stringsAt {
            labels.entry(*a).or_insert_with(|| format!("\"{}\"", s));
        }

        timing.namingMs = namingStart.elapsed().as_millis() as u64;
        let blocksStart = Instant::now();
        let jumpTables = recoverJumpTables(&funcs, parsed, data);

        for f in funcs.iter_mut() {
            buildBlocks(f, &noReturn, &jumpTables);
        }

        for f in funcs.iter_mut() {
            f.frame = frame::analyze(f, parsed);
        }
        timing.blocksMs = blocksStart.elapsed().as_millis() as u64;
        let annotateStart = Instant::now();

        let mut allXrefs: Vec<Xref> = Vec::new();
        let ctx = Ctx {
            parsed,
            imports: &importsBySlot,
            stringsAt: &stringsAt,
            stringRanges: &stringRanges,
            labels: &labels,
            funcsByStart: &funcsByStart,
            relocs: &relocs,
        };

        for f in funcs.iter_mut() {
            let local = annotate(f, &ctx);
            allXrefs.extend(local);
        }

        let mut xrefsByFrom: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut xrefsByFromFunc: HashMap<u64, Vec<usize>> = HashMap::new();

        for (i, x) in allXrefs.iter().enumerate() {
            xrefsByFrom.entry(x.from).or_default().push(i);
            xrefsByFromFunc.entry(x.fromFunc).or_default().push(i);
        }

        timing.annotateMs = annotateStart.elapsed().as_millis() as u64;
        let graphStart = Instant::now();
        let mut callLists: Vec<(Vec<u64>, Vec<u64>)> = Vec::with_capacity(funcs.len());

        for i in 0..funcs.len() {
            let f = &funcs[i];
            let mut calls: Vec<u64> = Vec::new();

            if let Some(list) = xrefsByFromFunc.get(&f.start) {
                for &xi in list {
                    let x = &allXrefs[xi];

                    if !matches!(x.kind.as_str(), "call" | "import" | "tail") {
                        continue;
                    }

                    let raw = if x.kind == "import" {
                        x.to
                    } else {
                        match x.toFunc {
                            Some(t) => t,
                            None => continue,
                        }
                    };
                    let real = resolveTarget(&funcs, &funcsByStart, raw);

                    if !calls.contains(&real) {
                        calls.push(real);
                    }
                }
            }

            let mut tails: Vec<u64> = Vec::new();

            for t in &f.tails {
                let real = resolveTarget(&funcs, &funcsByStart, *t);

                if !tails.contains(&real) {
                    tails.push(real);
                }
            }

            callLists.push((calls, tails));
        }

        for (i, (calls, tails)) in callLists.into_iter().enumerate() {
            funcs[i].calls = calls;
            funcs[i].tails = tails;
        }

        let mut callerMap: HashMap<u64, Vec<u64>> = HashMap::new();

        for f in funcs.iter() {
            for &c in f.calls.iter().chain(f.tails.iter()) {
                let entry = callerMap.entry(c).or_default();

                if !entry.contains(&f.start) {
                    entry.push(f.start);
                }
            }
        }

        for f in funcs.iter_mut() {
            if let Some(list) = callerMap.get(&f.start) {
                f.callers = list.clone();
            }
        }

        let mut xrefsTo: HashMap<u64, Vec<usize>> = HashMap::new();

        for (i, x) in allXrefs.iter().enumerate() {
            xrefsTo.entry(x.to).or_default().push(i);
        }

        let owner = std::mem::take(&mut d.owner);
        let mut a = Analysis {
            functions: funcs,
            owner,
            funcsByStart,
            xrefs: allXrefs,
            xrefsTo,
            labels,
            importsBySlot,
            stringsAt,
            stringRanges,
            stats: Stats::default(),
            entry: parsed.entry,
            vtables: Vec::new(),
            classes: Vec::new(),
            relocs,
            callGraph: CallGraph::default(),
            hasRtti: false,
            arch: parsed.arch.clone(),
            bits: parsed.bits,
            xrefsByFrom,
            xrefsByFromFunc,
            funcXrefs: Vec::new(),
            insnByAddr: HashMap::new(),
            blockByAddr: HashMap::new(),
            jumpTables,
            parsed: parsed.clone(),
            fnCache: std::sync::Mutex::new(None),
            timing: timing.clone(),
        };
        a.rebuildIndexes();

        for f in a.functions.iter() {
            a.stats.functions += 1;
            a.stats.instructions += f.insns.len() as u32;
            a.stats.blocks += f.blocks.len() as u32;

            if f.isThunk {
                a.stats.thunks += 1;
            }
        }

        a.stats.xrefs = a.xrefs.len() as u32;
        a.stats.strings = strings.len() as u32;
        a.stats.imports = parsed.imports.len() as u32;
        a.stats.exports = parsed.exports.len() as u32;

        a.timing.callGraphMs = graphStart.elapsed().as_millis() as u64;
        let rttiStart = Instant::now();
        let (vtables, classes) = rt::analyze(data, parsed, &a);
        a.stats.vtables = vtables.len() as u32;
        a.stats.classes = classes.len() as u32;
        a.vtables = vtables;
        a.classes = classes;
        a.hasRtti = !a.classes.is_empty();
        a.stats.relocations = a.relocs.len() as u32;
        a.timing.rttiMs = rttiStart.elapsed().as_millis() as u64;
        let cgStart = Instant::now();
        a.buildCallGraph();
        a.timing.callGraphMs += cgStart.elapsed().as_millis() as u64;
        a.timing.totalMs = buildStart.elapsed().as_millis() as u64;
        a
    }

}

fn resolveTarget(funcs: &[Function], byStart: &BTreeMap<u64, usize>, addr: u64) -> u64 {
    let mut cur = addr;

    for _ in 0..4 {
        let Some(&i) = byStart.get(&cur) else { break; };
        let ft = &funcs[i];

        if let Some(t) = ft.thunkTarget {
            if byStart.contains_key(&t) {
                cur = t;
                continue;
            }
        }

        break;
    }

    cur
}

fn symbolLabel(parsed: &Parsed, sym: &str) -> String {
    if let Some(dm) = demangle::demangle(sym) {
        return dm;
    }

    if parsed.format.starts_with("Mach") {
        return sym.trim_start_matches('_').to_string();
    }

    sym.to_string()
}

struct Ctx<'a> {
    parsed: &'a Parsed,
    imports: &'a HashMap<u64, String>,
    stringsAt: &'a HashMap<u64, String>,
    stringRanges: &'a [(u64, u64, String)],
    labels: &'a HashMap<u64, String>,
    funcsByStart: &'a BTreeMap<u64, usize>,
    relocs: &'a [Reloc],
}

impl Ctx<'_> {
    fn stringAt(&self, addr: u64) -> Option<&str> {
        if let Some(s) = self.stringsAt.get(&addr) {
            return Some(s);
        }

        let pos = self.stringRanges.partition_point(|r| r.0 <= addr);

        if pos > 0 {
            let (s, e, v) = &self.stringRanges[pos - 1];

            if addr > *s && addr < *e {
                return Some(v);
            }
        }

        None
    }

    fn relocFor(&self, insn: &Insn) -> Option<&Reloc> {
        if self.relocs.is_empty() {
            return None;
        }

        let start = insn.address;
        let end = insn.next();
        let mut pos = self.relocs.partition_point(|r| r.address < start);

        while pos < self.relocs.len() && self.relocs[pos].address < end {
            let r = &self.relocs[pos];

            if r.symbol.is_some() || r.addend != 0 {
                return Some(r);
            }

            pos += 1;
        }

        None
    }

    fn classify(&self, addr: u64) -> (&'static str, Option<String>) {
        if let Some(name) = self.imports.get(&addr) {
            return ("import", Some(name.clone()));
        }

        if let Some(s) = self.stringAt(addr) {
            return ("string", Some(s.to_string()));
        }

        if self.funcsByStart.contains_key(&addr) {
            return ("func", self.labels.get(&addr).cloned());
        }

        if sectionAt(self.parsed, addr).is_some() {
            return ("data", self.labels.get(&addr).cloned());
        }

        ("", None)
    }
}

fn annotate(f: &mut Function, ctx: &Ctx) -> Vec<Xref> {
    let arch = ctx.parsed.arch.as_str();
    let bits = ctx.parsed.bits;
    let isArm64 = arch == "arm64";
    let mut out: Vec<Xref> = Vec::new();
    let mut annots: HashMap<u64, Ann> = HashMap::new();
    let mut pages: HashMap<String, u64> = HashMap::new();
    let fnStart = f.start;

    for insn in &f.insns {
        let a = insn.address;
        let mut ann = Ann::default();
        let mut refs: Vec<(u64, String)> = Vec::new();
        let relocName = ctx.relocFor(insn).and_then(|r| r.symbol.as_ref().map(|s| symbolLabel(ctx.parsed, s)));

        if let Some(n) = &relocName {
            ann.symbol = Some(n.clone());
        }

        match insn.flow {
            Flow::Call => {
                if let Some(t) = insn.target {
                    let kind = "call";

                    if ann.symbol.is_none() {
                        ann.symbol = ctx.labels.get(&t).cloned().or_else(|| ctx.imports.get(&t).cloned());
                    }

                    if ctx.imports.contains_key(&t) {
                        refs.push((t, "import".into()));
                    } else {
                        refs.push((t, kind.into()));
                    }
                } else if let Some(slot) = insn.memAddr {
                    if let Some(n) = ctx.imports.get(&slot) {
                        ann.symbol = Some(n.clone());
                        ann.comment = Some("import".into());
                        refs.push((slot, "import".into()));
                    } else if sectionAt(ctx.parsed, slot).is_some() {
                        refs.push((slot, "data".into()));
                    }
                }
            }
            Flow::Jump => {
                if let Some(t) = insn.target {
                    let inside = t >= fnStart && t < f.end && isExec(ctx.parsed, t);

                    if inside {
                        refs.push((t, "jump".into()));
                    } else {
                        if ann.symbol.is_none() {
                            ann.symbol = ctx.labels.get(&t).cloned();
                        }

                        refs.push((t, if ctx.funcsByStart.contains_key(&t) { "tail" } else { "jump" }.into()));
                    }
                } else if let Some(slot) = insn.memAddr {
                    if let Some(n) = ctx.imports.get(&slot) {
                        ann.symbol = Some(n.clone());
                        refs.push((slot, "import".into()));
                    } else if sectionAt(ctx.parsed, slot).is_some() {
                        refs.push((slot, "data".into()));
                    }
                }
            }
            Flow::Cond => {
                if let Some(t) = insn.target {
                    let inside = t >= fnStart && t < f.end;
                    refs.push((t, if inside { "jump" } else { "cond" }.into()));
                }
            }
            _ => {}
        }

        for op in &insn.ops {
            if let Operand::Mem(m) = op {
                let mut addrOpt = m.abs;

                if addrOpt.is_none() {
                    if let Some(base) = &m.base {
                        let b = canonReg(base, arch, bits);

                        if let Some(page) = pages.get(&b) {
                            if m.index.is_none() && (0..=0xfff).contains(&m.disp) {
                                addrOpt = Some(page.wrapping_add(m.disp as u64));
                            }
                        }
                    }
                }

                if let Some(abs) = addrOpt {
                    let (kind, name) = ctx.classify(abs);

                    if !kind.is_empty() && kind != "func" {
                        refs.push((abs, kind.to_string()));

                        if ann.symbol.is_none() && matches!(kind, "import" | "string" | "data") {
                            if kind != "data" || name.is_some() {
                                ann.symbol = name.clone();
                            }
                        }

                        if kind == "string" && ann.comment.is_none() {
                            ann.comment = Some(format!("\"{}\"", name.clone().unwrap_or_default()));
                        } else if kind == "import" && ann.comment.is_none() {
                            ann.comment = Some("import".into());
                        }

                        if ann.target.is_none() {
                            ann.target = Some(abs);
                        }
                    }
                }
            }
        }

        if !isArm64 && matches!(insn.flow, Flow::Next) {
            for op in &insn.ops {
                if let Operand::Imm(v) = op {
                    if *v <= 0 {
                        continue;
                    }

                    let target = *v as u64;

                    if sectionAt(ctx.parsed, target).is_none() && !ctx.imports.contains_key(&target) {
                        continue;
                    }

                    let (kind, name) = ctx.classify(target);

                    if kind.is_empty() || kind == "data" && name.is_none() {
                        continue;
                    }

                    refs.push((target, if kind == "func" { "func".into() } else { kind.to_string() }));

                    if ann.symbol.is_none() {
                        ann.symbol = name.clone();
                    }

                    if kind == "string" && ann.comment.is_none() {
                        ann.comment = Some(format!("\"{}\"", name.unwrap_or_default()));
                    }

                    if ann.target.is_none() {
                        ann.target = Some(target);
                    }
                }
            }
        }

        if isArm64 {
            let dest = insn.ops.first().and_then(|o| match o {
                Operand::Reg(r) => Some(canonReg(r, arch, bits)),
                _ => None,
            });
            let writes = matches!(insn.op, Op::Mov | Op::Lea | Op::Add | Op::Sub | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar | Op::Movsx | Op::Movzx | Op::Adrp | Op::Cmov) || insn.mnemonic == "movk" || insn.mnemonic == "movn";

            if insn.op == Op::Adrp {
                if let (Some(Operand::Reg(r)), Some(Operand::Imm(v))) = (insn.ops.get(0), insn.ops.get(1)) {
                    pages.insert(canonReg(r, arch, bits), *v as u64);
                }
            } else if insn.mnemonic == "add" || insn.op == Op::Lea {
                let mut computed = None;

                if let (Some(Operand::Reg(_)), Some(Operand::Reg(r)), Some(Operand::Imm(v))) = (insn.ops.get(0), insn.ops.get(1), insn.ops.get(2)) {
                    let b = canonReg(r, arch, bits);

                    if let Some(page) = pages.get(&b) {
                        if (0..=0xfff).contains(v) {
                            computed = Some(page.wrapping_add(*v as u64));
                        }
                    }
                }

                if let Some(c) = computed {
                    if let Some(dreg) = &dest {
                        pages.insert(dreg.clone(), c);
                    }

                    let (kind, name) = ctx.classify(c);

                    if matches!(kind, "string" | "import" | "data" | "func") && (kind != "data" || name.is_some()) {
                        refs.push((c, kind.to_string()));

                        if ann.symbol.is_none() {
                            ann.symbol = name.clone();
                        }

                        if kind == "string" && ann.comment.is_none() {
                            ann.comment = Some(format!("\"{}\"", name.unwrap_or_default()));
                        }

                        if ann.target.is_none() {
                            ann.target = Some(c);
                        }
                    }
                } else if let Some(dreg) = &dest {
                    pages.remove(dreg);
                }
            } else if writes {
                if let Some(dreg) = &dest {
                    pages.remove(dreg);
                }
            }
        }

        if refs.is_empty() && ann.symbol.is_none() && ann.comment.is_none() && ann.target.is_none() {
            continue;
        }

        refs.sort();
        refs.dedup();
        let text = truncate(&format!("{} {}", insn.mnemonic, insn.operands), 70);

        for (to, kind) in refs {
            let relocMatch = Some(to) == insn.target || Some(to) == insn.memAddr;
            let toName = if kind == "string" {
                ctx.stringAt(to).map(|s| s.to_string())
            } else if relocMatch && relocName.is_some() {
                relocName.clone().or_else(|| ctx.labels.get(&to).cloned()).or_else(|| ctx.imports.get(&to).cloned())
            } else {
                ctx.labels.get(&to).cloned().or_else(|| ctx.imports.get(&to).cloned())
            };
            out.push(Xref {
                from: a,
                to,
                kind,
                text: text.clone(),
                section: f.section.clone(),
                fromFunc: fnStart,
                toFunc: if ctx.funcsByStart.contains_key(&to) { Some(to) } else { None },
                toName,
            });
        }

        annots.insert(a, ann);
    }

    f.annots = annots;
    out
}

impl Analysis {
    pub fn functionIndex(&self, addr: u64) -> Option<usize> {
        if let Some(&i) = self.funcsByStart.get(&addr) {
            return Some(i);
        }

        if let Some(&i) = self.owner.get(&addr) {
            return Some(i);
        }

        None
    }

    pub fn rebuildIndexes(&mut self) {
        let mut byFrom: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut byFunc: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut counts: Vec<u32> = vec![0; self.functions.len()];
        let mut byStart: BTreeMap<u64, usize> = BTreeMap::new();
        let mut insnByAddr: HashMap<u64, (usize, usize)> = HashMap::new();
        let mut blockByAddr: HashMap<u64, (usize, usize)> = HashMap::new();

        for (fi, f) in self.functions.iter().enumerate() {
            byStart.insert(f.start, fi);

            for (ii, insn) in f.insns.iter().enumerate() {
                insnByAddr.entry(insn.address).or_insert((fi, ii));
            }

            for (bi, block) in f.blocks.iter().enumerate() {
                blockByAddr.entry(block.start).or_insert((fi, bi));
            }
        }

        self.funcsByStart = byStart;
        self.insnByAddr = insnByAddr;
        self.blockByAddr = blockByAddr;

        for (i, x) in self.xrefs.iter().enumerate() {
            byFrom.entry(x.from).or_default().push(i);
            byFunc.entry(x.fromFunc).or_default().push(i);

            if let Some(&fi) = self.funcsByStart.get(&x.fromFunc) {
                if fi < counts.len() {
                    counts[fi] += 1;
                }
            }

            if let Some(&fi) = self.funcsByStart.get(&x.to) {
                if fi < counts.len() {
                    counts[fi] += 1;
                }
            }
        }

        self.xrefsByFrom = byFrom;
        self.xrefsByFromFunc = byFunc;
        self.funcXrefs = counts;
        self.invalidateCaches();
    }

    pub fn insnAt(&self, addr: u64) -> Option<(&Function, &Insn)> {
        if let Some(&(fi, ii)) = self.insnByAddr.get(&addr) {
            let f = self.functions.get(fi)?;
            let insn = f.insns.get(ii)?;

            if insn.address == addr {
                return Some((f, insn));
            }
        }

        let fi = self.functionIndex(addr)?;
        let f = self.functions.get(fi)?;
        let ii = f.insns.partition_point(|i| i.address < addr);
        let insn = f.insns.get(ii)?;

        if insn.address == addr {
            Some((f, insn))
        } else {
            None
        }
    }

    pub fn blockAt(&self, addr: u64) -> Option<(&Function, &Block)> {
        if let Some(&(fi, bi)) = self.blockByAddr.get(&addr) {
            let f = self.functions.get(fi)?;
            let block = f.blocks.get(bi)?;

            if block.start == addr {
                return Some((f, block));
            }
        }

        let fi = self.functionIndex(addr)?;
        let f = self.functions.get(fi)?;
        let bi = f.blocks.partition_point(|b| b.start <= addr);

        if bi == 0 {
            return None;
        }

        let block = &f.blocks[bi - 1];

        if addr >= block.start && addr < block.end {
            Some((f, block))
        } else {
            None
        }
    }

    pub fn invalidateCaches(&mut self) {
        if let Ok(mut cache) = self.fnCache.lock() {
            *cache = None;
        }
    }

    pub fn irAt(&self, addr: u64) -> Option<ir::IrFunction> {
        let i = self.functionIndex(addr)?;
        let f = &self.functions[i];
        Some(ir::IrFunction::fromFunction(f, &self.parsed, &f.blocks))
    }

    pub fn infoFor(&self, f: &Function) -> FunctionInfo {
        let xrefCount = self.funcsByStart.get(&f.start).and_then(|i| self.funcXrefs.get(*i)).copied().unwrap_or(0);

        FunctionInfo {
            address: f.start,
            end: f.end,
            name: f.name.clone(),
            demangled: f.demangled.clone(),
            size: f.end.saturating_sub(f.start),
            section: f.section.clone(),
            source: f.source.clone(),
            xrefs: xrefCount,
            blocks: f.blocks.len() as u32,
            isEntry: f.isEntry,
            isExport: f.isExport,
            isThunk: f.isThunk,
            thunkTarget: f.thunkTarget,
            thunkName: f.thunkName.clone(),
            calls: f.calls.clone(),
            callers: f.callers.clone(),
            tailCalls: f.tails.clone(),
            instructions: f.insns.len() as u32,
            complexity: f.complexity,
            stackSize: f.frame.stackSize,
            callingConv: f.frame.callingConv.clone(),
            params: f.frame.params,
            paramNames: f.frame.paramNames.clone(),
            locals: f.frame.locals.clone(),
            savedRegs: f.frame.savedRegs.clone(),
            returnsValue: f.frame.returnsValue,
            signature: f.frame.signature.clone(),
        }
    }

    pub fn functions(&self) -> Vec<FunctionInfo> {
        if let Ok(cache) = self.fnCache.lock() {
            if let Some(list) = cache.as_ref() {
                return list.clone();
            }
        }

        let list: Vec<FunctionInfo> = self.functions.iter().map(|f| self.infoFor(f)).collect();

        if let Ok(mut cache) = self.fnCache.lock() {
            *cache = Some(list.clone());
        }

        list
    }

    pub fn line(&self, ann: Option<&Ann>, parsed: &Parsed, insn: &Insn) -> Line {
        let hexBytes = insn.bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
        let focus = insn.target.or(insn.memAddr);
        let mut symbol = ann.and_then(|a| a.symbol.clone());
        let mut comment = ann.and_then(|a| a.comment.clone());

        if symbol.is_none() {
            if let Some(t) = focus {
                symbol = self.labels.get(&t).cloned().or_else(|| self.importsBySlot.get(&t).cloned());
            }
        }

        if comment.is_none() {
            if let Some(t) = insn.memAddr.or(insn.target) {
                if let Some(s) = self.stringsAt.get(&t) {
                    comment = Some(format!("\"{}\"", s));
                }
            }
        }

        let kind = match insn.flow {
            Flow::Call => "call",
            Flow::Jump | Flow::Indirect => "jump",
            Flow::Cond => "cond",
            Flow::Ret => "ret",
            Flow::Halt => "halt",
            Flow::Next => "code",
        };

        Line {
            address: insn.address,
            offset: parsed.vaToOffset(insn.address),
            bytes: hexBytes,
            size: insn.size,
            mnemonic: insn.mnemonic.clone(),
            operands: insn.operands.clone(),
            comment,
            target: insn.target.or_else(|| ann.and_then(|a| a.target)),
            symbol,
            kind: kind.into(),
            flow: insn.flow.text().into(),
        }
    }

    pub fn disasm(&self, start: u64, count: usize, data: &[u8], parsed: &Parsed) -> DisasmPage {
        let sec = parsed.sectionAt(start);
        let section = sec.map(|s| s.name.clone());
        let mut items: Vec<Line> = Vec::new();
        let mut next = start;
        let mut done = true;
        let mut fnName = None;
        let want = count.max(1);

        if let Some(fi) = self.functionIndex(start) {
            let f = &self.functions[fi];
            fnName = Some(f.name.clone());
            let pos = f.insns.partition_point(|i| i.address < start);

            if pos < f.insns.len() {
                let end = (pos + want).min(f.insns.len());

                for insn in &f.insns[pos..end] {
                    items.push(self.line(f.annots.get(&insn.address), parsed, insn));
                }

                next = f.insns[end - 1].next();
                done = end >= f.insns.len();
            }
        } else if let Some(sec) = sec {
            let mut addr = start;
            let thumb = parsed.arch == "arm" && (parsed.entry & 1) == 1;
            let end = sec.address.saturating_add(sec.size);
            let mut n = 0;

            while n < want && addr >= sec.address && addr < end {
                let delta = addr - sec.address;

                if delta >= sec.rawSize {
                    break;
                }

                let off = (sec.offset + delta) as usize;
                let lim = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

                if off >= lim {
                    break;
                }

                let Ok(insn) = decode(&parsed.arch, parsed.bits, thumb, &data[off..lim], addr) else { break; };
                items.push(self.line(None, parsed, &insn));
                addr = insn.next();
                n += 1;
            }

            next = addr;
            done = addr >= end || items.is_empty();
        }

        if items.is_empty() {
            done = true;
            next = start;
        }

        DisasmPage { start, next, items, done, section, function: fnName }
    }

    pub fn graph(&self, addr: u64, parsed: &Parsed) -> Option<FunctionGraph> {
        let fi = self.functionIndex(addr)?;
        let f = &self.functions[fi];
        let info = self.infoFor(f);
        let mut nodes: Vec<GraphNode> = Vec::new();

        for b in &f.blocks {
            let mut lines: Vec<Line> = Vec::new();
            let mut k = f.insns.partition_point(|i| i.address < b.start);

            while k < f.insns.len() && f.insns[k].address < b.end {
                let insn = &f.insns[k];
                lines.push(self.line(f.annots.get(&insn.address), parsed, insn));
                k += 1;
            }

            let label = if b.start == f.start { info.name.clone() } else { format!("loc_{:x}", b.start) };
            nodes.push(GraphNode { address: b.start, label, lines, terminator: b.term.clone() });
        }

        let mut edges: Vec<GraphEdge> = Vec::new();

        for e in &f.edges {
            if let (Some(from), Some(to)) = (f.blocks.get(e.from), f.blocks.get(e.to)) {
                edges.push(GraphEdge { from: from.start, to: to.start, kind: e.kind.clone(), label: e.label.clone() });
            }
        }

        Some(FunctionGraph { function: info, nodes, edges })
    }

    pub fn xrefsAt(&self, addr: u64) -> XrefResult {
        let xrefsTo = self.xrefsTo.get(&addr).map(|list| list.iter().map(|i| self.xrefs[*i].clone()).collect()).unwrap_or_default();
        let xrefsFrom = self.xrefsByFrom.get(&addr).map(|list| list.iter().map(|i| self.xrefs[*i].clone()).collect()).unwrap_or_default();
        let name = self.labels.get(&addr).cloned().or_else(|| self.importsBySlot.get(&addr).cloned());
        XrefResult { address: addr, name, xrefsTo, xrefsFrom }
    }

    pub fn buildCallGraph(&mut self) {
        let mut nodes: BTreeMap<u64, CallNode> = BTreeMap::new();

        for f in &self.functions {
            nodes.insert(f.start, CallNode {
                address: f.start,
                name: self.labels.get(&f.start).cloned().unwrap_or_else(|| f.name.clone()),
                isLibrary: f.library || (f.isThunk && f.thunkTarget.is_none() && f.thunkName.is_some()),
                isEntry: f.isEntry,
                calls: 0,
                callers: 0,
                recursive: false,
            });
        }

        let mut edges: Vec<CallEdge> = Vec::new();
        let mut seen: HashSet<(u64, u64, String)> = HashSet::new();

        for x in &self.xrefs {
            if !matches!(x.kind.as_str(), "call" | "tail" | "import") {
                continue;
            }

            let to = if x.kind == "import" {
                let name = x.toName.clone().or_else(|| self.importsBySlot.get(&x.to).cloned()).unwrap_or_else(|| format!("imp_{:x}", x.to));
                nodes.entry(x.to).or_insert(CallNode { address: x.to, name, isLibrary: true, isEntry: false, calls: 0, callers: 0, recursive: false });
                x.to
            } else {
                match x.toFunc {
                    Some(t) => resolveTarget(&self.functions, &self.funcsByStart, t),
                    None => continue,
                }
            };
            let lib = nodes.get(&to).map(|n| n.isLibrary).unwrap_or(false);
            let kind = if x.kind == "import" || lib { "import" } else { x.kind.as_str() };

            if seen.insert((x.fromFunc, to, kind.to_string())) {
                edges.push(CallEdge { from: x.fromFunc, to, kind: kind.to_string() });
            }
        }

        let mut callsCount: HashMap<u64, u32> = HashMap::new();
        let mut callerCount: HashMap<u64, u32> = HashMap::new();

        for e in &edges {
            *callsCount.entry(e.from).or_default() += 1;
            *callerCount.entry(e.to).or_default() += 1;
        }

        for n in nodes.values_mut() {
            n.calls = callsCount.get(&n.address).copied().unwrap_or(0);
            n.callers = callerCount.get(&n.address).copied().unwrap_or(0);
            n.recursive = edges.iter().any(|e| e.from == n.address && e.to == n.address);
        }

        self.callGraph = CallGraph { nodes: nodes.into_values().collect(), edges };
        self.invalidateCaches();
    }
}

#[cfg(test)]
mod tests {
    use super::{detectJumpTable, recoverJumpTables, Analysis, Frame, Function};
    use crate::arch::{Cond, Flow, Insn, MemRef, Op, Operand};
    use crate::bin::Parsed;
    use crate::session::Session;
    use crate::util::types::{PseudoResult, PseudoStmt, Section, Xref};
    use std::collections::{HashMap, HashSet};

    fn collectPseudo<'a>(stmts: &'a [PseudoStmt], out: &mut Vec<&'a PseudoStmt>) {
        for s in stmts {
            out.push(s);
            collectPseudo(&s.children, out);
            collectPseudo(&s.elseChildren, out);
            for c in &s.cases {
                collectPseudo(&c.statements, out);
            }
        }
    }

    fn allPseudo(p: &PseudoResult) -> Vec<&PseudoStmt> {
        let mut out = Vec::new();
        collectPseudo(&p.statements, &mut out);
        out
    }

    fn checkStructuredInvariants(p: &PseudoResult) {
        assert!(!p.code.trim().is_empty());
        assert!(p.code.starts_with(&p.signature.text), "code and signature differ: {}\n{}", p.signature.text, p.code);
        assert!(!p.statements.is_empty(), "no structured statements\n{}", p.code);
        assert!(!p.blocks.is_empty());
        assert_eq!(p.signature.name, p.name);
        let all = allPseudo(p);
        let mut ids = HashSet::new();
        let blockCount = p.blocks.len();

        for s in &all {
            assert!(s.id > 0, "missing statement id for {}", s.text);
            assert!(ids.insert(s.id), "duplicate statement id {}", s.id);
            assert!(s.address.is_some() || !s.addresses.is_empty(), "no address for {} ({})", s.text, s.kind);
            let b = s.block.unwrap_or_else(|| panic!("no block for {} ({})", s.text, s.kind));
            assert!(b < blockCount, "bad block {} for {}", b, s.text);
            assert_eq!(s.blockStart, Some(p.blocks[b].start));
            assert!(p.blocks[b].statementIds.contains(&s.id), "statement {} missing from block {}", s.id, b);
            assert_eq!(p.statement(s.id).map(|x| x.id), Some(s.id));
            let a = s.address.unwrap();
            assert!(p.statementsAt(a).contains(&s.id), "address {} does not map to statement {}", a, s.id);
            for addr in &s.addresses {
                if let Some(blk) = p.blocks.iter().find(|blk| *addr >= blk.start && *addr < blk.end) {
                    assert!(blk.statementIds.contains(&s.id), "block {} missing statement {} for address {}", blk.index, s.id, addr);
                }
            }
        }

        for (bi, b) in p.blocks.iter().enumerate() {
            for id in &b.statementIds {
                assert!(ids.contains(id), "block {} references unknown statement {}", bi, id);
            }
            if !b.loopHeader {
                assert!(b.predecessors.iter().all(|x| *x < blockCount));
            }
            assert!(b.successors.iter().all(|x| *x < blockCount));
            let _ = p.statementsInBlock(bi);
        }

        for v in p.params.iter().chain(p.locals.iter()) {
            assert!(!v.name.is_empty());
            assert!(!v.typeName.is_empty());
            assert!(p.variable(&v.name).is_some());
        }
    }

    fn rawSession(bytes: &[u8]) -> Session {
        Session::fromBytes("raw.bin", "raw.bin", bytes.to_vec()).unwrap()
    }

    fn loopCode() -> Vec<u8> {
        vec![0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0xb9, 0, 0, 0, 0, 0xba, 0, 0, 0, 0, 0x39, 0xc2, 0x7d, 0x07, 0x01, 0xd1, 0x83, 0xc2, 0x01, 0xeb, 0xf5, 0x89, 0xc8, 0x5d, 0xc3]
    }

    #[test]
    fn decompilesLoopRaw() {
        let s = rawSession(&loopCode());
        let fns = s.functions();
        println!("{} functions: {:?}", fns.len(), fns.iter().map(|f| (f.address, f.size, f.name.clone(), f.params, f.signature.clone(), f.blocks, f.locals.clone())).collect::<Vec<_>>());

        for f in &fns {
            if let Some(p) = s.decompile(f.address) {
                println!("---- {}\n{}", p.name, p.code);
            }
        }

        let p = s.decompile(0).unwrap();
        assert!(p.code.contains("int64_t"), "{}", p.code);
    }

    #[test]
    fn buildsGraphAndXrefs() {
        let s = rawSession(&loopCode());
        let g = s.graph(0).expect("graph");
        assert!(g.nodes.len() >= 3, "{}", g.nodes.len());
        assert!(g.edges.len() >= 3);
        let x = s.xrefs(0x10);
        assert!(x.xrefsTo.iter().any(|r| r.from == 0x19));
        let info = s.info();
        assert_eq!(info.stats.functions, 1);
        assert!(info.stats.instructions >= 10);
    }

    #[test]
    fn indexesAndCachesStayConsistent() {
        let bytes = loopCode();
        let parsed = crate::bin::parse(&bytes).unwrap();
        let mut a = Analysis::build(&bytes, &parsed, &[]);
        assert!(!a.functions.is_empty());
        let start = a.functions[0].start;
        assert_eq!(a.functionIndex(start), Some(0));
        assert_eq!(a.functionIndex(start + 4), Some(0));
        assert_eq!(a.functionIndex(0xdead_beef), None);

        for (i, x) in a.xrefs.iter().enumerate() {
            assert!(a.xrefsByFrom.get(&x.from).map(|v| v.contains(&i)).unwrap_or(false));
            assert!(a.xrefsByFromFunc.get(&x.fromFunc).map(|v| v.contains(&i)).unwrap_or(false));
        }

        let xres = a.xrefsAt(0x10);
        assert!(xres.xrefsTo.iter().any(|x| x.from == 0x19));
        assert!(xres.xrefsTo.iter().all(|x| x.to == 0x10));

        let first = a.functions();
        let orig = first[0].name.clone();
        a.functions[0].name = "renamed".into();
        assert_eq!(a.functions()[0].name, orig);
        a.invalidateCaches();
        assert_eq!(a.functions()[0].name, "renamed");
        a.functions[0].name = orig;
        a.invalidateCaches();

        let before = a.functions()[0].xrefs;
        let n = a.xrefs.len();
        let added = Xref { from: 0x100, to: 0x104, kind: "data".into(), fromFunc: start, ..Xref::default() };
        a.xrefs.push(added);
        a.xrefsTo.entry(0x104).or_default().push(n);
        a.rebuildIndexes();
        assert_eq!(a.functions()[0].xrefs, before + 1);
        assert!(a.xrefsByFrom.get(&0x100).map(|v| v.contains(&n)).unwrap_or(false));
        assert!(a.xrefsAt(0x100).xrefsFrom.iter().any(|x| x.to == 0x104));
        let info = a.infoFor(&a.functions[0]);
        assert_eq!(info.xrefs, before + 1);

        let startInsn = a.insnAt(start).expect("entry instruction");
        assert_eq!(startInsn.1.address, start);
        assert_eq!(a.insnAt(start + 1).map(|(_, i)| i.address), Some(start + 1));
        assert!(a.insnAt(start + 4).is_some());
        let block = a.blockAt(start).expect("entry block");
        assert_eq!(block.1.start, start);
        assert!(block.1.end > start);
        assert!(a.blockAt(block.1.end).map(|(_, b)| b.start != block.1.start).unwrap_or(true));

        for (fi, f) in a.functions.iter().enumerate() {
            for (ii, insn) in f.insns.iter().enumerate() {
                assert_eq!(a.insnByAddr.get(&insn.address), Some(&(fi, ii)));
            }
            for (bi, b) in f.blocks.iter().enumerate() {
                assert_eq!(a.blockByAddr.get(&b.start), Some(&(fi, bi)));
            }
        }
    }

    #[test]
    fn decompilesControlFlowConstructs() {
        let doWhile = vec![0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0x83, 0xc0, 0x01, 0x39, 0xf8, 0x7c, 0xf9, 0x5d, 0xc3];
        let s = rawSession(&doWhile);
        let p = s.decompile(0).unwrap();
        println!("---- doWhile\n{}", p.code);
        assert!(p.code.contains("while ("), "{}", p.code);
        assert!(p.code.contains("t1 = t1 + 1;"), "{}", p.code);
        assert!(!p.code.contains("goto"), "{}", p.code);

        let ifElse = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x05, 0x7e, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3];
        let s = rawSession(&ifElse);
        let p = s.decompile(0).unwrap();
        println!("---- ifElse\n{}", p.code);
        assert!(p.code.contains("if ("), "{}", p.code);
        assert!(p.code.contains("else {"), "{}", p.code);
        assert!(p.code.contains("return 1;") && p.code.contains("return 2;"), "{}", p.code);

        let switch = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x01, 0x74, 0x0c, 0x83, 0xff, 0x02, 0x74, 0x0e, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3];
        let s = rawSession(&switch);
        let p = s.decompile(0).unwrap();
        println!("---- switch\n{}", p.code);
        assert!(p.code.contains("switch ("), "{}", p.code);
        assert!(p.code.contains("case 1:") && p.code.contains("case 2:"), "{}", p.code);

        let forLoop = vec![0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x31, 0xd2, 0x39, 0xfa, 0x7d, 0x07, 0x01, 0xd0, 0x83, 0xc2, 0x01, 0xeb, 0xf5, 0x5d, 0xc3];
        let s = rawSession(&forLoop);
        let p = s.decompile(0).unwrap();
        println!("---- forLoop\n{}", p.code);
        assert!(p.code.contains("while (") || p.code.contains("for ("), "{}", p.code);
        assert!(!p.code.contains("goto"), "{}", p.code);

        if p.code.contains("for (") {
            assert!(p.code.contains("t1 = t1 + 1)"), "{}", p.code);
            assert!(p.code.contains("t2 = t2 + t1;"), "{}", p.code);
        } else {
            let add = p.code.find("t2 = t2 + t1;").expect("sum update");
            let inc = p.code.find("t1 = t1 + 1;").expect("index update");
            assert!(add < inc, "loop update order is wrong: {}", p.code);
        }

        let doWhileMem = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0x07, 0x01, 0xeb, 0x00, 0x8b, 0x07, 0x39, 0xf0, 0x7c, 0xf5, 0x5d, 0xc3];
        let s = rawSession(&doWhileMem);
        let p = s.decompile(0).unwrap();
        println!("---- doWhileMem\n{}", p.code);
        assert!(p.code.contains("do {"), "{}", p.code);
        assert!(p.code.contains("} while ("), "{}", p.code);
        assert!(p.code.contains("= ") && p.code.contains("+ 1;"), "{}", p.code);
        assert!(!p.code.contains("goto"), "{}", p.code);
        assert!(!p.code.contains("while (1)"), "{}", p.code);
    }

    #[test]
    fn decompilesArm64PairsAndUnsupported() {
        let pairWords: Vec<u32> = vec![0xd10083ff, 0xa9bf07e0, 0xa8c10fe2, 0x8b030040, 0x910083ff, 0xd65f03c0];
        let mut bytes = Vec::new();

        for w in pairWords {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let s = rawSession(&bytes);
        assert_eq!(s.view().arch, "arm64");
        let p = s.decompile(0).unwrap();
        println!("---- arm64Pair\n{}", p.code);
        assert!(p.code.contains("var_30") && p.code.contains("var_28"), "{}", p.code);
        assert!(p.code.matches("var_30").count() >= 2, "{}", p.code);
        assert!(p.code.matches("var_28").count() >= 2, "{}", p.code);
        assert!(p.note.is_none(), "{:?}", p.note);

        let opaqueWords: Vec<u32> = vec![0xd10083ff, 0xa9017bfd, 0x910043fd, 0x9b020c20, 0xa9417bfd, 0x910083ff, 0xd65f03c0];
        let mut bytes = Vec::new();

        for w in opaqueWords {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let s = rawSession(&bytes);
        assert_eq!(s.view().arch, "arm64");
        let p = s.decompile(0).unwrap();
        println!("---- arm64Opaque\n{}", p.code);
        assert!(p.code.contains("/* unsupported instruction: madd x0, x1, x2, x3 */"), "{}", p.code);
        assert!(p.note.as_deref().map(|n| n.contains("madd")).unwrap_or(false), "{:?}", p.note);
    }

    #[test]
    fn decompilesArm64Raw() {
        let words: Vec<u32> = vec![0xd10083ff, 0xa9017bfd, 0x910043fd, 0xb81ec3a0, 0xb85ec3a1, 0x11000421, 0x2a0103e0, 0xa9417bfd, 0x910083ff, 0xd65f03c0];
        let mut bytes = Vec::new();

        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let s = rawSession(&bytes);
        assert_eq!(s.view().arch, "arm64");
        let fns = s.functions();
        println!("arm64 fns: {:?}", fns.iter().map(|f| (format!("{:x}", f.address), f.signature.clone(), f.params, f.blocks, f.stackSize, f.locals.clone())).collect::<Vec<_>>());
        let p = s.decompile(0).unwrap();
        println!("{}", p.code);
        assert!(p.code.contains("return"), "{}", p.code);
        assert!(p.code.contains("+ 1"), "{}", p.code);
    }

    #[test]
    fn demanglesNames() {
        use crate::analysis::demangle::demangle;
        assert_eq!(demangle("_ZN3foo3barEv").as_deref(), Some("foo::bar"));
        assert_eq!(demangle("_ZNK4llvm11raw_ostream5writeEPKcm").as_deref(), Some("llvm::raw_ostream::write(const char*, unsigned long)"));
        assert_eq!(demangle("_ZNSt6vectorIiSaIiEE9push_backERKi").as_deref(), Some("std::vector<int, std::allocator<int>>::push_back(const int&)"));
        assert_eq!(demangle("_ZSt4cout").as_deref(), Some("std::cout"));
        assert_eq!(demangle("?foo@@YAHH@Z").as_deref(), Some("int foo(int)"));
        assert_eq!(demangle("?foo@@YAXXZ").as_deref(), Some("void foo(void)"));
        assert_eq!(demangle("?bar@Foo@@QEAAHH@Z").as_deref(), Some("int Foo::bar(int)"));
        assert_eq!(demangle("??0Foo@@QEAA@XZ").as_deref(), Some("Foo::Foo(void)"));
        assert_eq!(demangle("??1Foo@@UEAA@XZ").as_deref(), Some("Foo::~Foo(void)"));
        assert_eq!(demangle("??0Init@ios_base@std@@QEAA@XZ").as_deref(), Some("std::ios_base::Init::Init(void)"));
        assert_eq!(demangle("?f@@YAXPEAH@Z").as_deref(), Some("void f(int*)"));
        assert_eq!(demangle("?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ").as_deref(), Some("void Concurrency::details::_ExceptionHolder::ReportUnhandledError(void)"));
        assert_eq!(demangle("?x@@3HA").as_deref(), Some("int x"));
        assert_eq!(demangle("?x@Foo@@2HA").as_deref(), Some("int Foo::x"));
        assert_eq!(demangle("??$max@HH@@YAHHH@Z").as_deref(), Some("int max<int, int>(int, int)"));
        assert_eq!(demangle("??$foo@H@Foo@@QEAAXXZ").as_deref(), Some("void Foo::foo<int>(void)"));
        assert_eq!(demangle("??0?$Box@H@@QEAA@XZ").as_deref(), Some("Box<int>::Box<int>(void)"));
        assert_eq!(demangle("?sum@@YAHV?$Box@H@@@Z").as_deref(), Some("int sum(Box<int>)"));
        assert!(demangle("main").is_none());
    }

    #[test]
    fn decodesInvalidSegmentSafely() {
        let s = rawSession(&[0x8c, 0xf0, 0xc3, 0x8e, 0xf8, 0xc3]);
        let page = s.disasm(0, 4);
        assert!(page.items.len() <= 4);
    }

    #[test]
    fn decompilesTruncatedConditionalSafely() {
        for bytes in [vec![0x55u8, 0x48, 0x89, 0xe5, 0x75, 0x10], vec![0x55, 0x48, 0x89, 0xe5, 0x75], vec![0x55, 0x48, 0x89, 0xe5, 0x74, 0x7f, 0xc3]] {
            let s = rawSession(&bytes);

            for f in s.functions() {
                let _ = s.decompile(f.address);
            }

            let _ = s.decompile(0);
        }
    }

    #[test]
    fn emulatesCallsAndUnknownCallTargets() {
        use crate::util::types::EmuRun;
        let s = rawSession(&[0xe8, 0x01, 0, 0, 0, 0xc3, 0xb8, 0x05, 0, 0, 0, 0xc3]);
        let r = s.emulate(&EmuRun { start: 0, args: vec![], maxSteps: 1000 });
        assert_eq!(r.stopped, "returned", "stopped={} value={} calls={:?}", r.stopped, r.value, r.calls);
        assert_eq!(r.value, 5, "stopped={} value={}", r.stopped, r.value);
        assert_eq!(r.calls.len(), 1);

        let s2 = rawSession(&[0xb8, 0x41, 0x41, 0x41, 0x41, 0xff, 0xd0, 0xff, 0xc0, 0xc3]);
        let r2 = s2.emulate(&EmuRun { start: 0, args: vec![], maxSteps: 1000 });
        assert_eq!(r2.stopped, "returned", "stopped={} value={}", r2.stopped, r2.value);
        assert_eq!(r2.value, 1, "stopped={} value={}", r2.stopped, r2.value);
    }

    #[test]
    fn linearDisasmOutsideFunctions() {
        let s = rawSession(&[0x90, 0x90, 0xc3, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
        let page = s.disasm(0, 3);
        assert_eq!(page.items.len(), 3);
        assert!(!page.done);
        assert_eq!(page.items[0].mnemonic, "nop");
        assert_eq!(page.items[2].mnemonic, "ret");
        let page2 = s.disasm(page.next, 8);
        assert_eq!(page2.items.len(), 2);
        assert!(page2.done);
        assert_eq!(page2.items[0].mnemonic, "mov");
        assert_eq!(page2.items[1].mnemonic, "ret");
    }

    #[test]
    fn structuredMappingsAreStableAndComplete() {
        let ifElse = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x05, 0x7e, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3];
        let s = rawSession(&ifElse);
        let p = s.decompile(0).unwrap();
        let p2 = s.decompile(0).unwrap();

        checkStructuredInvariants(&p);
        checkStructuredInvariants(&p2);
        assert_eq!(p.code, p2.code);
        assert_eq!(p.signature.text, p2.signature.text);
        assert_eq!(p.statements.len(), p2.statements.len());
        let key = |x: &PseudoResult| allPseudo(x).iter().map(|s| (s.id, s.kind.clone(), s.text.clone(), s.address, s.block)).collect::<Vec<_>>();
        assert_eq!(key(&p), key(&p2));
        assert!(!p.params.is_empty(), "{}", p.code);
        assert_eq!(p.params[0].kind, "param");
        assert!(!p.signature.callingConv.is_empty());
        let topIf = p.statements.iter().find(|x| x.kind == "if").expect("if node");
        assert!(topIf.condition.is_some());
        assert!(topIf.addresses.contains(&4) && topIf.addresses.contains(&7), "folded compare/branch addresses missing: {:?}", topIf.addresses);
        assert!(p.statementsAt(4).contains(&topIf.id), "compare address does not resolve to if node: {:?}", p.statementsAt(4));
        assert!(p.statementsAt(7).contains(&topIf.id), "branch address does not resolve to if node: {:?}", p.statementsAt(7));
        assert!(!topIf.children.is_empty() && !topIf.elseChildren.is_empty());
        assert!(topIf.children.iter().any(|x| x.kind == "return"));
        assert!(topIf.elseChildren.iter().any(|x| x.kind == "return"));
        assert!(p.blocks.iter().all(|b| !b.terminator.is_empty()));
        let ret = allPseudo(&p).into_iter().find(|x| x.kind == "return").expect("return node");
        let retIds = p.statementsAt(ret.address.unwrap());
        assert!(retIds.iter().any(|id| p.statement(*id).map(|x| x.kind == "return").unwrap_or(false)), "{:?}", retIds);
    }

    #[test]
    fn structuredNestedConditionals() {
        let nested = vec![
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x7e, 0x13, 0x83, 0xff, 0x0a, 0x7e, 0x07,
            0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3,
            0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3,
            0xb8, 0x03, 0x00, 0x00, 0x00, 0x5d, 0xc3,
        ];
        let s = rawSession(&nested);
        let p = s.decompile(0).unwrap();
        println!("---- nestedIf\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("if ("), "{}", p.code);
        assert!(p.code.contains("else {"), "{}", p.code);
        assert!(p.code.contains("return 1;") && p.code.contains("return 2;") && p.code.contains("return 3;"), "{}", p.code);
        let all = allPseudo(&p);
        let ifs: Vec<_> = all.iter().filter(|x| x.kind == "if").collect();
        assert!(ifs.len() >= 2, "{}", p.code);
        assert!(ifs.iter().any(|x| x.children.iter().any(|c| c.kind == "if") || x.elseChildren.iter().any(|c| c.kind == "if")), "{}", p.code);
    }

    #[test]
    fn structuredNestedLoops() {
        let nested = vec![
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x31, 0xc9, 0x39, 0xf9, 0x7d, 0x13, 0x31, 0xd2,
            0x39, 0xfa, 0x7d, 0x08, 0x83, 0xc0, 0x01, 0x83, 0xc2, 0x01, 0xeb, 0xf4, 0x83, 0xc1,
            0x01, 0xeb, 0xe9, 0x5d, 0xc3,
        ];
        let s = rawSession(&nested);
        let p = s.decompile(0).unwrap();
        println!("---- nestedLoops\n{}", p.code);
        checkStructuredInvariants(&p);
        assert_eq!(p.params.len(), 1, "{}", p.code);
        assert!(!p.code.contains("goto"), "{}", p.code);
        let all = allPseudo(&p);
        let loops: Vec<_> = all.iter().filter(|x| matches!(x.kind.as_str(), "for" | "while" | "dowhile")).collect();
        assert!(loops.len() >= 2, "{}", p.code);
        assert!(loops.iter().any(|x| x.children.iter().any(|c| matches!(c.kind.as_str(), "for" | "while" | "dowhile"))), "{}", p.code);
        assert!(p.code.contains("while (") && p.code.contains("for ("), "{}", p.code);
        let loopBlocks: HashSet<usize> = p.blocks.iter().filter(|b| b.loopHeader).map(|b| b.index).collect();
        assert!(loopBlocks.len() >= 2, "{:?}", loopBlocks);
        assert!(p.locals.iter().any(|v| v.kind == "temp" && !v.references.is_empty()), "{:?}", p.locals);
    }

    #[test]
    fn structuredNestedSwitch() {
        let sw = vec![
            0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x05, 0x7e, 0x1f, 0x83, 0xff, 0x01, 0x74, 0x0c,
            0x83, 0xff, 0x02, 0x74, 0x0e, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x01,
            0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x03,
            0x00, 0x00, 0x00, 0x5d, 0xc3,
        ];
        let s = rawSession(&sw);
        let p = s.decompile(0).unwrap();
        println!("---- nestedSwitch\n{}", p.code);
        checkStructuredInvariants(&p);
        let all = allPseudo(&p);
        let switch = all.iter().find(|x| x.kind == "switch").expect("switch node");
        assert_eq!(switch.cases.len(), 3, "{}", p.code);
        assert!(switch.cases.iter().filter(|c| c.value.is_some()).count() >= 2);
        assert!(switch.cases.iter().any(|c| c.value.is_none() && c.label == "default"), "{}", p.code);
        assert!(switch.cases.iter().all(|c| c.address.is_some() && c.block.is_some()), "{}", p.code);
        assert!(switch.cases.iter().all(|c| c.statements.iter().any(|x| x.kind == "return")), "{}", p.code);
        assert!(all.iter().any(|x| x.kind == "if" && (x.children.iter().any(|c| c.kind == "switch") || x.elseChildren.iter().any(|c| c.kind == "switch"))), "{}", p.code);
    }

    #[test]
    fn structuredCallsAndArguments() {
        let bytes = vec![
            0x55, 0x48, 0x89, 0xe5, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x02, 0x00, 0x00, 0x00,
            0xe8, 0x06, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0xb8, 0x07, 0x00,
            0x00, 0x00, 0xc3,
        ];
        let s = rawSession(&bytes);
        let p = s.decompile(0).unwrap();
        println!("---- calls\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("sub_19("), "{}", p.code);
        assert!(p.code.contains("1") && p.code.contains("2"), "{}", p.code);
        let tv = p.variable("t1").expect("temporary variable t1 in structured locals");
        assert_eq!(tv.kind, "temp");
        assert!(!tv.typeName.is_empty());
        assert!(tv.stackOffset.is_none());
        assert!(!tv.references.is_empty(), "temporary has no source references");
        let all = allPseudo(&p);
        let call = all.iter().find(|x| x.kind == "call").expect("call node");
        assert!(call.text.contains("sub_19"), "{}", call.text);
        assert!(call.address.is_some());
        assert!(all.iter().any(|x| x.kind == "return" && x.text.contains("t")), "{}", p.code);
        assert!(p.params.is_empty() || p.signature.params.len() == p.params.len());
    }

    #[test]
    fn structuredStackVariablesPointersAndGlobals() {
        let local = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc,
            0x83, 0xc0, 0x01, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
        ];
        let s = rawSession(&local);
        let p = s.decompile(0).unwrap();
        println!("---- stackLocal\n{}", p.code);
        checkStructuredInvariants(&p);
        let v = p.locals.iter().find(|v| v.stackOffset == Some(-12)).expect("stack local -0xc");
        assert!(v.kind == "local" && v.references.len() >= 2, "{:?}", v);
        assert!(!v.references.is_empty());
        assert!(v.size >= 1 && v.size <= 8);
        assert!(p.code.contains(&v.name), "{}", p.code);
        assert!(p.locals.iter().filter(|x| x.kind == "local").all(|x| x.register.is_none() && x.stackOffset.is_some()));

        let mem = vec![0x55, 0x48, 0x89, 0xe5, 0x83, 0x07, 0x01, 0xeb, 0x00, 0x8b, 0x07, 0x39, 0xf0, 0x7c, 0xf5, 0x5d, 0xc3];
        let s = rawSession(&mem);
        let p = s.decompile(0).unwrap();
        println!("---- pointerLoop\n{}", p.code);
        checkStructuredInvariants(&p);
        let ptr = p.params.iter().find(|v| v.name == "a1").expect("a1");
        assert!(ptr.typeName.contains('*'), "{:?}", ptr);
        assert!(ptr.register.is_some());
        assert!(!ptr.references.is_empty());
        assert!(p.code.contains("*a1"), "{}", p.code);

        let global = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x05, 0x08, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0x90,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let s = rawSession(&global);
        let p = s.decompile(0).unwrap();
        println!("---- global\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.globals.is_empty(), "{}", p.code);
        let g = &p.globals[0];
        assert_eq!(g.address, 0x13);
        assert!(!g.name.is_empty() && !g.references.is_empty());
        assert!(p.code.contains(&g.name), "{}", p.code);
    }

    #[test]
    fn structuredPhiEdgesAndUnsupportedNotes() {
        let diamond = vec![
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x7e, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb,
            0x05, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3,
        ];
        let s = rawSession(&diamond);
        let p = s.decompile(0).unwrap();
        println!("---- diamond\n{}", p.code);
        checkStructuredInvariants(&p);
        let all = allPseudo(&p);
        let assignments: Vec<_> = all.iter().filter(|x| x.kind == "assign" && x.text.contains('=') && x.text.matches('=').count() == 1).collect();
        assert!(assignments.iter().any(|x| x.text.contains("1;")), "{}", p.code);
        assert!(assignments.iter().any(|x| x.text.contains("2;")), "{}", p.code);
        assert!(all.iter().any(|x| x.kind == "return" && x.text.contains("t")), "{}", p.code);
        assert!(all.iter().any(|x| x.kind == "if"), "{}", p.code);
        let edgeStmt = all.iter().find(|x| x.kind == "assign" && x.text.contains("2;")).unwrap();
        assert!(edgeStmt.addresses.iter().any(|a| p.blocks.iter().any(|b| *a >= b.start && *a < b.end)), "{:?}", edgeStmt);

        let pairWords: Vec<u32> = vec![0xd10083ff, 0xa9bf07e0, 0xa8c10fe2, 0x8b030040, 0x910083ff, 0xd65f03c0];
        let mut bytes = Vec::new();
        for w in pairWords {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let s = rawSession(&bytes);
        let p = s.decompile(0).unwrap();
        checkStructuredInvariants(&p);
        assert_eq!(p.locals.iter().filter(|v| v.kind == "local").count(), 2, "{}", p.code);
        assert!(p.locals.iter().any(|v| v.stackOffset == Some(-0x30)) && p.locals.iter().any(|v| v.stackOffset == Some(-0x28)), "{:?}", p.locals);
        assert!(p.locals.iter().all(|v| !v.references.is_empty()));
        assert!(!p.code.contains("//"), "{}", p.code);

        let opaqueWords: Vec<u32> = vec![0xd10083ff, 0xa9017bfd, 0x910043fd, 0x9b020c20, 0xa9417bfd, 0x910083ff, 0xd65f03c0];
        let mut bytes = Vec::new();
        for w in opaqueWords {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let s = rawSession(&bytes);
        let p = s.decompile(0).unwrap();
        checkStructuredInvariants(&p);
        assert!(!p.unsupported.is_empty(), "{}", p.code);
        let u = &p.unsupported[0];
        assert!(u.address > 0 && u.block.is_some());
        assert!(u.note.contains("madd"), "{:?}", u);
        assert!(u.text.contains("unsupported instruction"));
        assert!(p.warnings.iter().any(|w| w.contains("madd")), "{:?}", p.warnings);
        assert!(allPseudo(&p).iter().any(|x| x.kind == "unsupported" && x.text.contains("madd")), "{}", p.code);
        assert!(p.note.as_deref().map(|n| n.contains("madd")).unwrap_or(false));
    }

    #[test]
    fn structuredArraysAndIndirectCalls() {
        let array = vec![0x55, 0x48, 0x89, 0xe5, 0x8b, 0x47, 0x04, 0x03, 0x47, 0x08, 0x5d, 0xc3];
        let s = rawSession(&array);
        let p = s.decompile(0).unwrap();
        println!("---- array\n{}", p.code);
        checkStructuredInvariants(&p);
        let param = &p.params[0];
        assert!(param.typeName.contains('*'), "{:?}", param);
        assert!(param.typeName.contains("uint32_t") || param.typeName.contains("int32_t"), "{:?}", param);
        assert!(p.code.contains("a1[1]") && p.code.contains("a1[2]"), "{}", p.code);
        assert!(!p.code.contains("(uint32_t *)"), "{}", p.code);
        assert!(p.signature.returnType == "uint32_t" || p.signature.returnType == "int64_t", "{}", p.signature.returnType);

        let indirect = vec![0x55, 0x48, 0x89, 0xe5, 0xff, 0xd7, 0x5d, 0xc3];
        let s = rawSession(&indirect);
        let p = s.decompile(0).unwrap();
        println!("---- indirect\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.params.is_empty(), "{}", p.code);
        assert!(p.code.contains("(*a1)()"), "{}", p.code);
        let call = allPseudo(&p).into_iter().find(|x| x.kind == "call").expect("indirect call node");
        assert!(call.text.contains("(*a1)"), "{}", call.text);
        assert!(call.address.is_some(), "{:?}", call);
    }

    #[test]
    fn structuredSwitchFallthroughSharedAndNested() {
        let shared = vec![
            0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x01, 0x74, 0x0e, 0x83, 0xff, 0x02, 0x74, 0x09,
            0x83, 0xff, 0x03, 0x74, 0x0b, 0x31, 0xc0, 0x5d, 0xc3, 0xb8, 0x07, 0x00, 0x00, 0x00,
            0x5d, 0xc3, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x5d, 0xc3,
        ];
        let s = rawSession(&shared);
        let p = s.decompile(0).unwrap();
        println!("---- sharedSwitch\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.code.contains("goto"), "{}", p.code);
        let sw = allPseudo(&p).into_iter().find(|x| x.kind == "switch").expect("switch node").clone();
        assert_eq!(sw.cases.len(), 4, "{}", p.code);
        let c1 = sw.cases.iter().find(|c| c.value == Some(1)).expect("case 1");
        let c2 = sw.cases.iter().find(|c| c.value == Some(2)).expect("case 2");
        assert!(c1.statements.is_empty() && c2.statements.iter().any(|x| x.kind == "return"), "{}", p.code);
        assert!(sw.cases.iter().any(|c| c.value.is_none() && c.statements.iter().any(|x| x.kind == "return" && x.text.contains("0"))), "{}", p.code);
        let swId = sw.id;
        assert!(p.statementsAt(7).contains(&swId) && p.statementsAt(12).contains(&swId), "{:?}", p.statementsAt(7));
        assert!(sw.addresses.contains(&7) && sw.addresses.contains(&12) && sw.addresses.contains(&17), "{:?}", sw.addresses);

        let fallthrough = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00,
            0x00, 0x83, 0xff, 0x00, 0x74, 0x13, 0x83, 0xff, 0x01, 0x74, 0x12, 0x83, 0xff, 0x02,
            0x74, 0x13, 0xc7, 0x45, 0xfc, 0x09, 0x00, 0x00, 0x00, 0xeb, 0x11, 0x83, 0x45, 0xfc,
            0x01, 0x83, 0x45, 0xfc, 0x02, 0xeb, 0x07, 0x83, 0x45, 0xfc, 0x04, 0xeb, 0x01, 0x90,
            0x8b, 0x45, 0xfc, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
        ];
        let s = rawSession(&fallthrough);
        let p = s.decompile(0).unwrap();
        println!("---- fallthroughSwitch\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.code.contains("goto"), "{}", p.code);
        let sw = allPseudo(&p).into_iter().find(|x| x.kind == "switch").expect("switch node").clone();
        assert_eq!(sw.cases.len(), 4, "{}", p.code);
        let c0 = sw.cases.iter().find(|c| c.value == Some(0)).expect("case 0");
        let c1 = sw.cases.iter().find(|c| c.value == Some(1)).expect("case 1");
        assert!(c0.statements.iter().any(|x| x.kind == "assign" && x.text.contains("+ 1")), "{}", p.code);
        assert!(!c0.statements.iter().any(|x| x.kind == "break"), "{}", p.code);
        assert!(c1.statements.iter().any(|x| x.kind == "break"), "{}", p.code);
        let p0 = p.code.find("case 0:").expect("case 0 text");
        let p1 = p.code.find("case 1:").expect("case 1 text");
        assert!(p0 < p1, "{}", p.code);
        assert!(sw.cases.iter().any(|c| c.value.is_none() && c.label == "default"), "{}", p.code);

        let nested = vec![
            0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x00, 0x74, 0x09, 0x83, 0xff, 0x01, 0x74, 0x23,
            0x31, 0xc0, 0x5d, 0xc3, 0x83, 0xfe, 0x01, 0x74, 0x0c, 0x83, 0xfe, 0x02, 0x74, 0x0e,
            0xb8, 0x0b, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
            0xb8, 0x0c, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3,
        ];
        let s = rawSession(&nested);
        let p = s.decompile(0).unwrap();
        println!("---- switchInSwitch\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.code.contains("goto"), "{}", p.code);
        let switches: Vec<_> = allPseudo(&p).into_iter().filter(|x| x.kind == "switch").collect();
        assert_eq!(switches.len(), 2, "{}", p.code);
        assert!(switches.iter().any(|x| x.cases.iter().any(|c| c.statements.iter().any(|s| s.kind == "switch"))), "{}", p.code);
    }

    #[test]
    fn structuredPointerStructsSignednessAndCallReturns() {
        let fields = vec![
            0x55, 0x48, 0x89, 0xe5, 0x8b, 0x47, 0x04, 0x48, 0x03, 0x47, 0x10, 0x5d, 0xc3,
        ];
        let s = rawSession(&fields);
        let p = s.decompile(0).unwrap();
        println!("---- pointerStruct\n{}", p.code);
        checkStructuredInvariants(&p);
        let param = &p.params[0];
        assert!(param.typeName.starts_with("struct_") && param.typeName.ends_with(" *"), "{:?}", param);
        assert!(p.code.contains("a1->f_4") && p.code.contains("a1->f_10"), "{}", p.code);
        assert_eq!(p.structs.len(), 1, "{:?}", p.structs);
        let st = &p.structs[0];
        assert_eq!(st.name, param.typeName.trim_end_matches(" *"));
        assert!(st.fields.iter().any(|f| f.offset == 4 && f.size == 4), "{:?}", st);
        assert!(st.fields.iter().any(|f| f.offset == 16 && f.size == 8), "{:?}", st);
        assert!(st.size >= 24, "{:?}", st);
        let structName = st.name.clone();

        let globalPtr = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00, 0x8b, 0x50, 0x04,
            0x48, 0x03, 0x50, 0x10, 0x48, 0x89, 0xd0, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x2a,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let s = rawSession(&globalPtr);
        let p = s.decompile(0).unwrap();
        println!("---- globalPointerStruct\n{}", p.code);
        checkStructuredInvariants(&p);
        let g = p.globals.iter().find(|g| g.address == 0x1b).expect("global at 0x1b");
        assert!(g.typeName.starts_with("struct_") && g.typeName.ends_with(" *"), "{:?}", g);
        assert!(p.code.contains("->f_4") && p.code.contains("->f_10"), "{}", p.code);
        assert_eq!(p.structs.len(), 1, "{:?}", p.structs);
        assert_eq!(p.structs[0].name, g.typeName.trim_end_matches(" *"));
        assert_eq!(p.structs[0].name, structName, "the same layout keeps the same name across functions");

        let signed = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x0f, 0xbe, 0x45,
            0xfc, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
        ];
        let s = rawSession(&signed);
        let p = s.decompile(0).unwrap();
        println!("---- signedLocal\n{}", p.code);
        checkStructuredInvariants(&p);
        let v = p.locals.iter().find(|v| v.name == "var_c").expect("local var_c");
        assert!(v.typeName.starts_with("int"), "{:?}", v);

        let recursive = vec![
            0x55, 0x48, 0x89, 0xe5, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x02, 0x00, 0x00, 0x00,
            0xe8, 0xed, 0xff, 0xff, 0xff, 0x5d, 0xc3,
        ];
        let parsed = crate::bin::parse(&recursive).unwrap();
        let mut a = Analysis::build(&recursive, &parsed, &[]);
        assert!(!a.functions.is_empty(), "entry function missing");
        a.functions[0].demangled = Some("uint32_t helper(int, int)".into());
        let f0 = a.functions[0].clone();
        let p = crate::analysis::decompile::decompile(&a, &f0, &parsed);
        println!("---- callReturnType\n{}", p.code);
        checkStructuredInvariants(&p);
        let tv = p.variable("t1").expect("temp t1");
        assert_eq!(tv.typeName, "uint32_t", "{:?}\n{}", tv, p.code);
        assert_eq!(p.signature.returnType, "uint32_t", "{}", p.code);
        assert!(p.code.contains("uint32_t t1;"), "{}", p.code);
        assert!(p.code.contains("helper(1, 2)"), "{}", p.code);
    }

    #[test]
    fn structuredVirtualCallPropagation() {
        use crate::util::types::VTable;
        let bytes = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x07, 0xff, 0x50, 0x08, 0x5d, 0xc3];
        let parsed = crate::bin::parse(&bytes).unwrap();
        let mut a = Analysis::build(&bytes, &parsed, &[]);
        assert!(!a.functions.is_empty());
        let start = a.functions[0].start;
        a.vtables.push(VTable {
            address: 0x1000, name: "vtable_Foo".into(), className: Some("Foo".into()),
            methods: vec![start, start], methodNames: vec!["get".into(), "set".into()], fromRtti: true,
        });
        let f0 = a.functions[0].clone();
        let p = crate::analysis::decompile::decompile(&a, &f0, &parsed);
        println!("---- virtualCall\n{}", p.code);
        checkStructuredInvariants(&p);
        assert_eq!(p.params[0].typeName, "Foo *");
        assert!(p.code.contains("Foo::set(this)"), "{}", p.code);
        let call = allPseudo(&p).into_iter().find(|x| x.kind == "call").expect("virtual call node");
        assert!(call.text.contains("Foo::set"), "{}", call.text);
    }

    #[test]
    fn structuredSubFlagConditionsAndCalleeSavedRegs() {
        let subFlags = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xef, 0x03, 0x77, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3];
        let s = rawSession(&subFlags);
        let p = s.decompile(0).unwrap();
        println!("---- subFlags\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("a1 > 3") && !p.code.contains("- 3) >"), "{}", p.code);
        assert!(p.code.contains("return 1;") && p.code.contains("return 2;"), "{}", p.code);

        let callee = vec![0x55, 0x48, 0x89, 0xe5, 0x53, 0x89, 0xfb, 0x8d, 0x43, 0x01, 0x5b, 0x5d, 0xc3];
        let s = rawSession(&callee);
        let p = s.decompile(0).unwrap();
        println!("---- calleeSaved\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(!p.code.contains("rbx"), "{}", p.code);
        assert!(p.code.contains("a1 + 1"), "{}", p.code);
    }

    #[test]
    fn structuredIndirectCallDropsUnusedTrailingParam() {
        let bytes = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xf8, 0x89, 0xf7, 0x89, 0xd6, 0xff, 0xd0, 0x5d, 0xc3];
        let s = rawSession(&bytes);
        let p = s.decompile(0).unwrap();
        println!("---- indirectArgs\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("(*a1)(a2, a3)"), "{}", p.code);
        assert!(!p.code.contains("a2, a3, a3"), "{}", p.code);
    }

    #[test]
    fn structuredLeaveEpilogueAndIrreducibleGoto() {
        let leave = vec![0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0xc9, 0xc3];
        let s = rawSession(&leave);
        let p = s.decompile(0).unwrap();
        println!("---- leaveEpilogue\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("return a1;"), "{}", p.code);
        assert!(!p.code.contains("unsupported") && !p.code.contains("leave"), "{}", p.code);

        let irreducible = vec![
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x85, 0xff, 0x74, 0x09, 0xff, 0xc0, 0xff, 0xcf,
            0x7f, 0xfa, 0x5d, 0xc3, 0x90, 0x83, 0xc0, 0x02, 0xeb, 0xf4, 0x90,
        ];
        let s = rawSession(&irreducible);
        let p = s.decompile(0).unwrap();
        println!("---- irreducible\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("goto loc_a") && p.code.contains("loc_a:"), "{}", p.code);
        assert!(p.code.contains("return t3;") || p.code.contains("return "), "{}", p.code);
    }

    #[test]
    fn structuredIndexedIndirectBranchNote() {
        let bytes = vec![0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x74, 0x03, 0xff, 0x24, 0xf7, 0x5d, 0xc3];
        let s = rawSession(&bytes);
        let p = s.decompile(0).unwrap();
        println!("---- indexedBranch\n{}", p.code);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("unsupported instruction") && p.code.contains("indirect branch"), "{}", p.code);
        assert!(!p.code.contains("(*"), "{}", p.code);
        assert!(!p.unsupported.is_empty() && p.unsupported[0].note.contains("indirect branch"), "{:?}", p.unsupported);
    }

    #[test]
    fn structuredUsesVtableClassInfo() {
        use crate::util::types::VTable;
        let bytes = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xf8, 0x5d, 0xc3];
        let parsed = crate::bin::parse(&bytes).unwrap();
        let mut a = Analysis::build(&bytes, &parsed, &[]);
        assert!(!a.functions.is_empty());
        let start = a.functions[0].start;
        a.vtables.push(VTable {
            address: 0x1000, name: "vtable_Foo".into(), className: Some("Foo".into()),
            methods: vec![start], methodNames: vec!["get".into()], fromRtti: true,
        });
        let p = crate::analysis::decompile::decompile(&a, &a.functions[0], &parsed);
        checkStructuredInvariants(&p);
        assert!(p.code.contains("Foo * this"), "{}", p.code);
        assert_eq!(p.params[0].name, "this");
        assert_eq!(p.params[0].typeName, "Foo *");
        assert!(!p.params[0].references.is_empty());
    }

    fn jumpInsn(address: u64, flow: Flow, op: Op, ops: Vec<Operand>, cond: Option<Cond>, target: Option<u64>, memAddr: Option<u64>) -> Insn {
        Insn {
            address, size: 1, bytes: vec![], mnemonic: String::new(), operands: String::new(),
            op, ops, cond, flow, target, memAddr,
        }
    }

    fn tableParsed() -> (Parsed, Vec<u8>) {
        let mut parsed = Parsed::default();
        parsed.arch = "x86-64".into();
        parsed.bits = 64;
        parsed.sections.push(Section {
            name: ".text".into(), kind: "code".into(), address: 0, size: 0x10000, offset: 0, rawSize: 0x10000,
            readable: true, writable: false, executable: true, entropy: 0.0,
        });
        (parsed, vec![0u8; 0x10000])
    }

    fn putTableEntry(data: &mut [u8], table: u64, idx: usize, target: u64) {
        let off = (target as i64 - table as i64) as i32;
        let pos = table as usize + idx * 4;
        data[pos..pos + 4].copy_from_slice(&off.to_le_bytes());
    }

    fn tableDispatchPrior(table: u64, guard: Insn, o2Form: bool) -> Vec<Insn> {
        let mut prior = vec![
            guard,
            jumpInsn(0x10, Flow::Cond, Op::Jcc, vec![], Some(Cond::A), Some(0x500), None),
        ];
        let mem = MemRef {
            base: Some(if o2Form { "rcx" } else { "rax" }.into()),
            index: Some(if o2Form { "rax" } else { "rcx" }.into()),
            scale: 4, disp: 0, size: 4, seg: None, abs: None,
        };
        if o2Form {
            prior.push(jumpInsn(0x11, Flow::Next, Op::Mov, vec![Operand::Reg("eax".into()), Operand::Reg("ecx".into())], None, None, None));
        }
        prior.push(jumpInsn(0x12, Flow::Next, Op::Lea, vec![Operand::Reg(if o2Form { "rcx" } else { "rax" }.into())], None, None, Some(table)));
        prior.push(jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg(if o2Form { "rax" } else { "rcx" }.into()), Operand::Mem(mem)], None, None, None));
        prior.push(jumpInsn(0x14, Flow::Next, Op::Add, vec![Operand::Reg("rax".into()), Operand::Reg("rcx".into())], None, None, None));
        prior
    }

    #[test]
    fn jumpTableGuardLimitsDenseTables() {
        let (parsed, mut data) = tableParsed();
        for addr in 0x100u64..0x1a0 {
            data[addr as usize] = 0xc3;
        }
        for &(count, imm, table) in &[(40usize, 0x27u64, 0x8000u64), (36, 0x23, 0x8400)] {
            let mut tableData = data.clone();
            for idx in 0..count + 2 {
                putTableEntry(&mut tableData, table, idx, 0x100 + idx as u64);
            }
            let prior = tableDispatchPrior(table, jumpInsn(0x0f, Flow::Next, Op::Sub, vec![Operand::Reg("rax".into()), Operand::Imm(imm as i64)], None, None, None), false);
            let refs: Vec<&Insn> = prior.iter().collect();
            let jmp = jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None);
            let cases = detectJumpTable(&refs, &jmp, &parsed, &tableData, &|t| (0x100..0x200).contains(&t)).expect("dense table");
            assert_eq!(cases.len(), count);
            assert_eq!(cases[count - 1], (count as u64 - 1, 0x100 + count as u64 - 1));
        }
    }

    #[test]
    fn jumpTableGuardLimitsSparseO2TableAndSwapForm() {
        let (parsed, mut data) = tableParsed();
        for addr in 0x100u64..0x1a0 {
            data[addr as usize] = 0xc3;
        }
        let table = 0x9000u64;
        let count = 341usize;
        for idx in 0..count + 1 {
            let target = if idx >= count { 0x190 } else if idx % 10 == 0 { 0x100 + (idx / 10) as u64 } else { 0x180 };
            putTableEntry(&mut data, table, idx, target);
        }
        let prior = tableDispatchPrior(table, jumpInsn(0x0f, Flow::Next, Op::Cmp, vec![Operand::Reg("ecx".into()), Operand::Imm(0x154)], None, None, None), true);
        let refs: Vec<&Insn> = prior.iter().collect();
        let jmp = jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None);
        let cases = detectJumpTable(&refs, &jmp, &parsed, &data, &|t| (0x100..0x200).contains(&t)).expect("sparse table");
        assert_eq!(cases.len(), count);
        assert_eq!(cases[0], (0, 0x100));
        assert_eq!(cases[1], (1, 0x180));
        assert_eq!(cases[340], (340, 0x122));
        assert_eq!(cases.iter().filter(|(_, t)| *t == 0x180).count(), 306);
    }

    #[test]
    fn jumpTableUsesBaseDisplacementAndImmediateBase() {
        let (parsed, mut data) = tableParsed();
        for addr in 0x100u64..0x1a0 {
            data[addr as usize] = 0xc3;
        }
        let table = 0x9040u64;
        let count = 4usize;
        for idx in 0..count {
            putTableEntry(&mut data, table, idx, 0x100 + idx as u64);
        }
        let mem = MemRef {
            base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 0x40, size: 4, seg: None, abs: None,
        };
        let mut prior = vec![
            jumpInsn(0x0f, Flow::Next, Op::Cmp, vec![Operand::Reg("ecx".into()), Operand::Imm(count as i64 - 1)], None, None, None),
            jumpInsn(0x10, Flow::Cond, Op::Jcc, vec![], Some(Cond::A), Some(0x500), None),
            jumpInsn(0x12, Flow::Next, Op::Mov, vec![Operand::Reg("rax".into()), Operand::Imm((table - 0x40) as i64)], None, None, None),
            jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg("rcx".into()), Operand::Mem(mem)], None, None, None),
            jumpInsn(0x14, Flow::Next, Op::Add, vec![Operand::Reg("rax".into()), Operand::Reg("rcx".into())], None, None, None),
        ];
        let refs: Vec<&Insn> = prior.iter().collect();
        let jmp = jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None);
        let cases = detectJumpTable(&refs, &jmp, &parsed, &data, &|t| (0x100..0x200).contains(&t)).expect("disp table");
        assert_eq!(cases, vec![(0, 0x100), (1, 0x101), (2, 0x102), (3, 0x103)]);

        let mem0 = MemRef {
            base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 0, size: 4, seg: None, abs: None,
        };
        prior[2] = jumpInsn(0x12, Flow::Next, Op::Mov, vec![Operand::Reg("rax".into()), Operand::Imm(table as i64)], None, None, None);
        prior[3] = jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg("rcx".into()), Operand::Mem(mem0)], None, None, None);
        let refs: Vec<&Insn> = prior.iter().collect();
        let cases = detectJumpTable(&refs, &jmp, &parsed, &data, &|t| (0x100..0x200).contains(&t)).expect("mov base table");
        assert_eq!(cases.len(), count);
        assert_eq!(cases[0], (0, 0x100));
    }

    #[test]
    fn jumpTableGuardBoundsEntriesEvenWhenMoreAreValid() {
        let (parsed, mut data) = tableParsed();
        for addr in 0x100u64..0x1a0 {
            data[addr as usize] = 0xc3;
        }
        let table = 0x8000u64;
        for idx in 0..5u64 {
            putTableEntry(&mut data, table, idx as usize, 0x100 + idx);
        }
        let prior = vec![
            jumpInsn(0x0f, Flow::Next, Op::Cmp, vec![Operand::Reg("ecx".into()), Operand::Imm(2)], None, None, None),
            jumpInsn(0x10, Flow::Cond, Op::Jcc, vec![], Some(Cond::A), Some(0x500), None),
            jumpInsn(0x12, Flow::Next, Op::Lea, vec![Operand::Reg("rax".into())], None, None, Some(table)),
            jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg("rcx".into()), Operand::Mem(MemRef { base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 0, size: 4, seg: None, abs: None })], None, None, None),
            jumpInsn(0x14, Flow::Next, Op::Add, vec![Operand::Reg("rax".into()), Operand::Reg("rcx".into())], None, None, None),
        ];
        let refs: Vec<&Insn> = prior.iter().collect();
        let jmp = jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None);
        let cases = detectJumpTable(&refs, &jmp, &parsed, &data, &|t| (0x100..0x200).contains(&t)).expect("guarded table");
        assert_eq!(cases, vec![(0, 0x100), (1, 0x101), (2, 0x102)]);
    }

    #[test]
    fn recoveredJumpTablesRequireDecodedCaseTargets() {
        let (parsed, mut data) = tableParsed();
        for addr in 0x100u64..0x1a0 {
            data[addr as usize] = 0xc3;
        }
        let table = 0x8000u64;
        putTableEntry(&mut data, table, 0, 0x100);
        putTableEntry(&mut data, table, 1, 0x101);

        let dispatch = vec![
            jumpInsn(0x0f, Flow::Next, Op::Cmp, vec![Operand::Reg("ecx".into()), Operand::Imm(1)], None, None, None),
            jumpInsn(0x10, Flow::Cond, Op::Jcc, vec![], Some(Cond::A), Some(0x500), None),
            jumpInsn(0x12, Flow::Next, Op::Lea, vec![Operand::Reg("rax".into())], None, None, Some(table)),
            jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg("rcx".into()), Operand::Mem(MemRef { base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 0, size: 4, seg: None, abs: None })], None, None, None),
            jumpInsn(0x14, Flow::Next, Op::Add, vec![Operand::Reg("rax".into()), Operand::Reg("rcx".into())], None, None, None),
            jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None),
        ];
        let make = |caseTargets: &[u64]| {
            let mut insns = dispatch.clone();
            for &t in caseTargets {
                insns.push(jumpInsn(t, Flow::Ret, Op::Ret, vec![], None, None, None));
            }
            Function {
                start: 0x0f, end: 0x200, name: "f".into(), demangled: None, source: "test".into(),
                isEntry: false, isExport: false, isThunk: false, thunkTarget: None, thunkName: None,
                section: ".text".into(), insns, blocks: Vec::new(), edges: Vec::new(), tails: Vec::new(),
                calls: Vec::new(), callers: Vec::new(), annots: HashMap::new(), frame: Frame::default(),
                noReturn: false, library: false, complexity: 0,
            }
        };

        let good = make(&[0x100, 0x101]);
        let tables = recoverJumpTables(&[good], &parsed, &data);
        let cases = tables.get(&0x15).expect("table with decoded targets");
        assert_eq!(cases, &vec![(0, 0x100), (1, 0x101)]);

        let missing = make(&[0x100]);
        let tables = recoverJumpTables(&[missing], &parsed, &data);
        assert!(tables.get(&0x15).is_none());
    }

    #[test]
    fn jumpTableFallbackRejectsMidInstructionAndKeepsSharedTargets() {
        let (parsed, mut data) = tableParsed();
        let table = 0x8000u64;
        data[0x100..0x105].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]);
        data[0x105] = 0xc3;
        for (idx, target) in [0x100u64, 0x100, 0x105, 0x101].iter().enumerate() {
            putTableEntry(&mut data, table, idx, *target);
        }
        let prior = vec![
            jumpInsn(0x12, Flow::Next, Op::Lea, vec![Operand::Reg("rax".into())], None, None, Some(table)),
            jumpInsn(0x13, Flow::Next, Op::Movsx, vec![Operand::Reg("rcx".into()), Operand::Mem(MemRef { base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 0, size: 4, seg: None, abs: None })], None, None, None),
            jumpInsn(0x14, Flow::Next, Op::Add, vec![Operand::Reg("rax".into()), Operand::Reg("rcx".into())], None, None, None),
        ];
        let refs: Vec<&Insn> = prior.iter().collect();
        let jmp = jumpInsn(0x15, Flow::Indirect, Op::Jmp, vec![Operand::Reg("rax".into())], None, None, None);
        let cases = detectJumpTable(&refs, &jmp, &parsed, &data, &|t| (0x100..0x200).contains(&t)).expect("fallback table");
        assert_eq!(cases, vec![(0, 0x100), (1, 0x100), (2, 0x105)]);
    }

    #[test]
    fn machoObjectJumpTableReconstructionUsesGuard() {
        let bytes = include_bytes!("../../tests/fixtures/real_x64_macho.o");
        let s = Session::fromBytes("real_x64_macho.o", "real_x64_macho.o", bytes.to_vec()).unwrap();
        let f = s.functions().into_iter().find(|f| f.name == "_fallthrough_switch").expect("macho switch function");
        let p = s.decompile(f.address).expect("decompile");
        checkStructuredInvariants(&p);
        assert!(p.unsupported.is_empty(), "{:?}", p.unsupported);
        assert!(p.code.contains("switch ("), "{}", p.code);
        for i in 0..4 {
            assert!(p.code.contains(&format!("case {}:", i)), "{}", p.code);
        }
    }
}
