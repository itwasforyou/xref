
#![allow(non_snake_case)]

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use lib::analysis::decompile::DecompileOptions;
use lib::arch::{Flow, Op};
use lib::session::Session;
use lib::util::types::{PseudoResult, PseudoStmt};

const ROBLOX_DLL_ENV: &str = "XREF_ROBLOX_DLL";

const FN_37A330: u64 = 0x18037a330;
const FN_271860: u64 = 0x180271860;
const FN_3956C0: u64 = 0x1803956c0;
const FN_3ED5D0: u64 = 0x1803ed5d0;
const FN_702080: u64 = 0x180702080;
const FN_CF40B0: u64 = 0x180cf40b0;
const FN_ENTRY: u64 = 0x180cd9440;

fn session() -> Option<Arc<Session>> {
    static SHARED: OnceLock<Option<Arc<Session>>> = OnceLock::new();

    SHARED.get_or_init(|| {
        let Some(path) = std::env::var(ROBLOX_DLL_ENV).ok().filter(|p| !p.is_empty()) else {
            println!("skipping RobloxPlayerBeta.dll tests: set {} to a local copy of the DLL", ROBLOX_DLL_ENV);
            return None;
        };
        if !Path::new(&path).is_file() {
            println!("skipping RobloxPlayerBeta.dll tests: {} does not exist", path);
            return None;
        }
        match Session::open(&path) {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                println!("skipping RobloxPlayerBeta.dll tests: cannot open binary: {}", e);
                None
            }
        }
    }).clone()
}

fn requireSession() -> Option<Arc<Session>> {
    let s = session();
    if s.is_none() {
        println!("skipping: RobloxPlayerBeta.dll not available");
    }
    s
}

fn decompileBig(s: &Arc<Session>, addr: u64, opts: Option<DecompileOptions>) -> (Option<PseudoResult>, Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let ses = s.clone();
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(move || {
            let t = Instant::now();
            let r = match opts {
                Some(o) => ses.decompileWith(addr, &o),
                None => ses.decompile(addr),
            };
            let _ = tx.send((t.elapsed(), r));
        })
        .expect("spawn decompile thread");
    let (elapsed, result) = rx.recv_timeout(Duration::from_secs(300)).expect("decompile thread result within 300 s");
    (result, elapsed)
}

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

fn checkPseudo(p: &PseudoResult, path: &str) {
    assert!(!p.code.trim().is_empty(), "{}: empty pseudocode", path);
    assert!(!p.signature.name.is_empty(), "{}: empty signature name", path);
    assert!(!p.signature.text.is_empty() && p.code.starts_with(&p.signature.text), "{}: signature/code mismatch: {}\n{}", path, p.signature.text, p.code);
    assert!(!p.statements.is_empty(), "{}: empty structured statements", path);
    assert!(!p.blocks.is_empty(), "{}: empty blocks", path);
    assert_eq!(p.lifted, p.total, "{}: lifted {} of {}", path, p.lifted, p.total);
    let mut all = Vec::new();
    collectPseudo(&p.statements, &mut all);
    let mut ids = HashSet::new();
    let mut byId: std::collections::HashMap<u32, &PseudoStmt> = std::collections::HashMap::new();
    let mut byAddr: std::collections::HashMap<u64, Vec<u32>> = std::collections::HashMap::new();
    for s in &all {
        byId.insert(s.id, *s);
        if let Some(a) = s.address { byAddr.entry(a).or_default().push(s.id); }
        for a in &s.addresses { byAddr.entry(*a).or_default().push(s.id); }
    }
    for s in &all {
        assert!(s.id > 0 && ids.insert(s.id), "{}: bad statement id {}", path, s.id);
        assert!(s.address.is_some() || !s.addresses.is_empty(), "{}: no address for {}", path, s.kind);
        let b = s.block.unwrap_or_else(|| panic!("{}: no block for {}", path, s.kind));
        assert!(b < p.blocks.len(), "{}: bad block {} for {}", path, b, s.kind);
        assert_eq!(s.blockStart, Some(p.blocks[b].start), "{}: block start mismatch", path);
        assert!(p.blocks[b].statementIds.contains(&s.id), "{}: block {} does not list statement {}", path, b, s.id);
        if let Some(a) = s.address {
            assert!(byAddr.get(&a).map(|v| v.contains(&s.id)).unwrap_or(false), "{}: address {} does not resolve to statement {}", path, a, s.id);
            assert!(byId.contains_key(&s.id), "{}: statement lookup failed for {}", path, s.id);
        }
        for a in &s.addresses {
            assert!(*a >= p.address && *a < p.address + 0x400000, "{}: address {:#x} outside function {}", path, a, p.address);
        }
    }
    for s in all.iter().take(if all.len() <= 400 { all.len() } else { 8 }) {
        if let Some(a) = s.address {
            assert!(p.statementsAt(a).contains(&s.id), "{}: statementsAt({}) missed statement {}", path, a, s.id);
        }
        assert!(p.statement(s.id).is_some(), "{}: statement lookup failed for {}", path, s.id);
    }
    for (bi, b) in p.blocks.iter().enumerate() {
        assert_eq!(b.index, bi, "{}: block index mismatch", path);
        for id in &b.statementIds {
            assert!(ids.contains(id), "{}: block {} lists unknown statement {}", path, bi, id);
        }
    }
    for u in &p.unsupported {
        assert!(u.address > 0 && u.block.is_some(), "{}: unsupported entry without mapping", path);
        assert!(p.warnings.iter().any(|w| w.contains(&u.note)), "{}: unsupported note {} missing from warnings", path, u.note);
    }
    if p.truncated {
        assert!(p.warnings.iter().any(|w| w.starts_with("analysis truncated:")), "{}: truncated result without warning", path);
    } else {
        assert!(!p.code.contains("// analysis truncated:"), "{}: untruncated result has truncation marker", path);
    }
}

fn function(s: &Session, addr: u64) -> lib::util::types::FunctionInfo {
    s.function(addr).unwrap_or_else(|| panic!("function {:#x} not found", addr))
}


#[test]
fn parsesRobloxBinary() {
    let Some(s) = requireSession() else { return; };
    let v = s.view();
    assert!(v.format.starts_with("PE"), "format={}", v.format);
    assert_eq!(v.arch, "x86-64");
    assert_eq!(v.bits, 64);
    assert_eq!(v.size, 18_353_648);
    assert_eq!(v.entry, FN_ENTRY);
    assert_eq!(v.imageBase, 0x180000000);
    assert!(!v.imports.is_empty(), "no imports");
    assert!(!v.sections.is_empty(), "no sections");
    println!("SECTIONS {:?}", v.sections.iter().map(|x| (x.name.clone(), x.executable, x.size)).collect::<Vec<_>>());
    assert!(v.sections.iter().any(|sec| sec.executable), "no executable section");
    assert!(v.sections.iter().any(|sec| sec.name == ".byfron" && sec.executable), "missing executable .byfron section");
    assert!(!v.strings.is_empty(), "no strings");
    assert_eq!(v.hash.len(), 64);
    assert_eq!(v.name, "RobloxPlayerBeta.dll");

    let info = s.info();
    println!("ROBLOX format={} compiler={} protections={:?} functions={} insns={} xrefs={} strings={} imports={}",
        v.format, v.compiler, v.protections, info.stats.functions, info.stats.instructions, info.stats.xrefs, info.stats.strings, info.stats.imports);
    assert_eq!(info.stats.functions, 1906);
    assert!(info.stats.instructions > 3_000_000, "{}", info.stats.instructions);
    assert!(info.stats.xrefs > 10_000, "{}", info.stats.xrefs);
    assert!(info.entryName.contains("entry"), "entryName={}", info.entryName);
    assert_eq!(info.size, v.size);
}


#[test]
fn discoversFunctionsAndAnalysisTiming() {
    let Some(s) = requireSession() else { return; };
    let info = s.info();
    let fns = s.functions();
    assert_eq!(fns.len() as u32, info.stats.functions);
    assert_eq!(fns.iter().map(|f| f.instructions as u64).sum::<u64>(), info.stats.instructions as u64);

    let mut seen = HashSet::new();
    for f in &fns {
        assert!(seen.insert(f.address), "duplicate function start {:#x}", f.address);
        assert!(f.end > f.address, "empty function {:#x}", f.address);
        assert!(f.instructions > 0, "function {:#x} has no instructions", f.address);
        assert!(f.params <= 32, "function {:#x} has {} params", f.address, f.params);
        assert!(f.signature.starts_with("void ") || (f.signature.starts_with("int64_t ")), "function {:#x} bad signature {}", f.address, f.signature);
    }
    assert_eq!(function(&s, FN_ENTRY).isEntry, true);

    let timing = s.analysisTiming();
    println!("ANALYSIS timing={:?}", timing);
    assert!(timing.totalMs > 0 && timing.totalMs < 300_000, "totalMs={}", timing.totalMs);
    assert!(timing.discoverMs > 0, "discoverMs={}", timing.discoverMs);
}


#[test]
fn decodesInstructionsWithSizesAndOperands() {
    let Some(s) = requireSession() else { return; };
    let a = s.analysis();
    let mut total = 0usize;

    for f in &a.functions {
        let mut prev: Option<u64> = None;
        for insn in &f.insns {
            total += 1;
            assert!(!insn.mnemonic.is_empty(), "empty mnemonic at {:#x}", insn.address);
            assert!(insn.size >= 1 && insn.size <= 15, "bad size {} at {:#x}", insn.size, insn.address);
            assert_eq!(insn.bytes.len(), insn.size as usize, "byte count at {:#x}", insn.address);
            assert_eq!(insn.next(), insn.address + insn.size as u64, "next() at {:#x}", insn.address);
            assert!(insn.address >= f.start && insn.address < f.end, "insn {:#x} outside {:#x}..{:#x}", insn.address, f.start, f.end);
            if let Some(p) = prev {
                assert!(insn.address > p, "unsorted insns at {:#x}", insn.address);
            }
            prev = Some(insn.address);
        }
    }
    assert_eq!(total as u32, a.stats.instructions);

    let f = a.functions.iter().find(|f| f.start == FN_37A330).expect("0x18037a330");
    let expected: [(u64, &str, u32); 11] = [
        (0x18037a330, "push", 1),
        (0x18037a331, "push", 2),
        (0x18037a333, "push", 1),
        (0x18037a334, "push", 1),
        (0x18037a335, "push", 2),
        (0x18037a337, "push", 2),
        (0x18037a339, "push", 2),
        (0x18037a33b, "push", 1),
        (0x18037a33c, "sub", 7),
        (0x18037a343, "mov", 8),
        (0x18037a34b, "mov", 8),
    ];
    for (addr, mnem, size) in expected {
        let i = f.insns.iter().find(|i| i.address == addr).unwrap_or_else(|| panic!("missing insn at {:#x}", addr));
        assert_eq!(i.mnemonic, mnem, "mnemonic at {:#x}", addr);
        assert_eq!(i.size, size, "size at {:#x}", addr);
    }
    let sub = f.insns.iter().find(|i| i.address == 0x18037a33c).unwrap();
    assert_eq!(sub.operands, "rsp, 0xb8");
    let load = f.insns.iter().find(|i| i.address == 0x18037a34b).unwrap();
    assert_eq!(load.operands, "rsi, qword ptr [rsp+0x120]");

    let big = a.functions.iter().find(|f| f.start == FN_271860).expect("0x180271860");
    assert!(big.insns.iter().any(|i| i.mnemonic == "retfq"), "retfq missing in 0x180271860");
    let retf = big.insns.iter().find(|i| i.mnemonic == "retfq").unwrap();
    assert_eq!(retf.operands, "0xe9cc", "retfq operands");
    assert_eq!(retf.size, 4);
    assert_eq!(retf.bytes, vec![0x4f, 0xca, 0xcc, 0xe9]);
    let mut sawXmmMov = false;
    for f in &a.functions {
        for i in &f.insns {
            if i.mnemonic == "movdqu" && i.operands.contains("xmm") {
                sawXmmMov = true;
                break;
            }
        }
        if sawXmmMov { break; }
    }
    assert!(sawXmmMov, "no XMM movdqu decoded");
    let mut sawMm = false;
    for f in &a.functions {
        for i in &f.insns {
            if (i.mnemonic == "movq" || i.mnemonic == "movd") && i.operands.contains("mm") && !i.operands.contains("xmm") {
                sawMm = true;
                break;
            }
        }
        if sawMm { break; }
    }
    assert!(sawMm, "no MMX movd/movq decoded");
}


#[test]
fn recoversSignaturesAndParameters() {
    let Some(s) = requireSession() else { return; };

    let f = function(&s, FN_37A330);
    assert_eq!(f.name, "sub_18037a330");
    assert_eq!(f.end, 0x18037ad0b);
    assert_eq!(f.size, 0x9db);
    assert_eq!(f.instructions, 625);
    assert_eq!(f.blocks, 84);
    assert_eq!(f.params, 5);
    assert_eq!(f.paramNames.len(), 5);
    assert_eq!(f.callingConv, "msvc");
    assert_eq!(f.stackSize, 0xf8);
    assert!(f.returnsValue);
    assert_eq!(f.signature, "int64_t sub_18037a330(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5)");

    for (addr, insns, blocks, params) in [
        (FN_271860, 51_207u32, 3636u32, 5u32),
        (FN_3ED5D0, 20_672, 981, 4),
        (FN_702080, 541_374, 61_159, 4),
        (FN_CF40B0, 36, 6, 4),
    ] {
        let f = function(&s, addr);
        println!("FN {:#x} insns={} blocks={} params={} stack={:#x} locals={} sig={}", addr, f.instructions, f.blocks, f.params, f.stackSize, f.locals.len(), f.signature);
        assert_eq!(f.instructions, insns, "insns for {:#x}", addr);
        assert_eq!(f.blocks, blocks, "blocks for {:#x}", addr);
        assert_eq!(f.params, params, "params for {:#x}: {}", addr, f.signature);
        assert!(f.params <= 5, "bogus parameter count for {:#x}: {}", addr, f.params);
    }
    let f = function(&s, FN_271860);
    assert!(f.signature.starts_with("int64_t sub_180271860(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5)"), "{}", f.signature);
    let f = function(&s, FN_702080);
    assert!(f.signature.starts_with("int64_t sub_180702080(int64_t a1, int64_t a2, int64_t a3, int64_t a4)"), "{}", f.signature);

    let memcpy = function(&s, 0x180375280);
    assert_eq!(memcpy.name, "memcpy");
    assert_eq!(memcpy.params, 3);
    assert!(!memcpy.returnsValue);
    let cookie = function(&s, FN_3956C0);
    assert_eq!(cookie.name, "__security_check_cookie");
    assert_eq!(cookie.params, 1);
    assert!(!cookie.returnsValue);
    assert_eq!(cookie.signature, "void __security_check_cookie(int64_t a1)");
    let memset = function(&s, 0x180520bb0);
    assert_eq!(memset.name, "memset");
    assert_eq!(memset.params, 4);
    assert!(memset.returnsValue);
    let entry = function(&s, FN_ENTRY);
    assert_eq!(entry.name, "entry");
    assert_eq!(entry.params, 3);
    assert!(entry.returnsValue);
    assert_eq!(entry.callingConv, "msvc");
    let run = function(&s, 0x180cea300);
    assert_eq!(run.name, "run");
    assert_eq!(run.params, 0);
    assert_eq!(run.instructions, 136);
}


#[test]
fn buildsCfgAndXrefs() {
    let Some(s) = requireSession() else { return; };
    let a = s.analysis();

    let f = a.functions.iter().find(|f| f.start == FN_37A330).unwrap();
    assert_eq!(f.blocks.len(), 84);
    assert_eq!(f.edges.len(), 130);
    assert!(f.calls.is_empty(), "unexpected calls: {:?}", f.calls);
    assert_eq!(f.blocks[0].start, f.start);
    let g = s.graph(FN_37A330).expect("graph");
    assert_eq!(g.nodes.len(), 84);
    assert_eq!(g.edges.len(), 130);

    let big = a.functions.iter().find(|f| f.start == FN_271860).unwrap();
    assert_eq!(big.blocks.len(), 3636);
    assert_eq!(big.edges.len(), 4842);
    assert_eq!(big.calls.len(), 2, "calls={:?}", big.calls);
    assert_eq!(big.tails.len(), 11, "tails={:?}", big.tails);
    assert_eq!(s.graph(FN_271860).map(|g| (g.nodes.len(), g.edges.len())), Some((3636, 4842)));

    let mut preds = vec![Vec::new(); f.blocks.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        assert!(b.end > b.start, "block {} empty", bi);
        assert!(!b.term.is_empty(), "block {} has no terminator", bi);
        for &succ in &b.succ {
            assert!(succ < f.blocks.len(), "edge {} -> {} out of range", bi, succ);
            preds[succ].push(bi);
        }
    }
    assert_eq!(preds.iter().map(|p| p.len()).sum::<usize>(), f.edges.len());
    let mut reach = vec![false; f.blocks.len()];
    let mut stack = vec![0usize];
    reach[0] = true;
    while let Some(b) = stack.pop() {
        for &succ in &f.blocks[b].succ {
            if !reach[succ] { reach[succ] = true; stack.push(succ); }
        }
    }
    assert!(reach.iter().all(|r| *r), "unreachable blocks in 0x18037a330");
    for (bi, p) in preds.iter().enumerate() {
        if bi != 0 {
            assert!(!p.is_empty(), "block {} of 0x18037a330 has no predecessor", bi);
        }
    }

    let xr = s.xrefs(FN_3956C0);
    println!("XREFS cookie to={} from={} to0={:?} from0={:?}", xr.xrefsTo.len(), xr.xrefsFrom.len(),
        xr.xrefsTo.first().map(|x| (x.from, x.to, x.kind.clone(), x.text.clone())),
        xr.xrefsFrom.first().map(|x| (x.from, x.to, x.kind.clone(), x.text.clone())));
    assert_eq!(xr.xrefsTo.len(), 28, "xrefsTo __security_check_cookie");
    assert!(xr.xrefsTo.iter().all(|x| x.to == FN_3956C0));
    assert!(xr.xrefsTo.iter().any(|x| x.kind == "call"), "no call xref to __security_check_cookie: {:?}", xr.xrefsTo.iter().map(|x| &x.kind).collect::<Vec<_>>());
    assert_eq!(xr.xrefsFrom.len(), 1, "xrefsFrom __security_check_cookie");
    let info = function(&s, FN_3956C0);
    assert!(info.callers.len() >= 20, "callers={:?}", info.callers);
    assert!(info.xrefs >= 28, "xrefs={}", info.xrefs);

    let entry = function(&s, FN_ENTRY);
    assert_eq!(entry.name, "entry");
    assert_eq!(entry.blocks, 3);
    let xr = s.xrefs(FN_37A330);
    println!("XREFS 37a330 to={} from={} finfo.xrefs={}", xr.xrefsTo.len(), xr.xrefsFrom.len(), function(&s, FN_37A330).xrefs);
    assert!(function(&s, FN_37A330).xrefs > 0);
}


#[test]
fn generatesPseudocodeForSmallFunctions() {
    let Some(s) = requireSession() else { return; };

    let cookie = s.decompile(FN_3956C0).expect("decompile cookie");
    checkPseudo(&cookie, "0x1803956c0");
    assert_eq!(cookie.total, 8);
    assert_eq!(cookie.lifted, 8);
    assert!(!cookie.truncated);
    assert!(!cookie.code.contains("unsupported"), "{}", cookie.code);
    println!("PSEUDO cookie:\n{}", cookie.code);
    assert_eq!(cookie.signature.text, "void __security_check_cookie(int64_t a1)");
    assert!(cookie.code.contains("if (a1 != data_180020040)"), "{}", cookie.code);
    assert!(cookie.code.contains("rol(a1, 0x10)"), "{}", cookie.code);
    assert!(cookie.code.contains("& 0xffff"), "{}", cookie.code);
    assert_eq!(cookie.params.len(), 1);
    assert_eq!(cookie.params[0].name, "a1");
    assert_eq!(cookie.params[0].register.as_deref(), Some("rcx"));

    let entry = s.decompile(FN_ENTRY).expect("decompile entry");
    checkPseudo(&entry, "0x180cd9440");
    println!("PSEUDO entry:\n{}", entry.code);
    assert!(entry.code.contains("if (a2 == 1)"), "{}", entry.code);
    assert!(entry.code.contains("sub_18037de10();"), "{}", entry.code);
    assert!(entry.code.contains("return sub_180f82f80(a1, a2, a3);"), "{}", entry.code);
    assert_eq!(entry.params.len(), 3);

    let small = s.decompile(FN_CF40B0);
    if let Some(p) = small {
        checkPseudo(&p, "0x180cf40b0");
        println!("PSEUDO 0x180cf40b0:\n{}", p.code);
        assert_eq!(p.total, 36);
    }
}

#[test]
fn decompilesObfuscatedFunctionCleanly() {
    let Some(s) = requireSession() else { return; };

    let t = Instant::now();
    let p = s.decompile(FN_37A330).expect("decompile 0x18037a330");
    let elapsed = t.elapsed();
    println!("PSEUDO 0x18037a330 elapsed={:?} len={} lifted={}/{} params={} locals={} stmts={} unsupported={}", elapsed, p.code.len(), p.lifted, p.total, p.params.len(), p.locals.len(), p.statements.len(), p.unsupported.len());
    checkPseudo(&p, "0x18037a330");
    assert_eq!(p.total, 625);
    assert_eq!(p.lifted, 625);
    assert_eq!(p.unsupported.len(), 0);
    assert_eq!(p.warnings.len(), 0);
    assert!(!p.truncated);
    assert_eq!(p.signature.text, "int64_t sub_18037a330(int64_t a1, int64_t a2, int64_t a3, int64_t a4, struct_41eb4dcc * a5)");
    assert!(p.code.contains("a5->f_8"), "missing recovered field access in 0x18037a330");
    assert!(p.code.contains("a5->f_70"), "missing recovered field access in 0x18037a330");
    assert!(!p.code.contains("(int64_t)"), "redundant int64 cast in 0x18037a330:\n{}", p.code);
    assert_eq!(p.params.len(), 5, "params={:?}", p.params.iter().map(|v| (&v.name, v.stackOffset, &v.register)).collect::<Vec<_>>());
    assert!(p.params[4].register.is_none() && p.params[4].stackOffset == Some(0x28), "a5={:?}", p.params[4]);
    assert!(!p.code.contains("arg_"), "fake stack arg in pseudocode:\n{}", p.code);
    let names: Vec<&str> = p.params.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["a1", "a2", "a3", "a4", "a5"], "fake parameter recovered: {:?}", names);
    assert!(!p.code.contains("int64_t a6"), "fake 6th parameter in pseudocode:\n{}", p.code);
    assert_eq!(p.blocks.len(), 84);
    assert_eq!(p.blocks[0].start, FN_37A330);
    let mut mapped = 0usize;
    for b in &p.blocks {
        let at = b.start;
        for id in &b.statementIds {
            let st = p.statement(*id).unwrap_or_else(|| panic!("statement {} missing", id));
            assert_eq!(st.block, Some(b.index), "statement {} block mismatch", id);
            if st.address == Some(at) {
                mapped += 1;
                assert!(p.statementsAt(at).contains(id));
            }
        }
    }
    assert!(p.statements.iter().any(|st| st.address.is_some()), "no mapped statement addresses");
    assert!(mapped > 0, "no statement mapped to a block start");
}


#[test]
fn reportsUnsupportedInstructionsAndDecompilesBigFunction() {
    let Some(s) = requireSession() else { return; };

    let a = s.analysis();
    let mut other = std::collections::BTreeMap::<String, usize>::new();
    let mut simd = 0usize;
    let mut intrinsic = 0usize;
    for f in &a.functions {
        for i in &f.insns {
            match i.op {
                Op::Other => { *other.entry(i.mnemonic.clone()).or_default() += 1; }
                Op::Simd => simd += 1,
                Op::Intrinsic => intrinsic += 1,
                _ => {}
            }
        }
    }
    let otherTotal: usize = other.values().sum();
    let x87: usize = other.iter().filter(|(k, _)| k.starts_with('f')).map(|(_, v)| *v).sum();
    let nonX87 = otherTotal - x87;
    println!("OPS simd={} intrinsic={} other={} (x87={} non-x87={})", simd, intrinsic, otherTotal, x87, nonX87);
    assert!(simd > 10_000, "simd={}", simd);
    assert!(intrinsic > 1000, "intrinsic={}", intrinsic);
    assert_eq!(otherTotal, 1730, "Op::Other total");
    assert_eq!(x87, 1534, "x87 Op::Other total");
    assert_eq!(nonX87, 196, "non-x87 Op::Other total");

    let bigOpts = DecompileOptions { maxTimeMs: 120_000, maxBlocks: 16_000, cancel: None };
    let (r, elapsed) = decompileBig(&s, FN_271860, Some(bigOpts));
    let p = r.expect("decompile 0x180271860");
    println!("PSEUDO 0x180271860 elapsed={:?} len={} lifted={}/{} params={} locals={} stmts={} unsupported={} warnings={} truncated={} timing={:?}",
        elapsed, p.code.len(), p.lifted, p.total, p.params.len(), p.locals.len(), p.statements.len(), p.unsupported.len(), p.warnings.len(), p.truncated, p.timing);
    checkPseudo(&p, "0x180271860");
    assert_eq!(p.total, 51_207);
    assert_eq!(p.lifted, 51_207, "unsupported instructions must not be dropped");
    assert_eq!(p.unsupported.len(), 37, "unsupported entries");
    assert_eq!(p.warnings.len(), 37, "warnings={:?}", p.warnings.iter().take(3).collect::<Vec<_>>());
    assert!(!p.truncated);
    assert_eq!(p.params.len(), 5, "params={:?}", p.params.iter().map(|v| &v.name).collect::<Vec<_>>());
    assert_eq!(p.signature.name, "sub_180271860");
    assert_eq!(p.signature.params.len(), 5, "{}", p.signature.text);
    let tail = "(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5)";
    assert!(p.signature.text.ends_with(tail), "{}", p.signature.text);
    assert!(!p.code.contains("arg_"), "fake arg_ names in 0x180271860 pseudocode");
    assert!(p.warnings.iter().all(|w| w.starts_with("unsupported instruction: ")), "unexpected warnings: {:?}", p.warnings.iter().filter(|w| !w.starts_with("unsupported instruction: ")).collect::<Vec<_>>());
    let f = a.functions.iter().find(|f| f.start == FN_271860).unwrap();
    for u in &p.unsupported {
        let insn = f.insns.iter().find(|i| i.address == u.address).unwrap_or_else(|| panic!("unsupported address {:#x} not in function", u.address));
        let isIndirect = insn.flow == Flow::Indirect && u.note.starts_with("indirect branch at ");
        assert!(
            insn.op == Op::Other || isIndirect,
            "unsupported entry {:#x} is not Op::Other or an indirect branch ({}, flow={:?}) text={:?} note={:?}",
            u.address, insn.mnemonic, insn.flow, u.text, u.note
        );
        assert!(u.note.contains(&insn.mnemonic) || u.note.contains("unsupported"), "bad note at {:#x}: {}", u.address, u.note);
        let b = u.block.unwrap();
        assert!(u.address >= p.blocks[b].start && u.address < p.blocks[b].end, "unsupported {:#x} mapped to wrong block {}", u.address, b);
    }
    let mut x87Unsup = 0usize;
    for u in &p.unsupported {
        let insn = f.insns.iter().find(|i| i.address == u.address).unwrap();
        if insn.mnemonic.starts_with('f') { x87Unsup += 1; }
    }
    println!("UNSUPPORTED 0x180271860 x87={} other={} sample={:?}", x87Unsup, p.unsupported.len() - x87Unsup, p.unsupported.iter().take(4).map(|u| format!("{:#x} {} | {}", u.address, u.text, u.note)).collect::<Vec<_>>());
    assert!(x87Unsup > 0, "x87 unsupported entries missing");
}


#[test]
fn cachesDecompilationAndHonorsLimits() {
    let Some(s) = requireSession() else { return; };

    let opts = DecompileOptions { maxBlocks: 16, maxTimeMs: 5000, cancel: None };
    let t = Instant::now();
    let partial = s.decompileWith(FN_3ED5D0, &opts).expect("truncated decompile");
    let partialElapsed = t.elapsed();
    assert!(partial.truncated, "maxBlocks did not truncate");
    assert!(partial.warnings.iter().any(|w| w.starts_with("analysis truncated: block budget")), "warnings={:?}", partial.warnings);
    assert!(partial.lifted < partial.total, "lifted={} total={}", partial.lifted, partial.total);
    assert!(partial.code.contains("// analysis truncated: block budget"), "truncation marker missing");
    println!("LIMITS block-budget elapsed={:?} lifted={}/{} warnings={:?}", partialElapsed, partial.lifted, partial.total, partial.warnings);

    s.clearDecompileCache();
    let t = Instant::now();
    let full = s.decompile(FN_3ED5D0).expect("full decompile 0x1803ed5d0");
    let fullElapsed = t.elapsed();
    checkPseudo(&full, "0x1803ed5d0");
    assert!(!full.truncated, "full decompile after truncated run was poisoned: {:?}", full.warnings);
    assert_eq!(full.total, 20_672);
    assert_eq!(full.lifted, 20_672);
    println!("PSEUDO 0x1803ed5d0 elapsed={:?} len={} locals={} params={} unsupported={}", fullElapsed, full.code.len(), full.locals.len(), full.params.len(), full.unsupported.len());

    let t = Instant::now();
    let cached = s.decompile(FN_3ED5D0).expect("cached decompile");
    let cachedElapsed = t.elapsed();
    assert_eq!(cached.code, full.code, "cached result differs");
    println!("CACHE full={:?} cached={:?}", fullElapsed, cachedElapsed);

    let direct = s.decompileWith(FN_3ED5D0, &DecompileOptions::default()).expect("direct decompile");
    assert_eq!(direct.code, full.code, "decompileWith differs from cached decompile");
    assert!(!direct.truncated);

    let cancel = Arc::new(AtomicBool::new(true));
    let copts = DecompileOptions { cancel: Some(cancel), ..Default::default() };
    let (cr, celapsed) = decompileBig(&s, FN_271860, Some(copts.clone()));
    let cr = cr.expect("cancelled decompile");
    println!("CANCEL elapsed={:?} lifted={}/{} truncated={} warnings={:?}", celapsed, cr.lifted, cr.total, cr.truncated, cr.warnings);
    assert!(cr.truncated, "cancel was ignored");
    assert!(cr.warnings.iter().any(|w| w == "analysis truncated: cancelled"), "warnings={:?}", cr.warnings);
    assert!(cr.code.contains("// analysis truncated: cancelled"), "cancel marker missing");
    assert!(cr.lifted < cr.total, "cancelled lift complete: {}", cr.lifted);
    assert!(celapsed < Duration::from_secs(30), "cancel took {:?}", celapsed);
    let again = s.decompileWith(FN_271860, &copts).expect("cancelled decompile again");
    assert!(again.truncated, "cancelled result was cached");

    let topts = DecompileOptions { maxTimeMs: 1, ..Default::default() };
    let (tr, telapsed) = decompileBig(&s, FN_271860, Some(topts));
    let tr = tr.expect("time-budget decompile");
    println!("TIME limit elapsed={:?} lifted={}/{} truncated={} warnings={:?}", telapsed, tr.lifted, tr.total, tr.truncated, tr.warnings);
    assert!(tr.truncated, "time budget was ignored");
    assert!(tr.warnings.iter().any(|w| w == "analysis truncated: time budget (1 ms) exceeded"), "warnings={:?}", tr.warnings);
    assert!(tr.code.contains("// analysis truncated: time budget (1 ms) exceeded"), "time budget marker missing");
    assert!(tr.lifted < tr.total, "time-limited lift complete: {}", tr.lifted);
    assert!(telapsed < Duration::from_secs(30), "time-budget decompile took {:?}", telapsed);
}
