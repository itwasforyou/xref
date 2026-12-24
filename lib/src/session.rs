use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use serde::Serialize;
use crate::analysis::strings as scanStrings;
use crate::analysis::{Analysis, decompile as dec, emulate as emu, scan};
use crate::bin::{self, Parsed};
use crate::util::hash::sha256;
use crate::util::types::{AnalysisTiming, BinaryInfo, CallGraph, DiffResult, DisasmPage, EmuResult, EmuRun, Export, FunctionGraph, FunctionInfo, FunctionSummary, Import, Patch, PatchResult, PatternHit, PseudoResult, Reloc, RttiClass, SearchHit, Section, StringItem, VTable, XrefResult};

#[derive(Clone, Serialize, Default)]
pub struct SymbolView {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: String,
    pub source: String,
    pub isEntry: bool,
}

#[derive(Clone, Serialize, Default)]
pub struct BinaryView {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub subsystem: String,
    pub compiler: String,
    pub debugInfo: String,
    pub hash: String,
    pub protections: Vec<String>,
    pub libraries: Vec<String>,
    pub entry: u64,
    pub imageBase: u64,
    pub rangeStart: u64,
    pub rangeEnd: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub symbols: Vec<SymbolView>,
    pub strings: Vec<StringItem>,
}

pub struct Session {
    data: Vec<u8>,
    parsed: Parsed,
    view: BinaryView,
    analysis: OnceLock<Analysis>,
    patches: Mutex<Vec<Patch>>,
    decompileCache: Mutex<HashMap<u64, PseudoResult>>,
}

impl Session {
    pub fn open(path: &str) -> Result<Session, String> {
        let data = fs::read(path).map_err(|e| format!("Cannot read {}: {}", path, e))?;
        let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or(path).to_string();

        Session::fromBytes(&name, path, data)
    }

    pub fn fromBytes(name: &str, path: &str, data: Vec<u8>) -> Result<Session, String> {
        let parsed = bin::parse(&data)?;
        let strings = scanStrings::extract(&data, &parsed);
        let rangeStart = parsed.sections.iter().map(|s| s.address).min().unwrap_or(0);
        let rangeEnd = parsed.sections.iter().map(|s| s.address.saturating_add(s.size)).max().unwrap_or(0);
        let mut symbols: Vec<SymbolView> = parsed.symbols.iter().map(|s| SymbolView {
            name: s.name.clone(),
            address: s.address,
            size: s.size,
            kind: s.kind.clone(),
            source: s.source.clone(),
            isEntry: false,
        }).collect();

        if parsed.entry != 0 {
            if let Some(sym) = symbols.iter_mut().find(|s| s.address == parsed.entry) {
                sym.isEntry = true;
            } else {
                symbols.push(SymbolView {
                    name: "entry".into(),
                    address: parsed.entry,
                    size: 0,
                    kind: "func".into(),
                    source: "entry".into(),
                    isEntry: true,
                });
            }
        }

        symbols.sort_by(|a, b| b.isEntry.cmp(&a.isEntry).then(a.address.cmp(&b.address)).then(a.name.cmp(&b.name)));
        symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);

        let view = BinaryView {
            name: name.to_string(),
            path: path.to_string(),
            size: data.len() as u64,
            format: parsed.format.clone(),
            arch: parsed.arch.clone(),
            bits: parsed.bits,
            endian: parsed.endian.clone(),
            subsystem: parsed.subsystem.clone(),
            compiler: parsed.compiler.clone(),
            debugInfo: parsed.debugInfo.clone(),
            hash: sha256(&data),
            protections: parsed.protections.clone(),
            libraries: parsed.libraries.clone(),
            entry: parsed.entry,
            imageBase: parsed.imageBase,
            rangeStart,
            rangeEnd,
            sections: parsed.sections.clone(),
            imports: parsed.imports.clone(),
            exports: parsed.exports.clone(),
            symbols,
            strings,
        };

        Ok(Session { data, parsed, view, analysis: OnceLock::new(), patches: Mutex::new(Vec::new()), decompileCache: Mutex::new(HashMap::new()) })
    }

    pub fn view(&self) -> BinaryView {
        self.view.clone()
    }

    pub fn identity(&self) -> (&str, &str) {
        (&self.view.path, &self.view.hash)
    }

    pub fn analysis(&self) -> &Analysis {
        self.analysis.get_or_init(|| Analysis::build(&self.data, &self.parsed, &self.view.strings))
    }

    pub fn info(&self) -> BinaryInfo {
        let a = self.analysis();

        BinaryInfo {
            name: self.view.name.clone(),
            path: self.view.path.clone(),
            size: self.view.size,
            format: self.view.format.clone(),
            arch: self.view.arch.clone(),
            bits: self.view.bits,
            endian: self.view.endian.clone(),
            entry: self.view.entry,
            imageBase: self.view.imageBase,
            subsystem: self.view.subsystem.clone(),
            compiler: self.view.compiler.clone(),
            hash: self.view.hash.clone(),
            debugInfo: self.view.debugInfo.clone(),
            protections: self.view.protections.clone(),
            libraries: self.view.libraries.clone(),
            sections: self.view.sections.clone(),
            imports: self.view.imports.clone(),
            exports: self.view.exports.clone(),
            stats: a.stats.clone(),
            entryName: a.labels.get(&self.view.entry).cloned().unwrap_or_default(),
            warnings: self.parsed.warnings.clone(),
        }
    }

    pub fn functions(&self) -> Vec<FunctionInfo> {
        self.analysis().functions()
    }

    pub fn functionSummaries(&self) -> Vec<FunctionSummary> {
        self.functions().into_iter().map(|f| FunctionSummary {
            address: f.address,
            end: f.end,
            name: f.name,
            demangled: f.demangled,
            signature: f.signature,
            isEntry: f.isEntry,
        }).collect()
    }

    pub fn function(&self, addr: u64) -> Option<FunctionInfo> {
        let a = self.analysis();
        let i = a.functionIndex(addr)?;
        Some(a.infoFor(&a.functions[i]))
    }

    pub fn disasm(&self, start: u64, count: usize) -> DisasmPage {
        self.analysis().disasm(start, count, &self.data, &self.parsed)
    }

    pub fn graph(&self, addr: u64) -> Option<FunctionGraph> {
        self.analysis().graph(addr, &self.parsed)
    }

    pub fn xrefs(&self, addr: u64) -> XrefResult {
        self.analysis().xrefsAt(addr)
    }

    pub fn callGraph(&self) -> CallGraph {
        self.analysis().callGraph.clone()
    }

    pub fn decompile(&self, addr: u64) -> Option<PseudoResult> {
        {
            let cache = self.decompileCache.lock().unwrap_or_else(|e| e.into_inner());

            if let Some(r) = cache.get(&addr) {
                return Some(r.clone());
            }
        }

        let a = self.analysis();
        let i = a.functionIndex(addr)?;
        let r = dec::decompile(a, &a.functions[i], &self.parsed);

        if !r.truncated && r.code.len() <= 2_000_000 {
            let mut cache = self.decompileCache.lock().unwrap_or_else(|e| e.into_inner());

            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(addr, r.clone());
        }

        Some(r)
    }

    /// Decompiles one function with explicit resource limits and cancellation.
    pub fn decompileWith(&self, addr: u64, opts: &dec::DecompileOptions) -> Option<PseudoResult> {
        let a = self.analysis();
        let i = a.functionIndex(addr)?;
        Some(dec::decompileWith(a, &a.functions[i], &self.parsed, opts))
    }

    pub fn clearDecompileCache(&self) {
        self.decompileCache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn analysisTiming(&self) -> AnalysisTiming {
        self.analysis().timing.clone()
    }

    pub fn ir(&self, addr: u64) -> Option<crate::analysis::ir::IrFunction> {
        self.analysis().irAt(addr)
    }

    pub fn reindex(&mut self) {
        if let Some(a) = self.analysis.get_mut() {
            a.rebuildIndexes();
        }

        self.clearDecompileCache();
    }

    pub fn vtables(&self) -> Vec<VTable> {
        self.analysis().vtables.clone()
    }

    pub fn classes(&self) -> Vec<RttiClass> {
        self.analysis().classes.clone()
    }

    pub fn relocations(&self) -> Vec<Reloc> {
        self.analysis().relocs.clone()
    }

    pub fn parsed(&self) -> &Parsed {
        &self.parsed
    }

    pub fn search(&self, query: &str) -> Vec<SearchHit> {
        scan::search(&self.data, &self.parsed, self.analysis(), query, 200)
    }

    pub fn scanPattern(&self, pattern: &str) -> Result<Vec<PatternHit>, String> {
        scan::scanPattern(&self.data, &self.parsed, pattern, 500)
    }

    pub fn patch(&self, address: u64, bytes: &str) -> Result<PatchResult, String> {
        let p = scan::makePatch(&self.data, &self.parsed, address, bytes)?;
        let mut list = self.patches.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(existing) = list.iter_mut().find(|x| x.address == p.address) {
            *existing = p.clone();
        } else {
            list.push(p.clone());
        }

        Ok(PatchResult { patch: Some(p), patches: list.clone() })
    }

    pub fn patches(&self) -> Vec<Patch> {
        self.patches.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clearPatches(&self) {
        self.patches.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn diff(&self, other: &Session) -> DiffResult {
        scan::diff(&self.data, &self.parsed, self.analysis(), &other.data, &other.parsed, other.analysis(), 500)
    }

    pub fn emulate(&self, run: &EmuRun) -> EmuResult {
        emu::emulate(&self.data, &self.parsed, self.analysis(), run)
    }

    pub fn hex(&self, address: u64, length: u32) -> Vec<u8> {
        let len = (length as usize).min(0x10000);
        let mut out = Vec::with_capacity(len);

        for i in 0..len {
            let addr = address.wrapping_add(i as u64);
            let byte = match self.parsed.sectionAt(addr) {
                Some(sec) => {
                    let delta = addr - sec.address;
                    if delta < sec.rawSize {
                        sec.offset.checked_add(delta).and_then(|pos| self.data.get(pos as usize)).copied().unwrap_or(0)
                    } else {
                        0
                    }
                }
                None => 0,
            };
            out.push(byte);
        }

        out
    }

    pub fn raw(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposesRawSession() {
        let data = b"hello world\0\x01\x02\x03\x04".to_vec();
        let session = Session::fromBytes("raw.bin", "raw.bin", data).unwrap();
        let view = session.view();

        assert_eq!(view.format, "Raw");
        assert_eq!(view.size, 16);
        assert_eq!(view.rangeStart, 0);
        assert_eq!(view.rangeEnd, 16);
        assert_eq!(view.symbols.len(), 0);
        assert_eq!(view.strings.len(), 1);
        assert_eq!(view.strings[0].value, "hello world");
        assert_eq!(view.hash.len(), 64);
        assert_eq!(session.hex(0, 5), b"hello");
        assert_eq!(session.hex(14, 4), [3, 4, 0, 0]);
    }

    fn buildElf() -> Vec<u8> {
        let code: [u8; 31] = [0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0xb9, 0, 0, 0, 0, 0xba, 0, 0, 0, 0, 0x39, 0xc2, 0x7d, 0x07, 0x01, 0xd1, 0x83, 0xc2, 0x01, 0xeb, 0xf5, 0x89, 0xc8, 0x5d, 0xc3];
        let mut shstr: Vec<u8> = vec![0];
        let mut nameOffs: Vec<u32> = Vec::new();

        for n in [".text", ".rodata", ".symtab", ".strtab", ".shstrtab", ".eh_frame_hdr", ".eh_frame"] {
            nameOffs.push(shstr.len() as u32);
            shstr.extend_from_slice(n.as_bytes());
            shstr.push(0);
        }

        let mut data = vec![0u8; 0x600];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[6] = 1;
        data[16..18].copy_from_slice(&2u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        data[40..48].copy_from_slice(&0x400u64.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        data[60..62].copy_from_slice(&8u16.to_le_bytes());
        data[62..64].copy_from_slice(&5u16.to_le_bytes());
        data[0x100..0x100 + shstr.len()].copy_from_slice(&shstr);
        data[0x200..0x200 + 31].copy_from_slice(&code);
        data[0x240..0x24c].copy_from_slice(b"hello world\0");
        // .eh_frame_hdr: version, ptr_enc, count_enc, table_enc, ptr, count=1, initial_loc, fde_ptr
        data[0x300..0x304].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
        data[0x308..0x30c].copy_from_slice(&1u32.to_le_bytes());
        data[0x30c..0x310].copy_from_slice(&(-0x1100i32).to_le_bytes());
        data[0x310..0x314].copy_from_slice(&0x20i32.to_le_bytes());
        // .eh_frame FDE at 0x340 (va 0x402120): len=16, cie=0, initial_location pcrel sdata4, range=31
        data[0x340..0x344].copy_from_slice(&16u32.to_le_bytes());
        data[0x348..0x34c].copy_from_slice(&(-0x1128i32).to_le_bytes());
        data[0x34c..0x350].copy_from_slice(&31u32.to_le_bytes());
        // .strtab at 0x380
        data[0x380..0x38a].copy_from_slice(b"\0sum_loop\0");
        // .symtab at 0x3a0: null + sum_loop
        let sym = 0x3a0 + 24;
        data[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes());
        data[sym + 4] = 0x12;
        data[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        data[sym + 8..sym + 16].copy_from_slice(&0x401000u64.to_le_bytes());
        data[sym + 16..sym + 24].copy_from_slice(&31u64.to_le_bytes());

        let mut shdr = |idx: usize, name: u32, ty: u32, flags: u64, addr: u64, off: u64, size: u64, link: u32, entsize: u64| {
            let p = 0x400 + idx * 64;
            data[p..p + 4].copy_from_slice(&name.to_le_bytes());
            data[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            data[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            data[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            data[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            data[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            data[p + 40..p + 44].copy_from_slice(&link.to_le_bytes());
            data[p + 56..p + 64].copy_from_slice(&entsize.to_le_bytes());
        };

        shdr(1, nameOffs[0], 1, 6, 0x401000, 0x200, 31, 0, 0);
        shdr(2, nameOffs[1], 1, 2, 0x402000, 0x240, 32, 0, 0);
        shdr(3, nameOffs[2], 2, 0, 0, 0x3a0, 48, 4, 24);
        shdr(4, nameOffs[3], 3, 0, 0, 0x380, 16, 0, 0);
        shdr(5, nameOffs[4], 3, 0, 0, 0x100, shstr.len() as u64, 0, 0);
        shdr(6, nameOffs[5], 1, 2, 0x402100, 0x300, 20, 0, 0);
        shdr(7, nameOffs[6], 1, 2, 0x402120, 0x340, 16, 0, 0);
        data
    }

    #[test]
    fn analyzesSyntheticElf() {
        let data = buildElf();
        let s = Session::fromBytes("test.elf", "test.elf", data).unwrap();
        let v = s.view();
        assert_eq!(v.format, "ELF64");
        assert_eq!(v.arch, "x86-64");
        let info = s.info();
        let fns = s.functions();
        println!("elf stats: fns={} insns={} xrefs={} strings={} labels={:?}", info.stats.functions, info.stats.instructions, info.stats.xrefs, info.stats.strings, s.analysis().labels);

        for f in &fns {
            println!("  {:x} {} src={} blocks={} sig={}", f.address, f.name, f.source, f.blocks, f.signature);
        }

        let f = fns.iter().find(|f| f.address == 0x401000).expect("function at .text");
        assert_eq!(f.name, "sum_loop");
        assert_eq!(f.source, "ehframe");
        assert_eq!(f.blocks, 4);
        let p = s.decompile(0x401000).unwrap();
        println!("{}", p.code);
        assert!(p.code.contains("sum_loop"), "{}", p.code);
        assert!(s.search("hello").iter().any(|h| h.address == 0x402000), "string search");
    }

    #[test]
    fn rejectsEmptyFile() {
        assert!(Session::fromBytes("empty.bin", "empty.bin", Vec::new()).is_err());
        assert!(Session::open("no-such-file-anywhere.bin").is_err());
    }
}
