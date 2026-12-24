use crate::bin::{Parsed, Symbol};
use crate::util::hash::entropy;
use crate::util::types::{Export, Import, Section};

const MAX_SECTIONS: usize = 4096;
const MAX_SYMBOLS: usize = 1_000_000;
const ENTROPY_BUDGET: usize = 64 * 1024 * 1024;

fn tablePos(base: u64, index: usize, entry: u64, len: usize) -> Option<usize> {
    let step = (index as u64).checked_mul(entry)?;
    let off = usize::try_from(base.checked_add(step)?).ok()?;
    let end = off.checked_add(usize::try_from(entry).ok()?)?;
    (end <= len).then_some(off)
}

fn rawSlice<'a>(data: &'a [u8], off: u64, size: u64) -> &'a [u8] {
    let Ok(off) = usize::try_from(off) else {
        return &[];
    };
    let Some(rest) = data.get(off..) else {
        return &[];
    };
    let len = usize::try_from(size).unwrap_or(usize::MAX).min(rest.len());

    &rest[..len]
}

fn sectionEntropy(raw: &[u8], budget: &mut usize) -> f32 {
    if raw.len() > *budget {
        return 0.0;
    }

    *budget -= raw.len();
    (entropy(raw) * 100.0).round() / 100.0
}

struct Reader<'a> {
    data: &'a [u8],
    be: bool,
}

impl<'a> Reader<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let b = [*self.data.get(off)?, *self.data.get(off + 1)?];

        Some(if self.be { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) })
    }

    fn u32(&self, off: usize) -> Option<u32> {
        let b = [
            *self.data.get(off)?,
            *self.data.get(off + 1)?,
            *self.data.get(off + 2)?,
            *self.data.get(off + 3)?,
        ];

        Some(if self.be { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }

    fn u64(&self, off: usize) -> Option<u64> {
        let mut b = [0u8; 8];

        for i in 0..8 {
            b[i] = *self.data.get(off + i)?;
        }

        Some(if self.be { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    }

    fn cstr(&self, off: usize, max: usize) -> String {
        if off >= self.data.len() { return String::new(); }

        let slice = &self.data[off..(off + max).min(self.data.len())];
        let len = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());

        String::from_utf8_lossy(&slice[..len]).to_string()
    }

    fn find(&self, needle: &[u8]) -> bool {
        self.data.windows(needle.len()).any(|w| w == needle)
    }
}

fn machineName(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        62 => "x86-64",
        183 => "arm64",
        40 => "arm",
        243 => "riscv",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        22 => "s390x",
        _ => "unknown",
    }
}

pub fn parse(data: &[u8]) -> Result<Parsed, String> {
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return Err("Not an ELF file.".into());
    }

    let class = data[4];
    let endianByte = data[5];
    let be = endianByte == 2;

    if endianByte != 1 && endianByte != 2 {
        return Err("Unknown ELF byte order.".into());
    }

    let r = Reader { data, be };
    let is64 = match class {
        1 => false,
        2 => true,
        _ => return Err("Unknown ELF class.".into()),
    };

    let minHeader = if is64 { 64 } else { 52 };

    if data.len() < minHeader {
        return Err("Truncated ELF header.".into());
    }

    let eType = r.u16(16).unwrap_or(0);
    let machine = r.u16(18).unwrap_or(0);
    let arch = machineName(machine);
    let bits: u8 = if is64 { 64 } else { 32 };

    let (entry, phoff, shoff) = if is64 {(
        r.u64(24).unwrap_or(0),
        r.u64(32).unwrap_or(0),
        r.u64(40).unwrap_or(0),
    )} else {(
        r.u32(24).unwrap_or(0) as u64,
        r.u32(28).unwrap_or(0) as u64,
        r.u32(32).unwrap_or(0) as u64,
    )};

    let (phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {(
        r.u16(54).unwrap_or(0) as usize,
        r.u16(56).unwrap_or(0) as usize,
        r.u16(58).unwrap_or(0) as usize,
        r.u16(60).unwrap_or(0) as usize,
        r.u16(62).unwrap_or(0) as usize,
    )} else {(
        r.u16(42).unwrap_or(0) as usize,
        r.u16(44).unwrap_or(0) as usize,
        r.u16(46).unwrap_or(0) as usize,
        r.u16(48).unwrap_or(0) as usize,
        r.u16(50).unwrap_or(0) as usize,
    )};

    let mut warnings: Vec<String> = Vec::new();
    let mut phs: Vec<(u32, u32, u64, u64, u64, u64)> = Vec::new();
    let mut interp = String::new();

    for i in 0..phnum.min(4096) {
        if phentsize == 0 {
            break;
        }

        let Some(pos) = tablePos(phoff, i, phentsize as u64, data.len()) else {
            break;
        };

        let (pType, flags, off, vaddr, filesz, memsz) = if is64 {(
            r.u32(pos).unwrap_or(0),
            r.u32(pos + 4).unwrap_or(0),
            r.u64(pos + 8).unwrap_or(0),
            r.u64(pos + 16).unwrap_or(0),
            r.u64(pos + 32).unwrap_or(0),
            r.u64(pos + 40).unwrap_or(0),
        )} else {(
            r.u32(pos).unwrap_or(0),
            r.u32(pos + 24).unwrap_or(0),
            r.u32(pos + 4).unwrap_or(0) as u64,
            r.u32(pos + 8).unwrap_or(0) as u64,
            r.u32(pos + 16).unwrap_or(0) as u64,
            r.u32(pos + 20).unwrap_or(0) as u64,
        )};

        phs.push((pType, flags, off, vaddr, filesz, memsz));

        if pType == 3 && filesz > 0 && interp.is_empty() {
            let bytes = rawSlice(data, off, filesz.min(256));
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            interp = String::from_utf8_lossy(&bytes[..end]).to_string();
        }
    }

    let loadMin = phs.iter().filter(|p| p.0 == 1).map(|p| p.3.saturating_sub(p.2)).min().unwrap_or(0);
    let imageBase = loadMin;

    struct Shdr {
        name: String,
        shType: u32,
        flags: u64,
        addr: u64,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
    }

    let mut shdrs: Vec<Shdr> = Vec::new();

    if shoff != 0 && shentsize > 0 {
        let rawCount = if shnum == 0 { MAX_SECTIONS } else { shnum.min(MAX_SECTIONS) };
        let nameOff0 = if shstrndx < rawCount {
            tablePos(shoff, shstrndx, shentsize as u64, data.len())
                .map(|p| if is64 { r.u32(p + 24).unwrap_or(0) } else { r.u32(p + 16).unwrap_or(0) } as u64)
                .unwrap_or(0)
        } else {
            0
        };

        for i in 0..rawCount {
            let Some(pos) = tablePos(shoff, i, shentsize as u64, data.len()) else {
                break;
            };

            let nameIdx = r.u32(pos).unwrap_or(0) as u64;
            let (shType, flags, addr, offset, size, link, entsize) = if is64 {(
                r.u32(pos + 4).unwrap_or(0),
                r.u64(pos + 8).unwrap_or(0),
                r.u64(pos + 16).unwrap_or(0),
                r.u64(pos + 24).unwrap_or(0),
                r.u64(pos + 32).unwrap_or(0),
                r.u32(pos + 40).unwrap_or(0),
                r.u64(pos + 56).unwrap_or(0),
            )} else {(
                r.u32(pos + 4).unwrap_or(0),
                r.u32(pos + 8).unwrap_or(0) as u64,
                r.u32(pos + 12).unwrap_or(0) as u64,
                r.u32(pos + 16).unwrap_or(0) as u64,
                r.u32(pos + 20).unwrap_or(0) as u64,
                r.u32(pos + 24).unwrap_or(0),
                r.u32(pos + 36).unwrap_or(0) as u64,
            )};

            if shType == 0 && i > 0 && shnum == 0 {
                break;
            }

            let name = nameOff0
                .checked_add(nameIdx)
                .filter(|p| *p < data.len() as u64)
                .and_then(|p| usize::try_from(p).ok())
                .map(|p| r.cstr(p, 128))
                .unwrap_or_default();

            shdrs.push(Shdr {
                name,
                shType,
                flags,
                addr,
                offset,
                size,
                link,
                entsize,
            });
        }
    } else {
        warnings.push("No section headers. Using program headers.".into());
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut entropyBudget = ENTROPY_BUDGET;

    if shnum > MAX_SECTIONS {
        warnings.push(format!("Section headers truncated to {} entries.", MAX_SECTIONS));
    }

    for sh in &shdrs {
        if sh.flags & 2 == 0 || sh.size == 0 {
            continue;
        }

        let exec = sh.flags & 4 != 0;
        let write = sh.flags & 1 != 0;
        let nobits = sh.shType == 8;
        let raw = if nobits { &[][..] } else { rawSlice(data, sh.offset, sh.size) };

        let kind = if exec { "code" } else if nobits { "bss" } else if write { "data" } else if sh.name.starts_with(".rodata") || sh.name.starts_with(".data.rel.ro") || sh.name == ".eh_frame" || sh.name == ".gcc_except_table" { "rodata" } else { "other" };
        sections.push(Section {
            name: sh.name.clone(),
            kind: kind.into(),
            address: sh.addr,
            size: sh.size,
            offset: sh.offset,
            rawSize: raw.len() as u64,
            readable: true,
            writable: write,
            executable: exec,
            entropy: sectionEntropy(raw, &mut entropyBudget),
        });
    }

    if sections.is_empty() {
        for p in &phs {
            if p.0 != 1 || p.5 == 0 {
                continue;
            }

            let raw = if p.4 > 0 { rawSlice(data, p.2, p.4) } else { &[][..] };
            let exec = p.1 & 1 != 0;
            let write = p.1 & 2 != 0;

            sections.push(Section {
                name: format!("LOAD_{:x}", p.3),
                kind: if exec {
                    "code"
                } else if write {
                    "data"
                } else {
                    "rodata"
                }
                .into(),
                address: p.3,
                size: p.5,
                offset: p.2,
                rawSize: raw.len() as u64,
                readable: true,
                writable: write,
                executable: exec,
                entropy: sectionEntropy(raw, &mut entropyBudget),
            });
        }
    }

    let firstSectionOff = sections.iter().map(|s| s.offset).filter(|o| *o > 0).min().unwrap_or(0);

    if firstSectionOff > 0 {
        let headerSize = firstSectionOff.min(data.len() as u64) as usize;

        sections.push(Section {
            name: "Headers".into(),
            kind: "header".into(),
            address: imageBase,
            size: headerSize as u64,
            offset: 0,
            rawSize: headerSize as u64,
            readable: true,
            writable: false,
            executable: false,
            entropy: sectionEntropy(&data[..headerSize], &mut entropyBudget),
        });
    }

    sections.sort_by_key(|s| s.address);

    let strtab = |idx: usize| -> Option<(u64, u64)> { shdrs.get(idx).map(|s| (s.offset, s.size)) };

    let readStr = |off: u64, size: u64, idx: u32| -> String {
        if (idx as u64) >= size {
            return String::new();
        }

        let Some(pos) = off.checked_add(idx as u64).and_then(|p| usize::try_from(p).ok()) else {
            return String::new();
        };

        r.cstr(pos, 1024)
    };

    let mut symbols: Vec<Symbol> = Vec::new();
    let mut exports: Vec<Export> = Vec::new();
    let mut imports: Vec<Import> = Vec::new();
    let mut symTables: Vec<(usize, Vec<(String, u64, u64, u8, u8, u16)>)> = Vec::new();
    let mut symTotal = 0usize;

    for (si, sh) in shdrs.iter().enumerate() {
        if sh.shType != 2 && sh.shType != 11 {
            continue;
        }

        let Some((strOff, strSize)) = strtab(sh.link as usize) else {
            continue;
        };

        if symTotal >= MAX_SYMBOLS {
            break;
        }

        let ent = if sh.entsize > 0 { sh.entsize } else if is64 { 24 } else { 16 };
        let count = ((sh.size / ent).min(500000) as usize).min(MAX_SYMBOLS - symTotal);
        symTotal += count;
        let mut table = Vec::with_capacity(count);

        for i in 0..count {
            let Some(pos) = tablePos(sh.offset, i, ent, data.len()) else {
                break;
            };

            let (nameIdx, info, other, shndx, value, size) = if is64 {(
                r.u32(pos).unwrap_or(0),
                *data.get(pos + 4).unwrap_or(&0),
                *data.get(pos + 5).unwrap_or(&0),
                r.u16(pos + 6).unwrap_or(0),
                r.u64(pos + 8).unwrap_or(0),
                r.u64(pos + 16).unwrap_or(0),
            )} else {(
                r.u32(pos).unwrap_or(0),
                *data.get(pos + 12).unwrap_or(&0),
                *data.get(pos + 13).unwrap_or(&0),
                r.u16(pos + 14).unwrap_or(0),
                r.u32(pos + 4).unwrap_or(0) as u64,
                r.u32(pos + 8).unwrap_or(0) as u64,
            )};

            let name = readStr(strOff, strSize, nameIdx);

            if name.is_empty() {
                table.push((name, value, size, info, other, shndx));
                continue;
            }

            table.push((name.clone(), value, size, info, other, shndx));

            let bind = info >> 4;
            let stType = info & 0xf;

            if shndx == 0 {
                continue;
            }

            if stType == 2 && value != 0 {
                symbols.push(Symbol {
                    name: name.clone(),
                    address: value,
                    size,
                    kind: "func".into(),
                    source: if sh.shType == 11 {
                        "dynsym".into()
                    } else {
                        "symbol".into()
                    },
                });
                if sh.shType == 11 && (bind == 1 || bind == 2) && (other & 3) != 2 {
                    exports.push(Export {
                        name,
                        address: value,
                        ordinal: exports.len() as u32 + 1,
                        forward: None,
                    });
                }
            } else if (stType == 1 || stType == 2 || stType == 10)
                && sh.shType == 11
                && (bind == 1 || bind == 2)
                && (other & 3) != 2
                && value != 0
            {
                exports.push(Export {
                    name,
                    address: value,
                    ordinal: exports.len() as u32 + 1,
                    forward: None,
                });
            }
        }

        symTables.push((si, table));
    }

    for sh in &shdrs {
        let isRela = sh.shType == 4;
        let isRel = sh.shType == 9;

        if !isRela && !isRel {
            continue;
        }

        let Some((_, table)) = symTables.iter().find(|(idx, _)| *idx == sh.link as usize) else {
            continue;
        };

        let ent = if sh.entsize > 0 { sh.entsize } else if is64 { if isRela { 24 } else { 16 } } else if isRela { 12 } else { 8 };
        let count = (sh.size / ent).min(500000) as usize;

        for i in 0..count {
            let Some(pos) = tablePos(sh.offset, i, ent, data.len()) else {
                break;
            };

            let (roff, rinfo) = if is64 {(
                r.u64(pos).unwrap_or(0),
                r.u64(pos + 8).unwrap_or(0),
            )} else {(
                r.u32(pos).unwrap_or(0) as u64,
                r.u32(pos + 4).unwrap_or(0) as u64,
            )};

            let symIdx = if is64 { (rinfo >> 32) as usize } else { (rinfo >> 8) as usize };
            if symIdx == 0 || symIdx >= table.len() {
                continue;
            }

            let (name, _, _, info, _, shndx) = &table[symIdx];
            if *shndx != 0 || name.is_empty() {
                continue;
            }

            let stType = info & 0xf;
            if stType != 2 && stType != 10 && stType != 0 && stType != 1 {
                continue;
            }

            if imports.iter().any(|x| x.name == *name && x.address == roff) {
                continue;
            }

            imports.push(Import {
                module: "external".into(),
                name: name.clone(),
                address: roff,
                ordinal: None,
            });
        }
    }

    let mut libraries: Vec<String> = Vec::new();
    let mut flags1: u64 = 0;
    let mut bindNow = false;
    let dynstr = shdrs.iter().find(|s| s.name == ".dynstr").map(|s| (s.offset, s.size));

    if let Some(dynSh) = shdrs.iter().find(|s| s.shType == 6) {
        let ent = if is64 { 16 } else { 8 };
        let count = (dynSh.size / ent).min(100000) as usize;

        for i in 0..count {
            let Some(pos) = tablePos(dynSh.offset, i, ent, data.len()) else {
                break;
            };

            let (tag, val) = if is64 {(
                r.u64(pos).unwrap_or(0),
                r.u64(pos + 8).unwrap_or(0),
            )} else {(
                r.u32(pos).unwrap_or(0) as u64,
                r.u32(pos + 4).unwrap_or(0) as u64,
            )};

            if tag == 0 {
                break;
            }

            if tag == 1 {
                if let Some((o, s)) = dynstr {
                    let lib = readStr(o, s, val as u32);
                    if !lib.is_empty() {
                        libraries.push(lib);
                    }
                }
            } else if tag == 0x6ffffffb {
                flags1 = val;
                if val & 0x1 != 0 {
                    bindNow = true;
                }
            } else if tag == 24 {
                bindNow = true;
            }
        }
    }

    imports.sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));
    imports.dedup_by(|a, b| a.name == b.name && a.address == b.address);
    exports.sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));
    exports.dedup_by(|a, b| a.name == b.name && a.address == b.address);

    for (i, exp) in exports.iter_mut().enumerate() {
        exp.ordinal = i as u32 + 1;
    }

    symbols.sort_by(|a, b| a.address.cmp(&b.address));
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);

    let mut protections = Vec::new();

    if eType == 3 && (flags1 & 0x08000000 != 0 || !interp.is_empty()) {
        protections.push("PIE".to_string());
    }

    let stack = phs.iter().find(|p| p.0 == 0x6474e551);

    match stack {
        Some(p) if p.1 & 1 == 0 => protections.push("NX".to_string()),
        Some(_) => protections.push("Exec stack".to_string()),
        None => protections.push("NX".to_string()),
    }

    if phs.iter().any(|p| p.0 == 0x6474e552) {
        protections.push("RELRO".to_string());
    }

    if bindNow {
        protections.push("BIND_NOW".to_string());
    }

    if imports.iter().any(|i| i.name.contains("__stack_chk_fail"))
        || symbols.iter().any(|s| s.name.contains("__stack_chk_fail"))
    {
        protections.push("Canary".to_string());
    }

    let hasDebug = shdrs.iter().any(|s| s.name.starts_with(".debug_info") || s.name.starts_with(".zdebug_info"));
    let hasSymtab = shdrs.iter().any(|s| s.shType == 2);

    let debugInfo = if hasDebug && hasSymtab { "DWARF + symbols".to_string() } else if hasDebug { "DWARF".to_string() } else if hasSymtab { "Symbols".to_string() } else { String::new() };

    let mut compiler = "Unknown".to_string();

    if r.find(b"GCC: (") {
        compiler = "GCC".into();
    } else if r.find(b"clang version") {
        compiler = "Clang".into();
    } else if r.find(b"rustc") || r.find(b"rust_eh_personality") {
        compiler = "Rust".into();
    } else if r.find(b"Go build ID") || r.find(b"go1.") {
        compiler = "Go".into();
    }

    let subsystem = match eType {
        1 => "Relocatable object",
        2 => "Executable",
        3 => {
            if flags1 & 0x08000000 != 0 || !interp.is_empty() {
                "PIE executable / shared object"
            } else {
                "Shared object"
            }
        }
        4 => "Core dump",
        _ => "Unknown",
    }.to_string();

    let mut ehFrame: Vec<(u64, u64)> = Vec::new();

    if let Some(hdr) = shdrs.iter().find(|s| s.name == ".eh_frame_hdr") {
        let base = hdr.addr;
        let off = usize::try_from(hdr.offset).unwrap_or(usize::MAX);

        if off.checked_add(12).map_or(false, |end| end <= data.len()) {
            let countEnc = data[off + 2];
            let tableEnc = data[off + 3];
            let mut p = off + 4;
            let tableBase = base;

            let readField = |pos: &mut usize, enc: u8| -> Option<i64> {
                let fmt = enc & 0x0f;
                let rel = enc & 0x70;
                let v = match fmt {
                    0x03 => { let v = r.u32(*pos)? as i64; *pos += 4; v }
                    0x0b => { let v = r.u32(*pos)? as i32 as i64; *pos += 4; v }
                    0x04 => { let v = r.u64(*pos)? as i64; *pos += 8; v }
                    0x0c => { let v = r.u64(*pos)? as i64; *pos += 8; v }
                    _ => return None,
                };

                if rel == 0x30 || rel == 0x20 {
                    Some(tableBase.wrapping_add(v as u64) as i64)
                } else {
                    Some(v)
                }
            };

            let _ = readField(&mut p, data[off + 1]);
            let count = readField(&mut p, countEnc).unwrap_or(0).max(0).min(300000) as usize;
            let vaOff = |va: u64| -> Option<usize> {
                for s in &sections {
                    if s.kind != "header" && va >= s.address && va < s.address.saturating_add(s.rawSize) {
                        let pos = s.offset.checked_add(va - s.address)?;
                        if let Ok(pos) = usize::try_from(pos) {
                            if pos < data.len() { return Some(pos); }
                        }
                    }
                }
                None
            };

            for _ in 0..count {
                let Some(_initial) = readField(&mut p, tableEnc) else { break; };
                let Some(fde) = readField(&mut p, tableEnc) else { break; };
                let Some(foff) = vaOff(fde as u64) else { continue; };

                if foff.checked_add(16).map_or(true, |end| end > data.len()) { continue; }
                let len = r.u32(foff).unwrap_or(0) as usize;
                if len < 12 || len > 0x10000 { continue; }
                let loc = r.u32(foff + 8).unwrap_or(0) as i32 as i64;
                let range = r.u32(foff + 12).unwrap_or(0) as u64;
                let start = (fde as u64).wrapping_add(8).wrapping_add(loc as u64);
                let valid = start != 0 && sections.iter().any(|s| s.executable && start >= s.address && start < s.address.saturating_add(s.size));

                if valid && range > 0 && range < 0x1000000 {
                    ehFrame.push((start, start.saturating_add(range)));
                }
            }
        }
    }

    Ok(Parsed {
        format: format!("ELF{}", bits),
        arch: arch.into(),
        bits,
        endian: if be { "big".into() } else { "little".into() },
        entry,
        imageBase,
        subsystem,
        compiler,
        debugInfo,
        protections,
        libraries,
        sections,
        imports,
        exports,
        symbols,
        functionStarts: Vec::new(),
        pdata: Vec::new(),
        ehFrame,
        relocations: Vec::new(),
        warnings,
    })
}
