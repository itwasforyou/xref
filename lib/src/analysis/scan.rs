use std::collections::HashMap;
use crate::bin::Parsed;
use crate::util::types::{DiffFunction, DiffResult, DiffSection, Patch, PatternHit, Reloc, SearchHit};
use super::Analysis;

fn u16le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn cstr(data: &[u8], off: usize, max: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }

    let end = data[off..].iter().take(max).position(|c| *c == 0).map(|p| off + p).unwrap_or(data.len().min(off.saturating_add(max)));
    std::str::from_utf8(&data[off..end]).ok().map(|s| s.to_string())
}

pub fn parseRelocations(data: &[u8], parsed: &Parsed) -> Vec<Reloc> {
    let mut out: Vec<Reloc> = parsed.relocations.clone();

    if parsed.format.starts_with("PE") {
        out.extend(peRelocs(data, parsed));
    } else if parsed.format.starts_with("ELF") {
        out.extend(elfRelocs(data, parsed));
    }

    out.sort_by_key(|r| (r.address, r.kind.clone()));
    out.dedup_by(|a, b| a.address == b.address && a.kind == b.kind && a.symbol == b.symbol);
    out
}

fn peRelocs(data: &[u8], parsed: &Parsed) -> Vec<Reloc> {
    let mut out: Vec<Reloc> = Vec::new();
    let pe = u32le(data, 0x3c).unwrap_or(0) as usize;

    if pe + 24 > data.len() {
        return out;
    }

    let opt = pe + 24;

    if opt + 2 > data.len() {
        return out;
    }

    let magic = u16le(data, opt).unwrap_or(0);
    let dirBase = opt + if magic == 0x20b { 112 } else if magic == 0x10b { 96 } else { return out };
    let relRva = u32le(data, dirBase + 5 * 8).unwrap_or(0) as u64;
    let relSize = u32le(data, dirBase + 5 * 8 + 4).unwrap_or(0) as u64;

    if relRva == 0 || relSize == 0 {
        return out;
    }

    let Some(fileOff) = parsed.vaToOffset(parsed.imageBase + relRva) else { return out; };
    let start = fileOff as usize;
    let end = (start + relSize as usize).min(data.len());
    let mut pos = start;

    while pos + 8 <= end && out.len() < 50000 {
        let page = u32le(data, pos).unwrap_or(0) as u64;
        let blockSize = u32le(data, pos + 4).unwrap_or(0) as usize;

        if blockSize < 8 || pos + blockSize > end {
            break;
        }

        let count = (blockSize - 8) / 2;

        for i in 0..count {
            let Some(e) = u16le(data, pos + 8 + i * 2) else { break; };
            let kind = e >> 12;
            let off = (e & 0x0fff) as u64;
            let va = parsed.imageBase + page + off;
            let name = match kind {
                0 => continue,
                1 => "HIGH",
                2 => "LOW",
                3 => "HIGHLOW",
                10 => "DIR64",
                _ => continue,
            };
            out.push(Reloc { address: va, kind: name.into(), symbol: None, addend: 0 });
        }

        pos += blockSize;
    }

    out
}

fn elfRelocs(data: &[u8], parsed: &Parsed) -> Vec<Reloc> {
    let mut out: Vec<Reloc> = Vec::new();

    if data.len() < 0x40 || &data[0..4] != b"\x7fELF" {
        return out;
    }

    let is64 = data[4] == 2;
    let le = data[5] != 2;
    let rd16 = |off: usize| -> Option<u16> { data.get(off..off + 2).map(|b| if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }) };
    let rd32 = |off: usize| -> Option<u32> { data.get(off..off + 4).map(|b| if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }) };
    let rd64 = |off: usize| -> Option<u64> { data.get(off..off + 8).map(|b| { let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]; if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) } }) };
    let (shoff, shentsize, shnum, shstrndx) = if is64 {
        (rd64(0x28).unwrap_or(0) as usize, rd16(0x3a).unwrap_or(0) as usize, rd16(0x3c).unwrap_or(0) as usize, rd16(0x3e).unwrap_or(0) as usize)
    } else {
        (rd32(0x20).unwrap_or(0) as usize, rd16(0x2e).unwrap_or(0) as usize, rd16(0x30).unwrap_or(0) as usize, rd16(0x32).unwrap_or(0) as usize)
    };

    if shoff == 0 || shentsize < if is64 { 64 } else { 40 } || shnum == 0 || shnum > 100000 {
        return elfDynRelocs(data, parsed);
    }

    struct Shdr {
        offset: u64,
        size: u64,
        link: u32,
        entSize: u64,
    }

    let mut shdrs: Vec<Shdr> = Vec::with_capacity(shnum);

    for i in 0..shnum {
        let Some(base) = i.checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else { break; };

        if !base.checked_add(shentsize).map(|e| e <= data.len()).unwrap_or(false) {
            break;
        }

        if is64 {
            shdrs.push(Shdr {
                offset: rd64(base + 24).unwrap_or(0),
                size: rd64(base + 32).unwrap_or(0),
                link: rd32(base + 40).unwrap_or(0),
                entSize: rd64(base + 56).unwrap_or(0),
            });
        } else {
            shdrs.push(Shdr {
                offset: rd32(base + 16).unwrap_or(0) as u64,
                size: rd32(base + 20).unwrap_or(0) as u64,
                link: rd32(base + 24).unwrap_or(0),
                entSize: rd32(base + 36).unwrap_or(0) as u64,
            });
        }
    }

    let _ = shstrndx;
    let bits = parsed.bits;
    let arch = parsed.arch.as_str();

    for i in 0..shnum {
        let Some(base) = i.checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else { break; };

        if !base.checked_add(shentsize).map(|e| e <= data.len()).unwrap_or(false) {
            break;
        }

        let shType = rd32(base + 4).unwrap_or(0);

        if shType != 4 && shType != 9 {
            continue;
        }

        let sh = &shdrs[i];
        let link = sh.link as usize;
        let (symOff, symEnt, strOff) = if link < shdrs.len() {
            let sym = &shdrs[link];
            let strOff = sym.link as usize;

            if strOff < shdrs.len() {
                (sym.offset as usize, sym.entSize as usize, shdrs[strOff].offset as usize)
            } else {
                (0, 0, 0)
            }
        } else {
            (0, 0, 0)
        };
        let isRela = shType == 4;
        let ent = if sh.entSize > 0 { sh.entSize as usize } else if is64 { if isRela { 24 } else { 16 } } else if isRela { 12 } else { 8 };
        if ent == 0 {
            continue;
        }
        let count = (sh.size / ent as u64).min(200000) as usize;

        for k in 0..count {
            let Some(pos) = k.checked_mul(ent).and_then(|d| (sh.offset as usize).checked_add(d)) else { break; };

            if !pos.checked_add(ent).map(|e| e <= data.len()).unwrap_or(false) || out.len() >= 100000 {
                break;
            }

            let (rOffset, rInfo, addend) = if is64 {
                let info = rd64(pos + 8).unwrap_or(0);
                let add = if isRela { rd64(pos + 16).unwrap_or(0) as i64 } else { 0 };
                (rd64(pos).unwrap_or(0), info, add)
            } else {
                let info = rd32(pos + 4).unwrap_or(0) as u64;
                let add = if isRela { rd32(pos + 8).unwrap_or(0) as i32 as i64 } else { 0 };
                (rd32(pos).unwrap_or(0) as u64, info, add)
            };
            let (symIdx, rtype) = if is64 { (rInfo >> 32, (rInfo & 0xffffffff) as u32) } else { (rInfo >> 8, (rInfo & 0xff) as u32) };
            let mut symbol: Option<String> = None;

            if symIdx != 0 && symEnt > 0 {
                let spos = (symIdx as usize).checked_mul(symEnt).and_then(|d| symOff.checked_add(d));

                if let Some(spos) = spos.filter(|p| p.checked_add(4).map(|e| e <= data.len()).unwrap_or(false)) {
                    let nameOff = rd32(spos).unwrap_or(0) as usize;

                    if nameOff != 0 {
                        symbol = strOff.checked_add(nameOff).and_then(|o| cstr(data, o, 512));
                    }
                }
            }

            out.push(Reloc { address: rOffset, kind: relocName(rtype, bits, arch).into(), symbol, addend });
        }
    }

    if out.is_empty() {
        out.extend(elfDynRelocs(data, parsed));
    }

    out
}

fn elfDynRelocs(data: &[u8], parsed: &Parsed) -> Vec<Reloc> {
    let mut out: Vec<Reloc> = Vec::new();

    if data.len() < 0x40 || &data[0..4] != b"\x7fELF" {
        return out;
    }

    let is64 = data[4] == 2;
    let le = data[5] != 2;
    let rd16 = |off: usize| -> Option<u16> { data.get(off..off + 2).map(|b| if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }) };
    let rd32 = |off: usize| -> Option<u32> { data.get(off..off + 4).map(|b| if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }) };
    let rd64 = |off: usize| -> Option<u64> { data.get(off..off + 8).map(|b| { let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]; if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) } }) };
    let (phoff, phentsize, phnum) = if is64 {
        (rd64(0x20).unwrap_or(0) as usize, rd16(0x36).unwrap_or(0) as usize, rd16(0x38).unwrap_or(0) as usize)
    } else {
        (rd32(0x1c).unwrap_or(0) as usize, rd16(0x2a).unwrap_or(0) as usize, rd16(0x2c).unwrap_or(0) as usize)
    };

    if phoff == 0 || phentsize == 0 || phnum == 0 || phnum > 4096 {
        return out;
    }

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynRange: Option<(u64, u64)> = None;

    for i in 0..phnum {
        let Some(pos) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else { break; };

        if !pos.checked_add(phentsize).map(|e| e <= data.len()).unwrap_or(false) {
            break;
        }

        let (pType, off, vaddr, filesz) = if is64 {
            (
                rd32(pos).unwrap_or(0),
                rd64(pos + 8).unwrap_or(0),
                rd64(pos + 16).unwrap_or(0),
                rd64(pos + 32).unwrap_or(0),
            )
        } else {
            (
                rd32(pos).unwrap_or(0),
                rd32(pos + 4).unwrap_or(0) as u64,
                rd32(pos + 8).unwrap_or(0) as u64,
                rd32(pos + 16).unwrap_or(0) as u64,
            )
        };

        if pType == 1 {
            loads.push((vaddr, off, filesz));
        } else if pType == 2 && dynRange.is_none() {
            dynRange = Some((off, filesz));
        }
    }

    let Some((dynOff, dynSize)) = dynRange else { return out; };
    let ent = if is64 { 16 } else { 8 };
    let start = dynOff as usize;
    let end = start.saturating_add(dynSize as usize).min(data.len());
    let mut tags: HashMap<u64, u64> = HashMap::new();
    let mut pos = start;

    while pos + ent <= end {
        let (tag, val) = if is64 {
            (rd64(pos).unwrap_or(0), rd64(pos + 8).unwrap_or(0))
        } else {
            (rd32(pos).unwrap_or(0) as u64, rd32(pos + 4).unwrap_or(0) as u64)
        };

        if tag == 0 {
            break;
        }

        tags.insert(tag, val);
        pos += ent;
    }

    let v2o = |va: u64| -> Option<usize> {
        for &(vaddr, off, filesz) in &loads {
            if va >= vaddr && va < vaddr.saturating_add(filesz) {
                let o = off.checked_add(va - vaddr)?;

                if o < data.len() as u64 {
                    return Some(o as usize);
                }
            }
        }

        None
    };
    let strtab = tags.get(&5).copied().and_then(v2o);
    let symtab = tags.get(&6).copied().and_then(v2o);
    let syment = tags.get(&11).copied().unwrap_or(if is64 { 24 } else { 16 }) as usize;
    let symName = |idx: usize| -> Option<String> {
        if idx == 0 || syment == 0 {
            return None;
        }

        let symBase = symtab?;
        let strBase = strtab?;
        let p = symBase.checked_add(idx.checked_mul(syment)?)?;

        if p + 4 > data.len() {
            return None;
        }

        let no = rd32(p)? as usize;
        cstr(data, strBase.checked_add(no)?, 512)
    };
    let bits = parsed.bits;
    let arch = parsed.arch.as_str();
    let mut addTable = |addr: u64, size: u64, entSize: usize, rela: bool| {
        if entSize == 0 || size == 0 {
            return;
        }

        let Some(base) = v2o(addr) else { return; };
        let count = (size / entSize as u64).min(200000) as usize;

        for k in 0..count {
            let Some(p) = k.checked_mul(entSize).and_then(|d| base.checked_add(d)) else { break; };

            if !p.checked_add(entSize).map(|e| e <= data.len()).unwrap_or(false) || out.len() >= 100000 {
                break;
            }

            let (rOffset, rInfo, addend) = if is64 {
                let info = rd64(p + 8).unwrap_or(0);
                let add = if rela {
                    rd64(p + 16).unwrap_or(0) as i64
                } else {
                    0
                };
                (rd64(p).unwrap_or(0), info, add)
            } else {
                let info = rd32(p + 4).unwrap_or(0) as u64;
                let add = if rela {
                    rd32(p + 8).unwrap_or(0) as i32 as i64
                } else {
                    0
                };
                (rd32(p).unwrap_or(0) as u64, info, add)
            };
            let (symIdx, rtype) = if is64 {
                (rInfo >> 32, (rInfo & 0xffffffff) as u32)
            } else {
                (rInfo >> 8, (rInfo & 0xff) as u32)
            };
            let symbol = if symIdx != 0 { symName(symIdx as usize) } else { None };
            out.push(Reloc { address: rOffset, kind: relocName(rtype, bits, arch).into(), symbol, addend });
        }
    };

    if let Some(va) = tags.get(&7).copied() {
        let size = tags.get(&8).copied().unwrap_or(0);
        let entSize = tags.get(&9).copied().unwrap_or(if is64 { 24 } else { 12 }) as usize;
        addTable(va, size, entSize, true);
    }

    if let Some(va) = tags.get(&17).copied() {
        let size = tags.get(&18).copied().unwrap_or(0);
        let entSize = tags.get(&19).copied().unwrap_or(if is64 { 16 } else { 8 }) as usize;
        addTable(va, size, entSize, false);
    }

    if let Some(va) = tags.get(&23).copied() {
        let size = tags.get(&2).copied().unwrap_or(0);
        let rela = tags.get(&20).copied() != Some(17);
        let entSize = if rela { if is64 { 24 } else { 12 } } else if is64 { 16 } else { 8 };
        addTable(va, size, entSize, rela);
    }

    out
}

fn relocName(rtype: u32, bits: u8, arch: &str) -> String {
    if arch == "arm64" {
        let n = match rtype {
            257 => "R_AARCH64_ABS64", 258 => "R_AARCH64_ABS32", 259 => "R_AARCH64_ABS16", 260 => "R_AARCH64_PREL64",
            261 => "R_AARCH64_PREL32", 262 => "R_AARCH64_PREL16", 275 => "R_AARCH64_ADR_PREL_PG_HI21", 277 => "R_AARCH64_ADD_ABS_LO12_NC",
            282 => "R_AARCH64_JUMP26", 283 => "R_AARCH64_CALL26", 311 => "R_AARCH64_ADR_GOT_PAGE", 312 => "R_AARCH64_LD64_GOT_LO12_NC",
            1024 => "R_AARCH64_COPY", 1025 => "R_AARCH64_GLOB_DAT", 1026 => "R_AARCH64_JUMP_SLOT", 1027 => "R_AARCH64_RELATIVE",
            _ => return format!("R_AARCH64_{}", rtype),
        };
        return n.into();
    }

    if arch == "arm" {
        let n = match rtype {
            0 => "R_ARM_NONE", 2 => "R_ARM_ABS32", 3 => "R_ARM_REL32", 21 => "R_ARM_GLOB_DAT", 22 => "R_ARM_JUMP_SLOT",
            23 => "R_ARM_RELATIVE", 24 => "R_ARM_GOTOFF32", 25 => "R_ARM_BASE_PREL", 26 => "R_ARM_GOT_BREL", 27 => "R_ARM_PLT32",
            28 => "R_ARM_CALL", 29 => "R_ARM_JUMP24", _ => return format!("R_ARM_{}", rtype),
        };
        return n.into();
    }

    if bits == 64 {
        let n = match rtype {
            0 => "R_X86_64_NONE", 1 => "R_X86_64_64", 2 => "R_X86_64_PC32", 3 => "R_X86_64_GOT32", 4 => "R_X86_64_PLT32",
            5 => "R_X86_64_COPY", 6 => "R_X86_64_GLOB_DAT", 7 => "R_X86_64_JUMP_SLOT", 8 => "R_X86_64_RELATIVE", 9 => "R_X86_64_GOTPCREL",
            10 => "R_X86_64_32", 11 => "R_X86_64_32S", 12 => "R_X86_64_16", 13 => "R_X86_64_PC16", 14 => "R_X86_64_8", 15 => "R_X86_64_PC8",
            16 => "R_X86_64_DTPMOD64", 17 => "R_X86_64_DTPOFF64", 18 => "R_X86_64_TPOFF64", 24 => "R_X86_64_PC64", 41 => "R_X86_64_GOTPCRELX",
            42 => "R_X86_64_REX_GOTPCRELX", _ => return format!("R_X86_64_{}", rtype),
        };
        n.into()
    } else {
        let n = match rtype {
            0 => "R_386_NONE", 1 => "R_386_32", 2 => "R_386_PC32", 3 => "R_386_GOT32", 4 => "R_386_PLT32", 5 => "R_386_COPY",
            6 => "R_386_GLOB_DAT", 7 => "R_386_JMP_SLOT", 8 => "R_386_RELATIVE", 9 => "R_386_GOTOFF", 10 => "R_386_GOTPC",
            _ => return format!("R_386_{}", rtype),
        };
        n.into()
    }
}

pub fn parsePattern(pattern: &str) -> Result<(Vec<u8>, Vec<bool>), String> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut mask: Vec<bool> = Vec::new();

    // string form: "text" or text with quotes
    let trimmed = pattern.trim();

    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        for b in trimmed[1..trimmed.len() - 1].as_bytes() {
            bytes.push(*b);
            mask.push(true);
        }

        return Ok((bytes, mask));
    }

    let normalized = trimmed.replace(',', " ").replace("\\x", " ");

    for tok in normalized.split_whitespace() {
        if tok.len() == 2 && tok.bytes().all(|c| (c as char).is_ascii_hexdigit()) {
            bytes.push(u8::from_str_radix(tok, 16).map_err(|_| format!("Invalid hex byte: {}", tok))?);
            mask.push(true);
        } else if tok == "?" || tok == "??" || tok == "**" || tok == "*" {
            bytes.push(0);
            mask.push(false);
        } else {
            return Err(format!("Invalid pattern token: {}", tok));
        }
    }

    if bytes.is_empty() {
        return Err("Empty pattern.".into());
    }

    Ok((bytes, mask))
}

pub fn scanPattern(data: &[u8], parsed: &Parsed, pattern: &str, limit: usize) -> Result<Vec<PatternHit>, String> {
    let (bytes, mask) = parsePattern(pattern)?;
    let n = bytes.len();
    let mut hits: Vec<PatternHit> = Vec::new();

    if n == 0 || n > data.len() {
        return Ok(hits);
    }

    let firstSolid = mask.iter().position(|m| *m).unwrap_or(0);
    let check = |off: usize| -> bool {
        for i in 0..n {
            if mask[i] && data[off + i] != bytes[i] {
                return false;
            }
        }

        true
    };

    let mut off = 0usize;
    let end = data.len() - n;

    while off <= end {
        if mask[firstSolid] && data[off + firstSolid] != bytes[firstSolid] {
            off += 1;
            continue;
        }

        if check(off) {
            let section = parsed.offsetToSection(off as u64).map(|s| s.name.clone()).unwrap_or_default();
            let address = parsed.offsetToVa(off as u64).unwrap_or(off as u64);
            let preview = previewAt(data, off);
            hits.push(PatternHit { address, offset: Some(off as u64), section, preview });

            if hits.len() >= limit {
                break;
            }

            off += 1;
        } else {
            off += 1;
        }
    }

    Ok(hits)
}

fn previewAt(data: &[u8], off: usize) -> String {
    let end = (off + 16).min(data.len());
    let slice = &data[off..end];
    let hex: String = slice.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
    let ascii: String = slice.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect();
    format!("{}  {}", hex, ascii)
}

pub fn search(data: &[u8], parsed: &Parsed, a: &Analysis, query: &str, limit: usize) -> Vec<SearchHit> {
    let q = query.trim();
    let mut hits: Vec<SearchHit> = Vec::new();

    if q.is_empty() {
        return hits;
    }

    let looksPattern = q.contains(' ') && q.split_whitespace().all(|t| (t.len() == 2 && t.bytes().all(|c| (c as char).is_ascii_hexdigit())) || t == "??" || t == "?");
    let looksAddress = (q.starts_with("0x") || q.starts_with("0X")) && usize::from_str_radix(&q[2..], 16).is_ok();

    if looksPattern {
        if let Ok(ph) = scanPattern(data, parsed, q, limit) {
            return ph.into_iter().map(|h| SearchHit { address: h.address, offset: h.offset, preview: h.preview }).collect();
        }
    }

    if looksAddress {
        let addr = u64::from_str_radix(&q[2..], 16).unwrap_or(0);
        let off = parsed.vaToOffset(addr);

        if let Some(o) = off {
            hits.push(SearchHit { address: addr, offset: Some(o), preview: previewAt(data, o as usize) });
        }

        if let Some(name) = a.labels.get(&addr) {
            hits.push(SearchHit { address: addr, offset: off, preview: name.clone() });
        }

        return hits;
    }

    let lower = q.to_ascii_lowercase();

    let mut names: Vec<(u64, String)> = Vec::new();

    for (addr, name) in &a.labels {
        if name.to_ascii_lowercase().contains(&lower) {
            names.push((*addr, name.clone()));
        }
    }

    for imp in &parsed.imports {
        if imp.name.to_ascii_lowercase().contains(&lower) || imp.module.to_ascii_lowercase().contains(&lower) {
            names.push((imp.address, super::importLabel(imp)));
        }
    }

    names.sort();
    names.dedup();

    for (addr, name) in names.into_iter().take(limit) {
        hits.push(SearchHit { address: addr, offset: parsed.vaToOffset(addr), preview: name });
    }

    let mut stringHits = 0usize;

    for s in &a.stringsAt {
        let (addr, val) = s;

        if val.to_ascii_lowercase().contains(&lower) {
            hits.push(SearchHit { address: *addr, offset: parsed.vaToOffset(*addr), preview: val.clone() });
            stringHits += 1;

            if stringHits >= limit || hits.len() >= limit * 2 {
                break;
            }
        }
    }

    for (s, _e, v) in &a.stringRanges {
        if hits.len() >= limit * 2 {
            break;
        }

        if v.to_ascii_lowercase().contains(&lower) && !hits.iter().any(|h| h.address == *s && h.preview == *v) {
            hits.push(SearchHit { address: *s, offset: parsed.vaToOffset(*s), preview: v.clone() });
        }
    }

    // raw ASCII in binary (not in string table)
    if hits.len() < limit && q.len() >= 4 && q.is_ascii() {
        let needle = q.as_bytes();
        let mut off = 0usize;

        while off + needle.len() <= data.len() && hits.len() < limit {
            if &data[off..off + needle.len()] == needle {
                let va = parsed.offsetToVa(off as u64).unwrap_or(off as u64);

                if !hits.iter().any(|h| h.address == va) {
                    hits.push(SearchHit { address: va, offset: Some(off as u64), preview: previewAt(data, off) });
                }

                off += needle.len();
            } else {
                off += 1;
            }
        }
    }

    hits.truncate(limit * 2);
    hits
}

fn sectionBytes<'a>(data: &'a [u8], s: &crate::util::types::Section) -> &'a [u8] {
    let start = (s.offset as usize).min(data.len());
    let end = (s.offset.saturating_add(s.rawSize) as usize).min(data.len());
    &data[start..end.max(start)]
}

pub fn diff(aData: &[u8], aParsed: &Parsed, a: &Analysis, bData: &[u8], bParsed: &Parsed, b: &Analysis, limitPatches: usize) -> DiffResult {
    let maxLen = aData.len().max(bData.len());
    let mut changedBytes: u64 = 0;

    for i in 0..maxLen {
        let x = aData.get(i).copied();
        let y = bData.get(i).copied();

        if x != y {
            changedBytes += 1;
        }
    }

    let equal = changedBytes == 0;

    let mut sections: Vec<DiffSection> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for sa in &aParsed.sections {
        seen.push(sa.name.clone());
        let bytesA = sectionBytes(aData, sa);

        if let Some(sb) = bParsed.sections.iter().find(|s| s.name == sa.name) {
            let bytesB = sectionBytes(bData, sb);
            let n = bytesA.len().max(bytesB.len());
            let mut changed = 0u64;

            for i in 0..n {
                if bytesA.get(i) != bytesB.get(i) {
                    changed += 1;
                }
            }

            sections.push(DiffSection {
                name: sa.name.clone(),
                status: if changed == 0 { "same".into() } else { "changed".into() },
                changed,
                sizeA: sa.rawSize,
                sizeB: sb.rawSize,
            });
        } else {
            sections.push(DiffSection { name: sa.name.clone(), status: "removed".into(), changed: 0, sizeA: sa.rawSize, sizeB: 0 });
        }
    }

    for sb in &bParsed.sections {
        if !seen.contains(&sb.name) {
            sections.push(DiffSection { name: sb.name.clone(), status: "added".into(), changed: 0, sizeA: 0, sizeB: sb.rawSize });
        }
    }

    let mut functions: Vec<DiffFunction> = Vec::new();

    let isAutoName = |n: &str| n.is_empty() || n.starts_with("sub_") || n.starts_with("thunk_");
    let mut matchedB: Vec<bool> = vec![false; b.functions.len()];

    for fa in &a.functions {
        let name = if !fa.name.is_empty() { fa.name.clone() } else { format!("sub_{:x}", fa.start) };
        let matchedIdx = if !isAutoName(&fa.name) {
            b.functions.iter().enumerate().find(|(i, fb)| !matchedB[*i] && fb.name == fa.name).map(|(i, _)| i)
        } else {
            let key = fa.end.saturating_sub(fa.start);
            let sameStart = b.functions.iter().enumerate().find(|(i, fb)| !matchedB[*i] && fb.start == fa.start).map(|(i, _)| i);

            sameStart.or_else(|| {
                b.functions.iter().enumerate().find(|(i, fb)| {
                    !matchedB[*i] && isAutoName(&fb.name) && fb.end.saturating_sub(fb.start) == key && fb.insns.first().map(|i| i.bytes.as_slice()) == fa.insns.first().map(|i| i.bytes.as_slice())
                }).map(|(i, _)| i)
            })
        };
        let matched = matchedIdx.map(|i| {
            matchedB[i] = true;
            &b.functions[i]
        });

        match matched {
            Some(fb) => {
                let mut changed = 0u32;
                let n = fa.insns.len().max(fb.insns.len());

                for i in 0..n {
                    let x = fa.insns.get(i).map(|i| (i.mnemonic.as_str(), i.operands.as_str()));
                    let y = fb.insns.get(i).map(|i| (i.mnemonic.as_str(), i.operands.as_str()));

                    if x != y {
                        changed += 1;
                    }
                }

                let sizeDiff = fa.end.saturating_sub(fa.start) != fb.end.saturating_sub(fb.start);
                let status = if changed == 0 && !sizeDiff { "same" } else { "changed" };

                functions.push(DiffFunction { name, addressA: Some(fa.start), addressB: Some(fb.start), status: status.into(), changed });
            }
            None => {
                functions.push(DiffFunction { name, addressA: Some(fa.start), addressB: None, status: "removed".into(), changed: fa.insns.len() as u32 });
            }
        }
    }

    for (bi, fb) in b.functions.iter().enumerate() {
        let name = if !fb.name.is_empty() { fb.name.clone() } else { format!("sub_{:x}", fb.start) };
        let present = matchedB[bi] || if !isAutoName(&fb.name) {
            a.functions.iter().any(|fa| fa.name == fb.name)
        } else {
            a.functions.iter().any(|fa| fa.start == fb.start)
        };

        if !present {
            functions.push(DiffFunction { name, addressA: None, addressB: Some(fb.start), status: "added".into(), changed: fb.insns.len() as u32 });
        }
    }

    let mut patches: Vec<Patch> = Vec::new();
    let mut i = 0usize;

    while i < maxLen && patches.len() < limitPatches {
        let x = aData.get(i).copied();
        let y = bData.get(i).copied();

        if x == y {
            i += 1;
            continue;
        }

        let start = i;

        while i < maxLen && aData.get(i) != bData.get(i) && i - start < 64 {
            i += 1;
        }

        let before: Vec<u8> = (start..i).map(|k| aData.get(k).copied().unwrap_or(0)).collect();
        let after: Vec<u8> = (start..i).map(|k| bData.get(k).copied().unwrap_or(0)).collect();
        let hexOf = |v: &[u8]| v.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
        patches.push(Patch {
            address: aParsed.offsetToVa(start as u64).unwrap_or(start as u64),
            offset: start as u64,
            before: hexOf(&before),
            after: hexOf(&after),
            size: (i - start) as u32,
        });
    }

    DiffResult { equal, changedBytes, sections, functions, patches }
}

pub fn makePatch(data: &[u8], parsed: &Parsed, address: u64, hex: &str) -> Result<Patch, String> {
    let clean = hex.replace(' ', "").replace(",", "").replace("0x", "");

    if clean.is_empty() || clean.len() % 2 != 0 || !clean.bytes().all(|c| (c as char).is_ascii_hexdigit()) {
        return Err("Patch bytes must be an even-length hex string.".into());
    }

    let mut bytes: Vec<u8> = Vec::with_capacity(clean.len() / 2);

    for i in (0..clean.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "Invalid hex byte.".to_string())?);
    }

    let off = parsed.vaToOffset(address).ok_or_else(|| format!("Address 0x{:x} is not inside a mapped section.", address))?;
    let start = usize::try_from(off).map_err(|_| "Patch address is out of range.".to_string())?;

    if start.checked_add(bytes.len()).map(|e| e > data.len()).unwrap_or(true) {
        return Err("Patch extends past the end of the file.".into());
    }

    let before = &data[start..start + bytes.len()];
    let hexOf = |v: &[u8]| v.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");

    Ok(Patch { address, offset: off, before: hexOf(before), after: hexOf(&bytes), size: bytes.len() as u32 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16be(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }

    fn put32be(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn put64be(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }

    #[test]
    fn decodesBigEndianElfRelocationsWithSymbols() {
        let mut data = vec![0u8; 0x500];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 2;
        data[6] = 1;
        put16be(&mut data, 0x10, 3);
        put16be(&mut data, 0x12, 62);
        put32be(&mut data, 0x14, 1);
        put64be(&mut data, 0x28, 0x200);
        put16be(&mut data, 0x3a, 64);
        put16be(&mut data, 0x3c, 4);

        let rela = 0x200 + 64;
        put32be(&mut data, rela + 4, 4);
        put64be(&mut data, rela + 24, 0x400);
        put64be(&mut data, rela + 32, 24);
        put32be(&mut data, rela + 40, 2);
        put64be(&mut data, rela + 56, 24);

        let symtab = 0x200 + 128;
        put32be(&mut data, symtab + 4, 2);
        put64be(&mut data, symtab + 24, 0x300);
        put64be(&mut data, symtab + 32, 48);
        put32be(&mut data, symtab + 40, 3);
        put64be(&mut data, symtab + 56, 24);

        let strtab = 0x200 + 192;
        put32be(&mut data, strtab + 4, 3);
        put64be(&mut data, strtab + 24, 0x340);
        put64be(&mut data, strtab + 32, 8);
        data[0x341..0x345].copy_from_slice(b"foo\0");
        put32be(&mut data, 0x300 + 24, 1);

        put64be(&mut data, 0x400, 0x401000);
        put64be(&mut data, 0x408, (1u64 << 32) | 1);
        put64be(&mut data, 0x410, 0x10);

        let parsed = Parsed { format: "ELF 64".into(), arch: "x86-64".into(), bits: 64, endian: "big".into(), ..Default::default() };
        let relocs = elfRelocs(&data, &parsed);
        assert_eq!(relocs.len(), 1, "{:?}", relocs);
        let r = &relocs[0];
        assert_eq!((r.address, r.kind.as_str(), r.symbol.as_deref(), r.addend), (0x401000, "R_X86_64_64", Some("foo"), 0x10));
    }

    #[test]
    fn malformedElfHeadersDoNotPanic() {
        let mut data = vec![0u8; 0x80];
        data[0..4].copy_from_slice(b"ELF");
        data[4] = 2;
        data[5] = 1;
        let parsed = Parsed { format: "ELF 64".into(), arch: "x86-64".into(), bits: 64, endian: "little".into(), ..Default::default() };
        put64be(&mut data, 0x28, u64::MAX - 8);
        put16be(&mut data, 0x3a, 64);
        put16be(&mut data, 0x3c, 16);
        put64be(&mut data, 0x20, u64::MAX - 8);
        put16be(&mut data, 0x36, 56);
        put16be(&mut data, 0x38, 16);
        let _ = elfRelocs(&data, &parsed);
        let _ = elfDynRelocs(&data, &parsed);
    }
}
