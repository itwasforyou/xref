use crate::bin::{Parsed, Symbol};
use crate::util::hash::entropy;
use crate::util::types::{Export, Import, Reloc, Section};

const MAX_SECTIONS: usize = 8192;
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

fn u32le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *data.get(off)?,
        *data.get(off + 1)?,
        *data.get(off + 2)?,
        *data.get(off + 3)?,
    ]))
}

fn u64le(data: &[u8], off: usize) -> Option<u64> {
    let mut b = [0u8; 8];

    for i in 0..8 {
        b[i] = *data.get(off + i)?;
    }

    Some(u64::from_le_bytes(b))
}

fn cstr(data: &[u8], off: usize, max: usize) -> String {
    if off >= data.len() {
        return String::new();
    }

    let slice = &data[off..(off + max).min(data.len())];
    let len = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());

    String::from_utf8_lossy(&slice[..len]).to_string()
}

fn fixedName(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());

    String::from_utf8_lossy(&bytes[..len]).to_string()
}

pub fn isMacho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    matches!(&data[0..4], b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce" | b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca")
}

fn sliceData(data: &[u8]) -> &[u8] {
    if data.len() < 8 {
        return data;
    }

    let isBig = &data[0..4] == b"\xca\xfe\xba\xbe";
    let isLittle = &data[0..4] == b"\xbe\xba\xfe\xca";

    if !isBig && !isLittle {
        return data;
    }

    let read = |off: usize| -> u32 {
        let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
        if isBig { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
    };

    let count = read(4) as usize;

    for i in 0..count.min(32) {
        let pos = 8 + i * 20;
        if pos + 20 > data.len() {
            break;
        }

        let cpu = read(pos);
        let off = read(pos + 8) as usize;
        let size = read(pos + 12) as usize;

        if (cpu == 0x01000007 || cpu == 0x0100000c) && off.checked_add(size).map_or(false, |end| end <= data.len()) {
            return &data[off..off + size];
        }
    }

    data
}

fn readUleb(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0;

    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;

        if b & 0x80 == 0 {
            return Some(result);
        }

        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

pub fn parse(data: &[u8]) -> Result<Parsed, String> {
    let data = sliceData(data);

    if data.len() < 32 {
        return Err("Truncated Mach-O header.".into());
    }

    let magic = &data[0..4];
    let (is64, be) = match magic {
        b"\xcf\xfa\xed\xfe" => (true, false),
        b"\xce\xfa\xed\xfe" => (false, false),
        b"\xfe\xed\xfa\xcf" => (true, true),
        b"\xfe\xed\xfa\xce" => (false, true),
        _ => return Err("Unsupported Mach-O format.".into()),
    };

    if be {
        return Err("Big-endian Mach-O is not supported yet.".into());
    }

    let cpu = u32le(data, 4).unwrap_or(0);
    let (arch, bits) = match cpu {
        0x01000007 => ("x86-64", 64u8),
        7 => ("x86", 32),
        0x0100000c => ("arm64", 64),
        12 => ("arm", 32),
        0x01000012 => ("ppc64", 64),
        _ => ("unknown", if is64 { 64 } else { 32 }),
    };

    let fileType = u32le(data, 12).unwrap_or(0);
    let ncmds = u32le(data, 16).unwrap_or(0) as usize;
    let flags = u32le(data, 24).unwrap_or(0);
    let headerSize = if is64 { 32 } else { 28 };

    let mut sections: Vec<Section> = Vec::new();
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut imports: Vec<Import> = Vec::new();
    let mut exports: Vec<Export> = Vec::new();
    let mut relocations: Vec<Reloc> = Vec::new();
    let mut relocSects: Vec<(u64, u32, u32)> = Vec::new();
    let mut libraries: Vec<String> = Vec::new();
   

    let mut textVmaddr: u64 = 0;
    let mut entryOff: Option<u64> = None;
    let mut symtab: Option<(u32, u32, u32, u32)> = None;
    let mut indirectOff = 0u32;
    let mut indirectCount = 0u32;
    let mut funcStartsRange: Option<(u32, u32)> = None;
    let mut nlist: Vec<(u32, u8, u8, u16, u64)> = Vec::new();
    let mut strOff = 0u32;
    let mut strSize = 0u32;

    let mut cmdPos = headerSize;
    let mut segmentSections: Vec<(String, String, u64, u64, u32, u32, i32, u32)> = Vec::new();

    for _ in 0..ncmds.min(10000) {
        if cmdPos + 8 > data.len() {
            break;
        }

        let cmd = u32le(data, cmdPos).unwrap_or(0);
        let cmdSize = u32le(data, cmdPos + 4).unwrap_or(8) as usize;

        if cmdSize < 8 || cmdPos.checked_add(cmdSize).map_or(true, |end| end > data.len()) {
            break;
        }

        match cmd {
            0x19 => {
                if cmdPos + 72 <= data.len() {
                    let segname = fixedName(&data[cmdPos + 8..cmdPos + 24]);
                    let vmaddr = u64le(data, cmdPos + 24).unwrap_or(0);
                    let initprot = u32le(data, cmdPos + 60).unwrap_or(0) as i32;
                    let nsects = u32le(data, cmdPos + 64).unwrap_or(0) as usize;

                    if segname == "__TEXT" && textVmaddr == 0 {
                        textVmaddr = vmaddr;
                    }

                    let mut sp = cmdPos + 72;

                    for _ in 0..nsects.min(MAX_SECTIONS) {
                        if segmentSections.len() >= MAX_SECTIONS || sp + 80 > cmdPos + cmdSize {
                            break;
                        }

                        let sectname = fixedName(&data[sp..sp + 16]);
                        let sseg = fixedName(&data[sp + 16..sp + 32]);
                        let addr = u64le(data, sp + 32).unwrap_or(0);
                        let size = u64le(data, sp + 40).unwrap_or(0);
                        let offset = u32le(data, sp + 48).unwrap_or(0);
                        let reloff = u32le(data, sp + 56).unwrap_or(0);
                        let nreloc = u32le(data, sp + 60).unwrap_or(0);
                        let sflags = u32le(data, sp + 64).unwrap_or(0);
                        let reserved1 = u32le(data, sp + 68).unwrap_or(0);

                        if nreloc > 0 && reloff > 0 {
                            relocSects.push((addr, reloff, nreloc));
                        }

                        segmentSections.push((
                            sectname,
                            sseg,
                            addr,
                            size,
                            offset,
                            initprot as u32,
                            reserved1 as i32,
                            sflags,
                        ));

                        sp += 80;
                    }
                }
            }
            0x1 => {
                if cmdPos + 56 <= data.len() {
                    let segname = fixedName(&data[cmdPos + 8..cmdPos + 24]);
                    let vmaddr = u32le(data, cmdPos + 24).unwrap_or(0) as u64;
                    let initprot = u32le(data, cmdPos + 44).unwrap_or(0) as i32;
                    let nsects = u32le(data, cmdPos + 48).unwrap_or(0) as usize;

                    if segname == "__TEXT" && textVmaddr == 0 {
                        textVmaddr = vmaddr;
                    }

                    let mut sp = cmdPos + 56;

                    for _ in 0..nsects.min(MAX_SECTIONS) {
                        if segmentSections.len() >= MAX_SECTIONS || sp + 68 > cmdPos + cmdSize || sp + 68 > data.len() {
                            break;
                        }

                        let sectname = fixedName(&data[sp..sp + 16]);
                        let sseg = fixedName(&data[sp + 16..sp + 32]);
                        let addr = u32le(data, sp + 32).unwrap_or(0) as u64;
                        let size = u32le(data, sp + 36).unwrap_or(0) as u64;
                        let offset = u32le(data, sp + 40).unwrap_or(0);
                        let reloff = u32le(data, sp + 48).unwrap_or(0);
                        let nreloc = u32le(data, sp + 52).unwrap_or(0);
                        let sflags = u32le(data, sp + 56).unwrap_or(0);
                        let reserved1 = u32le(data, sp + 60).unwrap_or(0);

                        if nreloc > 0 && reloff > 0 {
                            relocSects.push((addr, reloff, nreloc));
                        }

                        segmentSections.push((
                            sectname,
                            sseg,
                            addr,
                            size,
                            offset,
                            initprot as u32,
                            reserved1 as i32,
                            sflags,
                        ));

                        sp += 68;
                    }
                }
            }
            0x80000028 => {
                if cmdPos + 16 <= data.len() {
                    entryOff = u64le(data, cmdPos + 8);
                }
            }
            0x2 => {
                if cmdPos + 24 <= data.len() {
                    symtab = Some((
                        u32le(data, cmdPos + 8).unwrap_or(0),
                        u32le(data, cmdPos + 12).unwrap_or(0),
                        u32le(data, cmdPos + 16).unwrap_or(0),
                        u32le(data, cmdPos + 20).unwrap_or(0),
                    ));
                }
            }
            0xb => {
                if cmdPos + 88 <= data.len() {
                    indirectOff = u32le(data, cmdPos + 56).unwrap_or(0);
                    indirectCount = u32le(data, cmdPos + 60).unwrap_or(0);
                }
            }
            0x26 => {
                if cmdPos + 16 <= data.len() {
                    funcStartsRange = Some((
                        u32le(data, cmdPos + 8).unwrap_or(0),
                        u32le(data, cmdPos + 12).unwrap_or(0),
                    ));
                }
            }
            0xc | 0x80000018 | 0x8000001f | 0x80000023 | 0x20 | 0xd => {
                if cmdPos + 12 <= data.len() {
                    let namePos = u32le(data, cmdPos + 8).unwrap_or(0) as usize;
                    if namePos > 0 {
                        let name = cstr(data, cmdPos + namePos, 512);
                        if cmd != 0xd && !name.is_empty() && !libraries.contains(&name) {
                            libraries.push(name);
                        }
                    }
                }
            }
            _ => {}
        }

        cmdPos += cmdSize;
    }

    if let Some((so, sn, sto, sts)) = symtab {
        strOff = sto;
        strSize = sts;
        let ent = if is64 { 16 } else { 12 };

        for i in 0..(sn as usize).min(400000) {
            let Some(pos) = tablePos(so as u64, i, ent as u64, data.len()) else {
                break;
            };

            let strx = u32le(data, pos).unwrap_or(0);
            let nType = *data.get(pos + 4).unwrap_or(&0);
            let nSect = *data.get(pos + 5).unwrap_or(&0);
            let nDesc = u16::from_le_bytes([
                *data.get(pos + 6).unwrap_or(&0),
                *data.get(pos + 7).unwrap_or(&0),
            ]);
            let value = if is64 { u64le(data, pos + 8).unwrap_or(0) } else { u32le(data, pos + 8).unwrap_or(0) as u64 };
            nlist.push((strx, nType, nSect, nDesc, value));
        }
    }

    let symName = |strx: u32| -> String {
        if strx as u64 >= strSize as u64 {
            return String::new();
        }

        cstr(data, strOff as usize + strx as usize, 1024)
    };
    let relocType = |t: u32| -> &'static str {
        match arch {
            "x86-64" => match t {
                0 => "X86_64_RELOC_UNSIGNED",
                1 => "X86_64_RELOC_SIGNED",
                2 => "X86_64_RELOC_BRANCH",
                3 => "X86_64_RELOC_GOT_LOAD",
                4 => "X86_64_RELOC_GOT",
                5 => "X86_64_RELOC_SUBTRACTOR",
                6 => "X86_64_RELOC_SIGNED_1",
                7 => "X86_64_RELOC_SIGNED_2",
                8 => "X86_64_RELOC_SIGNED_4",
                _ => "X86_64_RELOC_UNKNOWN",
            },
            "arm64" => match t {
                0 => "ARM64_RELOC_UNSIGNED",
                1 => "ARM64_RELOC_SUBTRACTOR",
                2 => "ARM64_RELOC_BRANCH26",
                3 => "ARM64_RELOC_PAGE21",
                4 => "ARM64_RELOC_PAGEOFF12",
                5 => "ARM64_RELOC_GOT_LOAD_PAGE21",
                6 => "ARM64_RELOC_GOT_LOAD_PAGEOFF12",
                7 => "ARM64_RELOC_POINTER_TO_GOT",
                8 => "ARM64_RELOC_TLVP_LOAD_PAGE21",
                9 => "ARM64_RELOC_TLVP_LOAD_PAGEOFF12",
                10 => "ARM64_RELOC_ADDEND",
                11 => "ARM64_RELOC_AUTHENTICATED_POINTER",
                _ => "ARM64_RELOC_UNKNOWN",
            },
            "x86" => match t {
                0 => "GENERIC_RELOC_VANILLA",
                1 => "GENERIC_RELOC_PAIR",
                2 => "GENERIC_RELOC_SECTDIFF",
                3 => "GENERIC_RELOC_PB_LA_PTR",
                4 => "GENERIC_RELOC_LOCAL_SECTDIFF",
                5 => "GENERIC_RELOC_TLV",
                _ => "GENERIC_RELOC_UNKNOWN",
            },
            _ => "MACHO_RELOC_UNKNOWN",
        }
    };

    for (sectAddr, reloff, nreloc) in relocSects {
        for i in 0..(nreloc as usize).min(200000) {
            let Some(p) = tablePos(reloff as u64, i, 8, data.len()) else {
                break;
            };

            let rAddress = u32le(data, p).unwrap_or(0);
            let rInfo = u32le(data, p + 4).unwrap_or(0);

            if rAddress & 0x80000000 != 0 {
                let rType = (rAddress >> 24) & 0xf;
                let off = (rAddress & 0x00ff_ffff) as u64;
                let addend = u32le(data, p + 4).unwrap_or(0) as i64;
                relocations.push(Reloc {
                    address: sectAddr.wrapping_add(off),
                    kind: relocType(rType).into(),
                    symbol: None,
                    addend,
                });
                continue;
            }

            let symbolNum = rInfo & 0x00ff_ffff;
            let isExtern = (rInfo >> 27) & 1 != 0;
            let rType = (rInfo >> 28) & 0xf;
            let symbol = if isExtern {
                nlist.get(symbolNum as usize).map(|(strx, ..)| symName(*strx)).filter(|s| !s.is_empty())
            } else {
                None
            };
            relocations.push(Reloc {
                address: sectAddr.wrapping_add(rAddress as u64),
                kind: relocType(rType).into(),
                symbol,
                addend: 0,
            });
        }
    }

    let indirect: Vec<u32> = (0..indirectCount.min(200000) as usize)
        .filter_map(|i| tablePos(indirectOff as u64, i, 4, data.len()).and_then(|p| u32le(data, p)))
        .collect();

    let libOrdinal = |ord: u16| -> String {
        let idx = (ord >> 8) as usize;
        if idx >= 1 && idx <= libraries.len() {
            libraries[idx - 1].clone()
        } else {
            "external".into()
        }
    };

    let mut entropyBudget = ENTROPY_BUDGET;

    for (sectname, sseg, addr, size, offset, prot, reserved1, sflags) in &segmentSections {
        // Object files (MH_OBJECT) place the first section (__TEXT,__text) at address 0.
        if *size == 0 || (*addr == 0 && fileType != 1) {
            continue;
        }

        let sectType = sflags & 0xff;
        let zerofill = sectType == 1 || sectType == 0xc;
        // The __TEXT segment is mapped r-x even for data sections such as __const and
        // __cstring, so mark only real instruction sections as executable.
        let exec = sflags & 0x8000_0400 != 0
            || matches!(sectname.as_str(), "__text" | "__stubs" | "__stub_helper" | "__textcoal_nt" | "__StaticInit");
        // Object files carry no real protection bits (their segment is usually rwx),
        // so use the segment name to decide which sections are writable data.
        let write = if fileType == 1 {
            zerofill || matches!(sseg.as_str(), "__DATA" | "__DATA_CONST" | "__DATA_DIRTY" | "__OBJC")
        } else {
            prot & 2 != 0
        };
        let raw = if zerofill { &[][..] } else { rawSlice(data, *offset as u64, *size) };

        let kind = if exec { "code" } else if zerofill { "bss" } else if sectType == 2 || sectname.starts_with("__cstring") || sectname.starts_with("__const") { "rodata" } else if write { "data" } else { "rodata" };
        sections.push(Section {
            name: format!("{},{}", sseg, sectname),
            kind: kind.into(),
            address: *addr,
            size: *size,
            offset: *offset as u64,
            rawSize: raw.len() as u64,
            readable: true,
            writable: write,
            executable: exec,
            entropy: sectionEntropy(raw, &mut entropyBudget),
        });

        if sectType == 6 || sectType == 7 {
            let step = if is64 { 8u64 } else { 4u64 };
            let available = indirect.len().saturating_sub(*reserved1 as usize);
            let count = (size / step).min(available as u64);

            for i in 0..count {
                let idxPos = (*reserved1 as usize).saturating_add(i as usize);
                let Some(&ind) = indirect.get(idxPos) else {
                    continue;
                };

                if ind == 0x80000000 || ind == 0x40000000 || ind == 0x80000001 {
                    continue;
                }

                if let Some((strx, nType, _, nDesc, _)) = nlist.get(ind as usize) {
                    if nType & 0x0e == 0 {
                        let name = symName(*strx);

                        if !name.is_empty() {
                            let module = libOrdinal(*nDesc);
                            imports.push(Import {
                                module,
                                name,
                                address: addr.wrapping_add(i.wrapping_mul(step)),
                                ordinal: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let mut textBase = sections.iter().filter(|s| s.kind == "code").map(|s| s.address).min().unwrap_or(textVmaddr).min(if textVmaddr != 0 { textVmaddr } else { u64::MAX });

    if textBase == 0 || textBase == u64::MAX {
        textBase = textVmaddr;
    }

    for (strx, nType, nSect, _, value) in &nlist {
        if nType & 0xe0 != 0 {
            continue;
        }

        let kind = nType & 0x0e;
        let name = symName(*strx);

        if name.is_empty() || name.starts_with("ltmp") || name.starts_with("L") && kind != 0x0e {
            continue;
        }

        if kind == 0 {
            continue;
        }

        if kind == 0x0e {
            let sect = sections.get(nSect.saturating_sub(1) as usize);
            let isExec = sect.map(|s| s.executable).unwrap_or(false);
            let isExternal = nType & 0x01 != 0;

            if isExec && (*value != 0 || fileType == 1) {
                let size = 0;
                symbols.push(Symbol {
                    name: name.clone(),
                    address: *value,
                    size,
                    kind: "func".into(),
                    source: "symbol".into(),
                });
                if isExternal {
                    exports.push(Export {
                        name: format!("_{}", name.trim_start_matches('_')),
                        address: *value,
                        ordinal: exports.len() as u32 + 1,
                        forward: None,
                    });
                }
            }
        }
    }

    if let Some((off, size)) = funcStartsRange {
        if off > 0 && (off as usize) < data.len() {
            let end = (off as usize + size as usize).min(data.len());
            let slice = &data[off as usize..end];
            let mut p = 0usize;
            let mut acc: u64 = 0;

            while p < slice.len() {
                let Some(delta) = readUleb(slice, &mut p) else {
                    break;
                };

                if delta == 0 {
                    break;
                }

                acc = acc.wrapping_add(delta);
                let addr = textBase.wrapping_add(acc);

                if !symbols.iter().any(|s| s.address == addr) {
                    symbols.push(Symbol {
                        name: format!("sub_{:x}", addr),
                        address: addr,
                        size: 0,
                        kind: "func".into(),
                        source: "funcstart".into(),
                    });
                }
            }
        }
    }

    let headerEnd = sections.iter().map(|s| s.offset).filter(|o| *o > 0).min().unwrap_or(headerSize as u64);

    if headerEnd > headerSize as u64 && textVmaddr != 0 {
        let rawSize = headerEnd.min(data.len() as u64);

        sections.push(Section {
            name: "Headers".into(),
            kind: "header".into(),
            address: textVmaddr,
            size: rawSize,
            offset: 0,
            rawSize,
            readable: true,
                            writable: false,
                executable: false,
                entropy: sectionEntropy(&data[..rawSize as usize], &mut entropyBudget),
            });
        }

    sections.sort_by_key(|s| s.address);
    imports.sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));
    imports.dedup_by(|a, b| a.name == b.name && a.address == b.address);
    exports.sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));
    exports.dedup_by(|a, b| a.name == b.name && a.address == b.address);

    for (i, e) in exports.iter_mut().enumerate() {
        e.ordinal = i as u32 + 1;
    }

    symbols.sort_by(|a, b| a.address.cmp(&b.address));
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
    relocations.sort_by(|a, b| a.address.cmp(&b.address).then(a.kind.cmp(&b.kind)));
    relocations.dedup_by(|a, b| a.address == b.address && a.kind == b.kind && a.symbol == b.symbol);

    let entry = entryOff.map(|off| textBase.wrapping_add(off)).unwrap_or_else(|| symbols.iter().find(|s| s.name == "_main" || s.name == "start").map(|s| s.address).unwrap_or(0));

    let mut protections = Vec::new();

    if flags & 0x200000 != 0 {
        protections.push("PIE".to_string());
    }

    if flags & 0x20000 == 0 {
        protections.push("NX".to_string());
    }

    if flags & 0x1000000 != 0 {
        protections.push("No heap exec".to_string());
    }

    let mut compiler = "Unknown".to_string();

    if data.windows(5).any(|w| w == b"clang") {
        compiler = "Clang".into();
    } else if data.windows(5).any(|w| w == b"swift") {
        compiler = "Swift".into();
    } else if data.windows(5).any(|w| w == b"rustc") {
        compiler = "Rust".into();
    }

    let debugInfo = if sections.iter().any(|s| s.name.contains("__DWARF")) || !symbols.is_empty() { "Symbols".to_string() } else { String::new() };

    let subsystem = match fileType {
        2 => "Mach-O executable",
        6 => "Mach-O dynamic library",
        8 => "Mach-O bundle",
        _ => "Mach-O",
    }.to_string();

    Ok(Parsed {
        format: if is64 {
            "Mach-O 64".into()
        } else {
            "Mach-O 32".into()
        },
        arch: arch.into(),
        bits,
        endian: "little".into(),
        entry,
        imageBase: textVmaddr,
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
        ehFrame: Vec::new(),
        relocations,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn putName(b: &mut [u8], off: usize, s: &str) {
        b[off..off + s.len()].copy_from_slice(s.as_bytes());
    }

    fn syntheticMacho(cpu: u32, relocInfo: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x420];
        b[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        put32(&mut b, 4, cpu);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 2);
        put32(&mut b, 20, 176);

        let seg = 32usize;
        put32(&mut b, seg, 0x19);
        put32(&mut b, seg + 4, 152);
        putName(&mut b, seg + 8, "__TEXT");
        put64(&mut b, seg + 24, 0x1_0000_0000);
        put64(&mut b, seg + 32, 0x1000);
        put64(&mut b, seg + 40, 0);
        put64(&mut b, seg + 48, 0x400);
        put32(&mut b, seg + 56, 7);
        put32(&mut b, seg + 60, 7);
        put32(&mut b, seg + 64, 1);

        let sec = seg + 72;
        putName(&mut b, sec, "__text");
        putName(&mut b, sec + 16, "__TEXT");
        put64(&mut b, sec + 32, 0x1_0000_0000);
        put64(&mut b, sec + 40, 0x10);
        put32(&mut b, sec + 48, 0x400);
        put32(&mut b, sec + 52, 2);
        put32(&mut b, sec + 56, 0x300);
        put32(&mut b, sec + 60, 1);
        put32(&mut b, sec + 64, 0x8000_0400);

        let sym = 184usize;
        put32(&mut b, sym, 2);
        put32(&mut b, sym + 4, 24);
        put32(&mut b, sym + 8, 0x200);
        put32(&mut b, sym + 12, 1);
        put32(&mut b, sym + 16, 0x220);
        put32(&mut b, sym + 20, 0x20);

        put32(&mut b, 0x200, 1);
        b[0x204] = 0x0f;
        b[0x205] = 1;
        put64(&mut b, 0x208, 0x1_0000_0000);
        b[0x221..0x226].copy_from_slice(b"_foo\0");

        put32(&mut b, 0x300, 4);
        put32(&mut b, 0x304, relocInfo);
        b[0x400] = 0xc3;
        b
    }

    #[test]
    fn parsesRelocationsAndSymbols() {
        let p = parse(&syntheticMacho(0x01000007, 0x2D00_0000)).unwrap();
        assert_eq!((p.arch.as_str(), p.bits), ("x86-64", 64));
        assert_eq!(p.relocations.len(), 1);
        let r = &p.relocations[0];
        assert_eq!((r.address, r.kind.as_str(), r.symbol.as_deref()), (0x1_0000_0004, "X86_64_RELOC_BRANCH", Some("_foo")));
        assert!(p.symbols.iter().any(|s| s.name == "_foo" && s.address == 0x1_0000_0000));

        let a = parse(&syntheticMacho(0x0100000c, 0x3D00_0000)).unwrap();
        assert_eq!((a.arch.as_str(), a.relocations[0].kind.as_str(), a.relocations[0].symbol.as_deref()), ("arm64", "ARM64_RELOC_PAGE21", Some("_foo")));
    }

    #[test]
    fn parses32BitSegmentsAndSections() {
        let mut b = vec![0u8; 0x220];
        b[0..4].copy_from_slice(&[0xce, 0xfa, 0xed, 0xfe]);
        put32(&mut b, 4, 7);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 1);
        put32(&mut b, 20, 124);
        put32(&mut b, 24, 0);

        let seg = 28usize;
        put32(&mut b, seg, 0x1);
        put32(&mut b, seg + 4, 124);
        putName(&mut b, seg + 8, "__TEXT");
        put32(&mut b, seg + 24, 0x1000);
        put32(&mut b, seg + 28, 0x1000);
        put32(&mut b, seg + 32, 0);
        put32(&mut b, seg + 36, 0x200);
        put32(&mut b, seg + 40, 7);
        put32(&mut b, seg + 44, 7);
        put32(&mut b, seg + 48, 1);

        let sec = seg + 56;
        putName(&mut b, sec, "__text");
        putName(&mut b, sec + 16, "__TEXT");
        put32(&mut b, sec + 32, 0x1000);
        put32(&mut b, sec + 36, 0x10);
        put32(&mut b, sec + 40, 0x200);
        put32(&mut b, sec + 44, 2);
        put32(&mut b, sec + 56, 0x8000_0400);
        b[0x200] = 0xc3;

        let p = parse(&b).unwrap();
        assert_eq!((p.format.as_str(), p.arch.as_str(), p.bits), ("Mach-O 32", "x86", 32));
        assert_eq!(p.imageBase, 0x1000);
        let text = p.sections.iter().find(|s| s.kind == "code").expect("code section");
        assert_eq!((text.name.as_str(), text.kind.as_str(), text.address, text.size, text.offset), ("__TEXT,__text", "code", 0x1000, 0x10, 0x200));
        assert!(text.executable && text.rawSize == 0x10);
        assert!(p.sections.iter().any(|s| s.kind == "header" && s.offset == 0));
    }

    #[test]
    fn relocationAwareDisassemblyUsesMachoRelocs() {
        let mut b = syntheticMacho(0x01000007, 0x2D00_0000);
        b[0x400..0x406].copy_from_slice(&[0xe8, 0, 0, 0, 0, 0xc3]);
        put32(&mut b, 0x300, 1);
        let parsed = parse(&b).unwrap();
        let r = &parsed.relocations[0];
        assert_eq!((r.address, r.kind.as_str(), r.symbol.as_deref()), (0x1_0000_0001, "X86_64_RELOC_BRANCH", Some("_foo")));

        let s = crate::session::Session::fromBytes("a.out", "a.out", b).unwrap();
        let page = s.disasm(0x1_0000_0000, 4);
        let call = page.items.iter().find(|l| l.mnemonic == "call").expect("call line");
        assert_eq!(call.symbol.as_deref(), Some("foo"));
        assert_eq!(s.relocations().first().and_then(|r| r.symbol.as_deref()), Some("_foo"));
    }
}
