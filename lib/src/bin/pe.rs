use crate::bin::{Parsed, Symbol};
use crate::util::hash::entropy;
use crate::util::types::{Export, Import, Section};

const MAX_SECTIONS: usize = 4096;
const MAX_IMPORTS: usize = 200_000;
const ENTROPY_BUDGET: usize = 64 * 1024 * 1024;

fn sectionEntropy(raw: &[u8], budget: &mut usize) -> f32 {
    if raw.len() > *budget {
        return 0.0;
    }

    *budget -= raw.len();
    (entropy(raw) * 100.0).round() / 100.0
}

fn u16le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(off)?, *data.get(off + 1)?]))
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

    let end = (off + max).min(data.len());
    let slice = &data[off..end];
    let len = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());

    String::from_utf8_lossy(&slice[..len]).to_string()
}

fn archName(machine: u16) -> (&'static str, u8) {
    match machine {
        0x14c => ("x86", 32),
        0x8664 => ("x86-64", 64),
        0xaa64 => ("arm64", 64),
        0x1c0 | 0x1c2 | 0x1c4 => ("arm", 32),
        0x200 => ("ia64", 64),
        0x5064 => ("riscv64", 64),
        0x5128 => ("riscv32", 32),
        _ => ("unknown", 64),
    }
}

fn findBytes(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w == needle)
}

fn detectCompiler(data: &[u8]) -> String {
    let headEnd = data.len().min(0x100000);
    let head = &data[..headEnd];

    if findBytes(head, b"UPX!") {
        return "UPX packed".into();
    }

    if findBytes(head, b"Go build ID") || findBytes(head, b"go1.") {
        return "Go".into();
    }

    if findBytes(head, b"rustc") || findBytes(head, b"rust_eh_personality") {
        return "Rust".into();
    }

    if findBytes(head, b"GCC: (") {
        return "GCC".into();
    }

    if findBytes(head, b"clang version") {
        return "Clang".into();
    }

    if findBytes(head, b"Rich") || findBytes(head, b"RSDS") {
        return "MSVC".into();
    }

    if findBytes(head, b".NET Framework") || findBytes(head, b"mscoree.dll") {
        return ".NET".into();
    }

    "Unknown".into()
}

pub fn parse(data: &[u8]) -> Result<Parsed, String> {
    if data.len() < 0x40 {
        return Err("Truncated DOS header.".into());
    }

    let peOff = u32le(data, 0x3c).ok_or("Bad DOS header.")? as usize;

    if peOff.checked_add(24).map_or(true, |end| end > data.len()) || &data[peOff..peOff + 4] != b"PE\0\0" {
        return Err("Missing PE signature.".into());
    }

    let coff = peOff + 4;
    let machine = u16le(data, coff).ok_or("Bad COFF header.")?;
    let numSections = u16le(data, coff + 2).ok_or("Bad COFF header.")? as usize;
    let timestamp = u32le(data, coff + 4).unwrap_or(0);
    let optSize = u16le(data, coff + 16).ok_or("Bad COFF header.")? as usize;
    let characteristics = u16le(data, coff + 18).unwrap_or(0);
    let opt = coff + 20;

    if optSize < 2 || opt.checked_add(optSize).map_or(true, |end| end > data.len()) {
        return Err("Truncated optional header.".into());
    }

    let magic = u16le(data, opt).ok_or("Bad optional header magic.")?;
    let pe64 = match magic {
        0x10b => false,
        0x20b => true,
        _ => return Err("Unknown PE optional header.".into()),
    };

    let (arch, bits) = archName(machine);
    let entryRva = u32le(data, opt + 16).unwrap_or(0) as u64;
    let (imageBase, dirsStart, numDirsOff) = if pe64 {(
        u64le(data, opt + 24).unwrap_or(0),
        opt + 112,
        opt + 108,
    )} else {(
        u32le(data, opt + 28).unwrap_or(0) as u64,
        opt + 96,
        opt + 92,
    )};

    let sizeOfHeaders = u32le(data, opt + 60).unwrap_or(0) as u64;
    let subsystemId = u16le(data, opt + 68).unwrap_or(0);
    let dllChars = u16le(data, opt + 70).unwrap_or(0);
    let numDirs = u32le(data, numDirsOff).unwrap_or(0).min(16) as usize;
    let mut dirs = vec![(0u32, 0u32); 16];

    for i in 0..numDirs {
        let pos = dirsStart + i * 8;
        if pos + 8 <= opt + optSize {
            dirs[i] = (
                u32le(data, pos).unwrap_or(0),
                u32le(data, pos + 4).unwrap_or(0),
            );
        }
    }

    let subsystem = match subsystemId {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows console",
        7 => "POSIX console",
        9 => "Windows CE",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM",
        16 => "Windows boot application",
        _ => "Unknown",
    }.to_string();

    let secTable = opt + optSize;
    let sectionCount = numSections.min(MAX_SECTIONS);
    let truncatedSections = numSections > sectionCount;

    if secTable.checked_add(sectionCount * 40).map_or(true, |end| end > data.len()) {
        return Err("Truncated section table.".into());
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut rawSecs = Vec::new();
    let mut entropyBudget = ENTROPY_BUDGET;

    for i in 0..sectionCount {
        let pos = secTable + i * 40;
        let rawName = &data[pos..pos + 8];
        let nameLen = rawName.iter().position(|b| *b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&rawName[..nameLen]).to_string();
        let virtualSize = u32le(data, pos + 8).unwrap_or(0) as u64;
        let virtualAddress = u32le(data, pos + 12).unwrap_or(0) as u64;
        let rawSize = u32le(data, pos + 16).unwrap_or(0) as u64;
        let rawPtr = u32le(data, pos + 20).unwrap_or(0) as u64;
        let chars = u32le(data, pos + 36).unwrap_or(0);
        let readable = chars & 0x40000000 != 0;
        let writable = chars & 0x80000000 != 0;
        let executable = chars & 0x20000000 != 0;
        let rawStart = usize::try_from(rawPtr).unwrap_or(usize::MAX);
        let rawEnd = rawStart.saturating_add(usize::try_from(rawSize).unwrap_or(usize::MAX)).min(data.len());
        let rawData: &[u8] = if rawStart < rawEnd { &data[rawStart..rawEnd] } else { &[] };

        let kind = if executable { "code" } else if writable { if rawSize == 0 { "bss" } else { "data" } } else if chars & 0x40 != 0 || name.starts_with(".rdata") || name == ".text" { "rodata" } else { "other" };
        let size = virtualSize.max(rawSize);
        let section = Section {
            name: name.clone(),
            kind: kind.into(),
            address: imageBase.wrapping_add(virtualAddress),
            size,
            offset: rawPtr,
            rawSize: rawData.len() as u64,
            readable: readable || executable,
            writable,
            executable,
            entropy: sectionEntropy(rawData, &mut entropyBudget),
        };
        rawSecs.push((virtualAddress, virtualSize, rawPtr, rawSize));

        sections.push(section);
    }

    let rvaToOff = |rva: u64| -> Option<usize> {
        if rva == 0 {
            return None;
        }

        if rva < sizeOfHeaders && rva < data.len() as u64 {
            return Some(rva as usize);
        }

        for (va, vsize, rawPtr, rawSize) in &rawSecs {
            let span = (*vsize).max(*rawSize);
            if rva >= *va && rva - *va < span {
                let delta = rva - *va;
                if delta < *rawSize {
                    if let Some(pos) = rawPtr.checked_add(delta).filter(|pos| *pos < data.len() as u64) {
                        return Some(pos as usize);
                    }
                }

                return None;
            }
        }

        None
    };

    let mut imports: Vec<Import> = Vec::new();

    if dirs[1].0 != 0 {
        let mut descOff = match rvaToOff(dirs[1].0 as u64) {
            Some(v) => v,
            None => data.len(),
        };

        for _ in 0..8192 {
            if imports.len() >= MAX_IMPORTS {
                break;
            }

            if descOff + 20 > data.len() {
                break;
            }

            let ilt = u32le(data, descOff).unwrap_or(0) as u64;
            let nameRva = u32le(data, descOff + 12).unwrap_or(0) as u64;
            let iat = u32le(data, descOff + 16).unwrap_or(0) as u64;

            if ilt == 0 && nameRva == 0 && iat == 0 {
                break;
            }

            let module = match rvaToOff(nameRva) {
                Some(off) => cstr(data, off, 256),
                None => String::new(),
            };

            if module.is_empty() {
                break;
            }

            let lookupRva = if ilt != 0 { ilt } else { iat };
            let mut thunkOff = rvaToOff(lookupRva).unwrap_or(data.len());
            let step = if pe64 { 8 } else { 4 };

            for idx in 0..65536u64 {
                if imports.len() >= MAX_IMPORTS {
                    break;
                }

                if thunkOff + step > data.len() {
                    break;
                }

                let value = if pe64 { u64le(data, thunkOff).unwrap_or(0) } else { u32le(data, thunkOff).unwrap_or(0) as u64 };

                if value == 0 {
                    break;
                }

                let slot = imageBase.wrapping_add(iat).wrapping_add(idx * step as u64);
                let ordinalFlag = if pe64 { 1u64 << 63 } else { 1u64 << 31 };

                if value & ordinalFlag != 0 {
                    let ordinal = (value & 0xffff) as u32;
                    imports.push(Import {
                        module: module.clone(),
                        name: format!("ord_{}", ordinal),
                        address: slot,
                        ordinal: Some(ordinal),
                    });
                } else if let Some(hnOff) = rvaToOff(value) {
                    let name = cstr(data, hnOff + 2, 512);
                    if !name.is_empty() {
                        imports.push(Import {
                            module: module.clone(),
                            name,
                            address: slot,
                            ordinal: None,
                        });
                    }
                }

                thunkOff += step;
            }

            descOff += 20;
        }
    }

    let mut exports: Vec<Export> = Vec::new();
    let exportStart = dirs[0].0 as u64;
    let exportEnd = exportStart + dirs[0].1 as u64;

    if exportStart != 0 {
        if let Some(expOff) = rvaToOff(exportStart) {
            if expOff + 40 <= data.len() {
                let ordBase = u32le(data, expOff + 16).unwrap_or(0);
                let numFuncs = u32le(data, expOff + 20).unwrap_or(0) as usize;
                let numNames = u32le(data, expOff + 24).unwrap_or(0) as usize;
                let funcsRva = u32le(data, expOff + 28).unwrap_or(0) as u64;
                let namesRva = u32le(data, expOff + 32).unwrap_or(0) as u64;
                let ordsRva = u32le(data, expOff + 36).unwrap_or(0) as u64;
                let funcsOff = rvaToOff(funcsRva);
                let namesOff = rvaToOff(namesRva);
                let ordsOff = rvaToOff(ordsRva);
                let safeFuncs = numFuncs.min(65536);
                let safeNames = numNames.min(65536);
                let mut named: Vec<(u32, String)> = Vec::new();

                if let (Some(no), Some(oo)) = (namesOff, ordsOff) {
                    for i in 0..safeNames {
                        let nameRva = u32le(data, no + i * 4).unwrap_or(0) as u64;
                        let ordIdx = u16le(data, oo + i * 2).unwrap_or(0xffff) as usize;
                        if ordIdx >= safeFuncs {
                            continue;
                        }

                        if let Some(off) = rvaToOff(nameRva) {
                            let name = cstr(data, off, 1024);
                            if !name.is_empty() {
                                named.push((ordIdx as u32, name));
                            }
                        }
                    }
                }

                if let Some(fo) = funcsOff {
                    let mut used = vec![false; safeFuncs];

                    for (ordIdx, name) in &named {
                        let idx = *ordIdx as usize;
                        if idx >= safeFuncs {
                            continue;
                        }

                        used[idx] = true;
                        let rva = u32le(data, fo + idx * 4).unwrap_or(0) as u64;
                        if rva == 0 {
                            continue;
                        }

                        let forward = if rva >= exportStart && rva < exportEnd { rvaToOff(rva).map(|off| cstr(data, off, 512)).filter(|s| !s.is_empty()) } else { None };
                        exports.push(Export {
                            name: name.clone(),
                            address: imageBase.wrapping_add(rva),
                            ordinal: ordBase.wrapping_add(idx as u32),
                            forward,
                        });
                    }

                    for idx in 0..safeFuncs {
                        if used[idx] {
                            continue;
                        }

                        let rva = u32le(data, fo + idx * 4).unwrap_or(0) as u64;
                        if rva == 0 {
                            continue;
                        }

                        let ordinal = ordBase.wrapping_add(idx as u32);
                        exports.push(Export {
                            name: format!("ord_{}", ordinal),
                            address: imageBase.wrapping_add(rva),
                            ordinal,
                            forward: None,
                        });
                    }
                }
            }
        }
    }

    exports.sort_by(|a, b| a.address.cmp(&b.address).then(a.name.cmp(&b.name)));

    let mut pdb = String::new();

    if dirs[6].0 != 0 {
        if let Some(dbOff) = rvaToOff(dirs[6].0 as u64) {
            let count = (dirs[6].1 / 28).min(64) as usize;

            for i in 0..count {
                let pos = dbOff + i * 28;
                if pos + 28 > data.len() {
                    break;
                }

                let dbType = u32le(data, pos + 12).unwrap_or(0);
                let ptrRaw = u32le(data, pos + 24).unwrap_or(0) as usize;
                if dbType == 2 && ptrRaw + 24 < data.len() && &data[ptrRaw..ptrRaw + 4] == b"RSDS" {
                    pdb = cstr(data, ptrRaw + 24, 512);
                    break;
                }
            }
        }
    }

    let mut compiler = detectCompiler(data);

    if dirs[14].1 > 0 {
        compiler = if compiler == "Unknown" { ".NET".into() } else { format!("{} / .NET", compiler) };
    }

    let mut protections = Vec::new();

    if dllChars & 0x40 != 0 {
        protections.push("ASLR".to_string());
    }

    if dllChars & 0x100 != 0 {
        protections.push("DEP".to_string());
    }

    if dllChars & 0x4000 != 0 {
        protections.push("CFG".to_string());
    }

    if dllChars & 0x400 == 0 {
        protections.push("SEH".to_string());
    }

    if dllChars & 0x80 != 0 {
        protections.push("Force integrity".to_string());
    }

    if dirs[4].0 != 0 && dirs[4].1 != 0 {
        protections.push("Signed".to_string());
    }

    if characteristics & 0x2000 != 0 {
        protections.push("DLL".to_string());
    }

    if sizeOfHeaders > 0 {
        let headerRaw = (sizeOfHeaders as usize).min(data.len());
        sections.insert(
            0,
            Section {
                name: "Headers".into(),
                kind: "header".into(),
                address: imageBase,
                size: sizeOfHeaders,
                offset: 0,
                rawSize: headerRaw as u64,
                readable: true,
                writable: false,
                executable: false,
                entropy: sectionEntropy(&data[..headerRaw], &mut entropyBudget),
            },
        );
    }

    sections.sort_by_key(|s| s.address);

    let mut libraries: Vec<String> = Vec::new();

    for imp in &imports {
        if !libraries.iter().any(|l| l.eq_ignore_ascii_case(&imp.module)) {
            libraries.push(imp.module.clone());
        }
    }

    let mut debugInfo = String::new();

    if !pdb.is_empty() {
        debugInfo = format!("PDB: {}", pdb);
    }

    let mut pdata: Vec<(u64, u64)> = Vec::new();

    if pe64 && dirs[3].0 != 0 && dirs[3].1 >= 12 {
        if let Some(exOff) = rvaToOff(dirs[3].0 as u64) {
            let count = (dirs[3].1 as usize / 12).min(200000);

            for i in 0..count {
                let pos = exOff + i * 12;
                if pos + 12 > data.len() { break; }
                let begin = u32le(data, pos).unwrap_or(0) as u64;
                let end = u32le(data, pos + 4).unwrap_or(0) as u64;

                if begin != 0 && end > begin {
                    pdata.push((imageBase.wrapping_add(begin), imageBase.wrapping_add(end)));
                }
            }
        }
    }

    let mut parsed = Parsed {
        format: if pe64 { "PE32+".into() } else { "PE32".into() },
        arch: arch.into(),
        bits,
        endian: "little".into(),
        entry: if entryRva != 0 {
            imageBase.wrapping_add(entryRva)
        } else {
            0
        },
        imageBase,
        subsystem,
        compiler,
        debugInfo,
        protections,
        libraries,
        sections,
        imports,
        exports,
        symbols: Vec::new(),
        functionStarts: Vec::new(),
        pdata,
        ehFrame: Vec::new(),
        relocations: Vec::new(),
        warnings: Vec::new(),
    };

    if timestamp > 0 {
        parsed.warnings.push(format!("PE timestamp: {}", timestamp));
    }

    if arch == "unknown" {
        parsed.warnings.push(format!("Unknown machine type 0x{:x}.", machine));
    }

    if truncatedSections {
        parsed.warnings.push(format!("Section table truncated to {} entries.", sectionCount));
    }

    for exp in &parsed.exports {
        if exp.forward.is_none() && parsed.isExecutable(exp.address) {
            parsed.symbols.push(Symbol {
                name: exp.name.clone(),
                address: exp.address,
                size: 0,
                kind: "func".into(),
                source: "export".into(),
            });
        }
    }

    Ok(parsed)
}
