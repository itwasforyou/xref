use std::collections::HashMap;
use crate::analysis::demangle;
use crate::bin::Parsed;
use crate::util::types::{RttiClass, VTable};
use super::Analysis;

fn rd(parsed: &Parsed, data: &[u8], va: u64, n: usize) -> Option<Vec<u8>> {
    let sec = parsed.sectionAt(va)?;
    let delta = va.checked_sub(sec.address)?;

    if delta.checked_add(n as u64)? > sec.rawSize {
        return None;
    }

    let pos = usize::try_from(sec.offset.checked_add(delta)?).ok()?;
    data.get(pos..pos.checked_add(n)?).map(|s| s.to_vec())
}

fn rdPtr(parsed: &Parsed, data: &[u8], va: u64) -> Option<u64> {
    let n = if parsed.bits == 64 { 8 } else { 4 };
    let b = rd(parsed, data, va, n)?;

    if n == 8 {
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    } else {
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
    }
}

fn rdU32(parsed: &Parsed, data: &[u8], va: u64) -> Option<u32> {
    let b = rd(parsed, data, va, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rdCstr(parsed: &Parsed, data: &[u8], va: u64, max: usize) -> Option<String> {
    let sec = parsed.sectionAt(va)?;
    let delta = va.checked_sub(sec.address)?;

    if delta >= sec.rawSize {
        return None;
    }

    let pos = usize::try_from(sec.offset.checked_add(delta)?).ok()?;
    let lim = usize::try_from(sec.offset.saturating_add(sec.rawSize).min(data.len() as u64)).ok()?;

    if pos >= lim {
        return None;
    }

    let slice = &data[pos..lim.min(pos.saturating_add(max))];
    let end = slice.iter().position(|c| *c == 0)?;
    let s = std::str::from_utf8(&slice[..end]).ok()?;

    if s.is_empty() {
        return None;
    }

    Some(s.to_string())
}

fn isExecPtr(parsed: &Parsed, v: u64) -> bool {
    parsed.sectionAt(v).map(|s| s.executable).unwrap_or(false)
}

fn isDataPtr(parsed: &Parsed, v: u64) -> bool {
    parsed.sectionAt(v).map(|s| !s.executable).unwrap_or(false)
}

pub fn analyze(data: &[u8], parsed: &Parsed, a: &Analysis) -> (Vec<VTable>, Vec<RttiClass>) {
    if !matches!(parsed.arch.as_str(), "x86-64" | "x86" | "arm64" | "arm") {
        return (Vec::new(), Vec::new());
    }

    let mut classes: Vec<RttiClass> = Vec::new();
    let mut vtables: Vec<VTable> = Vec::new();

    if parsed.format.starts_with("PE") {
        msvcRtti(data, parsed, a, &mut classes, &mut vtables);

        if classes.is_empty() {
            itaniumRtti(data, parsed, a, &mut classes, &mut vtables);
        }
    } else {
        itaniumRtti(data, parsed, a, &mut classes, &mut vtables);
    }

    vtables.sort_by_key(|v| v.address);
    vtables.dedup_by_key(|v| v.address);
    classes.sort_by_key(|c| c.address);
    classes.dedup_by_key(|c| c.address);

    for c in classes.iter_mut() {
        if let Some(vt) = c.vtable {
            if let Some(v) = vtables.iter_mut().find(|v| v.address == vt) {
                v.className = Some(c.name.clone());
                v.name = format!("{}::vftable", c.name);
                v.fromRtti = true;
            }
        }
    }

    (vtables, classes)
}

fn msvcRtti(data: &[u8], parsed: &Parsed, a: &Analysis, classes: &mut Vec<RttiClass>, vtables: &mut Vec<VTable>) {
    let ptrSize: u64 = if parsed.bits == 64 { 8 } else { 4 };
    let base = parsed.imageBase;
    let is64 = parsed.bits == 64;

    // 1. Type descriptors: ".<type><class>@@"
    let mut descs: HashMap<u64, String> = HashMap::new();

    for sec in &parsed.sections {
        if sec.executable || sec.rawSize < 32 || sec.kind == "header" {
            continue;
        }

        let start = sec.offset as usize;
        let end = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

        if end <= start || end - start > 0x10000000 {
            continue;
        }

        let bytes = &data[start..end];
        let mut i = 0usize;

                while i + 8 <= bytes.len() {

            if bytes[i] == b'.' && bytes[i + 1] == b'?' && bytes[i + 2] == b'A' && (bytes[i + 3] == b'V' || bytes[i + 3] == b'U' || bytes[i + 3] == b'T' || bytes[i + 3] == b'W') {
                let Some(text) = cstrSlice(bytes, i, 512) else { i += 1; continue; };
                let va = sec.address + i as u64;
                let descVa = va.wrapping_sub(2 * ptrSize);

                if let Some(raw) = text.strip_suffix("@@") {
                    let body = &raw[4..];
                    let parts: Vec<&str> = body.split('@').filter(|p| !p.is_empty()).collect();

                    if !parts.is_empty() {
                        let name = parts.iter().rev().cloned().collect::<Vec<_>>().join("::");
                        descs.insert(descVa, name.clone());
                        classes.push(RttiClass { address: descVa, name, vtable: None, bases: Vec::new(), flavor: "MSVC".into() });
                    }
                }

                i += text.len();
            } else {
                i += 1;
            }
        }
    }

    if descs.is_empty() {
        return;
    }

    // 2. Complete Object Locators
    let mut cols: Vec<(u64, u64, Vec<String>)> = Vec::new(); // (colVa, typeDescVa, bases)

    for sec in &parsed.sections {
        if sec.executable || sec.rawSize < 24 || sec.kind == "header" {
            continue;
        }

        let start = sec.offset as usize;
        let end = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

        if end <= start || end - start > 0x10000000 {
            continue;
        }

        let step = 4usize;
        let mut off = start;

        while off + 24 <= end {
            let rel = (off - start) as u64;
            let va = sec.address + rel;

            if is64 {
                let sig = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);

                if sig == 1 {
                    let pTD = u32::from_le_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]]) as u64;
                    let pSelf = u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]) as u64;

                    if pSelf == va.wrapping_sub(base) {
                        let tdVa = base + pTD;

                        if descs.contains_key(&tdVa) {
                            let pCHD = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]) as u64;
                            let bases = readMsvcBases(data, parsed, &descs, base + pCHD, &descs[&tdVa]);
                            cols.push((va, tdVa, bases));
                        }
                    }
                }
            } else {
                let sig = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);

                if sig == 0 {
                    let pTD = u32::from_le_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]]) as u64;

                    if descs.contains_key(&pTD) {
                        let pCHD = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]) as u64;
                        let bases = readMsvcBases(data, parsed, &descs, pCHD, &descs[&pTD]);
                        cols.push((va, pTD, bases));
                    }
                }
            }

            off += step;
        }
    }

    // 3. references to COLs in data: qword before vtable
    let mut colRefs: HashMap<u64, u64> = HashMap::new();
    let colAddrs: std::collections::HashSet<u64> = cols.iter().map(|(va, _, _)| *va).collect();

    for sec in &parsed.sections {
        if sec.executable || sec.rawSize < ptrSize || sec.kind == "header" {
            continue;
        }

        let start = sec.offset as usize;
        let end = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

        if end <= start || end - start > 0x10000000 {
            continue;
        }

        let mut off = start;

        while off + ptrSize as usize <= end {
            let v = if is64 {
                u64::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3], data[off + 4], data[off + 5], data[off + 6], data[off + 7]])
            } else {
                u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as u64
            };

            if colAddrs.contains(&v) {
                colRefs.insert(v, sec.address + (off - start) as u64);
            }

            off += ptrSize as usize;
        }
    }

    for (colVa, tdVa, bases) in cols {
        let Some(className) = descs.get(&tdVa).cloned() else { continue; };
        let vtAddr = colRefs.get(&colVa).map(|r| r + ptrSize);
        let methods = match vtAddr {
            Some(vt) => readMethodPtrs(data, parsed, vt),
            None => Vec::new(),
        };

        if methods.is_empty() {
            continue;
        }

        let vt = vtAddr.unwrap_or(colVa);
        let methodNames: Vec<String> = methods.iter().map(|m| resolveMethod(a, *m)).collect();
        vtables.push(VTable { address: vt, name: format!("{}::vftable", className), className: Some(className.clone()), methods, methodNames, fromRtti: true });

        if let Some(c) = classes.iter_mut().find(|c| c.address == tdVa) {
            c.vtable = Some(vt);
            c.bases = bases;
        }
    }
}

fn cstrSlice(bytes: &[u8], start: usize, max: usize) -> Option<String> {
    let lim = bytes.len().min(start.saturating_add(max));
    let end = bytes[start..lim].iter().position(|c| *c == 0)?;
    let s = std::str::from_utf8(&bytes[start..start + end]).ok()?;
    Some(s.to_string())
}

fn readMsvcBases(data: &[u8], parsed: &Parsed, descs: &HashMap<u64, String>, chdVa: u64, selfName: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let is64 = parsed.bits == 64;
    let base = parsed.imageBase;
    let Some(numRaw) = rdU32(parsed, data, chdVa.saturating_add(8)) else { return out; };
    let num = numRaw.min(64) as usize;

    if num <= 1 {
        return out;
    }

    let arr = if is64 {
        let Some(rva) = rdU32(parsed, data, chdVa.saturating_add(12)) else { return out; };
        base.saturating_add(rva as u64)
    } else {
        let Some(va) = rdU32(parsed, data, chdVa.saturating_add(12)) else { return out; };
        va as u64
    };

    let ptrSize: u64 = if is64 { 8 } else { 4 };

    for i in 1..num {
        let Some(bcdVa) = rdPtr(parsed, data, arr.saturating_add(i as u64 * ptrSize)) else { break; };
        let Some(tdField) = rdU32(parsed, data, bcdVa) else { break; };
        let tdVa = if is64 { base.saturating_add(tdField as u64) } else { tdField as u64 };

        if let Some(n) = descs.get(&tdVa) {
            if n != selfName && !out.contains(n) {
                out.push(n.clone());
            }
        }
    }

    out
}

fn readMethodPtrs(data: &[u8], parsed: &Parsed, vt: u64) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let ptrSize: u64 = if parsed.bits == 64 { 8 } else { 4 };

    for i in 0..128u64 {
        let Some(v) = rdPtr(parsed, data, vt.saturating_add(i * ptrSize)) else { break; };
        if v == 0 || !isExecPtr(parsed, v) { break; }
        out.push(v);
    }

    out
}

fn resolveMethod(a: &Analysis, addr: u64) -> String {
    if let Some(n) = a.labels.get(&addr) {
        return n.clone();
    }

    if let Some(&i) = a.funcsByStart.get(&addr) {
        let f = &a.functions[i];
        if let Some(n) = &f.thunkName {
            return n.clone();
        }

        if !f.name.is_empty() {
            return f.name.clone();
        }
    }

    format!("sub_{:x}", addr)
}

fn itaniumRtti(data: &[u8], parsed: &Parsed, a: &Analysis, classes: &mut Vec<RttiClass>, vtables: &mut Vec<VTable>) {
    let ptrSize: u64 = if parsed.bits == 64 { 8 } else { 4 };
    // 1. find typeinfo objects: [vptr][namePtr] where name is a mangled type name
    let mut typeinfos: Vec<(u64, String)> = Vec::new();
    let mut seenNames: HashMap<String, u64> = HashMap::new();

    for sec in &parsed.sections {
        if sec.executable || sec.rawSize < 2 * ptrSize || sec.kind == "header" {
            continue;
        }

        let start = sec.offset as usize;
        let end = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

        if end <= start || end - start > 0x10000000 {
            continue;
        }

        let align = ptrSize as usize;
        let mut off = (start + align - 1) / align * align;

        while off + 2 * align <= end {
            let va = sec.address + (off - start) as u64;
            let vptr = rdPtr(parsed, data, va).unwrap_or(0);
            let namePtr = rdPtr(parsed, data, va + ptrSize).unwrap_or(0);

            if vptr != 0 && isDataPtr(parsed, vptr) && isDataPtr(parsed, namePtr) {
                if let Some(mangled) = rdCstr(parsed, data, namePtr, 512) {
                    let b = mangled.as_bytes();

                    if b.len() >= 2 && (b[0].is_ascii_digit() || b[0] == b'N') && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                        let full = format!("_Z{}", mangled);

                        if let Some(dem) = demangle::demangle(&full) {
                            if !seenNames.contains_key(&dem) {
                                seenNames.insert(dem.clone(), va);
                                typeinfos.push((va, dem));
                            }
                        }
                    }
                }
            }

            off += align;
        }
    }

    if typeinfos.is_empty() {
        return;
    }

    let tiIndex: HashMap<u64, usize> = typeinfos.iter().enumerate().map(|(i, (va, _))| (*va, i)).collect();
    let mut baseLists: Vec<Vec<String>> = vec![Vec::new(); typeinfos.len()];

    for (i, (tiVa, name)) in typeinfos.iter().enumerate() {
        let p2 = rdPtr(parsed, data, tiVa + 2 * ptrSize).unwrap_or(0);

        if let Some(&bi) = tiIndex.get(&p2) {
            let bn = &typeinfos[bi].1;

            if bn != name {
                baseLists[i].push(bn.clone());
            }

            continue;
        }

        let count = rdU32(parsed, data, tiVa + 2 * ptrSize + 4).unwrap_or(0);

        if count == 0 || count > 32 {
            continue;
        }

        let infoVa = tiVa + 2 * ptrSize + 8;
        let mut found: Vec<String> = Vec::new();
        let mut ok = true;

        for k in 0..count as u64 {
            let Some(bptr) = rdPtr(parsed, data, infoVa + k * 2 * ptrSize) else { ok = false; break; };
            let Some(&bi) = tiIndex.get(&bptr) else { ok = false; break; };
            let bn = &typeinfos[bi].1;

            if bn != name && !found.contains(bn) {
                found.push(bn.clone());
            }
        }

        if ok {
            baseLists[i] = found;
        }
    }

    for (i, (tiVa, name)) in typeinfos.iter().enumerate() {
        classes.push(RttiClass { address: *tiVa, name: name.clone(), vtable: None, bases: baseLists[i].clone(), flavor: "Itanium".into() });
    }

    // 2. find references to typeinfo addresses in data; the next address point is a vtable
    let align = ptrSize as usize;

    for sec in &parsed.sections {
        if sec.executable || sec.rawSize < ptrSize || sec.kind == "header" {
            continue;
        }

        let start = sec.offset as usize;
        let end = (sec.offset + sec.rawSize).min(data.len() as u64) as usize;

        if end <= start || end - start > 0x10000000 {
            continue;
        }

        let mut off = (start + align - 1) / align * align;

        while off + align <= end {
            let va = sec.address + (off - start) as u64;
            let v = rdPtr(parsed, data, va).unwrap_or(0);

            if let Some(&ti) = tiIndex.get(&v) {
                let (tiVa, name) = &typeinfos[ti];
                let vt = va.saturating_add(ptrSize);
                let methods = readMethodPtrs(data, parsed, vt);

                if !methods.is_empty() && !vtables.iter().any(|x| x.address == vt) {
                    let methodNames: Vec<String> = methods.iter().map(|m| resolveMethod(a, *m)).collect();
                    vtables.push(VTable { address: vt, name: format!("{}::vftable", name), className: Some(name.clone()), methods, methodNames, fromRtti: true });

                    if let Some(c) = classes.iter_mut().find(|c| c.address == *tiVa) {
                        c.vtable = Some(vt);
                    }
                }
            }

            off += align;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::types::Section;

    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn resolvesItaniumBaseClasses() {
        let base = 0x1000u64;
        let mut data = vec![0u8; 0x1200];
        let w64 = |d: &mut [u8], va: u64, v: u64| put64(d, (va - base) as usize, v);
        let w32 = |d: &mut [u8], va: u64, v: u32| put32(d, (va - base) as usize, v);
        data[0x300..0x303].copy_from_slice(b"1A\0");
        data[0x310..0x313].copy_from_slice(b"1B\0");
        data[0x320..0x323].copy_from_slice(b"1C\0");
        w64(&mut data, 0x2000, 0x1000);
        w64(&mut data, 0x2008, 0x1300);
        w64(&mut data, 0x2020, 0x1000);
        w64(&mut data, 0x2028, 0x1310);
        w64(&mut data, 0x2030, 0x2000);
        w64(&mut data, 0x2040, 0x1000);
        w64(&mut data, 0x2048, 0x1320);
        w32(&mut data, 0x2050, 0);
        w32(&mut data, 0x2054, 2);
        w64(&mut data, 0x2058, 0x2000);
        w64(&mut data, 0x2060, 2);
        w64(&mut data, 0x2068, 0x2020);
        w64(&mut data, 0x2070, 2);
        let parsed = Parsed {
            format: "ELF 64".into(),
            arch: "x86-64".into(),
            bits: 64,
            endian: "little".into(),
            sections: vec![Section {
                name: ".data".into(),
                kind: "data".into(),
                address: base,
                size: data.len() as u64,
                offset: 0,
                rawSize: data.len() as u64,
                readable: true,
                writable: true,
                executable: false,
                entropy: 0.0,
            }],
            ..Parsed::default()
        };
        let a = Analysis::build(&data, &parsed, &[]);
        let mut classes = Vec::new();
        let mut vtables = Vec::new();
        itaniumRtti(&data, &parsed, &a, &mut classes, &mut vtables);
        let by = |n: &str| classes.iter().find(|c| c.name == n).unwrap_or_else(|| panic!("missing class {} in {:?}", n, classes.iter().map(|c| c.name.clone()).collect::<Vec<_>>()));
        assert!(by("A").bases.is_empty());
        assert_eq!(by("B").bases, vec!["A".to_string()]);
        assert_eq!(by("C").bases, vec!["A".to_string(), "B".to_string()]);
    }

    #[test]
    fn resolvesMsvcRttiClassesBasesAndVtables() {
        let base = 0x140000000u64;
        let mut data = vec![0u8; 0x500];
        let w32 = |d: &mut [u8], off: usize, v: u32| put32(d, off, v);
        let w64 = |d: &mut [u8], off: usize, v: u64| put64(d, off, v);
        data[0x100] = 0xc3;
        data[0x300..0x30a].copy_from_slice(b".?AVFoo@@\0");
        data[0x340..0x34b].copy_from_slice(b".?AVBase@@\0");

        w32(&mut data, 0x240, 1);
        w32(&mut data, 0x24c, 0x20f0);
        w32(&mut data, 0x250, 0x2080);
        w32(&mut data, 0x254, 0x2040);

        w32(&mut data, 0x288, 2);
        w32(&mut data, 0x28c, 0x2200);
        w32(&mut data, 0x2a0, 0x2130);
        w64(&mut data, 0x408, base + 0x20a0);

        w64(&mut data, 0x260, base + 0x2040);
        w64(&mut data, 0x268, base + 0x1000);

        let parsed = Parsed {
            format: "PE 64".into(),
            arch: "x86-64".into(),
            bits: 64,
            endian: "little".into(),
            imageBase: base,
            sections: vec![
                Section { name: ".text".into(), kind: "code".into(), address: base + 0x1000, size: 0x100, offset: 0x100, rawSize: 0x100, readable: true, writable: false, executable: true, entropy: 0.0 },
                Section { name: ".rdata".into(), kind: "data".into(), address: base + 0x2000, size: 0x300, offset: 0x200, rawSize: 0x300, readable: true, writable: false, executable: false, entropy: 0.0 },
            ],
            ..Parsed::default()
        };
        let a = Analysis::build(&data, &parsed, &[]);
        let (vtables, classes) = analyze(&data, &parsed, &a);
        let foo = classes.iter().find(|c| c.name == "Foo").unwrap_or_else(|| panic!("missing Foo: {:?}", classes.iter().map(|c| c.name.clone()).collect::<Vec<_>>()));
        assert_eq!(foo.flavor, "MSVC");
        assert_eq!(foo.bases, vec!["Base".to_string()]);
        assert_eq!(foo.vtable, Some(base + 0x2068));
        let vt = vtables.iter().find(|v| v.className.as_deref() == Some("Foo")).expect("vtable");
        assert_eq!((vt.address, vt.name.as_str(), vt.fromRtti), (base + 0x2068, "Foo::vftable", true));
        assert_eq!(vt.methods, vec![base + 0x1000]);
    }
}
