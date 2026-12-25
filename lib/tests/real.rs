#![allow(non_snake_case)]

use std::collections::HashSet;
use std::path::Path;
use lib::bin;
use lib::session::Session;
use lib::util::types::{PseudoResult, PseudoStmt};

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
    let mut all = Vec::new();
    collectPseudo(&p.statements, &mut all);
    let mut ids = HashSet::new();
    for s in &all {
        assert!(s.id > 0 && ids.insert(s.id), "{}: bad statement id {}", path, s.id);
        assert!(s.address.is_some() || !s.addresses.is_empty(), "{}: no address for {}", path, s.kind);
        let b = s.block.unwrap_or_else(|| panic!("{}: no block for {}", path, s.kind));
        assert!(b < p.blocks.len(), "{}: bad block {} for {}", path, b, s.kind);
        assert_eq!(s.blockStart, Some(p.blocks[b].start), "{}: block start mismatch", path);
        assert!(p.blocks[b].statementIds.contains(&s.id), "{}: block {} does not list statement {}", path, b, s.id);
        if let Some(a) = s.address {
            assert!(p.statementsAt(a).contains(&s.id), "{}: address {} does not resolve to statement {}", path, a, s.id);
        }
    }
    for (bi, b) in p.blocks.iter().enumerate() {
        for id in &b.statementIds {
            assert!(ids.contains(id), "{}: block {} lists unknown statement {}", path, bi, id);
        }
    }
    for u in &p.unsupported {
        assert!(u.address > 0 && u.block.is_some(), "{}: unsupported entry without mapping", path);
        assert!(p.warnings.iter().any(|w| w.contains(&u.note)), "{}: unsupported note {} missing from warnings", path, u.note);
    }
}

fn checkPeSession(path: &str) {
    let s = Session::open(path).unwrap_or_else(|e| panic!("open {}: {}", path, e));
    let view = s.view();
    assert!(view.format.starts_with("PE"), "{}: {}", path, view.format);
    assert!(view.size > 0);
    assert!(!view.imports.is_empty(), "{}: no imports", path);
    let info = s.info();
    assert!(info.stats.functions > 0, "{}: no functions", path);
    assert!(info.stats.instructions > 100, "{}: {} instructions", path, info.stats.instructions);
    let fns = s.functions();
    assert!(!fns.is_empty());
    let page = s.disasm(view.entry, 8);
    assert!(!page.items.is_empty(), "{}: empty entry disassembly", path);

    if let Some(f) = fns.iter().find(|f| !f.isThunk && f.size > 0 && f.blocks > 0 && f.instructions > 0) {
        let pseudo = s.decompile(f.address).expect("decompile");
        assert!(!pseudo.code.trim().is_empty(), "{}: empty pseudocode", path);
        assert!(!pseudo.signature.returnType.trim().is_empty() && !pseudo.signature.name.trim().is_empty(), "{}: incomplete signature: {:?}", path, pseudo.signature);
        assert!(pseudo.code.starts_with(&pseudo.signature.text), "{}: bad signature text: {}", path, pseudo.code);
        assert!(pseudo.signature.text.starts_with(&format!("{} {}(", pseudo.signature.returnType, pseudo.signature.name)), "{}: malformed signature line: {}", path, pseudo.signature.text);
        assert!(pseudo.code.contains("{\n") && pseudo.code.contains("\n}"), "{}: malformed pseudocode: {}", path, pseudo.code);
        assert!(pseudo.total > 0, "{}: empty instruction count", path);
        checkPseudo(&pseudo, path);
    }
}

#[test]
fn analyzesRealPeBinaries() {
    let candidates = [
        r"C:\Windows\System32\hostname.exe",
        r"C:\Windows\System32\whoami.exe",
    ];
    let mut checked = false;

    for path in candidates {
        if Path::new(path).is_file() {
            checkPeSession(path);
            checked = true;
            break;
        }
    }

    if !checked {
        println!("skipping PE binary check: no system binary found");
    }
}

#[test]
fn analyzesRealElfAndStrippedDynamicRelocs() {
    let bytes: &[u8] = include_bytes!("fixtures/real.elf");
    let parsed = bin::parse(bytes).expect("parse ELF");
    assert_eq!(parsed.format, "ELF64");
    assert_eq!(parsed.arch, "x86-64");
    assert!(parsed.sections.iter().any(|s| s.kind == "code"));

    let s = Session::fromBytes("real.elf", "real.elf", bytes.to_vec()).expect("session");
    let relocs = s.relocations();
    for (kind, sym) in [
        ("R_X86_64_64", "external"),
        ("R_X86_64_GLOB_DAT", "counter"),
        ("R_X86_64_JUMP_SLOT", "external"),
    ] {
        assert!(
            relocs.iter().any(|r| r.kind == kind && r.symbol.as_deref() == Some(sym)),
            "missing {} {}: {:?}",
            kind,
            sym,
            relocs.iter().map(|r| (r.address, r.kind.clone(), r.symbol.clone())).collect::<Vec<_>>()
        );
    }

    let mut stripped = bytes.to_vec();
    stripped[0x28..0x30].fill(0);
    stripped[0x3a..0x40].fill(0);

    let sparse = bin::parse(&stripped).expect("parse stripped ELF");
    assert!(sparse.sections.iter().any(|s| s.kind == "code"), "no PT_LOAD code section");
    assert!(sparse.symbols.is_empty() || sparse.symbols.iter().all(|s| s.source != "symtab"));
    let strippedSession = Session::fromBytes("stripped.elf", "stripped.elf", stripped).expect("session");
    let strippedRelocs = strippedSession.relocations();
    assert!(
        strippedRelocs.iter().any(|r| r.kind == "R_X86_64_64" && r.symbol.as_deref() == Some("external")),
        "missing dynamic relocation: {:?}",
        strippedRelocs.iter().map(|r| (r.address, r.kind.clone(), r.symbol.clone())).collect::<Vec<_>>()
    );
    assert!(strippedRelocs.iter().any(|r| r.kind == "R_X86_64_JUMP_SLOT" && r.symbol.as_deref() == Some("external")));
    assert!(strippedRelocs.iter().any(|r| r.kind == "R_X86_64_GLOB_DAT" && r.symbol.as_deref() == Some("counter")));

    for (label, sess, requireFns) in [("real.elf", &s, true), ("stripped.elf", &strippedSession, false)] {
        let fns = sess.functions();
        if fns.is_empty() {
            assert!(!requireFns, "{}: no functions", label);
            continue;
        }
        let mut checked = 0;
        for f in fns.iter().filter(|f| !f.isThunk && f.blocks > 0 && f.instructions > 0) {
            if let Some(p) = sess.decompile(f.address) {
                checkPseudo(&p, label);
                assert!(p.total > 0);
                checked += 1;
                if checked >= 4 {
                    break;
                }
            }
        }
        assert!(checked > 0, "{}: no function decompiled", label);
    }
}

#[test]
fn validatesStrippedElfExecutable() {
    let bytes: &[u8] = include_bytes!("fixtures/real_stripped.elf");
    let sess = Session::fromBytes("compiled ELF stripped exe", "compiled ELF stripped exe", bytes.to_vec()).expect("session");
    let view = sess.view();
    assert_eq!(view.format, "ELF64");
    let fns = sess.functions();
    assert!(!fns.is_empty());
    let mut checked = 0;
    let mut sawSwitch = false;
    let mut sawStruct = false;
    for f in fns.iter().filter(|f| !f.isThunk && f.blocks > 0 && f.instructions > 0) {
        if let Some(p) = sess.decompile(f.address) {
            checkPseudo(&p, "compiled ELF stripped exe");
            assert!(p.total > 0);
            checked += 1;
            if p.code.contains("switch (") && p.code.contains("case 0:") && p.code.contains("case 3:") {
                sawSwitch = true;
            }
            if p.code.contains("->f_4") && p.code.contains("->f_10") {
                sawStruct = true;
            }
        }
    }
    assert!(checked >= 4, "stripped ELF executable decompiled {} functions", checked);
    assert!(sawSwitch, "stripped ELF executable lost jump-table switch reconstruction");
    assert!(sawStruct, "stripped ELF executable lost struct field recovery");
    let entry = sess.decompile(view.entry).unwrap_or_else(|| panic!("stripped ELF executable entry not decompiled"));
    checkPseudo(&entry, "compiled ELF stripped exe entry");
}

#[test]
fn validatesCompiledMachoObjectFixtures() {
    for (label, bytes, arch) in [
        ("compiled Mach-O x86-64 object", include_bytes!("fixtures/real_x64_macho.o") as &[u8], "x86-64"),
        ("compiled Mach-O arm64 object", include_bytes!("fixtures/real_arm64_macho.o") as &[u8], "arm64"),
    ] {
        let sess = Session::fromBytes(label, label, bytes.to_vec()).expect("session");
        let view = sess.view();
        assert_eq!((view.format.as_str(), view.arch.as_str(), view.bits), ("Mach-O 64", arch, 64), "{}", label);
        assert_eq!(view.imageBase, 0, "{}", label);
        let text = view.sections.iter().find(|s| s.name == "__TEXT,__text").unwrap_or_else(|| panic!("{}: missing __TEXT,__text: {:?}", label, view.sections.iter().map(|s| s.name.clone()).collect::<Vec<_>>()));
        assert_eq!((text.address, text.kind.as_str(), text.executable), (0, "code", true), "{}", label);
        let konst = view.sections.iter().find(|s| s.name == "__TEXT,__const").unwrap_or_else(|| panic!("{}: missing __TEXT,__const", label));
        assert!(!konst.executable && konst.kind == "rodata", "{}: __const classified wrong: {:?}", label, konst);
        assert!(!text.writable, "{}: __text marked writable: {:?}", label, text);
        assert!(!konst.writable, "{}: __const marked writable: {:?}", label, konst);
        let symbols = &view.symbols;
        for name in ["_score_a", "_score_b", "_fallthrough_switch", "_shared_labels", "_loop_sum", "_add_pair", "_apply", "_entry_point"] {
            assert!(symbols.iter().any(|s| s.name == name), "{}: missing symbol {}", label, name);
        }
        assert!(!symbols.iter().any(|s| s.name.contains("l___const")), "{}: const label listed as function", label);
        let fns = sess.functions();
        assert!(!fns.is_empty(), "{}: no functions", label);
        assert!(fns.iter().any(|f| f.name == "_score_a" || f.name == "score_a"), "{}: function at address 0 missing: {:?}", label, fns.iter().map(|f| (f.name.clone(), f.address)).collect::<Vec<_>>());
        let mut checked = 0;
        for f in fns.iter().filter(|f| !f.isThunk && f.blocks > 0 && f.instructions > 0) {
            if let Some(p) = sess.decompile(f.address) {
                checkPseudo(&p, label);
                assert!(p.total > 0);
                checked += 1;
                if f.name.ends_with("loop_sum") {
                    assert!(p.code.contains("while ("), "{}: loop not reconstructed\n{}", label, p.code);
                }
            }
        }
        assert!(checked > 0, "{}: no function decompiled", label);
    }
}

#[test]
fn validatesCompiledRealFixtures() {
    let fixtures: [(&str, &[u8]); 9] = [
        ("compiled PE release", include_bytes!("fixtures/real_release.exe")),
        ("compiled PE debug", include_bytes!("fixtures/real_debug.exe")),
        ("compiled PE release DLL", include_bytes!("fixtures/real_release.dll")),
        ("compiled PE debug DLL", include_bytes!("fixtures/real_debug.dll")),
        ("compiled ELF release", include_bytes!("fixtures/real_release.so")),
        ("compiled ELF debug", include_bytes!("fixtures/real_debug.so")),
        ("compiled ELF stripped", include_bytes!("fixtures/real_stripped.so")),
        ("compiled ELF release exe", include_bytes!("fixtures/real_release.elf")),
        ("compiled ELF debug exe", include_bytes!("fixtures/real_debug.elf")),
    ];
    for (label, bytes) in fixtures {
        let sess = Session::fromBytes(label, label, bytes.to_vec()).expect("session");
        let view = sess.view();
        assert!(view.size > 0, "{}: empty view", label);
        let fns = sess.functions();
        println!("{}: format={} arch={} functions={}", label, view.format, view.arch, fns.len());
        let mut checked = 0;
        let mut byName: std::collections::HashMap<String, PseudoResult> = std::collections::HashMap::new();
        for f in fns.iter().filter(|f| !f.isThunk && f.blocks > 0 && f.instructions > 0) {
            if let Some(p) = sess.decompile(f.address) {
                println!("---- {} {}\n{}", label, p.name, p.code);
                checkPseudo(&p, label);
                assert!(p.total > 0);
                byName.insert(p.name.clone(), p);
                checked += 1;
            }
        }
        assert!(checked > 0, "{}: no function decompiled", label);
        let debugBuild = label.contains("debug");

        let scoreA = byName.get("score_a").unwrap_or_else(|| panic!("{}: missing score_a", label));
        let scoreB = byName.get("score_b").unwrap_or_else(|| panic!("{}: missing score_b", label));
        assert!(scoreA.code.contains("->f_4") && scoreA.code.contains("->f_10"), "{}: score_a fields\n{}", label, scoreA.code);
        assert!(scoreB.code.contains("->f_4") && scoreB.code.contains("->f_10"), "{}: score_b fields\n{}", label, scoreB.code);
        assert_eq!(scoreA.structs.len(), 1, "{}: score_a structs {:?}", label, scoreA.structs);
        let layout = &scoreA.structs[0];
        assert!(layout.fields.iter().any(|f| f.offset == 4 && f.size == 4), "{}: {:?}", label, layout);
        assert!(layout.fields.iter().any(|f| f.offset == 16 && f.size == 2), "{}: {:?}", label, layout);
        assert!(scoreB.structs.iter().any(|s| s.name == layout.name), "{}: shared layout differs: {:?} vs {:?}", label, scoreA.structs, scoreB.structs);

        let sw = byName.get("fallthrough_switch").unwrap_or_else(|| panic!("{}: missing fallthrough_switch", label));
        assert!(!sw.code.contains("goto"), "{}: misleading goto\n{}", label, sw.code);
        assert!(!sw.code.contains("unsupported"), "{}: switch unsupported\n{}", label, sw.code);
        assert!(sw.code.contains("> 3") && !sw.code.contains("- 3) >"), "{}: wrong compare condition\n{}", label, sw.code);
        if debugBuild {
            assert!(sw.code.contains("switch ("), "{}: jump table not reconstructed\n{}", label, sw.code);
            for c in 0..4 {
                assert!(sw.code.contains(&format!("case {}:", c)), "{}: missing case {}\n{}", label, c, sw.code);
            }
            let p0 = sw.code.find("case 0:").unwrap();
            let p1 = sw.code.find("case 1:").unwrap();
            let p2 = sw.code.find("case 2:").unwrap();
            let p3 = sw.code.find("case 3:").unwrap();
            assert!(p0 < p1 && p2 < p3 && !sw.code[p0..p1].contains("break") && !sw.code[p2..p3].contains("break"), "{}: fallthrough lost\n{}", label, sw.code);
        } else {
            assert!(sw.code.contains("data_"), "{}: lookup table load missing\n{}", label, sw.code);
        }

        let shared = byName.get("shared_labels").unwrap_or_else(|| panic!("{}: missing shared_labels", label));
        assert!(!shared.code.contains("goto") && !shared.code.contains("unsupported"), "{}: shared labels\n{}", label, shared.code);
        if debugBuild {
            assert!(shared.code.contains("< 2") && shared.code.contains("== 2"), "{}: shared labels branches\n{}", label, shared.code);
        } else {
            assert!(shared.code.contains("data_"), "{}: shared labels table\n{}", label, shared.code);
        }

        let apply = byName.get("apply").unwrap_or_else(|| panic!("{}: missing apply", label));
        let callLine = apply.code.lines().find(|l| l.contains("(*")).unwrap_or_else(|| panic!("{}: no indirect call\n{}", label, apply.code));
        let open = callLine.find(")(").unwrap();
        let rest = &callLine[open + 2..];
        let close = rest.rfind(')').unwrap();
        let callArgs = &rest[..close];
        assert_eq!(callArgs.matches(',').count(), 1, "{}: indirect call arguments\n{}", label, apply.code);
        assert!(!callArgs.contains("a2, a3, a3"), "{}: duplicate trailing argument\n{}", label, apply.code);

        if debugBuild {
            if let Some(sum) = byName.get("loop_sum") {
                assert!(sum.code.contains("while ("), "{}: debug loop not reconstructed\n{}", label, sum.code);
                assert!(sum.code.matches("while (").count() >= 2, "{}: nested loops lost\n{}", label, sum.code);
            }
        }

        let ep = byName.get("entry_point").unwrap_or_else(|| panic!("{}: missing entry_point", label));
        for reg in ["rsi", "rdi", "rbx", "r15"] {
            assert!(!ep.code.contains(reg), "{}: raw register {} in entry_point\n{}", label, reg, ep.code);
        }
        assert!(ep.code.contains("fallthrough_switch(2)") && ep.code.contains("shared_labels(1)") && ep.code.contains("loop_sum(3)"), "{}: entry_point calls\n{}", label, ep.code);
        assert!(ep.code.contains("score_a(") && ep.code.contains("score_b(") && ep.code.contains("apply(add_pair, 1, 2)"), "{}: entry_point calls\n{}", label, ep.code);
        if label.contains("PE release") {
            assert!(ep.code.contains("score_a(data_") && ep.code.contains("score_b(data_"), "{}: entry_point globals\n{}", label, ep.code);
        }
    }
}
