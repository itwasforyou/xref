#![allow(non_snake_case)]


use lib::session::Session;
use lib::util::types::PseudoResult;

fn rawResult(bytes: &[u8]) -> PseudoResult {
    let s = Session::fromBytes("raw.bin", "raw.bin", bytes.to_vec()).expect("raw session");
    s.decompile(0).expect("raw decompile")
}

fn rawCode(bytes: &[u8]) -> PseudoResult {
    let p = rawResult(bytes);
    println!("---- raw {:02x?}\n{}", bytes, p.code);
    p
}

const ENDBR: &[u8] = &[0xf3, 0x0f, 0x1e, 0xfa];

fn withEndbr(rest: &[u8]) -> Vec<u8> {
    let mut v = ENDBR.to_vec();
    v.extend_from_slice(rest);
    v
}

#[test]
fn integer_arithmetic_add_sub_mul() {
    let add = rawCode(&withEndbr(&[0x8d, 0x04, 0x37, 0xc3]));
    assert!(add.code.contains("a1 + a2"), "add output:\n{}", add.code);

    let sub = rawCode(&withEndbr(&[0x89, 0xf8, 0x29, 0xf0, 0xc3]));
    assert!(sub.code.contains("a1 - a2"), "sub output:\n{}", sub.code);

    let mul = rawCode(&withEndbr(&[0x89, 0xf8, 0x0f, 0xaf, 0xc6, 0xc3]));
    assert!(mul.code.contains("a1 * a2") || mul.code.contains("a1 * (a2)"), "mul output:\n{}", mul.code);
}

#[test]
fn division_and_modulo_signed_and_unsigned() {
    let sdiv = rawCode(&withEndbr(&[0x89, 0xf8, 0x99, 0xf7, 0xfe, 0xc3]));
    assert!(sdiv.code.contains("a1 / a2") || sdiv.code.contains("a1 / (int32_t)a2"),
        "signed division must use quotient:\n{}", sdiv.code);
    assert!(!sdiv.code.contains("rdx"), "raw register leaked:\n{}", sdiv.code);

    let smod = rawCode(&withEndbr(&[0x89, 0xf8, 0x89, 0xfa, 0xc1, 0xfa, 0x1f, 0xf7, 0xfe, 0x89, 0xd0, 0xc3]));
    assert!(smod.code.contains("a1 % a2") || smod.code.contains("% (int32_t)a2"),
        "signed modulo must use remainder:\n{}", smod.code);

    let udiv = rawCode(&withEndbr(&[0x89, 0xf8, 0x31, 0xd2, 0xf7, 0xf6, 0xc3]));
    assert!(udiv.code.contains("a1 / a2"), "unsigned division:\n{}", udiv.code);

    let umod = rawCode(&withEndbr(&[0x89, 0xf8, 0x31, 0xd2, 0xf7, 0xf6, 0x89, 0xd0, 0xc3]));
    assert!(umod.code.contains("a1 % a2"), "unsigned modulo:\n{}", umod.code);
}

#[test]
fn signed_and_unsigned_comparisons() {
    let scmp = rawCode(&withEndbr(&[
        0x39, 0xf7, 0x7c, 0x06, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
    ]));
    assert!(scmp.code.contains("if ((int32_t)a1 < (int32_t)a2)"), "signed compare:\n{}", scmp.code);
    assert!(scmp.code.contains("return 1;") && scmp.code.contains("return 2;"), "signed branches:\n{}", scmp.code);

    let ucmp = rawCode(&withEndbr(&[
        0x39, 0xf7, 0x72, 0x06, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
    ]));
    assert!(ucmp.code.contains("if (a1 < a2)"), "unsigned compare must not sign-extend:\n{}", ucmp.code);
    assert!(ucmp.signature.text.contains("uint32_t a1") && ucmp.signature.text.contains("uint32_t a2"),
        "unsigned compare params:\n{}", ucmp.signature.text);
    assert!(scmp.signature.text.contains("int32_t a1"), "signed compare params:\n{}", scmp.signature.text);
}

#[test]
fn x86_not_is_bitwise_not() {
    let p = rawCode(&withEndbr(&[0x89, 0xf8, 0xf7, 0xd0, 0xc3]));
    assert!(p.code.contains("~a1"), "x86 `not` is bitwise complement and must print with ~, got:\n{}", p.code);
    assert!(!p.code.contains("!a1"), "x86 `not` must not print as logical NOT:\n{}", p.code);
}

#[test]
fn shifts_and_rotates() {
    let shl = rawCode(&withEndbr(&[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xe0, 0xc3]));
    assert!(shl.code.contains("a1 << (a2 & 0xff)"), "left shift:\n{}", shl.code);

    let shr = rawCode(&withEndbr(&[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xe8, 0xc3]));
    assert!(shr.code.contains("a1 >> (a2 & 0xff)"), "logical right shift:\n{}", shr.code);

    let sar = rawCode(&withEndbr(&[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xf8, 0xc3]));
    assert!(sar.code.contains("(int32_t)a1 >> (a2 & 0xff)"), "arithmetic right shift:\n{}", sar.code);
    assert_ne!(sar.code, shr.code, "arithmetic and logical right shifts must differ");

    let rol = rawCode(&withEndbr(&[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xc0, 0xc3]));
    assert!(rol.code.contains("rol(a1, a2 & 0xff)"), "rotate:\n{}", rol.code);
}

#[test]
fn truncation_and_extension() {
    let sext8 = rawCode(&withEndbr(&[0x40, 0x0f, 0xbe, 0xc7, 0xc3]));
    assert!(sext8.code.contains("int8_t"), "sign extend 8:\n{}", sext8.code);

    let zext8 = rawCode(&withEndbr(&[0x40, 0x0f, 0xb6, 0xc7, 0xc3]));
    assert!(zext8.code.contains("uint8_t"), "zero extend 8:\n{}", zext8.code);

    let sext16 = rawCode(&withEndbr(&[0x0f, 0xbf, 0xc7, 0xc3]));
    assert!(sext16.code.contains("int16_t"), "sign extend 16:\n{}", sext16.code);

    let zext16 = rawCode(&withEndbr(&[0x0f, 0xb7, 0xc7, 0xc3]));
    assert!(zext16.code.contains("uint16_t"), "zero extend 16:\n{}", zext16.code);

    assert!(sext8.code.contains("(int8_t)a1"), "extension of argument:\n{}", sext8.code);
    assert!(zext8.code.contains("(uint8_t)a1"), "zero extension of argument:\n{}", zext8.code);
}

#[test]
fn stack_arguments_and_function_signature() {
    let bytes = withEndbr(&[
        0x01, 0xfe,
        0x8d, 0x04, 0x0a,
        0x01, 0xf0,
        0x44, 0x01, 0xc0,
        0x44, 0x01, 0xc8,
        0x03, 0x44, 0x24, 0x08,
        0xc3,
    ]);
    let p = rawCode(&bytes);
    assert_eq!(p.signature.params.len(), 7, "signature: {}\nparams: {:?}", p.signature.text,
        p.signature.params.iter().map(|v| (&v.name, v.stackOffset)).collect::<Vec<_>>());
    assert!(p.params.iter().any(|v| v.stackOffset == Some(8)),
        "7th stack argument not recovered: {:?}", p.params.iter().map(|v| (&v.name, v.stackOffset)).collect::<Vec<_>>());
    for a in ["a1", "a2", "a3", "a4", "a5", "a6", "a7"] {
        assert!(p.code.contains(a), "missing argument {} in:\n{}", a, p.code);
    }
    assert!(p.code.contains("+"), "sum not shown:\n{}", p.code);
    assert!(p.code.starts_with(&p.signature.text), "signature/code mismatch:\n{}", p.code);
    assert_eq!(p.signature.returnType, "uint32_t", "return type inference:\n{}", p.signature.text);

    let add = rawCode(&withEndbr(&[0x8d, 0x04, 0x37, 0xc3]));
    assert_eq!(add.signature.params.len(), 2, "add signature: {}", add.signature.text);
    assert!(add.signature.text.starts_with("uint32_t sub_0(uint32_t a1, uint32_t a2)"),
        "unexpected add signature: {}", add.signature.text);
}

#[test]
fn calls_are_lifted() {
    let bytes = withEndbr(&[
        0x50,
        0xe8, 0x04, 0x00, 0x00, 0x00,
        0xff, 0xc0,
        0x59,
        0xc3,
        0x8d, 0x04, 0x37,
        0xc3,
    ]);
    let p = rawCode(&bytes);
    assert!(p.code.contains("sub_e("), "call target not lifted:\n{}", p.code);
    assert!(p.code.contains("+ 1"), "call result arithmetic:\n{}", p.code);
    assert!(!p.code.contains("unsupported"), "call marked unsupported:\n{}", p.code);
    assert_eq!(p.total, p.lifted, "call function not fully lifted");
}

#[test]
fn loops_and_branches() {
    let loopCode = [
        0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0xb9, 0, 0, 0, 0, 0xba, 0, 0, 0, 0,
        0x39, 0xc2, 0x7d, 0x07, 0x01, 0xd1, 0x83, 0xc2, 0x01, 0xeb, 0xf5, 0x89, 0xc8, 0x5d, 0xc3,
    ];
    let lp = rawCode(&loopCode);
    assert!(lp.code.contains("for (") || lp.code.contains("while ("), "loop not structured:\n{}", lp.code);
    assert!(!lp.code.contains("goto"), "loop uses goto:\n{}", lp.code);
    assert!(lp.code.contains("t2 = t2 + t1;") || lp.code.contains("+ t1"), "loop body lost:\n{}", lp.code);

    let branch = rawCode(&withEndbr(&[
        0x83, 0xff, 0x05, 0x75, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
    ]));
    assert!(branch.code.contains("if ("), "branch not reduced:\n{}", branch.code);
    assert!(branch.code.contains("a1 == 5") || branch.code.contains("a1 != 5"), "branch condition:\n{}", branch.code);
    assert!(branch.code.contains("return 1;") && branch.code.contains("return 2;"), "branch arms:\n{}", branch.code);
}

#[test]
fn jump_table_reconstruction_in_real_fixture() {
    let bytes: &[u8] = include_bytes!("fixtures/real_debug.so");
    let s = Session::fromBytes("real_debug.so", "real_debug.so", bytes.to_vec()).expect("session");
    let f = s.functions().into_iter().find(|f| f.name == "fallthrough_switch").expect("fallthrough_switch");
    let p = s.decompile(f.address).expect("decompile switch");
    println!("---- switch\n{}", p.code);
    assert!(p.code.starts_with(&p.signature.text), "signature:\n{}", p.code);
    assert!(p.code.contains("switch ("), "jump table not reconstructed:\n{}", p.code);
    for c in 0..4 {
        assert!(p.code.contains(&format!("case {}:", c)), "missing case {}:\n{}", c, p.code);
    }
    assert!(!p.code.contains("unsupported"), "switch unsupported:\n{}", p.code);
    assert_eq!(p.total, p.lifted, "truncated switch decompile");
}

#[test]
fn loops_in_real_fixture() {
    let bytes: &[u8] = include_bytes!("fixtures/real_debug.so");
    let s = Session::fromBytes("real_debug.so", "real_debug.so", bytes.to_vec()).expect("session");
    let f = s.functions().into_iter().find(|f| f.name == "loop_sum").expect("loop_sum");
    let p = s.decompile(f.address).expect("decompile loop_sum");
    println!("---- loop_sum\n{}", p.code);
    assert!(p.code.contains("while ("), "loop not reconstructed:\n{}", p.code);
    assert!(p.code.matches("while (").count() >= 2, "nested loops lost:\n{}", p.code);
    assert_eq!(p.total, p.lifted, "truncated loop decompile");
}
