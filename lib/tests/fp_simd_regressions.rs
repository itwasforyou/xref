#![allow(non_snake_case)]


use lib::session::Session;
use lib::util::types::PseudoResult;

const ENTRY: u64 = 0x140001000;

fn withEndbr(rest: &[u8]) -> Vec<u8> {
    let mut v = vec![0xf3, 0x0f, 0x1e, 0xfa];
    v.extend_from_slice(rest);
    v
}

fn peWithCode(code: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x200];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    let opt = coff + 20;
    v[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
    v[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    v[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = opt + 240;
    v[sec..sec + 5].copy_from_slice(b".text");
    let raw = ((code.len() + 0x1ff) & !0x1ff) as u32;
    v[sec + 8..sec + 12].copy_from_slice(&(code.len() as u32).to_le_bytes());
    v[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    v[sec + 16..sec + 20].copy_from_slice(&raw.to_le_bytes());
    v[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    v[sec + 36..sec + 40].copy_from_slice(&0x60000020u32.to_le_bytes());
    v.resize(0x200 + raw as usize, 0);
    v[0x200..0x200 + code.len()].copy_from_slice(code);
    v
}

fn decompileMsvc(rest: &[u8]) -> PseudoResult {
    let code = withEndbr(rest);
    let bytes = peWithCode(&code);
    let s = Session::fromBytes("raw.exe", "raw.exe", bytes).expect("raw PE session");
    let p = s.decompile(ENTRY).expect("decompile raw PE entry");
    println!("---- msvc {:02x?}\n{}", rest, p.code);
    p
}

#[test]
fn msvc_double_and_float_parameters_and_returns() {
    let add = decompileMsvc(&[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    assert_eq!(add.signature.returnType, "double", "signature: {}", add.signature.text);
    assert!(add.signature.params.len() >= 2, "signature: {}", add.signature.text);
    assert!(add.signature.params[0].typeName == "double" && add.signature.params[1].typeName == "double",
        "double params not recovered: {}", add.signature.text);
    assert_eq!(add.signature.params[0].register.as_deref(), Some("xmm0"), "{:?}", add.signature.params[0]);
    assert_eq!(add.signature.params[1].register.as_deref(), Some("xmm1"), "{:?}", add.signature.params[1]);
    assert!(add.code.contains("a1 + a2") || add.code.contains("a2 + a1"), "addsd output:\n{}", add.code);

    let sub = decompileMsvc(&[0xf2, 0x0f, 0x5c, 0xc1, 0xc3]);
    assert!(sub.code.contains("a1 - a2"), "subsd output:\n{}", sub.code);

    let mul = decompileMsvc(&[0xf2, 0x0f, 0x59, 0xc1, 0xc3]);
    assert!(mul.code.contains("a1 * a2"), "mulsd output:\n{}", mul.code);

    let div = decompileMsvc(&[0xf2, 0x0f, 0x5e, 0xc1, 0xc3]);
    assert!(div.code.contains("a1 / a2"), "divsd output:\n{}", div.code);

    let addf = decompileMsvc(&[0xf3, 0x0f, 0x58, 0xc1, 0xc3]);
    assert_eq!(addf.signature.returnType, "float", "signature: {}", addf.signature.text);
    assert!(addf.signature.params.iter().take(2).all(|p| p.typeName == "float"),
        "float params not recovered: {}", addf.signature.text);
    assert!(addf.code.contains("a1 + a2") || addf.code.contains("a2 + a1"), "addss output:\n{}", addf.code);
}

#[test]
fn msvc_mixed_integer_and_double_slots() {
    let p = decompileMsvc(&[0xf2, 0x0f, 0x2c, 0xc1, 0x01, 0xc8, 0xc3]);
    assert!(p.signature.params.len() >= 2, "signature: {}", p.signature.text);
    assert_eq!(p.signature.params[0].register.as_deref(), Some("rcx"), "{:?}", p.signature.params[0]);
    assert_eq!(p.signature.params[1].register.as_deref(), Some("xmm1"), "{:?}", p.signature.params[1]);
    assert_eq!(p.signature.params[1].typeName, "double", "second slot must be double: {}", p.signature.text);
    assert!(p.code.contains("(int32_t)"), "truncating convert missing:\n{}", p.code);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
}

#[test]
fn fp_conversions_are_lifted() {
    let i2d = decompileMsvc(&[0xf2, 0x0f, 0x2a, 0xc1, 0xc3]);
    assert_eq!(i2d.signature.returnType, "double", "signature: {}", i2d.signature.text);
    assert!(i2d.code.contains("(double)"), "int to double cast missing:\n{}", i2d.code);
    assert!(i2d.code.contains("a1"), "integer source argument missing:\n{}", i2d.code);

    let d2i = decompileMsvc(&[0xf2, 0x0f, 0x2c, 0xc0, 0xc3]);
    assert!(d2i.signature.params.iter().any(|p| p.typeName == "double"), "signature: {}", d2i.signature.text);
    assert!(d2i.code.contains("(int32_t)"), "double to int cast missing:\n{}", d2i.code);

    let f2d = decompileMsvc(&[0xf3, 0x0f, 0x5a, 0xc1, 0xc3]);
    assert_eq!(f2d.signature.returnType, "double", "signature: {}", f2d.signature.text);
    assert!(f2d.signature.params.iter().any(|p| p.typeName == "float"), "float param missing: {}", f2d.signature.text);
    assert!(f2d.code.contains("(double)"), "float to double cast missing:\n{}", f2d.code);

    let d2f = decompileMsvc(&[0xf2, 0x0f, 0x5a, 0xc0, 0xc3]);
    assert_eq!(d2f.signature.returnType, "float", "signature: {}", d2f.signature.text);
    assert!(d2f.code.contains("(float)"), "double to float cast missing:\n{}", d2f.code);
}

#[test]
fn fp_compare_and_branch() {
    let p = decompileMsvc(&[
        0x66, 0x0f, 0x2e, 0xc1,
        0x73, 0x06,
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
        0x31, 0xc0, 0xc3,
    ]);
    assert!(p.code.contains("if ("), "compare branch not structured:\n{}", p.code);
    assert!(p.code.contains("a1 < a2") || p.code.contains("a1 >= a2"),
        "double comparison must keep floating operands without integer casts:\n{}", p.code);
    assert!(!p.code.contains("(uint64_t)a1"), "floating comparison was integer-cast:\n{}", p.code);
    assert!(p.code.contains("return 1;") && p.code.contains("return 0;"), "branch arms:\n{}", p.code);
}

#[test]
fn fp_return_typing_prefers_integer_result_and_double_width() {
    let cmp = decompileMsvc(&[
        0x31, 0xc9,
        0x66, 0x0f, 0x2e, 0xc1,
        0x0f, 0x97, 0xc1,
        0x66, 0x0f, 0x2e, 0xc8,
        0xb8, 0xff, 0xff, 0xff, 0xff,
        0x0f, 0x46, 0xc1,
        0xc3,
    ]);
    assert!(
        matches!(cmp.signature.returnType.as_str(), "int32_t" | "uint32_t"),
        "integer comparison helper typed as FP: {}",
        cmp.signature.text
    );
    assert!(cmp.signature.params.iter().take(2).all(|p| p.typeName == "double"), "params: {}", cmp.signature.text);

    let pick = decompileMsvc(&[
        0x85, 0xc9,
        0x7e, 0x05,
        0xf2, 0x0f, 0x10, 0xc1,
        0xc3,
        0x0f, 0x57, 0xc0,
        0xc3,
    ]);
    assert_eq!(pick.signature.returnType, "double", "signature: {}", pick.signature.text);
    assert!(pick.code.contains("return a2;") || pick.code.contains("return 0.0;"), "body:\n{}", pick.code);
}

#[test]
fn xor_zero_idiom_and_simd_pseudo_calls() {
    let z = decompileMsvc(&[0x66, 0x0f, 0x57, 0xc0, 0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    assert!(z.code.contains("0.0"), "zero idiom not folded to floating zero:\n{}", z.code);
    assert!(!z.code.contains("xorpd("), "xorpd self-xor should be folded:\n{}", z.code);
    assert!(z.code.contains("+"), "zero result not used in addition:\n{}", z.code);

    let p = decompileMsvc(&[
        0xf3, 0x0f, 0x6f, 0x01,
        0xf3, 0x0f, 0x6f, 0x49, 0x10,
        0x66, 0x0f, 0xfe, 0xc1,
        0xf3, 0x0f, 0x6f, 0x51, 0x20,
        0x66, 0x0f, 0xef, 0xc2,
        0x66, 0x0f, 0x73, 0xd0, 0x03,
        0xf3, 0x0f, 0x7f, 0x41, 0x30,
        0xc3,
    ]);
    assert!(!p.code.contains("unsupported"), "SIMD instruction marked unsupported:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "SIMD function not fully lifted:\n{}", p.code);
    assert!(p.code.contains("paddd("), "paddd missing:\n{}", p.code);
    assert!(p.code.contains("pxor("), "pxor missing:\n{}", p.code);
    assert!(p.code.contains("psrlq("), "psrlq missing:\n{}", p.code);
    assert!(!p.signature.text.contains("double"), "packed vectors mis-typed as double: {}\n{}", p.signature.text, p.code);
}

#[test]
fn xmm_registers_are_clobbered_across_calls() {
    let p = decompileMsvc(&[
        0x48, 0x83, 0xec, 0x28,
        0xe8, 0x09, 0x00, 0x00, 0x00,
        0xf2, 0x0f, 0x11, 0x09,
        0x48, 0x83, 0xc4, 0x28,
        0xc3,
        0xc3,
    ]);
    assert!(!p.code.contains("unsupported"), "call function has unsupported instruction:\n{}", p.code);
    assert!(p.code.contains("xmm1"), "clobbered XMM register must stay explicit:\n{}", p.code);
    assert!(!p.code.contains("a2"), "clobbered xmm1 was still treated as parameter a2:\n{}", p.code);
}

#[test]
fn fp_memory_load_recovers_pointer_parameter() {
    let p = decompileMsvc(&[0xf3, 0x0f, 0x10, 0x01, 0xc3]);
    assert_eq!(p.signature.returnType, "float", "signature: {}", p.signature.text);
    assert_eq!(p.signature.params.len(), 1, "signature: {}", p.signature.text);
    assert_eq!(p.signature.params[0].register.as_deref(), Some("rcx"), "{:?}", p.signature.params[0]);
    assert!(p.signature.params[0].typeName.ends_with('*'),
        "FP memory load pointer parameter must stay pointer: {}", p.signature.text);
    assert!(p.signature.params[0].typeName.starts_with("uint32_t"),
        "4-byte FP load pointer element type: {}", p.signature.text);
    assert!(p.code.contains("a1"), "parameter lost:\n{}", p.code);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "function not fully lifted:\n{}", p.code);
}

#[test]
fn fp_memory_load_does_not_override_integer_scalar_parameter() {
    let p = decompileMsvc(&[
        0xf2, 0x0f, 0x10, 0x01,
        0xf2, 0x48, 0x0f, 0x2a, 0xc9,
        0xf2, 0x0f, 0x58, 0xc1,
        0xc3,
    ]);
    assert_eq!(p.signature.returnType, "double", "signature: {}", p.signature.text);
    assert_eq!(p.signature.params.len(), 1, "signature: {}", p.signature.text);
    assert_eq!(p.signature.params[0].register.as_deref(), Some("rcx"), "{:?}", p.signature.params[0]);
    assert_eq!(p.signature.params[0].typeName, "int64_t",
        "direct integer use must override FP memory pointer evidence: {}", p.signature.text);
    assert!(!p.signature.params[0].typeName.contains('*'),
        "parameter must not become a pointer: {}", p.signature.text);
    assert!(p.code.contains("a1"), "parameter lost:\n{}", p.code);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "function not fully lifted:\n{}", p.code);
}

#[test]
fn fp_memory_store_recovers_pointer_parameter() {
    let p = decompileMsvc(&[0xf3, 0x0f, 0x11, 0x09, 0xc3]);
    assert_eq!(p.signature.params.len(), 2, "signature: {}", p.signature.text);
    assert_eq!(p.signature.params[0].register.as_deref(), Some("rcx"), "{:?}", p.signature.params[0]);
    assert!(p.signature.params[0].typeName.ends_with('*'),
        "FP memory store pointer parameter must stay pointer: {}", p.signature.text);
    assert_eq!(p.signature.params[1].typeName, "float", "signature: {}", p.signature.text);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "function not fully lifted:\n{}", p.code);
}

#[test]
fn fp_pointer_with_null_check_stays_pointer() {
    let p = decompileMsvc(&[
        0x48, 0x85, 0xc9,
        0x74, 0x05,
        0xf3, 0x0f, 0x10, 0x01,
        0xc3,
        0x0f, 0x57, 0xc0,
        0xc3,
    ]);
    assert_eq!(p.signature.params.len(), 1, "signature: {}", p.signature.text);
    assert_eq!(p.signature.params[0].register.as_deref(), Some("rcx"), "{:?}", p.signature.params[0]);
    assert!(p.signature.params[0].typeName.ends_with('*'),
        "pointer-compatible null check must not drop pointer type: {}", p.signature.text);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "function not fully lifted:\n{}", p.code);
}

#[test]
fn fp_store_through_offset_keeps_address_formatting() {
    let p = decompileMsvc(&[
        0xf3, 0x0f, 0x11, 0x49, 0x04,
        0xc3,
    ]);
    assert_eq!(p.signature.params.len(), 2, "signature: {}", p.signature.text);
    assert!(p.signature.params[0].typeName.ends_with('*'), "signature: {}", p.signature.text);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert!(p.code.contains("a1[1]") || p.code.contains("a1 + 4") || p.code.contains("(uint32_t *)a1 + 1"),
        "offset FP store formatting:\n{}", p.code);
}

#[test]
fn merged_modified_argument_is_not_revived_as_parameter() {
    let p = decompileMsvc(&[
        0x48, 0x85, 0xd2,
        0x74, 0x05,
        0xba, 0x01, 0x00, 0x00, 0x00,
        0x81, 0x22, 0xd3, 0xec, 0x68, 0x47,
        0xc3,
    ]);
    assert_eq!(p.signature.params.len(), 2, "signature: {}", p.signature.text);
    assert!(p.signature.params.iter().all(|v| v.typeName == "int64_t"),
        "modified argument must not become pointer: {}", p.signature.text);
    assert!(!p.signature.text.contains('*'), "pointer parameter leaked: {}", p.signature.text);
    assert!(!p.code.contains("unsupported"), "unsupported instruction:\n{}", p.code);
    assert_eq!(p.lifted, p.total, "function not fully lifted:\n{}", p.code);
}
