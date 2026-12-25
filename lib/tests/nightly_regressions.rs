#![allow(non_snake_case)]


use lib::analysis::decompile::validate::{validate, validate_code};
use lib::session::Session;
use lib::util::types::PseudoResult;

const ENDBR: &[u8] = &[0xf3, 0x0f, 0x1e, 0xfa];

fn rawResult(rest: &[u8]) -> PseudoResult {
    let mut v = ENDBR.to_vec();
    v.extend_from_slice(rest);
    let s = Session::fromBytes("raw.bin", "raw.bin", v).expect("raw session");
    s.decompile(0).expect("raw decompile")
}

fn assert_valid(p: &PseudoResult, label: &str) {
    let issues = validate(p);
    assert!(issues.is_empty(), "{}: unexpected validation issues: {:?}\n{}", label, issues, p.code);
}


#[test]
fn validator_accepts_wrapped_declarations_compound_literals_and_unknown_markers() {
    let code = r#"int64_t f(int64_t a1)
{
    uint32_t t1, t2, t3, t4, t5, t6, t7, t8, t9, t10,
    t11, t12, t13, t14, t15, t16;
    t1 = UNKNOWN_rdx;
    *(__m128 *)(t1) = (__m128){ 0 };
    return t1;
}"#;
    let issues = validate_code(code);
    assert!(issues.is_empty(), "valid output was flagged: {:?}", issues);
}

#[test]
fn validator_rejects_undeclared_temporary() {
    let code = r#"int64_t f(int64_t a1)
{
    uint32_t t1, t2, t3, t4, t5, t6, t7, t8, t9, t10,
    t11, t12, t13, t14, t15, t16;
    t1 = UNKNOWN_rdx;
    t68 = t1;
    return t1;
}"#;
    let issues = validate_code(code);
    assert!(
        issues.iter().any(|i| i.kind == "undeclared_temporary" && i.message.contains("t68")),
        "undeclared temporary t68 not reported: {:?}",
        issues
    );
}


#[test]
fn partial_8bit_register_write_preserves_upper_bits() {
    let p = rawResult(&[0x89, 0xf8, 0xb0, 0x05, 0xc3]);
    assert!(p.code.contains("a1 & -0x100 | 5"), "upper bits were lost:\n{}", p.code);
    assert!(!p.code.contains("return 5;"), "partial write collapsed to a constant:\n{}", p.code);
    assert_valid(&p, "partial8");
}


#[test]
fn store_of_callee_saved_register_through_pointer_is_kept() {
    let p = rawResult(&[0x53, 0x48, 0x89, 0xfb, 0x48, 0x89, 0x1e, 0x5b, 0xc3]);
    assert!(p.code.contains("*a2 = a1;"), "store through pointer was dropped:\n{}", p.code);
    assert_valid(&p, "saved_store");
}


#[test]
fn direct_call_uses_recovered_arguments() {
    let p = rawResult(&[
        0xbf, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x02, 0x00, 0x00, 0x00,
        0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x8d, 0x04, 0x37, 0xc3,
    ]);
    assert!(p.code.contains("sub_14(1, 2)"), "direct call arguments wrong:\n{}", p.code);
    assert_valid(&p, "direct_call");
}

#[test]
fn indirect_call_through_function_pointer_preserves_argument_slots() {
    let p = rawResult(&[
        0x48, 0x89, 0xf8, 0xbe, 0x11, 0x00, 0x00, 0x00, 0xba, 0x22, 0x00, 0x00, 0x00, 0xff, 0xd0, 0xc3,
    ]);
    assert!(p.code.contains("(*a1)(a1, 0x11, 0x22)"), "indirect call arguments shifted:\n{}", p.code);
    assert_valid(&p, "call_reg_const_args");
}

#[test]
fn indirect_call_through_memory_pointer_keeps_arguments() {
    let p = rawResult(&[0xff, 0x17, 0xc3]);
    assert!(p.code.contains("(*a1)(a1)"), "indirect memory call wrong:\n{}", p.code);
    assert_valid(&p, "call_ptr_arg");

    let p = rawResult(&[
        0xbe, 0x11, 0x00, 0x00, 0x00, 0xba, 0x22, 0x00, 0x00, 0x00, 0xff, 0x57, 0x08, 0xc3,
    ]);
    assert!(p.code.contains("(a1[1])(a1, 0x11, 0x22)"), "interior target shifted arguments:\n{}", p.code);
    assert_valid(&p, "call_ptr_const_args");
}

#[test]
fn indirect_call_recovers_outgoing_stack_arguments() {
    let p = rawResult(&[
        0x48, 0x83, 0xec, 0x10,
        0x48, 0x89, 0xf8,
        0xbe, 0x11, 0x00, 0x00, 0x00,
        0xba, 0x22, 0x00, 0x00, 0x00,
        0xb9, 0x33, 0x00, 0x00, 0x00,
        0x41, 0xb8, 0x44, 0x00, 0x00, 0x00,
        0x41, 0xb9, 0x55, 0x00, 0x00, 0x00,
        0x41, 0xba, 0x66, 0x00, 0x00, 0x00,
        0x4c, 0x89, 0x14, 0x24,
        0xff, 0xd0,
        0x48, 0x83, 0xc4, 0x10,
        0xc3,
    ]);
    assert!(
        p.code.contains("(*a1)(a1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)"),
        "outgoing stack argument lost:\n{}",
        p.code
    );
    assert_valid(&p, "indirect_stack_arg");
}

#[test]
fn indirect_call_ignores_stale_frame_pointer_local_spills() {
    let p = rawResult(&[
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
        0x48, 0x89, 0x7d, 0xf8, 0x89, 0x75, 0xf4, 0x89, 0x55, 0xf0,
        0x48, 0x8b, 0x45, 0xf8, 0x8b, 0x7d, 0xf4, 0x8b, 0x75, 0xf0,
        0xff, 0xd0,
        0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
    ]);
    assert!(
        p.code.contains("(*var_10)(var_14, var_18)"),
        "indirect call arguments wrong:\n{}",
        p.code
    );
    assert!(!p.code.contains("a3, a1"), "stale local spill became an argument:\n{}", p.code);
    assert_valid(&p, "indirect_stale_fp_locals");
}

#[test]
fn indirect_call_ignores_frameless_sp_local_spills() {
    let p = rawResult(&[
        0x48, 0x83, 0xec, 0x10,
        0x48, 0x89, 0xf8,
        0xbe, 0x11, 0x00, 0x00, 0x00,
        0x48, 0x89, 0x34, 0x24,
        0xff, 0xd0,
        0x8b, 0x04, 0x24,
        0x48, 0x83, 0xc4, 0x10,
        0xc3,
    ]);
    assert!(
        p.code.contains("(*a1)(a1, 0x11)"),
        "indirect call arguments wrong:\n{}",
        p.code
    );
    assert!(!p.code.contains("a1, 0x11,"), "local spill became an argument:\n{}", p.code);
    assert_valid(&p, "indirect_frameless_local");
}


#[test]
fn unsigned_byte_remainder_uses_ah_and_unsigned_bytes() {
    let p = rawResult(&[
        0x40, 0x0f, 0xb6, 0xc7,
        0x40, 0x0f, 0xb6, 0xce,
        0xf6, 0xf1,
        0x0f, 0xb6, 0xc4,
        0xc3,
    ]);
    assert!(p.code.contains("% (uint8_t)a2"), "remainder missing:\n{}", p.code);
    assert!(!p.code.contains("<< 8"), "dividend built from the wrong register:\n{}", p.code);
    assert!(p.code.contains("uint8_t a1") && p.code.contains("uint8_t a2"), "unsigned byte parameters lost:\n{}", p.code);
    assert_valid(&p, "u8_remainder");
}

#[test]
fn struct_field_signedness_follows_access_extension() {
    let p = rawResult(&[
        0x0f, 0xb6, 0x47, 0x12,
        0x0f, 0xbe, 0x4f, 0x10,
        0x01, 0xc8,
        0xc3,
    ]);
    let fields = p.structs.first().map(|s| s.fields.as_slice()).unwrap_or(&[]);
    assert!(
        fields.iter().any(|f| f.offset == 0x12 && f.size == 1 && f.typeName == "uint8_t"),
        "zero-extended byte field not unsigned: {:?}\n{}",
        p.structs,
        p.code
    );
    assert!(
        fields.iter().any(|f| f.offset == 0x10 && f.size == 1 && f.typeName == "int8_t"),
        "sign-extended byte field not signed: {:?}\n{}",
        p.structs,
        p.code
    );
    assert_valid(&p, "field_sign");
}


#[test]
fn pointer_arithmetic_preserves_byte_offsets_and_element_scaling() {
    let p = rawResult(&[0x8b, 0x47, 0x04, 0xc3]);
    assert!(p.code.contains("return a1[1];"), "aligned 4-byte access mis-scaled:\n{}", p.code);
    assert_valid(&p, "ptr_off4");

    let p = rawResult(&[0x8b, 0x47, 0x03, 0xc3]);
    assert!(
        p.code.contains("*(uint32_t *)((char *)a1 + 3)"),
        "unaligned access lost byte offset/cast:\n{}",
        p.code
    );
    assert_valid(&p, "ptr_off3");

    let p = rawResult(&[0x0f, 0xb6, 0x47, 0x03, 0xc3]);
    assert!(p.code.contains("return a1[3];"), "byte pointer access mis-scaled:\n{}", p.code);
    assert_valid(&p, "byte_off3");

    let p = rawResult(&[0x48, 0x8b, 0x47, 0x08, 0xc3]);
    assert!(p.code.contains("return a1[1];"), "64-bit element access mis-scaled:\n{}", p.code);
    assert_valid(&p, "ptr_off8");
}


#[test]
fn entry_self_loop_declares_phi_and_marks_unknown_entry_register() {
    let p = rawResult(&[0x01, 0xc8, 0xff, 0xc1, 0x39, 0xf9, 0x72, 0xf8, 0xc3]);
    assert!(p.code.contains("t1 = UNKNOWN_rax;"), "entry phi not initialized honestly:\n{}", p.code);
    assert!(!p.code.contains("t1 = rax") && !p.code.contains("= rdx"), "raw register leaked:\n{}", p.code);
    for line in p.code.lines() {
        if line.contains("UNKNOWN_") {
            assert!(line.contains("UNKNOWN_rax"), "unexpected unknown register: {}", line);
        }
    }
    assert_valid(&p, "self_loop");
}
