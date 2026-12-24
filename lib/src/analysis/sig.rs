use crate::arch::{Op, Operand};
use super::Function;

// Pattern based library function identification. Only names functions whose
// instruction sequences match well-known compiler generated shapes.
pub fn identify(funcs: &mut [Function]) {
    for f in funcs.iter_mut() {
        if f.isThunk || f.library || !f.name.starts_with("sub_") || f.insns.is_empty() || f.insns.len() > 600 {
            continue;
        }

        if let Some(name) = matchX86(f) {
            f.name = name.to_string();
            f.demangled = None;
            f.library = true;
            f.source = "sig".into();
        }
    }
}

fn hasCall(f: &Function) -> bool {
    f.insns.iter().any(|i| i.flow == crate::arch::Flow::Call)
}

enum StringOp {
    Stos,
    Movs,
    Scas,
    Cmps,
}

// Returns (isRep, base mnemonic) for rep/repne prefixed string instructions.
fn stringOpParts(mnemonic: &str) -> (bool, &str) {
    let m = mnemonic.trim();

    for p in ["rep ", "repne ", "repe ", "repnz ", "repz "] {
        if let Some(rest) = m.strip_prefix(p) {
            return (true, rest.trim());
        }
    }

    (false, m)
}

fn stringOpKind(mnemonic: &str) -> Option<(bool, StringOp)> {
    let (isRep, m) = stringOpParts(mnemonic);

    for (prefix, kind) in [("stos", 0u8), ("movs", 1), ("scas", 2), ("cmps", 3)] {
        if let Some(rest) = m.strip_prefix(prefix) {
            // only exact string instructions: stosb/w/d/q or bare, never movsx/movsxd/movss/movsd-xmm
            if rest.is_empty() || matches!(rest, "b" | "w" | "d" | "q") {
                return Some((isRep, match kind { 0 => StringOp::Stos, 1 => StringOp::Movs, 2 => StringOp::Scas, _ => StringOp::Cmps }));
            }
        }
    }

    None
}

// Compiler generated string/memory primitives are tiny leaf loops made only of
// scalar/flag/branch instructions plus rep prefixed string ops. Obfuscated
// functions contain stray string opcodes inside junk bytes; reject anything
// with unrelated or privileged instructions.
fn saneStringPrimitive(f: &Function) -> bool {
    for insn in &f.insns {
        if matches!(insn.op, Op::Other | Op::Simd | Op::Halt) {
            return false;
        }

        if stringOpKind(&insn.mnemonic).is_some() {
            continue;
        }

        let m = insn.mnemonic.trim();
        let base = m.strip_prefix("lock ").unwrap_or(m);
        let ok = matches!(base,
            "mov" | "movzx" | "movsx" | "movsxd" | "lea" | "add" | "sub" | "adc" | "sbb" | "inc" | "dec"
            | "cmp" | "test" | "xor" | "and" | "or" | "not" | "neg" | "shl" | "shr" | "sar" | "rol" | "ror"
            | "push" | "pop" | "jmp" | "ret" | "nop" | "leave" | "cdqe" | "cwde" | "cbw" | "cdq" | "cqo" | "cwd"
            | "endbr64" | "endbr32" | "imul" | "loop" | "xchg")
            || base.starts_with("cmov") || base.starts_with("set")
            || matches!(base, "je" | "jne" | "jz" | "jnz" | "jb" | "jbe" | "ja" | "jae" | "jl" | "jle" | "jg" | "jge" | "js" | "jns" | "jp" | "jnp" | "jo" | "jno" | "jrcxz" | "jecxz");

        if !ok {
            return false;
        }
    }

    true
}

fn matchX86(f: &Function) -> Option<&'static str> {
    if !f.insns.iter().any(|i| matches!(i.mnemonic.as_str(), "mov" | "lea" | "push" | "pop" | "cmp" | "test" | "xor" | "sub" | "add" | "ret" | "jmp" | "je" | "jne" | "jz" | "jnz")) {
        return None;
    }

    // __security_check_cookie (MSVC x64/x86):
    //   cmp rcx, [rip+cookie]; jne ...; rol rcx, 0x10; test cx, cx; ...; ret
    if f.insns.len() <= 20 && f.insns.len() >= 3 {
        let first = &f.insns[0];
        let mut hasRol16 = false;
        let mut cmpMem = false;

        for insn in &f.insns {
            if insn.mnemonic == "rol" || insn.mnemonic == "ror" {
                if let Some(Operand::Imm(v)) = insn.ops.get(1) {
                    if (*v & 0x1f) == 0x10 {
                        hasRol16 = true;
                    }
                }
            }

            if insn.op == Op::Cmp {
                if let Some(Operand::Mem(m)) = insn.ops.get(1) {
                    if m.abs.is_some() || m.base.as_deref().map(|b| b == "rip" || b == "rbp").unwrap_or(false) {
                        cmpMem = true;
                    }
                }
            }
        }

        let firstCmp = first.op == Op::Cmp;
        let firstReg = matches!(first.ops.get(0), Some(Operand::Reg(r)) if r.contains('c') && r.contains('x'));

        if hasRol16 && cmpMem && (firstCmp || firstReg) && !hasCall(f) {
            return Some("__security_check_cookie");
        }
    }

    // string/memory primitives: tiny leaf loops using rep prefixed string instructions
    if f.insns.len() <= 64 && !hasCall(f) && saneStringPrimitive(f) {
        let mut stos = 0u32;
        let mut movs = 0u32;
        let mut scas = 0u32;
        let mut cmps = 0u32;
        let mut repString = 0u32;

        for insn in &f.insns {
            match stringOpKind(&insn.mnemonic) {
                Some((rep, StringOp::Stos)) => { stos += 1; if rep { repString += 1; } }
                Some((rep, StringOp::Movs)) => { movs += 1; if rep { repString += 1; } }
                Some((rep, StringOp::Scas)) => { scas += 1; if rep { repString += 1; } }
                Some((rep, StringOp::Cmps)) => { cmps += 1; if rep { repString += 1; } }
                None => {}
            }
        }

        if repString == 0 {
            return None;
        }

        if stos > 0 && movs == 0 && cmps == 0 && scas == 0 {
            return Some("memset");
        }

        if movs > 0 && stos == 0 && cmps == 0 && scas == 0 {
            return Some("memcpy");
        }

        if scas > 0 && stos == 0 && movs == 0 && cmps == 0 {
            return Some("strlen");
        }

        if cmps > 0 && stos == 0 && movs == 0 && scas == 0 {
            return Some("strcmp");
        }
    }

    None
}
