pub mod arm;
pub mod arm64;
pub mod x86;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Flow {
    #[default]
    Next,
    Jump,
    Cond,
    Call,
    Ret,
    Halt,
    Indirect,
}

impl Flow {
    pub fn text(self) -> &'static str {
        match self {
            Flow::Next => "next",
            Flow::Jump => "jump",
            Flow::Cond => "cond",
            Flow::Call => "call",
            Flow::Ret => "ret",
            Flow::Halt => "halt",
            Flow::Indirect => "indirect",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Op {
    #[default]
    Other,
    Nop,
    Mov,
    Lea,
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Inc,
    Dec,
    Neg,
    Not,
    Mul,
    Imul,
    Div,
    Cmp,
    Test,
    Push,
    Pop,
    Call,
    Jmp,
    Jcc,
    Ret,
    Halt,
    Syscall,
    Movsx,
    Movzx,
    Cmov,
    Setcc,
    Adrp,
    Xchg,
    Adc,
    Sbb,
    /// Modeled SIMD/FP register-level instruction (mnemonic carries the operation).
    Simd,
    /// Modeled scalar intrinsic or system instruction (bit ops, flags, string ops, ...).
    Intrinsic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    B,
    Be,
    A,
    Ae,
    S,
    Ns,
    O,
    No,
    P,
    Np,
    Cxz,
    Al,
}

impl Cond {
    pub fn invert(self) -> Cond {
        match self {
            Cond::Eq => Cond::Ne,
            Cond::Ne => Cond::Eq,
            Cond::Lt => Cond::Ge,
            Cond::Ge => Cond::Lt,
            Cond::Le => Cond::Gt,
            Cond::Gt => Cond::Le,
            Cond::B => Cond::Ae,
            Cond::Ae => Cond::B,
            Cond::Be => Cond::A,
            Cond::A => Cond::Be,
            Cond::S => Cond::Ns,
            Cond::Ns => Cond::S,
            Cond::O => Cond::No,
            Cond::No => Cond::O,
            Cond::P => Cond::Np,
            Cond::Np => Cond::P,
            Cond::Cxz => Cond::Ne,
            Cond::Al => Cond::Al,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Cond::Eq => "==",
            Cond::Ne => "!=",
            Cond::Lt => "<",
            Cond::Le => "<=",
            Cond::Gt => ">",
            Cond::Ge => ">=",
            Cond::B => "< (unsigned)",
            Cond::Be => "<= (unsigned)",
            Cond::A => "> (unsigned)",
            Cond::Ae => ">= (unsigned)",
            Cond::S => "< 0",
            Cond::Ns => ">= 0",
            Cond::O => "overflow",
            Cond::No => "no overflow",
            Cond::P => "parity",
            Cond::Np => "no parity",
            Cond::Cxz => "== 0",
            Cond::Al => "true",
        }
    }

    pub fn fromX86(cc: u8) -> Cond {
        match cc & 15 {
            0 => Cond::O,
            1 => Cond::No,
            2 => Cond::B,
            3 => Cond::Ae,
            4 => Cond::Eq,
            5 => Cond::Ne,
            6 => Cond::Be,
            7 => Cond::A,
            8 => Cond::S,
            9 => Cond::Ns,
            10 => Cond::P,
            11 => Cond::Np,
            12 => Cond::Lt,
            13 => Cond::Ge,
            14 => Cond::Le,
            _ => Cond::Gt,
        }
    }

    pub fn fromArm(cond: u8) -> Option<Cond> {
        match cond & 15 {
            0 => Some(Cond::Eq),
            1 => Some(Cond::Ne),
            2 => Some(Cond::Ae),
            3 => Some(Cond::B),
            4 => Some(Cond::S),
            5 => Some(Cond::Ns),
            6 => Some(Cond::O),
            7 => Some(Cond::No),
            8 => Some(Cond::A),
            9 => Some(Cond::Be),
            10 => Some(Cond::Ge),
            11 => Some(Cond::Lt),
            12 => Some(Cond::Gt),
            13 => Some(Cond::Le),
            14 | 15 => Some(Cond::Al),
            _ => None,
        }
    }

    pub fn x86Suffix(cc: u8) -> &'static str {
        ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"][(cc & 15) as usize]
    }

    pub fn armSuffix(c: Cond) -> &'static str {
        match c {
            Cond::Eq => "eq",
            Cond::Ne => "ne",
            Cond::Lt => "lt",
            Cond::Le => "le",
            Cond::Gt => "gt",
            Cond::Ge => "ge",
            Cond::B => "lo",
            Cond::Be => "ls",
            Cond::A => "hi",
            Cond::Ae => "hs",
            Cond::S => "mi",
            Cond::Ns => "pl",
            Cond::O => "vs",
            Cond::No => "vc",
            Cond::P => "vs",
            Cond::Np => "vc",
            Cond::Cxz => "eq",
            Cond::Al => "al",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct MemRef {
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u8,
    pub disp: i64,
    pub size: u8,
    pub seg: Option<String>,
    pub abs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    Reg(String),
    Imm(i64),
    Mem(MemRef),
}

#[derive(Clone, Debug, Default)]
pub struct Insn {
    pub address: u64,
    pub size: u32,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub op: Op,
    pub ops: Vec<Operand>,
    pub cond: Option<Cond>,
    pub flow: Flow,
    pub target: Option<u64>,
    pub memAddr: Option<u64>,
}

impl Insn {
    pub fn next(&self) -> u64 {
        self.address.wrapping_add(self.size as u64)
    }

    pub fn isBranch(&self) -> bool {
        matches!(self.flow, Flow::Jump | Flow::Cond | Flow::Indirect)
    }

    pub fn isTerminator(&self) -> bool {
        !matches!(self.flow, Flow::Next | Flow::Call)
    }

    pub fn memory(&self) -> Option<&MemRef> {
        self.ops.iter().find_map(|op| match op {
            Operand::Mem(m) => Some(m),
            _ => None,
        })
    }
}

pub fn fmtImm(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", -(v as i128))
    } else if v >= 10 {
        format!("0x{:x}", v)
    } else {
        format!("{}", v)
    }
}

pub fn fmtMem(m: &MemRef) -> String {
    let mut s = String::new();

    if let Some(base) = &m.base {
        s.push_str(base);
    }

    if let Some(index) = &m.index {
        if !s.is_empty() {
            s.push('+');
        }

        s.push_str(index);

        if m.scale > 1 {
            s.push_str(&format!("*{}", m.scale));
        }
    }

    if m.disp != 0 || s.is_empty() {
        if s.is_empty() {
            s.push_str(&format!("0x{:x}", m.disp as u64));
        } else if m.disp > 0 {
            s.push_str(&format!("+0x{:x}", m.disp));
        } else {
            s.push_str(&format!("-0x{:x}", -(m.disp as i128)));
        }
    }

    format!("[{}]", s)
}

pub fn ptrPrefix(size: u8) -> &'static str {
    match size {
        1 => "byte ptr ",
        2 => "word ptr ",
        4 => "dword ptr ",
        8 => "qword ptr ",
        10 => "tbyte ptr ",
        16 => "xmmword ptr ",
        32 => "ymmword ptr ",
        _ => "",
    }
}

pub fn fmtOpsMode(ops: &[Operand], ptrSize: Option<u8>, hexImm: bool) -> String {
    let mut parts = Vec::with_capacity(ops.len());

    for op in ops {
        match op {
            Operand::Reg(name) => parts.push(name.clone()),
            Operand::Imm(v) => parts.push(if hexImm { format!("0x{:x}", *v as u64) } else { fmtImm(*v) }),
            Operand::Mem(m) => {
                let pre = ptrSize.map(ptrPrefix).unwrap_or("");
                let seg = m.seg.as_ref().map(|s| format!("{}:", s)).unwrap_or_default();
                parts.push(format!("{}{}{}", pre, seg, fmtMem(m)));
            }
        }
    }

    parts.join(", ")
}

pub fn fmtOps(ops: &[Operand], ptrSize: Option<u8>) -> String {
    fmtOpsMode(ops, ptrSize, false)
}

pub fn decode(arch: &str, bits: u8, thumb: bool, bytes: &[u8], address: u64) -> Result<Insn, String> {
    match arch {
        "x86-64" => x86::decode(bytes, address, true),
        "x86" => x86::decode(bytes, address, false),
        "arm64" => arm64::decode(bytes, address),
        "arm" => {
            if thumb {
                arm::decodeThumb(bytes, address, bits == 64)
            } else {
                arm::decodeArm(bytes, address)
            }
        }
        _ => Err(format!("Unsupported architecture: {}", arch)),
    }
}

pub fn canonReg(name: &str, arch: &str, bits: u8) -> String {
    let n = name.trim_start_matches('%');

    if arch == "x86-64" || arch == "x86" {
        static R64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        static R32: [&str; 16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
        static R16: [&str; 16] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
        static R8L: [&str; 16] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
        static R8H: [&str; 4] = ["ah", "ch", "dh", "bh"];
        static C64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        static C32: [&str; 16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];

        let p = if bits == 64 { &C64 } else { &C32 };

        if n == "eflags" || n == "rflags" || n == "flags" {
            return "flags".into();
        }

        if let Some(i) = R64.iter().position(|r| *r == n).or_else(|| R32.iter().position(|r| *r == n)).or_else(|| R16.iter().position(|r| *r == n)).or_else(|| R8L.iter().position(|r| *r == n)) {
            return p[i].into();
        }

        if let Some(i) = R8H.iter().position(|r| *r == n) {
            return p[i].into();
        }
    }

    if arch == "arm64" {
        if let Some(rest) = n.strip_prefix('w') {
            if rest == "zr" {
                return "xzr".into();
            }

            if rest == "sp" {
                return "sp".into();
            }

            if let Ok(num) = rest.parse::<u32>() {
                if num <= 30 {
                    return format!("x{}", num);
                }
            }
        }
    }

    n.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatsMemOperands() {
        let m = MemRef { base: Some("rbp".into()), index: None, scale: 1, disp: -16, size: 8, seg: None, abs: None };
        assert_eq!(fmtMem(&m), "[rbp-0x10]");

        let m2 = MemRef { base: Some("rax".into()), index: Some("rcx".into()), scale: 4, disp: 32, size: 4, seg: None, abs: None };
        assert_eq!(fmtMem(&m2), "[rax+rcx*4+0x20]");

        let m3 = MemRef { base: None, index: None, scale: 1, disp: 0x1000, size: 8, seg: None, abs: None };
        assert_eq!(fmtMem(&m3), "[0x1000]");
    }

    #[test]
    fn canonicalizesRegisters() {
        assert_eq!(canonReg("eax", "x86-64", 64), "rax");
        assert_eq!(canonReg("r8w", "x86-64", 64), "r8");
        assert_eq!(canonReg("ah", "x86-64", 64), "rax");
        assert_eq!(canonReg("rax", "x86", 32), "eax");
        assert_eq!(canonReg("w3", "arm64", 64), "x3");
        assert_eq!(canonReg("wzr", "arm64", 64), "xzr");
    }

    #[test]
    fn decodesX86Branch() {
        let insn = decode("x86-64", 64, false, &[0xe8, 0x10, 0x00, 0x00, 0x00], 0x1000).unwrap();
        assert_eq!(insn.mnemonic, "call");
        assert_eq!(insn.target, Some(0x1015));
        assert_eq!(insn.flow, Flow::Call);
        assert_eq!(insn.operands, "0x1015");
    }

    #[test]
    fn rejectsUnknownArch() {
        assert!(decode("mips", 32, false, &[0, 0, 0, 0], 0).is_err());
    }

    #[test]
    fn mapsArmConditionCodes() {
        assert_eq!(Cond::fromArm(2), Some(Cond::Ae));
        assert_eq!(Cond::fromArm(3), Some(Cond::B));
        assert_eq!(Cond::fromArm(9), Some(Cond::Be));
        assert_eq!(Cond::fromArm(14), Some(Cond::Al));
        assert_eq!(Cond::fromArm(15), Some(Cond::Al));
        assert_eq!(Cond::armSuffix(Cond::Al), "al");
        assert_eq!(Cond::Al.invert(), Cond::Al);
    }
}
