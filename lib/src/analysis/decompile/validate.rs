
use std::collections::{HashMap, HashSet};

use crate::util::types::PseudoResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub kind: &'static str,
    pub message: String,
}

impl std::fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

pub fn validate(p: &PseudoResult) -> Vec<ValidationIssue> {
    finish(validate_inner(&p.code, Some(p)))
}

pub fn validate_code(code: &str) -> Vec<ValidationIssue> {
    finish(validate_inner(code, None))
}

fn finish(mut issues: Vec<ValidationIssue>) -> Vec<ValidationIssue> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    issues.retain(|i| seen.insert((i.kind.to_string(), i.message.clone())));
    issues
}

fn issue(kind: &'static str, message: impl Into<String>) -> ValidationIssue {
    ValidationIssue { kind, message: message.into() }
}

fn validate_inner(code: &str, meta: Option<&PseudoResult>) -> Vec<ValidationIssue> {
    let mut issues: Vec<ValidationIssue> = Vec::new();
    let sanitized = sanitize(code);

    if sanitized.trim().is_empty() {
        issues.push(issue("missing_code", "pseudocode output is empty"));
        return issues;
    }

    check_delimiters(&sanitized, &mut issues);

    let Some(open) = sanitized.find('{') else {
        issues.push(issue("missing_signature", "function body and signature are missing"));
        return issues;
    };

    let header = sanitized[..open].trim().to_string();

    if header.is_empty() || !header.contains('(') || !header.ends_with(')') {
        issues.push(issue("missing_signature", format!("malformed function signature '{}'", header)));
    }

    let mut depth = 0i32;
    let mut close: Option<usize> = None;

    for (i, b) in sanitized.bytes().enumerate().skip(open) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;

            if depth == 0 {
                close = Some(i);
                break;
            }
        }
    }

    let Some(close) = close else {
        issues.push(issue("malformed_braces", "function body has no closing brace"));
        return issues;
    };

    if !sanitized[close + 1..].trim().is_empty() {
        issues.push(issue(
            "duplicate_signature",
            "unexpected code after the function body (extra or duplicated signature)",
        ));
    }

    if !header.is_empty() {
        let count = sanitized.matches(&header).count();

        if count > 1 {
            issues.push(issue("duplicate_signature", format!("function signature appears {} times", count)));
        }
    }

    if let Some(p) = meta {
        let sig = p.signature.text.trim();

        if sig.is_empty() || p.signature.name.trim().is_empty() || p.signature.returnType.trim().is_empty() {
            issues.push(issue("missing_signature", "result signature metadata is incomplete"));
        } else if header != sig {
            issues.push(issue(
                "signature_mismatch",
                format!("code header '{}' does not match signature '{}'", header, sig),
            ));
        }

        if p.signature.params.len() != p.params.len() {
            issues.push(issue(
                "signature_mismatch",
                format!(
                    "signature lists {} parameters but result lists {}",
                    p.signature.params.len(),
                    p.params.len()
                ),
            ));
        }
    }

    let mut declarations: Vec<(String, usize)> = Vec::new();
    let mut stmt_start = close;
    let mut pos = open + 1;
    let mut pending: Option<(String, usize)> = None;

    while pos < close {
        let line_end = sanitized[pos..close].find('\n').map(|o| pos + o).unwrap_or(close);
        let line = sanitized[pos..line_end].trim();
        let next = (line_end + 1).min(close);

        if line.is_empty() {
            if pending.is_none() {
                pos = next;
                continue;
            }
            pos = next;
            continue;
        }

        if let Some((mut buf, ln)) = pending.take() {
            buf.push(' ');
            buf.push_str(line);

            if buf.contains(';') {
                if let Some(names) = declaration_names(&buf) {
                    for name in names {
                        declarations.push((name, ln));
                    }
                }
                pos = next;
                continue;
            }

            pending = Some((buf, ln));
            pos = next;
            continue;
        }

        if let Some(names) = declaration_names(line) {
            let ln = line_at(&sanitized, pos);

            for name in names {
                declarations.push((name, ln));
            }

            pos = next;
            continue;
        }

        if !line.contains(';') && !line.contains('(') && !line.contains('{') && is_type_start(line.trim_end_matches(',').trim()) {
            pending = Some((line.to_string(), line_at(&sanitized, pos)));
            pos = next;
            continue;
        }

        stmt_start = pos;
        break;
    }

    let header_params: Vec<String> = match meta {
        Some(p) if !p.params.is_empty() => p.params.iter().map(|v| v.name.clone()).collect(),
        _ => parse_header_params(&header),
    };

    let mut declared: HashSet<String> = HashSet::new();
    let mut first_line: HashMap<String, usize> = HashMap::new();
    let mut dup_names: HashSet<String> = HashSet::new();

    for name in &header_params {
        if name.is_empty() || is_type_name(name) || is_keyword(name) {
            continue;
        }

        if !declared.insert(name.clone()) {
            if dup_names.insert(name.clone()) {
                issues.push(issue("duplicate_declaration", format!("duplicate parameter '{}' in signature", name)));
            }
        } else {
            first_line.insert(name.clone(), 1);
        }
    }

    for (name, ln) in &declarations {
        if !declared.insert(name.clone()) {
            let first = first_line.get(name).copied().unwrap_or(1);

            if dup_names.insert(name.clone()) {
                issues.push(issue(
                    "duplicate_declaration",
                    format!("duplicate declaration of '{}' on line {} (first declared on line {})", name, ln, first),
                ));
            }
        } else {
            first_line.insert(name.clone(), *ln);
        }
    }

    let mut allowed: HashSet<String> = HashSet::new();

    if let Some(p) = meta {
        for g in &p.globals {
            allowed.insert(g.name.clone());
        }

        if !p.signature.name.is_empty() {
            allowed.insert(p.signature.name.clone());
        }

        let mut counts: HashMap<&str, usize> = HashMap::new();

        for v in p.params.iter().chain(p.locals.iter()) {
            *counts.entry(v.name.as_str()).or_default() += 1;
        }

        for (name, count) in counts {
            if count > 1 && !dup_names.contains(name) {
                dup_names.insert(name.to_string());
                issues.push(issue(
                    "duplicate_declaration",
                    format!("duplicate declaration of '{}' in result metadata", name),
                ));
            }
        }

        for v in p.params.iter().chain(p.locals.iter()) {
            if !declared.contains(&v.name) && is_generated_name(&v.name) {
                issues.push(issue(
                    "missing_declaration",
                    format!("result lists {} '{}' but the emitted code does not declare it", v.kind, v.name),
                ));
            }
        }
    }

    check_casts(&sanitized, stmt_start, close, &mut issues);
    check_goto_labels(&sanitized, open, close, &mut issues);
    check_identifiers(&sanitized, stmt_start, close, &declared, &allowed, &mut issues);

    issues
}


fn sanitize(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;

            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    break;
                }

                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }

                i += 1;
            }
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            out[i] = b' ';
            i += 1;

            while i < bytes.len() {
                let c = bytes[i];

                if c == b'\\' {
                    out[i] = b' ';
                    i += 1;

                    if i < bytes.len() {
                        if bytes[i] != b'\n' {
                            out[i] = b' ';
                        }

                        i += 1;
                    }

                    continue;
                }

                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }

                i += 1;

                if c == quote {
                    break;
                }
            }
        } else {
            i += 1;
        }
    }

    String::from_utf8(out).unwrap_or_default()
}

fn line_at(s: &str, pos: usize) -> usize {
    1 + s.as_bytes()[..pos.min(s.len())].iter().filter(|&&c| c == b'\n').count()
}

fn prev_non_ws(bytes: &[u8], pos: usize) -> Option<(usize, u8)> {
    let mut i = pos;

    while i > 0 {
        i -= 1;

        if !bytes[i].is_ascii_whitespace() {
            return Some((i, bytes[i]));
        }
    }

    None
}

fn next_non_ws(bytes: &[u8], pos: usize) -> usize {
    let mut i = pos;

    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }

    i
}


fn check_goto_labels(s: &str, open: usize, close: usize, issues: &mut Vec<ValidationIssue>) {
    let region = &s[open..close];
    let bytes = region.as_bytes();
    let mut labels: HashSet<&str> = HashSet::new();
    let mut gotos: Vec<(String, usize)> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }

        let start = i;

        while i < bytes.len() && is_ident_continue(bytes[i]) {
            i += 1;
        }

        let tok = &region[start..i];

        if tok == "goto" {
            let mut j = next_non_ws(bytes, i);

            if j < bytes.len() && is_ident_start(bytes[j]) {
                let ts = j;

                while j < bytes.len() && is_ident_continue(bytes[j]) {
                    j += 1;
                }

                let target = &region[ts..j];
                gotos.push((target.to_string(), line_at(s, open + ts)));
            }
            continue;
        }

        if tok.starts_with("loc_") {
            let j = next_non_ws(bytes, i);

            if j < bytes.len() && bytes[j] == b':' {
                labels.insert(tok);
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();

    for (target, line) in gotos {
        if !labels.contains(target.as_str()) && seen.insert(target.clone()) {
            issues.push(issue(
                "missing_label",
                format!("goto target '{}' on line {} has no matching label", target, line),
            ));
        }
    }
}

fn check_delimiters(s: &str, issues: &mut Vec<ValidationIssue>) {
    let mut stack: Vec<(u8, usize)> = Vec::new();

    for (i, b) in s.bytes().enumerate() {
        match b {
            b'{' | b'(' | b'[' => stack.push((b, i)),
            b'}' | b')' | b']' => {
                let open = match b {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };

                if matches!(stack.last(), Some(&(o, _)) if o == open) {
                    stack.pop();
                } else {
                    issues.push(issue(
                        "malformed_braces",
                        format!("unmatched '{}' on line {}", b as char, line_at(s, i)),
                    ));
                }
            }
            _ => {}
        }
    }

    for (open, i) in stack {
        issues.push(issue(
            "malformed_braces",
            format!("unclosed '{}' on line {}", open as char, line_at(s, i)),
        ));
    }
}


fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn identifiers_of(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            let mut end = i + 1;

            while end < bytes.len() && is_ident_continue(bytes[end]) {
                end += 1;
            }

            out.push(&s[start..end]);
            i = end;
        } else if bytes[i].is_ascii_digit() {
            i += 1;

            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_') {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    out
}

fn split_top_level(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;

    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }

        if c == sep && depth == 0 {
            out.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }

    out.push(&s[start..]);
    out
}

fn remove_brackets(s: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;

    for c in s.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }

    out
}

fn parse_declarators(text: &str) -> Vec<String> {
    let mut names = Vec::new();

    for segment in split_top_level(text, ',') {
        let mut seg = segment.trim();

        if let Some(eq) = seg.find('=') {
            seg = seg[..eq].trim();
        }

        let cleaned = remove_brackets(seg);
        let idents = identifiers_of(&cleaned);

        if let Some(last) = idents.last() {
            if !is_type_name(last) && !is_keyword(last) {
                names.push((*last).to_string());
            }
        }
    }

    names
}

fn is_type_start(body: &str) -> bool {
    let body = body.trim();

    if body.starts_with("struct ") || body.starts_with("struct{") {
        return true;
    }

    let first = body.split(|c: char| c.is_whitespace() || c == '*').next().unwrap_or("");
    !first.is_empty() && is_type_name(first)
}

fn declaration_names(line: &str) -> Option<Vec<String>> {
    let t = line.trim();

    if !t.ends_with(';') {
        return None;
    }

    let body = t[..t.len() - 1].trim();

    if body.is_empty() {
        return None;
    }

    if body.starts_with("struct") && body.contains('{') {
        let after = body.rsplit_once('}')?.1.trim();

        if after.is_empty() {
            return None;
        }

        let names = parse_declarators(after);
        return if names.is_empty() { None } else { Some(names) };
    }

    if body.contains('(') || !is_type_start(body) {
        return None;
    }

    let names = parse_declarators(body);
    if names.is_empty() { None } else { Some(names) }
}

fn parse_header_params(header: &str) -> Vec<String> {
    let Some(open) = header.find('(') else { return Vec::new() };
    let Some(close) = header.rfind(')') else { return Vec::new() };

    if close <= open {
        return Vec::new();
    }

    let inner = header[open + 1..close].trim();

    if inner.is_empty() || inner == "void" {
        return Vec::new();
    }

    let mut names = Vec::new();

    for segment in split_top_level(inner, ',') {
        let cleaned = remove_brackets(segment);
        let idents = identifiers_of(&cleaned);

        if let Some(last) = idents.last() {
            if !is_type_name(last) && !is_keyword(last) {
                names.push((*last).to_string());
            }
        }
    }

    names
}


fn is_keyword(s: &str) -> bool {
    matches!(
        s,
        "auto"
            | "break"
            | "case"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "else"
            | "enum"
            | "extern"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "register"
            | "restrict"
            | "return"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "volatile"
            | "while"
            | "class"
            | "true"
            | "false"
            | "NULL"
            | "nullptr"
    )
}

fn is_type_name(s: &str) -> bool {
    if matches!(
        s,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "float"
            | "double"
            | "bool"
            | "_Bool"
            | "_Complex"
            | "wchar_t"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "intptr_t"
            | "uintptr_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "__int8"
            | "__int16"
            | "__int32"
            | "__int64"
            | "DWORD"
            | "WORD"
            | "BYTE"
            | "QWORD"
            | "BOOL"
            | "HANDLE"
            | "LPVOID"
            | "HRESULT"
    ) {
        return true;
    }

    if s.starts_with("struct_") || s.starts_with("class_") || s.starts_with("enum_") {
        return true;
    }

    if s.starts_with("__m128")
        || s.starts_with("__m256")
        || s.starts_with("__m512")
        || s.starts_with("__m64")
        || s.starts_with("__builtin_")
    {
        return true;
    }

    if s.len() > 2 && s.ends_with("_t") && s.bytes().all(is_ident_continue) {
        return true;
    }

    s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) && s.bytes().all(is_ident_continue)
}

fn is_cast_type(inner: &str) -> bool {
    let inner = inner.trim();

    if inner.is_empty() {
        return false;
    }

    if inner.bytes().any(|b| matches!(b, b'{' | b'}' | b';' | b',' | b'(' | b')' | b'[' | b']')) {
        return false;
    }

    let mut count = 0usize;

    for tok in inner.split(|c: char| c.is_whitespace() || c == '*') {
        if tok.is_empty() {
            continue;
        }

        if !is_type_name(tok) && !is_keyword(tok) {
            return false;
        }

        count += 1;
    }

    count > 0
}

fn leading_digits(s: &str) -> Option<u32> {
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();

    if end == 0 {
        return None;
    }

    s[..end].parse::<u32>().ok()
}

fn is_register(name: &str) -> bool {
    if matches!(
        name,
        "rip" | "eip" | "rsp" | "esp" | "rbp" | "ebp" | "sp" | "fp" | "lr" | "pc" | "ip" | "xzr" | "wzr"
            | "cpsr" | "spsr" | "eflags" | "rflags" | "flags"
    ) {
        return true;
    }

    if matches!(
        name,
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi"
            | "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch"
            | "dh" | "sil" | "dil" | "bpl" | "spl"
    ) {
        return true;
    }

    if let Some(rest) = name.strip_prefix('r') {
        if let Some(num) = leading_digits(rest) {
            let suffix = &rest[num.to_string().len()..];

            if (8..=15).contains(&num) && (suffix.is_empty() || matches!(suffix, "d" | "w" | "b")) {
                return true;
            }

            if num <= 15 && suffix.is_empty() {
                return true;
            }
        }
    }

    for prefix in ["xmm", "ymm", "zmm", "mm", "st", "k", "v", "q", "d", "s", "h", "b"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }

    if let Some(rest) = name.strip_prefix('x').or_else(|| name.strip_prefix('w')) {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = rest.parse::<u32>() {
                if n <= 30 {
                    return true;
                }
            }
        }
    }

    false
}

fn is_temp_name(s: &str) -> bool {
    s.len() > 1 && s.starts_with('t') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

fn is_param_like(s: &str) -> bool {
    if s == "this" {
        return true;
    }

    s.len() > 1 && s.starts_with('a') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

fn is_generated_name(s: &str) -> bool {
    is_temp_name(s)
        || is_param_like(s)
        || s.starts_with("var_")
        || s.starts_with("loc_")
        || s.starts_with("arg_")
}

fn is_symbol_name(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "data_", "str_", "sub_", "imp_", "loc_", "off_", "unk_", "byte_", "word_", "dword_", "qword_",
        "typeinfo_", "nullsub_", "vtable_", "vtbl_", "ext_", "j_",
    ];

    PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_simd_scalar_helper(s: &str) -> bool {
    matches!(s, "pmovmskb" | "movmskps" | "movmskpd" | "pextrb" | "pextrw" | "pextrd" | "pextrq" | "movd" | "movq")
}

fn is_simd_vector_helper(s: &str) -> bool {
    const EXACT: &[&str] = &[
        "pxor", "pand", "pandn", "por", "xorpd", "orpd", "andpd", "andnpd", "xorps", "orps", "andps", "andnps",
        "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq", "paddb", "paddw",
        "paddd", "paddq", "psubb", "psubw", "psubd", "psubq", "pmullw", "pmuludq", "pmulld", "pmulhw", "pmulhuw",
        "pmaddwd", "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad", "pshufd", "pshuflw",
        "pshufhw", "pshufb", "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq", "punpckhbw", "punpckhwd",
        "punpckhdq", "punpckhqdq", "packsswb", "packssdw", "packuswb", "packusdw", "pminub", "pminsw", "pminud",
        "pminsd", "pmaxub", "pmaxsw", "pmaxud", "pmaxsd", "pabsb", "pabsw", "pabsd", "pavgb", "pavgw", "psadbw",
        "addps", "addpd", "subps", "subpd", "mulps", "mulpd", "divps", "divpd", "sqrtps", "sqrtpd", "minps",
        "minpd", "maxps", "maxpd", "xorps", "shufps", "shufpd", "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
        "blendps", "blendpd", "blendvps", "blendvpd", "haddps", "haddpd", "hsubps", "hsubpd", "addsubps",
        "addsubpd", "movdqa", "movdqu", "movaps", "movups", "movapd", "movupd", "pmovmskb", "pshufb",
    ];

    EXACT.contains(&s)
}

fn is_known_helper(s: &str) -> bool {
    if is_simd_vector_helper(s) {
        return true;
    }

    matches!(
        s,
        "rol" | "ror" | "bswap16" | "bswap32" | "bswap64" | "clz" | "ctz" | "popcnt" | "mulx" | "mulx_lo"
            | "mulx_hi"
    )
}


fn is_unary_operand_start(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit() || matches!(b, b'(' | b'*' | b'&' | b'~' | b'!' | b'-' | b'+' | b'\'' | b'"')
}

fn check_casts(s: &str, start: usize, end: usize, issues: &mut Vec<ValidationIssue>) {
    let bytes = s.as_bytes();
    let mut i = start;

    while i < end {
        if bytes[i] != b'(' {
            i += 1;
            continue;
        }

        let mut j = i + 1;
        let mut nested = false;

        while j < end {
            match bytes[j] {
                b'(' | b'{' | b'}' => {
                    nested = true;
                    break;
                }
                b')' => break,
                _ => {}
            }

            j += 1;
        }

        if nested || j >= end || bytes[j] != b')' {
            i += 1;
            continue;
        }

        let inner = &s[i + 1..j];

        if !is_cast_type(inner) {
            i += 1;
            continue;
        }

        let k = next_non_ws(bytes, j + 1);
        let line = line_at(s, i);

        if k >= end || (!is_unary_operand_start(bytes[k]) && bytes[k] != b'{') {
            issues.push(issue(
                "invalid_cast",
                format!("cast '({})' has no operand on line {}", inner.trim(), line),
            ));
            i = j + 1;
            continue;
        }

        if bytes[k] == b'{' {
            i = j + 1;
            continue;
        }

        let cast_trim = inner.trim();

        if !cast_trim.contains('*') && !cast_trim.starts_with("__m") {
            let mut name_end = k;

            if is_ident_start(bytes[k]) {
                name_end += 1;

                while name_end < end && is_ident_continue(bytes[name_end]) {
                    name_end += 1;
                }

                let name = &s[k..name_end];
                let after = next_non_ws(bytes, name_end);

                if after < end && bytes[after] == b'(' && is_simd_vector_helper(name) && !is_simd_scalar_helper(name) {
                    issues.push(issue(
                        "invalid_cast",
                        format!(
                            "scalar cast '({})' applied to vector helper '{}' on line {}",
                            cast_trim, name, line
                        ),
                    ));
                }
            }
        }

        i = j + 1;
    }
}


fn is_assignment_or_incdec_next(bytes: &[u8], pos: usize, end: usize) -> bool {
    if pos >= end {
        return false;
    }

    let c = bytes[pos];
    let next = if pos + 1 < end { bytes[pos + 1] } else { 0 };
    let next2 = if pos + 2 < end { bytes[pos + 2] } else { 0 };

    match c {
        b'=' => next != b'=',
        b'+' | b'-' => next == b'=' || next == c,
        b'*' | b'/' | b'%' | b'&' | b'|' | b'^' => next == b'=',
        b'<' | b'>' => next == c && next2 == b'=',
        _ => false,
    }
}

fn check_identifiers(
    s: &str,
    start: usize,
    end: usize,
    declared: &HashSet<String>,
    allowed: &HashSet<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    let bytes = s.as_bytes();
    let mut i = start;

    while i < end {
        let b = bytes[i];

        if is_ident_start(b) {
            let tok_start = i;
            let mut tok_end = i + 1;

            while tok_end < end && is_ident_continue(bytes[tok_end]) {
                tok_end += 1;
            }

            let tok = &s[tok_start..tok_end];
            i = tok_end;

            if declared.contains(tok) || allowed.contains(tok) || tok.starts_with("UNKNOWN_") {
                continue;
            }

            let prev = prev_non_ws(bytes, tok_start);
            let next = next_non_ws(bytes, tok_end);
            let next_byte = if next < end { Some(bytes[next]) } else { None };

            if let Some((pi, pc)) = prev {
                if pc == b'.' {
                    continue;
                }

                if pc == b'>' {
                    if let Some((_, b'-')) = prev_non_ws(bytes, pi) {
                        continue;
                    }
                }
            }

            if is_keyword(tok) || is_type_name(tok) {
                continue;
            }

            let line = line_at(s, tok_start);

            if is_register(tok) {
                issues.push(issue(
                    "undefined_register",
                    format!("machine register '{}' is used in pseudocode on line {} but is not declared", tok, line),
                ));
                continue;
            }

            if is_temp_name(tok) {
                issues.push(issue(
                    "undeclared_temporary",
                    format!("temporary '{}' is used on line {} but is not declared", tok, line),
                ));
                continue;
            }

            if is_param_like(tok) {
                issues.push(issue(
                    "undeclared_parameter",
                    format!("parameter '{}' is used on line {} but is not declared", tok, line),
                ));
                continue;
            }

            if tok.starts_with("loc_") && next_byte == Some(b':') {
                continue;
            }

            if tok.starts_with("loc_") && prev_word_is(bytes, tok_start, b"goto") {
                continue;
            }

            if tok.starts_with("var_") || tok.starts_with("arg_") || tok.starts_with("loc_") {
                issues.push(issue(
                    "undeclared_local",
                    format!("local '{}' is used on line {} but is not declared", tok, line),
                ));
                continue;
            }

            if next_byte == Some(b'(') {
                let _known = is_known_helper(tok) || is_symbol_name(tok);
                continue;
            }

            if is_symbol_name(tok) {
                continue;
            }

            let prefix_inc = match prev {
                Some((pi, pc)) if matches!(pc, b'+' | b'-') => {
                    matches!(prev_non_ws(bytes, pi), Some((_, p2)) if p2 == pc)
                }
                _ => false,
            };

            let suffix_inc = matches!(next_byte, Some(b'+') | Some(b'-'))
                && next + 1 < end
                && bytes[next + 1] == bytes[next];

            let assign_next = is_assignment_or_incdec_next(bytes, next, end);

            if prefix_inc || suffix_inc || assign_next {
                issues.push(issue(
                    "undeclared_identifier",
                    format!("identifier '{}' is assigned on line {} but is not declared", tok, line),
                ));
                continue;
            }

        } else if b.is_ascii_digit() {
            i += 1;

            while i < end && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_') {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

fn prev_word_is(bytes: &[u8], pos: usize, word: &[u8]) -> bool {
    let Some((mut i, _)) = prev_non_ws(bytes, pos) else { return false };
    let end = i + 1;

    while i > 0 && is_ident_continue(bytes[i - 1]) {
        i -= 1;
    }

    &bytes[i..end] == word
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(code: &str) -> Vec<&'static str> {
        validate_code(code).into_iter().map(|i| i.kind).collect()
    }

    fn has(code: &str, kind: &str, needle: &str) -> bool {
        validate_code(code).iter().any(|i| i.kind == kind && i.message.contains(needle))
    }

    const VALID: &str = r#"int64_t adjust(int64_t a1, int64_t a2)
{
    int64_t t1, t2;
    struct_00000010 * t3;

    t1 = a1 + a2;
    t2 = *(int64_t *)((char *)a1 + 0x20);
    t3 = (struct_00000010 *)((char *)a1 + 0x20);
    if (t1 != 0) {
        t3->f_8 = t2;
    }
    return t1;
}"#;

    const VALID_SIMD: &str = r#"int64_t vector_xor(int64_t a1, int64_t a2)
{
    __m128 t1, t2;
    int64_t t3;

    t1 = pxor(a1, a2);
    t2 = pcmpeqd(t1, t1);
    t3 = rol(a2, 0x10);
    if (*(int64_t *)a1 == 0) {
        return t3;
    }
    return t2 ? t3 : a2;
}"#;

    #[test]
    fn valid_sample_has_no_issues() {
        let issues = validate_code(VALID);
        assert!(issues.is_empty(), "unexpected issues: {:?}", issues);
    }

    #[test]
    fn valid_simd_helper_call_has_no_issues() {
        let issues = validate_code(VALID_SIMD);
        assert!(issues.is_empty(), "unexpected issues: {:?}", issues);
    }

    #[test]
    fn undeclared_temporary_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    int64_t t1;

    t1 = (int64_t)(t68 & 0xffff);
    return t1;
}"#;
        assert!(has(code, "undeclared_temporary", "t68"), "{:?}", validate_code(code));
    }

    #[test]
    fn undeclared_register_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    int64_t t1;

    t1 = rdx;
    return t1;
}"#;
        assert!(has(code, "undefined_register", "rdx"), "{:?}", validate_code(code));
    }

    #[test]
    fn undeclared_xmm_register_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    __m128 var_8;

    var_8 = xmm8;
    return a1;
}"#;
        assert!(has(code, "undefined_register", "xmm8"), "{:?}", validate_code(code));
    }

    #[test]
    fn duplicate_declaration_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    int64_t t1;
    int64_t t1;

    t1 = a1;
    return t1;
}"#;
        assert!(has(code, "duplicate_declaration", "t1"), "{:?}", validate_code(code));
    }

    #[test]
    fn local_colliding_with_parameter_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    int64_t a1;

    a1 = 1;
    return a1;
}"#;
        assert!(has(code, "duplicate_declaration", "a1"), "{:?}", validate_code(code));
    }

    #[test]
    fn missing_signature_is_reported() {
        let code = "{\n    return;\n}";
        assert!(kinds(code).contains(&"missing_signature"), "{:?}", validate_code(code));
    }

    #[test]
    fn duplicated_signature_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    return a1;
}
int64_t f(int64_t a1)
{
    return a1;
}"#;
        let k = kinds(code);
        assert!(k.contains(&"duplicate_signature"), "{:?}", validate_code(code));
    }

    #[test]
    fn unbalanced_braces_are_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    return a1;
"#;
        assert!(kinds(code).contains(&"malformed_braces"), "{:?}", validate_code(code));
    }

    #[test]
    fn cast_without_operand_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    int64_t t1;

    t1 = (int64_t);
    return t1;
}"#;
        assert!(has(code, "invalid_cast", "(int64_t)"), "{:?}", validate_code(code));
    }

    #[test]
    fn scalar_cast_of_vector_helper_is_reported() {
        let code = r#"int64_t f(int64_t a1, int64_t a2)
{
    int64_t t1;

    t1 = (uint32_t)pxor(a1, a2);
    return t1;
}"#;
        assert!(has(code, "invalid_cast", "pxor"), "{:?}", validate_code(code));
    }

    #[test]
    fn assignment_to_undeclared_identifier_is_reported() {
        let code = r#"int64_t f(int64_t a1)
{
    result = a1 + 1;
    return a1;
}"#;
        assert!(has(code, "undeclared_identifier", "result"), "{:?}", validate_code(code));
    }

    #[test]
    fn labels_and_gotos_are_accepted() {
        let code = r#"int64_t f(int64_t a1)
{
    loc_1000:
    if (a1 == 0) {
        goto loc_1010;
    }
    loc_1010:
    return a1;
}"#;
        assert!(validate_code(code).is_empty(), "{:?}", validate_code(code));
    }

    #[test]
    fn result_level_checks_use_metadata() {
        let mut r = PseudoResult::default();
        r.signature.text = "int64_t f(int64_t a1)".into();
        r.signature.name = "f".into();
        r.signature.returnType = "int64_t".into();
        r.code = "int64_t f(int64_t a1)\n{\n    int64_t t1;\n\n    t1 = (int64_t)(t68 & 0xffff);\n    return t1;\n}\n".into();
        let issues = validate(&r);
        assert!(issues.iter().any(|i| i.kind == "undeclared_temporary" && i.message.contains("t68")), "{:?}", issues);

        r.code = "int64_t f(int64_t a1)\n{\n    int64_t t1;\n\n    t1 = a1;\n    return t1;\n}\n".into();
        assert!(validate(&r).is_empty(), "{:?}", validate(&r));
    }

    #[test]
    fn signature_mismatch_is_reported_via_result() {
        let mut r = PseudoResult::default();
        r.signature.text = "int64_t g(int64_t a1)".into();
        r.signature.name = "g".into();
        r.signature.returnType = "int64_t".into();
        r.code = "int64_t f(int64_t a1)\n{\n    return a1;\n}\n".into();
        assert!(validate(&r).iter().any(|i| i.kind == "signature_mismatch"), "{:?}", validate(&r));
    }
}
