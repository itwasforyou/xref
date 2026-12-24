pub fn demangle(name: &str) -> Option<String> {
    if name.starts_with("_Z") {
        return demangleItanium(name);
    }

    if name.starts_with("__Z") {
        return demangleItanium(&name[1..]);
    }

    if name.starts_with('?') {
        return demangleMsvc(name);
    }

    None
}

pub fn isMangled(name: &str) -> bool {
    name.starts_with("_Z") || name.starts_with("__Z") || (name.starts_with('?') && name.len() > 3)
}

struct Itanium<'a> {
    s: &'a [u8],
    pos: usize,
    subs: Vec<String>,
    depth: u32,
    hasReturnType: bool,
    targs: Vec<String>,
}

pub fn demangleItanium(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let start = if bytes.starts_with(b"__Z") {
        1
    } else if bytes.starts_with(b"_Z") {
        0
    } else {
        return None;
    };

    let mut p = Itanium { s: bytes, pos: start + 2, subs: Vec::new(), depth: 0, hasReturnType: false, targs: Vec::new() };
    let out = p.encoding(true)?;
    let ret = if p.hasReturnType && p.pos < p.s.len() { Some(p.typeExpr()?) } else { None };
    let mut params: Vec<String> = Vec::new();

    if p.pos < p.s.len() {
        while p.pos < p.s.len() && p.s[p.pos] != 0 {
            let t = p.typeExpr()?;

            if t == "void" {
                break;
            }

            params.push(t);

            if params.len() > 32 {
                return None;
            }
        }

        let rest = &p.s[p.pos..];

        if rest.iter().any(|c| *c != 0) {
            return None;
        }
    }

    if let Some(r) = ret {
        Some(format!("{} {}({})", r, out, params.join(", ")))
    } else if !params.is_empty() {
        Some(format!("{}({})", out, params.join(", ")))
    } else {
        Some(out)
    }
}

impl Itanium<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut n: usize = 0;
        let mut any = false;

        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }

            n = n.checked_mul(10)?.checked_add((c - b'0') as usize)?;
            any = true;
            self.pos += 1;
        }

        if any && self.pos == start { None } else if any { Some(n) } else { None }
    }

    fn sourceName(&mut self) -> Option<String> {
        let len = self.number()?;

        if len == 0 || self.pos + len > self.s.len() {
            return None;
        }

        let text = String::from_utf8_lossy(&self.s[self.pos..self.pos + len]).to_string();
        self.pos += len;
        Some(text)
    }

    fn encoding(&mut self, top: bool) -> Option<String> {
        let mut prefix = String::new();

        if top {
            if self.eat(b'L') {
                prefix.push_str("(anonymous namespace)::");
            }

            if self.peek() == Some(b'N') {
                self.pos += 1;

                while self.eat(b'K') || self.eat(b'V') || self.eat(b'r') || self.eat(b'R') || self.eat(b'O') {}

                let mut first = true;

                loop {
                    match self.peek()? {
                        b'E' => {
                            self.pos += 1;
                            break;
                        }
                        b'I' => {
                            let targs = self.templateArgs()?;
                            prefix.push_str(&targs);

                            if self.peek() == Some(b'E') {
                                self.hasReturnType = true;
                            }
                        }
                        b'C' | b'D' => {
                            let ctor = self.ctorDtor(&prefix)?;

                            if !first {
                                prefix.push_str("::");
                            }

                            first = false;
                            prefix.push_str(&ctor);
                        }
                        b'L' => {
                            self.pos += 1;
                            let n = self.sourceName()?;

                            if !first {
                                prefix.push_str("::");
                            }

                            first = false;
                            prefix.push_str(&n);
                            self.pushSub(&n);
                        }
                        b'S' => {
                            let sub = self.substitution()?;

                            if !first {
                                prefix.push_str("::");
                            }

                            first = false;
                            prefix.push_str(&sub);

                            if self.peek() == Some(b'I') {
                                let targs = self.templateArgs()?;
                                prefix.push_str(&targs);
                                self.pushSub(&prefix.clone());
                            }
                        }
                        _ => {
                            let part = self.unqualifiedName()?;

                            if !first {
                                prefix.push_str("::");
                            }

                            first = false;
                            prefix.push_str(&part);
                            self.pushSub(&prefix.clone());
                        }
                    }
                }

                if self.pos >= self.s.len() {
                    self.hasReturnType = false;
                }
            } else if self.peek() == Some(b'C') || self.peek() == Some(b'D') {
                let ctor = self.ctorDtor("")?;
                prefix.push_str(&ctor);
            } else if self.peek() == Some(b'S') {
                let sub = self.substitution()?;
                prefix.push_str(&sub);

                if self.peek() == Some(b'I') {
                    let targs = self.templateArgs()?;
                    prefix.push_str(&targs);
                    self.hasReturnType = true;
                }

                // trailing unqualified components of a data name (e.g. _ZSt4cout)
                loop {
                    match self.peek() {
                        Some(b'0'..=b'9') => {
                            let n = self.sourceName()?;
                            prefix.push_str("::");
                            prefix.push_str(&n);
                            self.pushSub(&n);
                        }
                        Some(b'S') => {
                            let s2 = self.substitution()?;
                            prefix.push_str("::");
                            prefix.push_str(&s2);
                        }
                        _ => break,
                    }
                }
            } else {
                let n = self.unqualifiedName()?;
                self.pushSub(&n);
                prefix.push_str(&n);

                if self.peek() == Some(b'I') {
                    let targs = self.templateArgs()?;
                    prefix.push_str(&targs);
                    self.hasReturnType = true;
                }
            }
        }

        Some(prefix)
    }

    fn pushSub(&mut self, text: &str) {
        if self.subs.len() < 64 {
            self.subs.push(text.to_string());
        }
    }

    fn ctorDtor(&mut self, prefix: &str) -> Option<String> {
        let c = self.peek()?;

        if c != b'C' && c != b'D' {
            return None;
        }

        self.pos += 1;
        let _kind = self.peek()?;
        self.pos += 1;

        let base = prefix.rsplit("::").next().unwrap_or(prefix);

        if base.is_empty() {
            return Some(if c == b'C' { "{ctor}".into() } else { "{dtor}".into() });
        }

        Some(if c == b'C' { base.to_string() } else { format!("~{}", base) })
    }

    fn templateArgs(&mut self) -> Option<String> {
        if !self.eat(b'I') {
            return None;
        }

        let mut args: Vec<String> = Vec::new();

        while !self.eat(b'E') {
            if self.pos >= self.s.len() || args.len() > 24 {
                return None;
            }

            let a = self.templateArg()?;
            self.pushSub(&a);
            args.push(a);
        }

        if self.depth == 0 {
            self.targs = args.clone();
        }

        Some(format!("<{}>", args.join(", ")))
    }

    fn templateArg(&mut self) -> Option<String> {
        if self.depth > 48 {
            return None;
        }
        self.depth += 1;
        let r = self.templateArgInner();
        self.depth -= 1;
        r
    }

    fn templateArgInner(&mut self) -> Option<String> {
        match self.peek()? {
            b'L' => {
                self.pos += 1;
                let ty = self.typeExpr()?;
                let neg = self.eat(b'n');
                let isInt = matches!(ty.as_str(),
                    "bool" | "char" | "signed char" | "unsigned char" | "short" | "unsigned short" | "int" | "unsigned int"
                    | "long" | "unsigned long" | "long long" | "unsigned long long" | "wchar_t" | "char8_t" | "char16_t" | "char32_t" | "__int128" | "unsigned __int128");
                let start = self.pos;

                while let Some(c) = self.peek() {
                    let take = if isInt {
                        c.is_ascii_digit()
                    } else if c == b'E' || c == b'e' {
                        self.s.get(self.pos + 1).map(|n| n.is_ascii_hexdigit()).unwrap_or(false)
                    } else {
                        c.is_ascii_hexdigit()
                    };

                    if !take {
                        break;
                    }
                    self.pos += 1;
                }

                let num = String::from_utf8_lossy(&self.s[start..self.pos]).to_string();
                self.eat(b'E');
                let val = if num.is_empty() {
                    "0".to_string()
                } else if isInt {
                    match num.parse::<u128>() {
                        Ok(v) => if neg { format!("-{}", v) } else { format!("{}", v) },
                        Err(_) => num.clone(),
                    }
                } else {
                    let v = i64::from_str_radix(num.trim_start_matches("0x"), 16).unwrap_or(0);
                    if neg { format!("-{}", v) } else { format!("{}", v) }
                };
                Some(val)
            }
            b'J' => {
                self.pos += 1;
                let mut items: Vec<String> = Vec::new();

                while !self.eat(b'E') {
                    items.push(self.templateArg()?);
                }

                Some(format!("<{}>", items.join(", ")))
            }
            b'X' => {
                self.pos += 1;
                let a = self.templateArg()?;
                let b = self.templateArg()?;
                self.eat(b'E');
                Some(format!("{{{}, {}}}", a, b))
            }
            _ => self.typeExpr(),
        }
    }

    fn substitution(&mut self) -> Option<String> {
        if !self.eat(b'S') {
            return None;
        }

        let c = self.peek()?;

        let result = match c {
            b't' => {
                self.pos += 1;
                self.pushSub("std");
                "std".to_string()
            }
            b'a' => {
                self.pos += 1;
                "std::allocator".to_string()
            }
            b'b' => {
                self.pos += 1;
                "std::basic_string".to_string()
            }
            b's' => {
                self.pos += 1;
                "std::string".to_string()
            }
            b'i' => {
                self.pos += 1;
                "std::istream".to_string()
            }
            b'o' => {
                self.pos += 1;
                "std::ostream".to_string()
            }
            b'd' => {
                self.pos += 1;
                "std::iostream".to_string()
            }
            _ => {
                if self.eat(b'_') {
                    self.subs.first().cloned().unwrap_or_else(|| "S_".into())
                } else {
                    let mut n: usize = 0;
                    let mut any = false;

                    while let Some(c) = self.peek() {
                        let d = match c {
                            b'0'..=b'9' => (c - b'0') as usize,
                            b'A'..=b'Z' => (c - b'A') as usize + 10,
                            _ => break,
                        };
                        n = n.checked_mul(36)?.checked_add(d)?;
                        any = true;
                        self.pos += 1;
                    }

                    if !any || !self.eat(b'_') {
                        return None;
                    }

                    self.subs.get(n.wrapping_add(1)).cloned().unwrap_or_else(|| "S?".into())
                }
            }
        };

        Some(result)
    }

    fn unqualifiedName(&mut self) -> Option<String> {
        let c = self.peek()?;

        if c.is_ascii_digit() {
            return self.sourceName();
        }

        if c == b'L' {
            self.pos += 1;
            let n = self.sourceName()?;
            self.pushSub(&n);
            return Some(n);
        }

        let start = self.pos;
        let op = self.operatorName()?;

        if self.pos > start {
            return Some(op);
        }

        None
    }

    fn operatorName(&mut self) -> Option<String> {
        let c = self.peek()?;

        if c != b'n' && c != b'C' && c != b'D' {
            let a = self.peek()?;
            let b = *self.s.get(self.pos + 1)?;

            if a == b'n' && b == b't' {
                self.pos += 2;
                return Some("!".into());
            }

            if a == b'c' && b == b'l' {
                self.pos += 2;
                return Some("()".into());
            }

            let (name, len) = match [a, b] {
                [b'n', b'w'] => ("operator new", 2),
                [b'n', b'a'] => ("operator new[]", 2),
                [b'd', b'l'] => ("operator delete", 2),
                [b'd', b'a'] => ("operator delete[]", 2),
                [b'p', b's'] => ("operator+", 2),
                [b'n', b'g'] => ("operator-", 2),
                [b'a', b'd'] => ("operator&", 2),
                [b'd', b'e'] => ("operator*", 2),
                [b'c', b'o'] => ("operator~", 2),
                [b'p', b'l'] => ("operator+", 2),
                [b'm', b'i'] => ("operator-", 2),
                [b'm', b'l'] => ("operator*", 2),
                [b'd', b'v'] => ("operator/", 2),
                [b'r', b'm'] => ("operator%", 2),
                [b'a', b'n'] => ("operator&", 2),
                [b'o', b'r'] => ("operator|", 2),
                [b'e', b'o'] => ("operator^", 2),
                [b'a', b'S'] => ("operator=", 2),
                [b'p', b'L'] => ("operator+=", 2),
                [b'm', b'I'] => ("operator-=", 2),
                [b'm', b'L'] => ("operator*=", 2),
                [b'd', b'V'] => ("operator/=", 2),
                [b'r', b'M'] => ("operator%=", 2),
                [b'a', b'N'] => ("operator&=", 2),
                [b'o', b'R'] => ("operator|=", 2),
                [b'e', b'O'] => ("operator^=", 2),
                [b'l', b's'] => ("operator<<", 2),
                [b'r', b's'] => ("operator>>", 2),
                [b'l', b'S'] => ("operator<<=", 2),
                [b'r', b'S'] => ("operator>>=", 2),
                [b'e', b'q'] => ("operator==", 2),
                [b'n', b'e'] => ("operator!=", 2),
                [b'l', b't'] => ("operator<", 2),
                [b'g', b't'] => ("operator>", 2),
                [b'l', b'e'] => ("operator<=", 2),
                [b'g', b'e'] => ("operator>=", 2),
                [b's', b's'] => ("operator<=>", 2),
                [b'a', b'a'] => ("operator&&", 2),
                [b'o', b'o'] => ("operator||", 2),
                [b'p', b'p'] => ("operator++", 2),
                [b'm', b'm'] => ("operator--", 2),
                [b'c', b'm'] => ("operator,", 2),
                [b'p', b'm'] => ("operator->*", 2),
                [b'p', b't'] => ("operator->", 2),
                [b'i', b'x'] => ("operator[]", 2),
                [b'q', b'u'] => ("operator?", 2),
                _ => ("", 0),
            };

            if len > 0 {
                self.pos += len;
                return Some(name.to_string());
            }

            return None;
        }

        if c == b'D' {
            let a = self.s.get(self.pos + 1).copied()?;

            if a == b'n' {
                self.pos += 2;
                return Some("~".into());
            }
        }

        None
    }

    fn typeExpr(&mut self) -> Option<String> {
        self.depth += 1;

        if self.depth > 48 {
            return None;
        }

        let r = self.typeInner();
        self.depth -= 1;
        r
    }

    fn typeInner(&mut self) -> Option<String> {
        let c = self.peek()?;

        match c {
            b'v' => { self.pos += 1; Some("void".into()) }
            b'w' => { self.pos += 1; Some("wchar_t".into()) }
            b'b' => { self.pos += 1; Some("bool".into()) }
            b'c' => { self.pos += 1; Some("char".into()) }
            b'a' => { self.pos += 1; Some("signed char".into()) }
            b'h' => { self.pos += 1; Some("unsigned char".into()) }
            b's' => { self.pos += 1; Some("short".into()) }
            b't' => { self.pos += 1; Some("unsigned short".into()) }
            b'i' => { self.pos += 1; Some("int".into()) }
            b'j' => { self.pos += 1; Some("unsigned int".into()) }
            b'l' => { self.pos += 1; Some("long".into()) }
            b'm' => { self.pos += 1; Some("unsigned long".into()) }
            b'x' => { self.pos += 1; Some("long long".into()) }
            b'y' => { self.pos += 1; Some("unsigned long long".into()) }
            b'f' => { self.pos += 1; Some("float".into()) }
            b'd' => { self.pos += 1; Some("double".into()) }
            b'e' => { self.pos += 1; Some("long double".into()) }
            b'n' => { self.pos += 1; Some("decltype(nullptr)".into()) }
            b'z' => { self.pos += 1; Some("...".into()) }
            b'P' => { self.pos += 1; let t = self.typeExpr()?; Some(format!("{}*", t)) }
            b'R' => { self.pos += 1; let t = self.typeExpr()?; Some(format!("{}&", t)) }
            b'O' => { self.pos += 1; let t = self.typeExpr()?; Some(format!("{}&&", t)) }
            b'K' => {
                self.pos += 1;
                let t = self.typeExpr()?;
                Some(format!("const {}", t))
            }
            b'V' => {
                self.pos += 1;
                let t = self.typeExpr()?;
                Some(format!("volatile {}", t))
            }
            b'r' => {
                self.pos += 1;
                let t = self.typeExpr()?;
                Some(format!("{} restrict", t))
            }
            b'A' => {
                self.pos += 1;
                let mut dims = String::new();

                while !self.eat(b'_') {
                    let n = self.number()?;
                    dims.push_str(&format!("[{}]", n));
                }

                let t = self.typeExpr()?;
                Some(format!("{}{}", t, dims))
            }
            b'F' => {
                self.pos += 1;
                let ret = self.typeExpr()?;
                let mut params: Vec<String> = Vec::new();

                while !self.eat(b'E') {
                    params.push(self.typeExpr()?);
                }

                if params.is_empty() || params == ["void"] {
                    Some(format!("{} (*)()", ret))
                } else {
                    Some(format!("{} (*)({})", ret, params.join(", ")))
                }
            }
            b'M' => {
                self.pos += 1;
                let cls = self.typeExpr()?;
                let mem = self.typeExpr()?;
                Some(format!("{} {}::*", mem, cls))
            }
            b'T' => {
                self.pos += 1;
                let mut n: usize = 0;
                let mut any = false;

                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        n = n.checked_mul(10)?.checked_add((c - b'0') as usize)?;
                        any = true;
                        self.pos += 1;
                    } else {
                        break;
                    }
                }

                if !self.eat(b'_') {
                    return None;
                }
                let idx = if any { n + 1 } else { 0 };
                Some(self.targs.get(idx).cloned().unwrap_or_else(|| format!("T{}", idx)))
            }
            b'S' => {
                let sub = self.substitution()?;

                if self.peek() == Some(b'I') {
                    let targs = self.templateArgs()?;
                    let t = format!("{}{}", sub, targs);
                    self.pushSub(&t);
                    Some(t)
                } else {
                    Some(sub)
                }
            }
            b'N' => {
                self.pos += 1;
                let mut out = String::new();

                loop {
                    if self.eat(b'E') {
                        break;
                    }

                    if self.peek() == Some(b'I') {
                        out.push_str(&self.templateArgs()?);
                        continue;
                    }

                    if self.peek() == Some(b'S') {
                        out.push_str(&self.substitution()?);
                        continue;
                    }

                    let part = self.unqualifiedName()?;
                    out.push_str(&part);

                    if self.peek() != Some(b'E') {
                        out.push_str("::");
                    }
                }

                self.pushSub(&out);
                Some(out)
            }
            b'D' => {
                self.pos += 1;
                let k = self.peek()?;

                match k {
                    b'p' => { self.pos += 1; let t = self.typeExpr()?; Some(format!("{})", t)) }
                    b'a' => { self.pos += 1; Some("auto".into()) }
                    b'c' => { self.pos += 1; Some("decltype(auto)".into()) }
                    b'n' => { self.pos += 1; Some("std::nullptr_t".into()) }
                    b'd' => { self.pos += 1; Some("decimal128".into()) }
                    b'e' => { self.pos += 1; Some("decimal64".into()) }
                    b'f' => { self.pos += 1; Some("decimal32".into()) }
                    b'h' => { self.pos += 1; Some("half".into()) }
                    b's' => { self.pos += 1; let n = self.sourceName()?; Some(format!("char16_t[{}]?", n)) }
                    b'i' => { self.pos += 1; let n = self.sourceName()?; Some(n) }
                    _ => None,
                }
            }
            b'u' => {
                self.pos += 1;
                let n = self.sourceName()?;
                let _ = n;
                self.typeExpr()
            }
            b'U' => {
                self.pos += 1;
                let n = self.sourceName()?;
                let _ = self.templateArgs()?;
                Some(n)
            }
            b'0'..=b'9' => {
                let n = self.sourceName()?;
                let saved = n.clone();
                self.pushSub(&saved);

                if self.peek() == Some(b'I') {
                    let targs = self.templateArgs()?;
                    let t = format!("{}{}", n, targs);
                    self.pushSub(&t);
                    Some(t)
                } else {
                    Some(n)
                }
            }
            _ => None,
        }
    }
}

pub fn demangleMsvc(name: &str) -> Option<String> {
    let b = name.as_bytes();

    if b.len() < 4 || b[0] != b'?' {
        return None;
    }

    let mut p = Msvc { s: b, pos: 1 };
    p.name()
}

struct Msvc<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Msvc<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn ident(&mut self) -> Option<String> {
        let start = self.pos;

        while let Some(c) = self.peek() {
            if c == b'@' {
                break;
            }

            self.pos += 1;
        }

        if self.pos == start || self.peek() != Some(b'@') {
            return None;
        }

        let text = String::from_utf8_lossy(&self.s[start..self.pos]).to_string();
        self.pos += 1;
        Some(text)
    }

    fn name(&mut self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();

        if self.peek() == Some(b'?') && self.s.get(self.pos + 1) != Some(&b'$') {
            self.pos += 1;
            let c = self.peek()?;
            self.pos += 1;

            let op = match c {
                b'0' => "ctor",
                b'1' => "dtor",
                b'2' => "new",
                b'3' => "delete",
                b'4' => "=",
                b'5' => ">>",
                b'6' => "<<",
                b'7' => "!",
                b'8' => "==",
                b'9' => "!=",
                b'A' => "[]",
                b'B' => "operator->",
                b'C' => "++",
                b'D' => "--",
                b'E' => "<<",
                b'F' => ">>",
                b'G' => "<",
                b'H' => ">",
                b'I' => "*",
                b'J' => "&",
                b'K' => "->*",
                b'L' => "+",
                b'M' => "-",
                b'N' => "/",
                b'O' => "%",
                b'P' => "^",
                b'Q' => "|",
                b'R' => "&&",
                b'S' => "||",
                b'T' => "*=",
                b'U' => "+=",
                b'V' => "-=",
                b'W' => "/=",
                b'X' => "%=",
                b'Y' => "^=",
                b'Z' => "&=",
                b'_' => {
                    let d = self.peek()?;
                    self.pos += 1;
                    match d {
                        b'0' => ">>=",
                        b'1' => "<<=",
                        b'2' => "->",
                        b'3' => "*",
                        b'4' => "~",
                        _ => return None,
                    }
                }
                _ => return None,
            };

            parts.push(op.to_string());
        }

        // scope components separated by '@', terminated by a bare '@' (second half of "@@")
        loop {
            if self.peek() == Some(b'@') {
                self.pos += 1;
                break;
            }

            let id = if self.peek() == Some(b'?') && self.s.get(self.pos + 1) == Some(&b'$') {
                self.pos += 2;
                self.templateBase()?
            } else {
                self.ident()?
            };
            parts.push(id);

            if self.peek() == Some(b'@') {
                self.pos += 1;
                break;
            }
        }

        // scope@name@@ -> parts are reversed (name first)
        if parts.is_empty() {
            return None;
        }

        let fnPart = parts.remove(0);
        let mut out = String::new();
        let isCtor = fnPart == "ctor";
        let isDtor = fnPart == "dtor" || fnPart == "~";

        if isCtor || isDtor {
            let cls = if parts.is_empty() { String::new() } else { parts.remove(0) };

            out = if isDtor {
                if cls.is_empty() { "~{dtor}".to_string() } else { format!("{}::~{}", cls, cls) }
            } else if cls.is_empty() {
                "{ctor}".to_string()
            } else {
                format!("{}::{}", cls, cls)
            };
        } else {
            out.push_str(&fnPart);
        }

        if !parts.is_empty() {
            // scope components are stored innermost first
            let scope: Vec<&str> = parts.iter().rev().map(|s| s.as_str()).collect();
            out = format!("{}::{}", scope.join("::"), out);
        }

        let cls = self.peek()?;

        if cls.is_ascii_digit() {
            self.pos += 1;
            let ty = self.ptrType()?;

            while let Some(c) = self.peek() {
                if c.is_ascii_alphabetic() {
                    self.pos += 1;
                } else {
                    break;
                }
            }

            return Some(format!("{} {}", ty, out));
        }

        // function class: globals/statics use 2 header chars (class + access), member functions 4
        // (class + ptr64 qualifier + cv + calling convention)
        if !cls.is_ascii_uppercase() {
            return None;
        }

        let next = self.s.get(self.pos + 1).copied().unwrap_or(0);
        self.pos += 1;
        let member = matches!(cls, b'E'..=b'P' | b'Q' | b'U' | b'V') || (matches!(cls, b'A'..=b'D') && matches!(next, b'E' | b'F'));
        let extra = if member { 3 } else { 1 };

        if self.pos + extra > self.s.len() {
            return None;
        }

        self.pos += extra;

        let (ret, params) = self.tail(self.pos)?;
        let plist = params.join(", ");

        Some(match ret {
            Some(r) => format!("{} {}({})", r, out, plist),
            None => format!("{}({})", out, plist),
        })
    }

    fn templateArgs(&mut self) -> Option<Vec<String>> {
        let mut args: Vec<String> = Vec::new();

        loop {
            if self.peek()? == b'@' {
                self.pos += 1;
                break;
            }

            args.push(self.templateArg()?);

            if args.len() >= 32 {
                return None;
            }
        }

        Some(args)
    }

    fn templateArg(&mut self) -> Option<String> {
        if self.peek()? == b'$' {
            return None;
        }

        self.ptrType()
    }

    fn templateBase(&mut self) -> Option<String> {
        let base = self.ident()?;
        let args = self.templateArgs()?;
        Some(if args.is_empty() { base } else { format!("{}<{}>", base, args.join(", ")) })
    }

    fn qualifiedName(&mut self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();

        loop {
            if self.peek() == Some(b'@') {
                self.pos += 1;
                break;
            }

            let part = if self.peek() == Some(b'?') && self.s.get(self.pos + 1) == Some(&b'$') {
                self.pos += 2;
                self.templateBase()?
            } else {
                self.ident()?
            };
            parts.push(part);

            if self.peek() == Some(b'@') {
                self.pos += 1;
                break;
            }
        }

        if parts.is_empty() {
            return None;
        }

        let inner = parts.remove(0);

        if parts.is_empty() {
            Some(inner)
        } else {
            let scope: Vec<&str> = parts.iter().rev().map(|s| s.as_str()).collect();
            Some(format!("{}::{}", scope.join("::"), inner))
        }
    }

    fn tail(&self, start: usize) -> Option<(Option<String>, Vec<String>)> {
        let mut t = Msvc { s: self.s, pos: start };
        let ret = match t.peek()? {
            b'@' => {
                t.pos += 1;
                None
            }
            b'?' => {
                if matches!(t.s.get(t.pos + 1), Some(b'A') | Some(b'B') | Some(b'C') | Some(b'D')) {
                    Some(t.ptrType()?)
                } else {
                    t.pos += 1;
                    None
                }
            }
            _ => Some(t.ptrType()?),
        };
        let mut params: Vec<String> = Vec::new();

        loop {
            match t.peek()? {
                b'Z' => {
                    t.pos += 1;
                    break;
                }
                b'@' | b'X' => {
                    t.pos += 1;
                }
                _ => {
                    let p = t.ptrType()?;
                    params.push(p);
                }
            }

            if params.len() > 32 {
                return None;
            }
        }

        if t.pos != t.s.len() {
            return None;
        }

        if params.is_empty() {
            params.push("void".into());
        }

        Some((ret, params))
    }

    fn ptrType(&mut self) -> Option<String> {
        if self.peek() == Some(b'?') {
            self.pos += 1;

            while matches!(self.peek(), Some(b'A') | Some(b'B') | Some(b'C') | Some(b'D')) {
                self.pos += 1;
            }
        }

        match self.peek()? {
            b'P' | b'Q' => {
                self.pos += 1;

                if matches!(self.peek(), Some(b'E') | Some(b'I') | Some(b'F')) {
                    self.pos += 1;
                }

                if self.peek() == Some(b'A') {
                    self.pos += 1;
                }

                let t = self.ptrType()?;
                Some(format!("{}*", t))
            }
            b'A' => {
                self.pos += 1;

                if self.peek() == Some(b'E') {
                    self.pos += 1;
                }

                if self.peek() == Some(b'A') {
                    self.pos += 1;
                }

                let t = self.ptrType()?;
                Some(format!("{}&", t))
            }
            _ => self.msType(),
        }
    }

    fn msType(&mut self) -> Option<String> {
        let c = self.peek()?;

        if matches!(c, b'V' | b'U' | b'T') {
            self.pos += 1;
            return self.qualifiedName();
        }

        let (base, len) = match c {
            b'X' => ("void", 1),
            b'D' => ("char", 1),
            b'E' => ("unsigned char", 1),
            b'F' => ("short", 1),
            b'G' => ("unsigned short", 1),
            b'H' => ("int", 1),
            b'I' => ("unsigned int", 1),
            b'J' => ("long", 1),
            b'K' => ("unsigned long", 1),
            b'M' => ("float", 1),
            b'N' => ("double", 1),
            b'O' => ("long double", 1),
            b'_' => {
                match self.s.get(self.pos + 1).copied()? {
                    b'N' => ("bool", 2),
                    b'J' => ("__int64", 2),
                    b'K' => ("unsigned __int64", 2),
                    b'W' => ("wchar_t", 2),
                    b'S' => ("char", 2),
                    b'U' => ("char16_t", 2),
                    b'T' => ("char32_t", 2),
                    _ => return None,
                }
            }
            _ => return None,
        };

        self.pos += len;
        Some(base.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demanglesTopLevelTemplateFunctions() {
        assert_eq!(demangle("_Z3maxIiET_S0_S0_").as_deref(), Some("int max<int>(int, int)"));
        assert_eq!(demangle("_Z1fIiEvT_").as_deref(), Some("void f<int>(int)"));
        assert_eq!(demangle("_Z1fILi42EEvv").as_deref(), Some("void f<42>()"));
        assert_eq!(demangle("_Z1fILin7EEvv").as_deref(), Some("void f<-7>()"));
        assert_eq!(demangle("_ZN1A1fIiEEvT_").as_deref(), Some("void A::f<int>(int)"));
        assert_eq!(demangle("_Z1fI1AEvS0_").as_deref(), Some("void f<A>(A)"));
    }

    #[test]
    fn demanglesBase36Substitutions() {
        assert_eq!(demangle("_ZN1A1fIiEEvT_").as_deref(), Some("void A::f<int>(int)"));
        // S0_ is the first numbered substitution; S_ is the first candidate.
        assert_eq!(demangle("_Z1fI1A1BEvS0_S0_").as_deref(), Some("void f<A, B>(A, A)"));
    }

    #[test]
    fn rejectsDeeplyNestedTemplateArguments() {
        let mut name = String::from("_Z1fI");
        name.push_str(&"J".repeat(200));
        name.push_str("i");
        name.push_str(&"E".repeat(201));
        name.push('v');
        assert_eq!(demangle(&name), None);
    }
}
