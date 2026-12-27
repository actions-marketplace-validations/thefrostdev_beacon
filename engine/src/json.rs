use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s.as_str()) } else { None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Json::Bool(b) = self { Some(*b) } else { None }
    }
    pub fn as_f64(&self) -> Option<f64> {
        if let Json::Num(n) = self { Some(*n) } else { None }
    }
    pub fn as_arr(&self) -> Option<&Vec<Json>> {
        if let Json::Arr(a) = self { Some(a) } else { None }
    }
    pub fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        if let Json::Obj(m) = self { Some(m) } else { None }
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_obj().and_then(|m| m.get(key))
    }
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }
    fn write_to(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => {
                if n.is_finite() {
                    if n.fract() == 0.0 && n.abs() < 1e15 {
                        out.push_str(&format!("{}", *n as i64));
                    } else {
                        out.push_str(&format!("{}", n));
                    }
                } else {
                    out.push_str("null");
                }
            }
            Json::Str(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            Json::Arr(arr) => {
                out.push('[');
                for (i, v) in arr.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    v.write_to(out);
                }
                out.push(']');
            }
            Json::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    Json::Str(k.clone()).write_to(out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

pub fn parse_strict(input: &str) -> Result<Json, String> {
    parse_strict_max(input, 1_000_000)
}

pub fn parse_strict_max(input: &str, max_len: usize) -> Result<Json, String> {
    if input.len() > max_len {
        return Err("line too large".into());
    }
    let mut p = Parser { bytes: input.as_bytes(), pos: 0, depth: 0 };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters".into());
    }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn parse_value(&mut self) -> Result<Json, String> {
        if self.depth > 64 {
            return Err("max JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(Json::Str),
            Some(b't') => self.expect_lit(b"true", Json::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", Json::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            Some(_) => Err("unexpected token".into()),
            None => Err("unexpected EOF".into()),
        }
    }
    fn expect_lit(&mut self, lit: &[u8], val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid literal".into())
        }
    }
    fn parse_obj(&mut self) -> Result<Json, String> {
        self.pos += 1; // '{'
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key".into());
            }
            let k = self.parse_str()?;
            if map.contains_key(&k) {
                return Err(format!("duplicate key '{}'", k));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':'".into());
            }
            self.pos += 1;
            let v = self.parse_value()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; }
                Some(b'}') => { self.pos += 1; break; }
                _ => return Err("expected ',' or '}'".into()),
            }
        }
        self.depth -= 1;
        Ok(Json::Obj(map))
    }
    fn parse_arr(&mut self) -> Result<Json, String> {
        self.pos += 1; // '['
        self.depth += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Arr(arr));
        }
        loop {
            let v = self.parse_value()?;
            arr.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => { self.pos += 1; }
                Some(b']') => { self.pos += 1; break; }
                _ => return Err("expected ',' or ']'".into()),
            }
        }
        self.depth -= 1;
        Ok(Json::Arr(arr))
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape".into());
                }
                match self.bytes[self.pos] {
                    b'"' => { out.push('"'); self.pos += 1; }
                    b'\\' => { out.push('\\'); self.pos += 1; }
                    b'/' => { out.push('/'); self.pos += 1; }
                    b'b' => { out.push('\u{0008}'); self.pos += 1; }
                    b'f' => { out.push('\u{000C}'); self.pos += 1; }
                    b'n' => { out.push('\n'); self.pos += 1; }
                    b'r' => { out.push('\r'); self.pos += 1; }
                    b't' => { out.push('\t'); self.pos += 1; }
                    b'u' => {
                        self.pos += 1;
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 <= self.bytes.len() && &self.bytes[self.pos..self.pos+2] == b"\\u" {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(c) = char::from_u32(cp) {
                                        out.push(c);
                                        continue;
                                    }
                                }
                            }
                            return Err("invalid surrogate pair".into());
                        }
                        if let Some(c) = char::from_u32(code as u32) {
                            out.push(c);
                        } else {
                            return Err("invalid unicode escape".into());
                        }
                    }
                    _ => return Err("invalid escape char".into()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character".into());
            } else {
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8")?;
                out.push_str(chunk);
            }
        }
        Err("unterminated string".into())
    }
    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".into());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| "invalid hex")?;
        let v = u16::from_str_radix(hex, 16).map_err(|_| "invalid hex")?;
        self.pos += 4;
        Ok(v)
    }
    fn parse_num(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.pos += 1; }
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "bad num")?;
        let n: f64 = slice.parse().map_err(|_| "bad float")?;
        if !n.is_finite() {
            return Err("non-finite number".into());
        }
        Ok(Json::Num(n))
    }
}
