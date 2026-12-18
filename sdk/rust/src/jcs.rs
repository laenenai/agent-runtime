//! JSON Canonicalization Scheme (RFC 8785) with the app-runtime-v1 profile.
//!
//! Input is UTF-8 I-JSON: duplicate object members, lone surrogates and
//! non-JSON input are refused. A number whose written magnitude exceeds 2^53,
//! or that is not finite as a double, is refused with `unsafe_number`. Arrays
//! and objects nested deeper than [`MAX_DEPTH`] are refused with `too_deep`,
//! before any other rule but UTF-8 validity.

use serde_json::Value;

/// Refusals of the contract's JCS profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JcsError {
    #[error("invalid_json")]
    InvalidJson,
    #[error("duplicate_key")]
    DuplicateKey,
    #[error("lone_surrogate")]
    LoneSurrogate,
    #[error("unsafe_number")]
    UnsafeNumber,
    #[error("too_deep")]
    TooDeep,
}

/// The deepest nesting of arrays and objects the profile accepts (README
/// §9.1): a bare scalar has depth 0, `[]` depth 1.
pub const MAX_DEPTH: usize = 64;

impl JcsError {
    /// The refusal code used in the contract vectors.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::DuplicateKey => "duplicate_key",
            Self::LoneSurrogate => "lone_surrogate",
            Self::UnsafeNumber => "unsafe_number",
            Self::TooDeep => "too_deep",
        }
    }
}

/// Canonicalize one UTF-8 JSON value.
pub fn canonicalize(raw: &[u8]) -> Result<Vec<u8>, JcsError> {
    let text = std::str::from_utf8(raw).map_err(|_| JcsError::InvalidJson)?;
    check_depth(text.as_bytes())?;
    let mut parser = Parser {
        data: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let out = parser.value()?;
    parser.skip_ws();
    if parser.pos != parser.data.len() {
        return Err(JcsError::InvalidJson);
    }
    Ok(out)
}

/// Refuses input whose arrays and objects, counted outside strings, nest
/// deeper than [`MAX_DEPTH`]. It runs before parsing, so the refusal does not
/// depend on where else the input breaks a rule.
fn check_depth(data: &[u8]) -> Result<(), JcsError> {
    let mut depth = 0usize;
    let (mut in_string, mut escaped) = (false, false);
    for &c in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'[' || c == b'{' {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(JcsError::TooDeep);
            }
        } else if c == b']' || c == b'}' {
            depth = depth.saturating_sub(1);
        }
    }
    Ok(())
}

/// Refuses a parsed value whose arrays and objects nest deeper than
/// [`MAX_DEPTH`], the same limit `canonicalize` applies to bytes.
pub fn check_value_depth(value: &Value) -> Result<(), JcsError> {
    fn walk(value: &Value, depth: usize) -> Result<(), JcsError> {
        let children: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(map) => Box::new(map.values()),
            _ => return Ok(()),
        };
        if depth + 1 > MAX_DEPTH {
            return Err(JcsError::TooDeep);
        }
        for child in children {
            walk(child, depth + 1)?;
        }
        Ok(())
    }
    walk(value, 0)
}

/// Canonicalize an owned `serde_json::Value`.
///
/// The default `serde_json` build has `arbitrary_precision` off, so a `Value`
/// carries an already-parsed number (a float above 2^53 has been rounded).
/// Callers that need the written form checked exactly use `canonicalize` on
/// bytes instead.
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, JcsError> {
    match value {
        Value::Null => Ok(b"null".to_vec()),
        Value::Bool(true) => Ok(b"true".to_vec()),
        Value::Bool(false) => Ok(b"false".to_vec()),
        Value::Number(n) => canonical_number(&n.to_string()),
        Value::String(s) => Ok(encode_string(s)),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len() * 8 + 2);
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(canonicalize_value(item)?);
            }
            out.push(b']');
            Ok(out)
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|a, b| utf16_cmp(a.0, b.0));
            let mut out = Vec::with_capacity(entries.len() * 16 + 2);
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(encode_string(key));
                out.push(b':');
                out.extend(canonicalize_value(item)?);
            }
            out.push(b'}');
            Ok(out)
        }
    }
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

type Obj = Vec<(String, Vec<u8>)>;

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.data.len() {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn value(&mut self) -> Result<Vec<u8>, JcsError> {
        if self.pos >= self.data.len() {
            return Err(JcsError::InvalidJson);
        }
        match self.data[self.pos] {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => {
                let s = self.string()?;
                Ok(encode_string(&s))
            }
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => {
                let text = self.number_text()?;
                canonical_number(text)
            }
            _ => Err(JcsError::InvalidJson),
        }
    }

    fn literal(&mut self, want: &[u8]) -> Result<Vec<u8>, JcsError> {
        if self.data[self.pos..].starts_with(want) {
            self.pos += want.len();
            Ok(want.to_vec())
        } else {
            Err(JcsError::InvalidJson)
        }
    }

    fn object(&mut self) -> Result<Vec<u8>, JcsError> {
        self.pos += 1;
        self.skip_ws();
        if self.data.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(b"{}".to_vec());
        }
        let mut members: Obj = Vec::new();
        loop {
            self.skip_ws();
            if self.data.get(self.pos) != Some(&b'"') {
                return Err(JcsError::InvalidJson);
            }
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(JcsError::DuplicateKey);
            }
            self.skip_ws();
            if self.data.get(self.pos) != Some(&b':') {
                return Err(JcsError::InvalidJson);
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.value()?;
            members.push((key, value));
            self.skip_ws();
            match self.data.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(JcsError::InvalidJson),
            }
        }
        members.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
        let mut out = Vec::with_capacity(64);
        out.push(b'{');
        for (i, (key, value)) in members.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend(encode_string(key));
            out.push(b':');
            out.extend_from_slice(value);
        }
        out.push(b'}');
        Ok(out)
    }

    fn array(&mut self) -> Result<Vec<u8>, JcsError> {
        self.pos += 1;
        self.skip_ws();
        if self.data.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(b"[]".to_vec());
        }
        let mut out = Vec::with_capacity(32);
        out.push(b'[');
        let mut first = true;
        loop {
            self.skip_ws();
            let value = self.value()?;
            if !first {
                out.push(b',');
            }
            first = false;
            out.extend_from_slice(&value);
            self.skip_ws();
            match self.data.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(JcsError::InvalidJson),
            }
        }
        out.push(b']');
        Ok(out)
    }

    fn string(&mut self) -> Result<String, JcsError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            if self.pos >= self.data.len() {
                return Err(JcsError::InvalidJson);
            }
            let b = self.data[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.data.len() {
                        return Err(JcsError::InvalidJson);
                    }
                    let esc = self.data[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xd800..=0xdbff).contains(&hi) {
                                if self.data.get(self.pos) != Some(&b'\\')
                                    || self.data.get(self.pos + 1) != Some(&b'u')
                                {
                                    return Err(JcsError::LoneSurrogate);
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&lo) {
                                    return Err(JcsError::LoneSurrogate);
                                }
                                0x10000 + (((hi - 0xd800) as u32) << 10) + ((lo - 0xdc00) as u32)
                            } else if (0xdc00..=0xdfff).contains(&hi) {
                                return Err(JcsError::LoneSurrogate);
                            } else {
                                hi as u32
                            };
                            let ch = char::from_u32(cp).ok_or(JcsError::LoneSurrogate)?;
                            out.push(ch);
                        }
                        _ => return Err(JcsError::InvalidJson),
                    }
                }
                0x00..=0x1f => return Err(JcsError::InvalidJson),
                _ => {
                    // Copy the complete UTF-8 scalar from the already-validated
                    // input text. `text` is valid UTF-8, so the byte at pos-1 is
                    // the start of a scalar value.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.data[start..])
                        .map_err(|_| JcsError::InvalidJson)?;
                    let ch = rest.chars().next().ok_or(JcsError::InvalidJson)?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, JcsError> {
        if self.pos + 4 > self.data.len() {
            return Err(JcsError::InvalidJson);
        }
        let mut v: u16 = 0;
        for _ in 0..4 {
            let b = self.data[self.pos];
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JcsError::InvalidJson),
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }

    fn number_text(&mut self) -> Result<&'a str, JcsError> {
        let start = self.pos;
        if self.data.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.data.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.data.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JcsError::InvalidJson),
        }
        if self.data.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.data.get(self.pos), Some(b'0'..=b'9')) {
                return Err(JcsError::InvalidJson);
            }
            while matches!(self.data.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.data.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.data.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.data.get(self.pos), Some(b'0'..=b'9')) {
                return Err(JcsError::InvalidJson);
            }
            while matches!(self.data.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.data[start..self.pos]).map_err(|_| JcsError::InvalidJson)
    }
}

fn encode_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    out
}

// CPython's decimal.MAX_EMAX / MIN_EMIN, which bound what reference/jcs.py's
// Decimal constructor accepts. An exponent beyond it is invalid_json there.
const DECIMAL_EXPONENT_LIMIT: i128 = 999_999_999_999_999_999;

fn canonical_number(text: &str) -> Result<Vec<u8>, JcsError> {
    // First reject any written magnitude above 2^53 using decimal arithmetic.
    let negative = text.starts_with('-');
    let body = if negative { &text[1..] } else { text };
    let (mantissa, exp_part) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
        None => (mantissa, ""),
    };
    let mut digits: Vec<u8> = Vec::with_capacity(int_part.len() + frac_part.len());
    digits.extend(int_part.bytes().map(|b| b - b'0'));
    digits.extend(frac_part.bytes().map(|b| b - b'0'));
    let exp: i128 = match exp_part {
        Some(e) => parse_exponent(e)?,
        None => 0,
    };
    // Strip leading zero digits; value = digits * 10^scale.
    let mut first = 0;
    while first < digits.len() && digits[first] == 0 {
        first += 1;
    }
    let digits = &digits[first..];
    if digits.is_empty() {
        return Ok(b"0".to_vec());
    }
    let frac_len = i128::try_from(frac_part.len()).map_err(|_| JcsError::InvalidJson)?;
    let scale = exp.saturating_sub(frac_len);
    let digit_len = i128::try_from(digits.len()).map_err(|_| JcsError::InvalidJson)?;
    let int_digits = digit_len.saturating_add(scale);
    let safe_digits: [u8; 16] = [9, 0, 0, 7, 1, 9, 9, 2, 5, 4, 7, 4, 0, 9, 9, 2]; // 2^53
    if int_digits > safe_digits.len() as i128 {
        return Err(JcsError::UnsafeNumber);
    }
    if int_digits == safe_digits.len() as i128 && scale >= 0 {
        let mut compared = digits.to_vec();
        let zeros = usize::try_from(scale).map_err(|_| JcsError::UnsafeNumber)?;
        compared.extend(std::iter::repeat_n(0u8, zeros));
        if compared.as_slice() > safe_digits.as_slice() {
            return Err(JcsError::UnsafeNumber);
        }
    } else if int_digits == safe_digits.len() as i128 && scale < 0 {
        // Compare the integer digits; if they equal 2^53, any non-zero
        // fraction makes the written magnitude strictly larger.
        let int_len = int_digits as usize;
        let int_part_digits = &digits[..int_len];
        if int_part_digits > safe_digits.as_slice() {
            return Err(JcsError::UnsafeNumber);
        }
        if int_part_digits == safe_digits.as_slice() && digits[int_len..].iter().any(|&d| d != 0) {
            return Err(JcsError::UnsafeNumber);
        }
    }
    let x: f64 = text.parse().map_err(|_| JcsError::InvalidJson)?;
    if !x.is_finite() {
        return Err(JcsError::UnsafeNumber);
    }
    if x == 0.0 {
        return Ok(b"0".to_vec());
    }
    let abs = x.abs();
    let repr = format!("{abs:?}");
    let (digits, n) = shortest_digits(&repr)?;
    let k = digits.len() as i64;
    let mut out = String::new();
    if x.is_sign_negative() {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let e = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if e > 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&e.abs().to_string());
    }
    Ok(out.into_bytes())
}

fn parse_exponent(text: &str) -> Result<i128, JcsError> {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let mut magnitude: i128 = 0;
    for b in digits.bytes() {
        // The scanner guarantees ASCII digits here.
        let digit = i128::from(b - b'0');
        magnitude = magnitude
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(JcsError::InvalidJson)?;
        if magnitude > DECIMAL_EXPONENT_LIMIT {
            return Err(JcsError::InvalidJson);
        }
    }
    Ok(if negative { -magnitude } else { magnitude })
}

fn shortest_digits(repr: &str) -> Result<(String, i64), JcsError> {
    let (mantissa, exp) = match repr.find(['e', 'E']) {
        Some(i) => (
            &repr[..i],
            repr[i + 1..]
                .parse::<i64>()
                .map_err(|_| JcsError::InvalidJson)?,
        ),
        None => (repr, 0),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
        None => (mantissa, ""),
    };
    let mut all = String::with_capacity(int_part.len() + frac_part.len());
    all.push_str(int_part);
    all.push_str(frac_part);
    let mut p = int_part.len() as i64;
    let trimmed_start = all.trim_start_matches('0');
    p -= (all.len() - trimmed_start.len()) as i64;
    let mut ds = trimmed_start.to_string();
    while ds.ends_with('0') && !ds.is_empty() {
        ds.pop();
    }
    if ds.is_empty() {
        return Ok((String::new(), 0));
    }
    Ok((ds, p + exp))
}
