//! Tags and values of scalars, which is `resolver.go`.

use agh_base::strconv;

use super::time::Timestamp;

pub(crate) const STR: &str = "!!str";
pub(crate) const INT: &str = "!!int";
pub(crate) const BOOL: &str = "!!bool";
pub(crate) const FLOAT: &str = "!!float";
pub(crate) const NULL: &str = "!!null";
pub(crate) const TIMESTAMP: &str = "!!timestamp";
pub(crate) const BINARY: &str = "!!binary";
pub(crate) const MERGE: &str = "!!merge";
pub(crate) const SEQ: &str = "!!seq";
pub(crate) const MAP: &str = "!!map";

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Resolved {
    Null,
    Bool(bool),
    /// An `int`.
    Int(i64),
    /// An integer above the range of `int`.
    Uint(u64),
    Float(f64),
    Str(Vec<u8>),
    Time(Timestamp),
}

/// `^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$`.
fn is_yaml_float(s: &str) -> bool {
    fn digits(s: &[u8]) -> (usize, &[u8]) {
        let n = s.iter().take_while(|b| b.is_ascii_digit()).count();

        (n, s.get(n..).unwrap_or_default())
    }
    let mut s = s.as_bytes();
    if let [b'+' | b'-', rest @ ..] = s {
        s = rest;
    }
    if let [b'.', rest @ ..] = s {
        let (n, rest) = digits(rest);
        if n == 0 {
            return false;
        }
        s = rest;
    } else {
        let (n, rest) = digits(s);
        if n == 0 {
            return false;
        }
        s = rest;
        if let [b'.', rest @ ..] = s {
            s = digits(rest).1;
        }
    }
    if let [b'e' | b'E', rest @ ..] = s {
        let rest = match rest {
            [b'+' | b'-', rest @ ..] => rest,
            _ => rest,
        };
        let (n, rest) = digits(rest);
        if n == 0 {
            return false;
        }
        s = rest;
    }

    s.is_empty()
}

fn table(s: &str) -> Option<(&'static str, Resolved)> {
    let v = match s {
        "true" | "True" | "TRUE" => (BOOL, Resolved::Bool(true)),
        "false" | "False" | "FALSE" => (BOOL, Resolved::Bool(false)),
        "" | "~" | "null" | "Null" | "NULL" => (NULL, Resolved::Null),
        ".nan" | ".NaN" | ".NAN" => (FLOAT, Resolved::Float(f64::NAN)),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            (FLOAT, Resolved::Float(f64::INFINITY))
        }
        "-.inf" | "-.Inf" | "-.INF" => (FLOAT, Resolved::Float(f64::NEG_INFINITY)),
        "-0" | "-0.0" => (FLOAT, Resolved::Float(-0.0)),
        "<<" => (MERGE, Resolved::Str(b"<<".to_vec())),
        _ => return None,
    };

    Some(v)
}

/// Resolves a plain scalar as it is done without a tag hint.
fn implicit(tag: &str, s: &str) -> (&'static str, Resolved) {
    let text = || (STR, Resolved::Str(s.as_bytes().to_vec()));
    match s.bytes().next() {
        None => return (NULL, Resolved::Null),
        Some(b'+' | b'-' | b'0'..=b'9' | b'.') => {}
        Some(b'y' | b'Y' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'o' | b'O' | b'~' | b'<') => {
            return table(s).unwrap_or_else(text);
        }
        Some(_) => return text(),
    }
    if let Some(v) = table(s) {
        return v;
    }
    if s.starts_with('.') {
        return match strconv::parse_float(s) {
            Ok(f) => (FLOAT, Resolved::Float(f)),
            Err(_) => text(),
        };
    }

    if (tag.is_empty() || tag == TIMESTAMP)
        && let Some(t) = Timestamp::parse_yaml(s)
    {
        return (TIMESTAMP, Resolved::Time(t));
    }
    let plain = s.replace('_', "");
    if let Ok(i) = strconv::parse_int(&plain, 0, 64) {
        return (INT, Resolved::Int(i));
    }
    if let Ok(u) = strconv::parse_uint(plain.strip_prefix('+').unwrap_or(&plain), 0, 64) {
        return (INT, Resolved::Uint(u));
    }
    if is_yaml_float(&plain)
        && let Ok(f) = strconv::parse_float(&plain)
    {
        return (FLOAT, Resolved::Float(f));
    }

    text()
}

/// Returns the tag and the value of the scalar `s` with the tag `tag`, which
/// may be empty.  The error is the message of the Go resolver.
#[expect(clippy::cast_precision_loss, reason = "Go converts the same way")]
pub(crate) fn resolve(tag: &str, s: &str) -> Result<(String, Resolved), String> {
    let text = Resolved::Str(s.as_bytes().to_vec());
    if !matches!(tag, "" | STR | BOOL | INT | FLOAT | NULL | TIMESTAMP) {
        return Ok((tag.to_owned(), text));
    }
    let (found, value) = if tag == STR {
        (STR, text)
    } else {
        implicit(tag, s)
    };
    if tag.is_empty() || tag == found || tag == STR {
        return Ok((found.to_owned(), value));
    }
    if tag == FLOAT && found == INT {
        match value {
            Resolved::Int(i) => return Ok((FLOAT.to_owned(), Resolved::Float(i as f64))),
            Resolved::Uint(u) => return Ok((FLOAT.to_owned(), Resolved::Float(u as f64))),
            _ => {}
        }
    }

    Err(format!("cannot construct {found} `{s}` as a {tag}"))
}

/// Standard base64 decoding of a `!!binary` value; line breaks are skipped.
pub(crate) fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let data: Vec<u8> = s.bytes().filter(|&b| b != b'\r' && b != b'\n').collect();
    if !data.len().is_multiple_of(4) {
        return None;
    }
    let body = match data.as_slice() {
        [rest @ .., b'=', b'='] => rest,
        [rest @ .., b'='] => rest,
        all => all,
    };
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0_u32, 0);
    for &c in body {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }

    Some(out)
}

/// Standard base64 as the representer writes it, with lines of 70 characters.
pub(crate) fn encode_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut chars = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0_u32, |n, &b| (n << 8) | u32::from(b));
        for i in 0..4 {
            let c = if i <= chunk.len() {
                ALPHABET
                    .get((n >> (18 - 6 * i)) as usize & 63)
                    .copied()
                    .unwrap_or(b'=')
            } else {
                b'='
            };
            chars.push(char::from(c));
        }
    }
    let multiline = chars.len() >= 70;
    let mut out = String::with_capacity(chars.len() + chars.len() / 70 + 1);
    for line in chars.chunks(70) {
        out.extend(line);
        if multiline {
            out.push('\n');
        }
    }

    out
}
