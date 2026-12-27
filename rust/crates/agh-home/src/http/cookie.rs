//! The parsing and writing of cookies and basic authentication.

use std::time::SystemTime;

use super::Request;

fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn value_byte(c: u8) -> bool {
    (0x20..0x7f).contains(&c) && c != b'"' && c != b';' && c != b'\\'
}

/// `r.Cookie(name)`: the value of the first valid cookie of that name.
pub fn cookie(r: &Request, name: &str) -> Option<String> {
    for line in r.headers.get_all("cookie") {
        for part in String::from_utf8_lossy(line.as_bytes()).split(';') {
            let part = part.trim_matches([' ', '\t', '\r', '\n']);
            if part.is_empty() {
                continue;
            }

            let (n, mut v) = part.split_once('=').unwrap_or((part, ""));
            let n = n.trim_matches([' ', '\t', '\r', '\n']);
            if n != name || !n.bytes().all(token) {
                continue;
            }

            if v.len() > 1 && v.starts_with('"') && v.ends_with('"') {
                v = &v[1..v.len() - 1];
            }
            if v.bytes().all(value_byte) {
                return Some(v.to_owned());
            }
        }
    }

    None
}

/// `time.Time.UTC().Format(http.TimeFormat)`.
pub fn http_time(t: SystemTime) -> String {
    jiff::Timestamp::try_from(t)
        .map(|ts| {
            ts.to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
        })
        .unwrap_or_default()
}

/// `Cookie.String()` of a cookie with path "/", `HttpOnly`, and
/// `SameSite=Lax`.  `name` and `value` need no quoting.
pub fn set_cookie(name: &str, value: &str, expires: SystemTime) -> String {
    format!(
        "{name}={value}; Path=/; Expires={}; HttpOnly; SameSite=Lax",
        http_time(expires)
    )
}

/// `r.BasicAuth()`.
pub fn basic_auth(r: &Request) -> Option<(Vec<u8>, Vec<u8>)> {
    let auth = r.headers.get("authorization")?.as_bytes();
    let (prefix, encoded) = auth.split_at_checked(6)?;
    if !prefix.eq_ignore_ascii_case(b"Basic ") {
        return None;
    }

    let mut decoded = base64(encoded)?;
    let i = decoded.iter().position(|&c| c == b':')?;
    let password = decoded.split_off(i + 1);
    decoded.truncate(i);

    Some((decoded, password))
}

/// `base64.StdEncoding.DecodeString`: padded, ignoring CR and LF.
fn base64(data: &[u8]) -> Option<Vec<u8>> {
    let data: Vec<u8> = data
        .iter()
        .copied()
        .filter(|&c| c != b'\r' && c != b'\n')
        .collect();
    if !data.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::new();
    let chunks = data.len() / 4;
    for (i, chunk) in data.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != chunks) {
            return None;
        }

        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            n = n << 6 | u32::from(v);
        }
        n <<= 6 * pad;
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }

    Some(out)
}
