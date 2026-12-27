//! The parts of `net/url` and `path` that the server depends on.

/// `path.Clean`.
pub fn path_clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }

    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|&p| p != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }

    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_owned(),
        (false, false) => joined,
    }
}

/// `cleanPath` of `net/http`: like [`path_clean`] but rooted and keeping the
/// trailing slash.
pub fn clean_request_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }

    let rooted = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut clean = path_clean(&rooted);
    if rooted.ends_with('/') && clean != "/" {
        clean.push('/');
    }

    clean
}

/// Decodes `%XX`; `None` for a bad escape, which Go refuses.
pub fn unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;

            continue;
        }

        let digit = |j: usize| b.get(j).and_then(|&c| char::from(c).to_digit(16));
        let v = digit(i + 1)? * 16 + digit(i + 2)?;
        out.push(u8::try_from(v).ok()?);
        i += 3;
    }

    Some(out)
}

/// Whether Go keeps the byte as it is in an escaped path.
fn path_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&c)
}

fn escape_path(path: &[u8]) -> String {
    let mut out = String::new();
    for &c in path {
        if path_byte(c) {
            out.push(char::from(c));
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }

    out
}

/// `URL.EscapedPath()` of a request whose path was `raw`: `raw` itself when it
/// is a valid encoding, and the default encoding of the decoded path otherwise.
pub fn escaped_path(raw: &str, decoded: &[u8]) -> String {
    let valid = raw
        .bytes()
        .all(|c| path_byte(c) || b"!'()*[]%".contains(&c));

    if valid {
        raw.to_owned()
    } else {
        escape_path(decoded)
    }
}

/// `hexEscapeNonASCII`.
pub fn escape_non_ascii(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }

    let mut out = String::new();
    for &c in s.as_bytes() {
        if c.is_ascii() {
            out.push(char::from(c));
        } else {
            out.push_str(&format!("%{c:02x}"));
        }
    }

    out
}
