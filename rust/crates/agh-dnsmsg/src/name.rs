//! Domain names in presentation form, such as `a\.b.example.`, as bytes.

use std::collections::{HashMap, HashSet};

use crate::error::{ERR_BUF, ERR_FQDN, ERR_LONG_DOMAIN, ERR_RDATA, Error};

/// A domain name in presentation form.  It is not always UTF-8 when it comes
/// from a filtering rule.
pub type Name = Vec<u8>;

/// Offsets that compression pointers can hold.
const MAX_COMPRESSION_OFFSET: usize = 1 << 14;
const MAX_WIRE_OCTETS: usize = 255;
const MAX_POINTERS: usize = MAX_WIRE_OCTETS.div_ceil(2) - 2;

/// Names already written to a message, by their text.
pub(crate) type Compression<'a> = HashMap<&'a [u8], u16>;

/// Names already counted while computing a length.
pub(crate) type Seen<'a> = HashSet<&'a [u8]>;

/// Reports whether the name ends with a dot that is not escaped.
pub fn is_fqdn(s: &[u8]) -> bool {
    let Some(s) = s.strip_suffix(b".") else {
        return false;
    };
    if s.last() != Some(&b'\\') {
        return true;
    }

    // As `strings.LastIndexFunc`: the index where the last character that is
    // not a backslash begins.
    let after = match s.iter().rposition(|&b| b != b'\\') {
        Some(end) => s.len() - rune_start(&s[..=end]),
        None => s.len() + 1,
    };

    after % 2 != 0
}

/// Returns where the last UTF-8 character of `s` begins, as Go decodes it.
fn rune_start(s: &[u8]) -> usize {
    let end = s.len();
    (end.saturating_sub(4)..end)
        .find(|&i| std::str::from_utf8(&s[i..]).is_ok_and(|c| c.chars().count() == 1))
        .unwrap_or(end - 1)
}

/// Adds the final dot if the name has none.
pub fn fqdn(s: impl AsRef<[u8]>) -> Name {
    let s = s.as_ref();
    let mut out = s.to_vec();
    if !is_fqdn(s) {
        out.push(b'.');
    }

    out
}

pub(crate) fn is_label_special(b: u8) -> bool {
    matches!(
        b,
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
    )
}

pub(crate) fn push_escaped_byte(out: &mut Vec<u8>, b: u8) {
    out.extend_from_slice(&[b'\\', b'0' + b / 100, b'0' + b / 10 % 10, b'0' + b % 10]);
}

pub(crate) fn is_ddd(s: &[u8]) -> bool {
    s.len() >= 3 && s[..3].iter().all(u8::is_ascii_digit)
}

/// The value of three digits, wrapping like the byte arithmetic of Go.
pub(crate) fn ddd_to_byte(s: &[u8]) -> u8 {
    let digit = |i: usize| s[i] - b'0';

    digit(0)
        .wrapping_mul(100)
        .wrapping_add(digit(1) * 10)
        .wrapping_add(digit(2))
}

/// Returns the byte at `i` of escaped text and the length of its escape, which
/// is 0 for a backslash at the end.
pub(crate) fn next_byte(s: &[u8], i: usize) -> (u8, usize) {
    match s.get(i..) {
        None | Some([] | [b'\\']) => (0, 0),
        Some([b'\\', rest @ ..]) if is_ddd(rest) => (ddd_to_byte(rest), 4),
        Some([b'\\', b, ..]) => (*b, 2),
        Some([b, ..]) => (*b, 1),
    }
}

/// Reads a name at `off`.  Returns it and the offset after it.
pub(crate) fn unpack(msg: &[u8], mut off: usize) -> Result<(Name, usize), Error> {
    // 255 octets of the wire form never take more than this as text.
    let mut text = [0_u8; 4 * MAX_WIRE_OCTETS + 4];
    let mut n = 0;
    let mut after = 0;
    let mut budget = MAX_WIRE_OCTETS;
    let mut pointers = 0;
    loop {
        let Some(&c) = msg.get(off) else {
            return Err(Error::new(ERR_BUF));
        };
        off += 1;
        let c = usize::from(c);
        match c & 0xc0 {
            0x00 => {
                if c == 0 {
                    break;
                }
                let Some(label) = msg.get(off..off + c) else {
                    return Err(Error::new(ERR_BUF));
                };
                if budget <= c + 1 {
                    return Err(Error::new(ERR_LONG_DOMAIN));
                }
                budget -= c + 1;
                for &b in label {
                    if is_label_special(b) {
                        text[n] = b'\\';
                        text[n + 1] = b;
                        n += 2;
                    } else if !(b' '..=b'~').contains(&b) {
                        text[n..n + 4].copy_from_slice(&[
                            b'\\',
                            b'0' + b / 100,
                            b'0' + b / 10 % 10,
                            b'0' + b % 10,
                        ]);
                        n += 4;
                    } else {
                        text[n] = b;
                        n += 1;
                    }
                }
                text[n] = b'.';
                n += 1;
                off += c;
            }
            0xc0 => {
                let Some(&c1) = msg.get(off) else {
                    return Err(Error::new(ERR_BUF));
                };
                off += 1;
                if pointers == 0 {
                    after = off;
                }
                pointers += 1;
                if pointers > MAX_POINTERS {
                    return Err(Error::new("dns: too many compression pointers"));
                }
                off = (c ^ 0xc0) << 8 | usize::from(c1);
            }
            _ => return Err(Error::new(ERR_RDATA)),
        }
    }
    if pointers == 0 {
        after = off;
    }
    let name = if n == 0 {
        b".".to_vec()
    } else {
        text[..n].to_vec()
    };

    Ok((name, after))
}

/// Writes a name at `off` and returns the offset after it.  `compression` holds
/// earlier names, `compress` allows a pointer for this one.
pub(crate) fn pack<'a>(
    s: &'a [u8],
    msg: &mut [u8],
    mut off: usize,
    mut compression: Option<&mut Compression<'a>>,
    compress: bool,
) -> Result<usize, Error> {
    let mut ls = s.len();
    if ls == 0 {
        return Ok(off);
    }
    if !is_fqdn(s) {
        return Err(Error::new(ERR_FQDN));
    }

    let mut pointer = None;
    let mut begin = 0;
    let mut comp_begin = 0;
    let mut comp_off = 0;
    // A copy of the name without escapes, made at the first backslash.
    let mut bs: Option<Vec<u8>> = None;
    let mut was_dot = false;
    let is_root = |bs: &Option<Vec<u8>>, from: usize, to: usize| match bs {
        None => &s[from..to] == b".",
        Some(bs) => to.wrapping_sub(from) == 1 && bs[from] == b'.',
    };

    let mut i = 0;
    while i < ls {
        match bs.as_deref().unwrap_or(s)[i] {
            b'\\' => {
                if off + 1 > msg.len() {
                    return Err(Error::new(ERR_BUF));
                }
                let b = bs.get_or_insert_with(|| s.to_vec());
                if is_ddd(&b[i + 1..]) {
                    b[i] = ddd_to_byte(&b[i + 1..]);
                    b.copy_within(i + 4..ls, i + 1);
                    ls -= 3;
                    comp_off += 3;
                } else {
                    b.copy_within(i + 1..ls, i);
                    ls -= 1;
                    comp_off += 1;
                }
                was_dot = false;
            }
            b'.' => {
                if (i == 0 && s.len() > 1) || was_dot {
                    return Err(Error::new(ERR_RDATA));
                }
                was_dot = true;

                let label_len = i - begin;
                if label_len >= 1 << 6 {
                    return Err(Error::new(ERR_RDATA));
                }
                if off + 1 + label_len > msg.len() {
                    return Err(Error::new(ERR_BUF));
                }
                if let Some(map) = compression.as_deref_mut()
                    && !is_root(&bs, begin, ls)
                {
                    let suffix = &s[comp_begin..];
                    if let Some(&p) = map.get(suffix) {
                        if compress {
                            pointer = Some(p);
                            break;
                        }
                    } else if off < MAX_COMPRESSION_OFFSET {
                        map.insert(suffix, off as u16);
                    }
                }
                msg[off] = label_len as u8;
                msg[off + 1..off + 1 + label_len]
                    .copy_from_slice(&bs.as_deref().unwrap_or(s)[begin..i]);
                off += 1 + label_len;

                begin = i + 1;
                comp_begin = begin + comp_off;
            }
            _ => was_dot = false,
        }
        i += 1;
    }

    if is_root(&bs, 0, ls) {
        return Ok(off);
    }
    if let Some(p) = pointer {
        let Some(out) = msg.get_mut(off..off + 2) else {
            return Err(Error::new(ERR_BUF));
        };
        out.copy_from_slice(&(p ^ 0xc000).to_be_bytes());

        return Ok(off + 2);
    }
    let Some(out) = msg.get_mut(off) else {
        return Err(Error::new(ERR_BUF));
    };
    *out = 0;

    Ok(off + 1)
}

/// Returns the offset of the label after the one at `off`, and whether there is
/// none.
fn next_label(s: &[u8], off: usize) -> (usize, bool) {
    let mut i = off;
    while i + 1 < s.len() {
        if s[i] == b'.' {
            let slashes = s[..i].iter().rev().take_while(|&&b| b == b'\\').count();
            if slashes % 2 == 0 {
                return (i + 1, false);
            }
        }
        i += 1;
    }

    (i + 1, true)
}

/// The length of the name without its escapes.
fn escaped_len(s: &[u8]) -> usize {
    let mut len = s.len();
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            if is_ddd(&s[i + 1..]) {
                len -= 3;
                i += 3;
            } else {
                len = len.wrapping_sub(1);
                i += 1;
            }
        }
        i += 1;
    }

    len
}

/// The length of the name at offset `off` of a message, as `domainNameLen`.
pub(crate) fn wire_len<'a>(
    s: &'a [u8],
    off: usize,
    seen: Option<&mut Seen<'a>>,
    compress: bool,
) -> usize {
    if s.is_empty() || s == b"." {
        return 1;
    }
    let escaped = s.contains(&b'\\');
    let len = |part: &[u8]| {
        if escaped {
            escaped_len(part)
        } else {
            part.len()
        }
    };

    if let Some(seen) = seen
        && (compress || off < MAX_COMPRESSION_OFFSET)
    {
        let mut at = 0;
        let mut end = false;
        while !end {
            if seen.contains(&s[at..]) {
                if compress {
                    return len(&s[..at]) + 2;
                }
                break;
            }
            if off + at < MAX_COMPRESSION_OFFSET {
                seen.insert(&s[at..]);
            }
            (at, end) = next_label(s, at);
        }
    }

    len(s) + 1
}

/// Appends the name as it is shown, as `sprintName`.
pub(crate) fn sprint(out: &mut Vec<u8>, s: &[u8]) {
    let start = out.len();
    let mut i = 0;
    while i < s.len() {
        // Nothing is written while the input can be shown as it is.
        if s[i] == b'.' {
            if out.len() != start {
                out.push(b'.');
            }
            i += 1;
            continue;
        }
        let (b, n) = next_byte(s, i);
        if n == 0 {
            if out.len() == start {
                out.extend_from_slice(&s[..i]);
                return;
            }
            break;
        }
        let special = is_label_special(b);
        if special || !(b' '..=b'~').contains(&b) {
            if out.len() == start {
                out.extend_from_slice(&s[..i]);
            }
            if special {
                out.extend_from_slice(&[b'\\', b]);
            } else {
                push_escaped_byte(out, b);
            }
        } else if out.len() != start {
            out.push(b);
        }
        i += n;
    }
    if out.len() == start {
        out.extend_from_slice(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TestUnpackDomainName` of `msg_test.go`, the cases about names that are
    /// long, broken, or compressed.
    #[test]
    fn unpack_domain_name() {
        let ok = |msg: &[u8]| String::from_utf8(unpack(msg, 0).unwrap().0).unwrap();
        let err = |msg: &[u8]| unpack(msg, 0).unwrap_err().to_string();

        assert_eq!(ok(b"\0"), ".");
        assert_eq!(
            ok(b"\x03foo\x05\x03com\0\x07example\xc0\x05"),
            "foo.\\003com\\000.example.com."
        );
        assert_eq!(err(b"\x07example\x03"), "dns: buffer size too small");
        assert_eq!(err(b"\x07example\x03com"), "dns: buffer size too small");
        assert_eq!(err(b"\xc0\0"), "dns: too many compression pointers");
        assert_eq!(
            err(b"\x03foo\x03bar\x07example\xc0\x04"),
            "dns: domain name exceeded 255 wire-format octets"
        );
        assert_eq!(err(b"\x02\xc0\xff\xc0\x01"), "dns: buffer size too small");
        assert_eq!(err(b"\x07example\x80"), "dns: bad rdata");
        assert_eq!(err(b"\x07example\x40"), "dns: bad rdata");
    }

    /// `TestPackDomainNameCompressionMap` of `msg_test.go`.
    #[test]
    fn pack_compression_map() {
        let name: &[u8] = br"www\.this.is.\131an.example.org.";
        for compress in [true, false] {
            let mut map = Compression::new();
            pack(name, &mut [0; 256], 0, Some(&mut map), compress).unwrap();
            let mut keys: Vec<_> = map.keys().copied().collect();
            keys.sort_unstable();
            let want: [&[u8]; 5] = [
                br"\131an.example.org.",
                b"example.org.",
                br"is.\131an.example.org.",
                b"org.",
                name,
            ];
            assert_eq!(keys, want);
        }
    }

    /// `TestCompressionLenSearchInsert` of `length_test.go`.
    #[test]
    fn length_search_inserts_reachable_names() {
        for (name, off, com) in [
            (&b"example.com"[..], 12, true),
            (b"foo.com", 16379, true),
            (b"foo.com", 16380, false),
            (b"example.com", 16375, true),
            (b"example.com", 16376, false),
        ] {
            let mut seen = Seen::new();
            wire_len(name, off, Some(&mut seen), true);
            assert!(seen.contains(name));
            assert_eq!(seen.contains(&b"com"[..]), com, "{off}");
        }
    }
}
