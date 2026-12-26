//! Punycode conversion like `golang.org/x/net/idna` with its `Punycode` profile,
//! the only one that the original uses.
//!
//! The profile neither maps nor normalizes: it only encodes or decodes labels,
//! and it refuses a few of them.  Like in Go, the converted text is there even
//! after an error, because the search in the query log uses it.

use std::borrow::Cow;

use crate::bytestring::{decode_rune, runes};
use crate::error::Error;
use crate::lower::in_ranges;
use crate::quote::quote;
use crate::tables;

const PREFIX: &[u8] = b"xn--";

/// The text and the first error.
pub type Converted<'a> = (Cow<'a, [u8]>, Option<Error>);

/// Encodes all labels that are not ASCII, `idna.ToASCII`.
pub fn to_ascii(s: &[u8]) -> Converted<'_> {
    process(s, true)
}

/// Decodes all labels that begin with `xn--`, `idna.ToUnicode`.
pub fn to_unicode(s: &[u8]) -> Converted<'_> {
    process(s, false)
}

fn process(s: &[u8], ascii: bool) -> Converted<'_> {
    let is_plain = |l: &[u8]| l.is_ascii() && !l.starts_with(PREFIX);
    if is_plain(s) && !s.windows(5).any(|w| w == b".xn--") {
        return (Cow::Borrowed(s), None);
    }

    let mut err = None;
    let mut labels: Vec<Cow<'_, [u8]>> = s.split(|&b| b == b'.').map(Cow::Borrowed).collect();

    // Go's iterator does not visit the last label if it is empty, which is the
    // same, since empty labels are never changed.
    for label in &mut labels {
        let Some(encoded) = label.strip_prefix(PREFIX) else {
            if err.is_none() {
                err = check(label);
            }

            continue;
        };

        let Some(decoded) = decode(encoded) else {
            err.get_or_insert_with(|| invalid_label(encoded));

            continue;
        };
        if decoded.is_ascii() {
            err.get_or_insert_with(|| invalid_label(encoded));
        }
        if err.is_none() {
            err = check(&decoded);
        }
        *label = Cow::Owned(decoded);
    }

    if ascii {
        for label in &mut labels {
            if !label.is_ascii() {
                let (encoded, bad) = encode(label);
                if bad {
                    err.get_or_insert_with(|| invalid_label(label));
                }
                *label = Cow::Owned(encoded);
            }
        }
    }

    (Cow::Owned(labels.join(&b'.')), err)
}

fn invalid_label(label: &[u8]) -> Error {
    Error::msg(format!("idna: invalid label {}", quote(label)))
}

/// Refuses a decoded label that looks encoded and one that begins with a
/// combining mark.
fn check(label: &[u8]) -> Option<Error> {
    let bad = label.starts_with(PREFIX) || in_ranges(tables::IDNA_MODIFIER, decode_rune(label).0);

    bad.then(|| invalid_label(label))
}

// Parameters of RFC 3492, section 5.  Go computes with 32-bit integers.
const BASE: i32 = 36;
const T_MIN: i32 = 1;
const T_MAX: i32 = 26;
const INITIAL_BIAS: i32 = 72;
const INITIAL_N: i32 = 128;

/// The most runes in a label, against quadratic time.
const MAX_RUNES: usize = 256;

fn decode(s: &[u8]) -> Option<Vec<u8>> {
    let (basic, mut rest) = match s.iter().rposition(|&b| b == b'-') {
        Some(0) => return None,
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (&s[..0], s),
    };

    let mut out: Vec<char> = runes(basic).collect();
    if out.len() > MAX_RUNES {
        return None;
    } else if rest.is_empty() {
        // The bytes stay as they are, even if they are not UTF-8.
        return Some(basic.to_vec());
    }

    let (mut i, mut n, mut bias) = (0_i32, INITIAL_N, INITIAL_BIAS);
    while !rest.is_empty() {
        let (old_i, mut weight) = (i, 1_i32);
        let mut k = BASE;
        loop {
            let (&c, tail) = rest.split_first()?;
            rest = tail;
            let digit = match c {
                b'0'..=b'9' => i32::from(c - b'0') + 26,
                b'A'..=b'Z' => i32::from(c - b'A'),
                b'a'..=b'z' => i32::from(c - b'a'),
                _ => return None,
            };
            i = digit.checked_mul(weight)?.checked_add(i)?;
            let t = (k - bias).clamp(T_MIN, T_MAX);
            if digit < t {
                break;
            }
            weight = weight.checked_mul(BASE - t)?;
            k += BASE;
        }

        if out.len() >= MAX_RUNES {
            return None;
        }
        let len = out.len() as i32 + 1;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len).filter(|&n| n <= char::MAX as i32)?;
        i %= len;
        // Go writes a surrogate as U+FFFD.
        let c = char::from_u32(n as u32).unwrap_or(char::REPLACEMENT_CHARACTER);
        out.insert(i as usize, c);
        i += 1;
    }

    Some(String::from_iter(out).into_bytes())
}

/// Returns the encoded label, and true if it is not valid.
fn encode(s: &[u8]) -> (Vec<u8>, bool) {
    // Go stops at the first bad rune or at the limit, whichever comes first.
    let mut input = vec![];
    for c in runes(s) {
        if c == char::REPLACEMENT_CHARACTER {
            return (s.to_vec(), true);
        } else if input.len() >= MAX_RUNES {
            return (vec![], true);
        }
        input.push(c as i32);
    }

    match encode_runes(&input) {
        Some(b) => (b, false),
        None => (vec![], true),
    }
}

fn encode_runes(input: &[i32]) -> Option<Vec<u8>> {
    let mut out = PREFIX.to_vec();
    out.extend(input.iter().filter(|&&r| r < 0x80).map(|&r| r as u8));
    let basic = out.len() - PREFIX.len();
    if basic > 0 {
        out.push(b'-');
    }

    let (mut delta, mut n, mut bias) = (0_i32, INITIAL_N, INITIAL_BIAS);
    let mut done = basic;
    while done < input.len() {
        let next = input.iter().copied().filter(|&r| r >= n).min()?;
        delta = (next - n)
            .checked_mul(done as i32 + 1)?
            .checked_add(delta)?;
        n = next;
        for &r in input {
            if r < n {
                delta = delta.checked_add(1)?;
            }
            if r != n {
                continue;
            }

            let mut q = delta;
            let mut k = BASE;
            loop {
                let t = (k - bias).clamp(T_MIN, T_MAX);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (BASE - t)));
                q = (q - t) / (BASE - t);
                k += BASE;
            }
            out.push(digit(q));
            bias = adapt(delta, done as i32 + 1, done == basic);
            delta = 0;
            done += 1;
        }
        delta += 1;
        n += 1;
    }

    Some(out)
}

fn digit(d: i32) -> u8 {
    let d = d as u8;

    if d < 26 { b'a' + d } else { b'0' + d - 26 }
}

fn adapt(delta: i32, len: i32, first: bool) -> i32 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / len;
    let mut k = 0;
    while delta > (BASE - T_MIN) * T_MAX / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }

    k + (BASE - T_MIN + 1) * delta / (delta + 38)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts() {
        for (text, ascii) in [
            ("example.org", "example.org"),
            ("bücher.example.", "xn--bcher-kva.example."),
            ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
            ("☃", "xn--n3h"),
        ] {
            let (got, err) = to_ascii(text.as_bytes());
            assert!(err.is_none());
            assert_eq!(got, ascii.as_bytes());
            let (got, err) = to_unicode(ascii.as_bytes());
            assert!(err.is_none());
            assert_eq!(got, text.as_bytes());
        }

        let (got, err) = to_ascii(b"a.xn--0.b");
        assert_eq!(err.unwrap().text(), r#"idna: invalid label "0""#);
        assert_eq!(got, &b"a.xn--0.b"[..]);
        assert_eq!(
            to_ascii("\u{301}a".as_bytes()).1.unwrap().text(),
            "idna: invalid label \"\u{301}a\""
        );
    }
}
