//! Conversions between JSON text and Rust text.

use std::borrow::Cow;

use agh_base::bytestring::decode_rune;
use agh_base::quote::{is_print, quote, quote_rune};

/// Formats the error about the first character of `rest`.
pub(crate) fn invalid_char(rest: &[u8], place: &str) -> String {
    let (c, width) = decode_rune(rest);
    let what = match rest.first() {
        Some(b) if c == char::REPLACEMENT_CHARACTER && width == 1 => format!("'\\x{b:x}'"),
        _ => quote_rune(c),
    };

    format!("invalid character {what} {place}")
}

/// Formats the error about an escape sequence.
pub(crate) fn invalid_escape(seq: &[u8]) -> String {
    let plain = std::str::from_utf8(seq).ok().filter(|s| {
        s.chars()
            .all(|c| !matches!(c, '`' | ' ' | char::REPLACEMENT_CHARACTER) && is_print(c))
    });
    let what = plain.map_or_else(|| quote(seq), |s| format!("`{s}`"));

    format!("invalid escape sequence {what} in string")
}

/// Parses four hexadecimal digits.
pub(crate) fn hex4(b: &[u8]) -> Option<u16> {
    if b.len() != 4 {
        return None;
    }

    b.iter().try_fold(0, |n, &c| {
        let digit = char::from(c).to_digit(16)?;

        Some(n << 4 | u16::try_from(digit).ok()?)
    })
}

/// Returns the contents of a valid JSON string with its quotes.  Bytes that
/// aren't UTF-8 and lone surrogates become U+FFFD.
pub(crate) fn unquote(quoted: &[u8]) -> Cow<'_, str> {
    let inner = &quoted[1..quoted.len() - 1];
    if !inner.contains(&b'\\')
        && let Ok(s) = std::str::from_utf8(inner)
    {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(inner.len());
    let mut rest = inner;
    while let Some(i) = rest.iter().position(|&b| b == b'\\') {
        push_lossy(&mut out, &rest[..i]);
        rest = &rest[i..];

        let c = match rest[1] {
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let (c, len) = unescape_unicode(rest);
                out.push(c);
                rest = &rest[len..];

                continue;
            }
            b => char::from(b),
        };
        out.push(c);
        rest = &rest[2..];
    }
    push_lossy(&mut out, rest);

    Cow::Owned(out)
}

/// Decodes the `\uXXXX` sequence, or the pair of them, at the start of `s`.
fn unescape_unicode(s: &[u8]) -> (char, usize) {
    let unit = |s: &[u8]| s.strip_prefix(b"\\u").and_then(|s| hex4(s.get(..4)?));

    let first = unit(s).unwrap_or_default();
    if let Some(c) = char::from_u32(u32::from(first)) {
        return (c, 6);
    }

    let pair = unit(&s[6..]).and_then(|second| char::decode_utf16([first, second]).next()?.ok());

    pair.map_or((char::REPLACEMENT_CHARACTER, 6), |c| (c, 12))
}

/// Appends `s` with every byte that isn't UTF-8 replaced, as Go does.  The
/// standard library replaces a whole truncated sequence at once.
pub(crate) fn push_lossy(out: &mut String, s: &[u8]) {
    for chunk in s.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
}

/// Returns true if `s` equals the ASCII name `field` under Unicode simple case
/// folding, like `strings.EqualFold`.
pub fn eq_fold(s: &str, field: &str) -> bool {
    if s.is_ascii() {
        return s.eq_ignore_ascii_case(field);
    }

    // The only other characters that fold to ASCII letters are these two.
    s.chars()
        .map(|c| match c {
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            _ => c,
        })
        .map(|c| c.to_ascii_lowercase())
        .eq(field.chars().map(|c| c.to_ascii_lowercase()))
}
