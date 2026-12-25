//! Go's `%q` and `%v` formatting.

use std::fmt::{self, Display, Write as _};

use crate::bytestring::decode_rune;
use crate::tables;

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Quotes `s` like `strconv.Quote` and `%q`.
pub fn quote(s: impl AsRef<[u8]>) -> String {
    let s = s.as_ref();
    let mut out = String::with_capacity(s.len() + 2);
    append_quote(&mut out, s);

    out
}

/// Appends the quoted `s` to `out`.
pub fn append_quote(out: &mut String, s: &[u8]) {
    out.push('"');

    let mut rest = s;
    while let Some(&first) = rest.first() {
        let (c, width) = decode_rune(rest);
        if width == 1 && c == char::REPLACEMENT_CHARACTER {
            push_hex_byte(out, first);
        } else {
            append_escaped(out, c, '"');
        }
        rest = &rest[width..];
    }

    out.push('"');
}

/// Quotes a rune like `strconv.QuoteRune` and `%q` of a rune.
pub fn quote_rune(c: char) -> String {
    let mut out = String::with_capacity(4);
    out.push('\'');
    append_escaped(&mut out, c, '\'');
    out.push('\'');

    out
}

/// Formats a slice of strings like `%q`: `["a" "b"]`.
pub fn quote_slice<T: AsRef<[u8]>>(items: &[T]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        append_quote(&mut out, s.as_ref());
    }
    out.push(']');

    out
}

/// Formats a slice like `%v`: `[a b]`.  The items have to have the format of
/// Go's `%v`; wrap floats in [`crate::strconv::Float`].
pub fn join_slice<T: Display>(items: impl IntoIterator<Item = T>) -> String {
    let mut out = String::from("[");
    for (i, v) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        // Writing to a string does not fail.
        let _ = write!(out, "{v}");
    }
    out.push(']');

    out
}

/// Shows a value like `%q` in `format!`.
#[derive(Clone, Copy)]
pub struct Q<T>(pub T);

impl<T: AsRef<[u8]>> Display for Q<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&quote(self.0.as_ref()))
    }
}

/// Reports whether `c` is printable, like `strconv.IsPrint`.
pub fn is_print(c: char) -> bool {
    match c {
        ' '..='~' => true,
        ..='\u{a0}' => false,
        '\u{a1}'..='\u{ff}' => c != '\u{ad}',
        _ => crate::lower::in_ranges(tables::PRINT, c),
    }
}

fn append_escaped(out: &mut String, c: char, quote: char) {
    if c == quote || c == '\\' {
        out.push('\\');
        out.push(c);

        return;
    } else if is_print(c) {
        out.push(c);

        return;
    }

    let short = match c {
        '\x07' => 'a',
        '\x08' => 'b',
        '\x0c' => 'f',
        '\n' => 'n',
        '\r' => 'r',
        '\t' => 't',
        '\x0b' => 'v',
        '\0'..' ' | '\x7f' => {
            push_hex_byte(out, c as u8);

            return;
        }
        '\u{80}'..'\u{10000}' => {
            let _ = write!(out, "\\u{:04x}", c as u32);

            return;
        }
        _ => {
            let _ = write!(out, "\\U{:08x}", c as u32);

            return;
        }
    };
    out.push('\\');
    out.push(short);
}

fn push_hex_byte(out: &mut String, b: u8) {
    out.push_str("\\x");
    out.push(LOWER_HEX[usize::from(b >> 4)] as char);
    out.push(LOWER_HEX[usize::from(b & 0xf)] as char);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cases of strconv's quote_test.go.
    #[test]
    fn quote_like_go() {
        for (input, want) in [
            (&b"\x07\x08\x0c\r\n\t\x0b"[..], r#""\a\b\f\r\n\t\v""#),
            (b"\\", r#""\\""#),
            (b"abc\xffdef", r#""abc\xffdef""#),
            ("\u{263a}".as_bytes(), "\"\u{263a}\""),
            ("\u{10ffff}".as_bytes(), r#""\U0010ffff""#),
            (b"\x04", r#""\x04""#),
            (
                "!\u{a0}!\u{2000}!\u{3000}!".as_bytes(),
                r#""!\u00a0!\u2000!\u3000!""#,
            ),
            (b"\x7f", r#""\x7f""#),
        ] {
            assert_eq!(quote(input), want);
        }

        assert_eq!(quote_rune('\''), r"'\''");
        assert_eq!(quote_rune('"'), "'\"'");
        assert_eq!(quote_rune('\u{fffd}'), "'\u{fffd}'");
        assert_eq!(quote_rune('\u{ad}'), r"'\u00ad'");
    }

    #[test]
    fn slices() {
        assert_eq!(quote_slice(&["a", "b c"]), r#"["a" "b c"]"#);
        assert_eq!(quote_slice::<&str>(&[]), "[]");
        assert_eq!(join_slice([6, 8, 20]), "[6 8 20]");
        assert_eq!(format!("bad {}", Q("x\n")), r#"bad "x\n""#);
    }
}
