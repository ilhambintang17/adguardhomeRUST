//! Letter case like Go's `strings` and `unicode` packages.
//!
//! Go maps each rune on its own.  Rust's [`str::to_lowercase`] uses the full
//! mappings: it turns a final `Σ` into `ς` and `İ` into two characters.

use std::borrow::Cow;

use crate::bytestring::{decode_rune, runes};
use crate::tables::{self, Mapping, Ranges};

pub(crate) fn in_ranges(ranges: &Ranges, c: char) -> bool {
    let c = c as u32;
    let i = ranges.partition_point(|&(_, hi)| hi < c);

    ranges.get(i).is_some_and(|&(lo, _)| lo <= c)
}

fn map_rune(table: &Mapping, c: char) -> char {
    let r = c as u32;
    let i = table.partition_point(|&(_, hi, _, _)| hi < r);
    match table.get(i) {
        Some(&(lo, _, step, delta)) if lo <= r && (r - lo).is_multiple_of(step) => r
            .checked_add_signed(delta)
            .and_then(char::from_u32)
            .unwrap_or(c),
        _ => c,
    }
}

/// `unicode.ToLower`.
pub fn rune_to_lower(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_lowercase()
    } else {
        map_rune(tables::LOWER, c)
    }
}

/// `unicode.ToUpper`.
pub fn rune_to_upper(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_uppercase()
    } else {
        map_rune(tables::UPPER, c)
    }
}

/// `unicode.SimpleFold`: the next rune that is the same letter in another case.
pub fn simple_fold(c: char) -> char {
    match c {
        // The Kelvin sign and the long s fold to ASCII letters.
        'k' => '\u{212a}',
        's' => '\u{17f}',
        'a'..='z' => c.to_ascii_uppercase(),
        'A'..='Z' => c.to_ascii_lowercase(),
        '\0'..='\x7f' => c,
        _ => map_rune(tables::FOLD, c),
    }
}

/// `strings.ToLower`.  Borrows if there is nothing to change.
pub fn to_lower(s: &str) -> Cow<'_, str> {
    map_str(
        s,
        u8::is_ascii_uppercase,
        str::to_ascii_lowercase,
        rune_to_lower,
    )
}

/// `strings.ToUpper`.  Borrows if there is nothing to change.
pub fn to_upper(s: &str) -> Cow<'_, str> {
    map_str(
        s,
        u8::is_ascii_lowercase,
        str::to_ascii_uppercase,
        rune_to_upper,
    )
}

fn map_str(
    s: &str,
    changes: fn(&u8) -> bool,
    ascii: fn(&str) -> String,
    rune: fn(char) -> char,
) -> Cow<'_, str> {
    if s.is_ascii() {
        if !s.as_bytes().iter().any(changes) {
            return Cow::Borrowed(s);
        }

        return Cow::Owned(ascii(s));
    }

    if s.chars().all(|c| rune(c) == c) {
        return Cow::Borrowed(s);
    }

    Cow::Owned(s.chars().map(rune).collect())
}

/// `strings.ToLower` for text that may not be UTF-8.  Like in Go, invalid bytes
/// become U+FFFD.
pub fn to_lower_bytes(s: &[u8]) -> Cow<'_, [u8]> {
    if s.is_ascii() {
        if !s.iter().any(u8::is_ascii_uppercase) {
            return Cow::Borrowed(s);
        }

        return Cow::Owned(s.to_ascii_lowercase());
    }

    match std::str::from_utf8(s) {
        Ok(s) => match to_lower(s) {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        },
        Err(_) => Cow::Owned(runes(s).map(rune_to_lower).collect::<String>().into_bytes()),
    }
}

/// `strings.EqualFold`: compares under simple case folding.
pub fn equal_fold(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> bool {
    fn inner(mut a: &[u8], mut b: &[u8]) -> bool {
        // The ASCII prefix needs no decoding.
        let ascii = a
            .iter()
            .zip(b)
            .take_while(|(x, y)| x.is_ascii() && y.is_ascii())
            .count();
        if !a[..ascii].eq_ignore_ascii_case(&b[..ascii]) {
            return false;
        }

        (a, b) = (&a[ascii..], &b[ascii..]);
        while !a.is_empty() && !b.is_empty() {
            let (x, x_len) = decode_rune(a);
            let (y, y_len) = decode_rune(b);
            (a, b) = (&a[x_len..], &b[y_len..]);
            if !runes_equal_fold(x, y) {
                return false;
            }
        }

        a.is_empty() && b.is_empty()
    }

    inner(a.as_ref(), b.as_ref())
}

fn runes_equal_fold(a: char, b: char) -> bool {
    if a == b {
        return true;
    }

    let mut c = simple_fold(a);
    while c != a {
        if c == b {
            return true;
        }
        c = simple_fold(c);
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differs_from_std() {
        assert_eq!(to_lower("ΣΑΣ"), "σασ");
        assert_eq!(to_lower("İ"), "i");
        assert_eq!(to_upper("ß"), "ß");
        assert!(matches!(to_lower("abc-é"), Cow::Borrowed(_)));
        assert_eq!(to_lower_bytes(b"A\xff\xc3\x89"), "a\u{fffd}é".as_bytes());
    }

    #[test]
    fn folds() {
        assert!(equal_fold("Kelvin", "\u{212a}ELVIN"));
        assert!(equal_fold("Σ", "ς"));
        assert!(!equal_fold("ab", "abc"));
        assert!(!equal_fold("@", "`"));
        assert!(!equal_fold("é", ""));
        // Any two invalid bytes are the same rune.
        assert!(equal_fold(b"\xff", b"\xfe"));
    }
}
