//! Text that may hold bytes that are not UTF-8, and Go's way to decode it.

use std::borrow::{Borrow, Cow};
use std::fmt;
use std::ops::Deref;

/// An owned byte string, like a Go `string`.
///
/// [`fmt::Display`] and [`ByteString::to_str_lossy`] replace every invalid byte
/// with U+FFFD, like `encoding/json` does.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteString(Vec<u8>);

impl ByteString {
    /// An empty string.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, without a copy.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The text, if it is UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// The text with U+FFFD in place of every invalid byte.
    pub fn to_str_lossy(&self) -> Cow<'_, str> {
        lossy(&self.0)
    }
}

impl Deref for ByteString {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for ByteString {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8]> for ByteString {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for ByteString {
    fn from(b: Vec<u8>) -> Self {
        Self(b)
    }
}

impl From<String> for ByteString {
    fn from(s: String) -> Self {
        Self(s.into_bytes())
    }
}

impl From<&[u8]> for ByteString {
    fn from(b: &[u8]) -> Self {
        Self(b.to_vec())
    }
}

impl From<&str> for ByteString {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl PartialEq<str> for ByteString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<&str> for ByteString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl fmt::Display for ByteString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.to_str_lossy())
    }
}

impl fmt::Debug for ByteString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::quote::quote(&self.0))
    }
}

/// Replaces every invalid byte of `b` with U+FFFD.
///
/// [`String::from_utf8_lossy`] differs: it writes one U+FFFD for a truncated
/// sequence of several bytes.
pub fn lossy(b: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b) {
        return Cow::Borrowed(s);
    }

    Cow::Owned(runes(b).collect())
}

/// Decodes the first rune of `b`, like `utf8.DecodeRune`: an invalid byte is
/// U+FFFD of width 1, and an empty input is U+FFFD of width 0.
pub fn decode_rune(b: &[u8]) -> (char, usize) {
    let Some(&first) = b.first() else {
        return (char::REPLACEMENT_CHARACTER, 0);
    };

    let width = match first {
        0..0x80 => return (first as char, 1),
        0xc2..0xe0 => 2,
        0xe0..0xf0 => 3,
        0xf0..0xf5 => 4,
        _ => return (char::REPLACEMENT_CHARACTER, 1),
    };

    b.get(..width)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.chars().next())
        .map_or((char::REPLACEMENT_CHARACTER, 1), |c| (c, width))
}

/// Iterates over the runes of `b`, like Go's `range` over a string.
pub fn runes(b: &[u8]) -> impl Iterator<Item = char> + '_ {
    rune_indices(b).map(|(_, c)| c)
}

/// Iterates over the runes of `b` and their byte offsets.
pub fn rune_indices(b: &[u8]) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut pos = 0;

    std::iter::from_fn(move || {
        let (c, width) = decode_rune(b.get(pos..)?);
        if width == 0 {
            return None;
        }

        let i = pos;
        pos += width;

        Some((i, c))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_bytes_are_replaced_one_by_one() {
        // A truncated three-byte sequence is two invalid bytes in Go.
        assert_eq!(lossy(b"a\xe2\x82b"), "a\u{fffd}\u{fffd}b");
        assert_eq!(lossy("a€".as_bytes()), "a€");
        assert_eq!(decode_rune(b""), ('\u{fffd}', 0));
        // Surrogates and overlong forms are invalid.
        assert_eq!(decode_rune(b"\xed\xa0\x80"), ('\u{fffd}', 1));
        assert_eq!(decode_rune(b"\xc0\x80"), ('\u{fffd}', 1));
    }
}
