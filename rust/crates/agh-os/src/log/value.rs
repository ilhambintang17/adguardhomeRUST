//! Attribute values and their text.

use std::fmt::{Display, Write as _};

use agh_base::bytestring::decode_rune;
use agh_base::duration::Duration;
use agh_base::quote::{append_quote, is_print};

/// The key and the value of an attribute.
pub type Attr<'a> = (&'a str, Value<'a>);

/// The value of an attribute.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    /// A string.
    Str(&'a str),

    /// A Go string, which may contain bytes that are not UTF-8.
    ByteStr(&'a [u8]),

    /// A Go byte slice, which is always quoted.
    Bytes(&'a [u8]),

    /// A signed number.
    Int(i64),

    /// An unsigned number.
    Uint(u64),

    /// A floating-point number.
    Float(f64),

    /// `true` or `false`.
    Bool(bool),

    /// A duration, like `1m30s`.
    Duration(Duration),

    /// Anything with a text, for example an address or an error.
    Display(&'a dyn Display),

    /// The absence of a value, `<nil>`.
    Nil,
}

impl Value<'_> {
    /// Appends the raw bytes without quotes, like Go's `slog.Value.String`.
    pub(super) fn append_raw_bytes(self, out: &mut Vec<u8>) {
        match self {
            Self::Str(s) => out.extend_from_slice(s.as_bytes()),
            Self::ByteStr(b) => out.extend_from_slice(b),
            _ => {
                let mut s = String::new();
                self.append_raw(&mut s);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    /// Appends the text without quotes, like Go's `slog.Value.String`.
    pub(super) fn append_raw(self, out: &mut String) {
        // Writing to a string doesn't fail, unless an implementation of Display
        // returns an error, in which case there is nothing more to show.
        let _ = match self {
            Self::Str(s) => out.write_str(s),
            Self::ByteStr(b) => out.write_str(&agh_base::bytestring::lossy(b)),
            Self::Bytes(b) => write!(out, "{}", agh_base::quote::join_slice(b)),
            Self::Int(v) => write!(out, "{v}"),
            Self::Uint(v) => write!(out, "{v}"),
            Self::Float(v) => write!(out, "{}", agh_base::strconv::Float(v)),
            Self::Bool(v) => write!(out, "{v}"),
            Self::Duration(v) => write!(out, "{v}"),
            Self::Display(v) => write!(out, "{v}"),
            Self::Nil => out.write_str("<nil>"),
        };
    }

    /// Appends the text, in quotes if they are needed.
    pub(super) fn append(self, out: &mut String) {
        match self {
            Self::Str(s) => append_string(out, s.as_bytes()),
            Self::ByteStr(b) => append_string(out, b),
            Self::Bytes(b) => append_quote(out, b),
            Self::Display(_) => {
                let start = out.len();
                self.append_raw(out);
                if needs_quoting(&out.as_bytes()[start..]) {
                    let raw = out.split_off(start);
                    append_quote(out, raw.as_bytes());
                }
            }
            _ => self.append_raw(out),
        }
    }
}

/// Appends `s`, in quotes if they are needed.
pub(super) fn append_string(out: &mut String, s: &[u8]) {
    match std::str::from_utf8(s) {
        Ok(text) if !needs_quoting(s) => out.push_str(text),
        _ => append_quote(out, s),
    }
}

/// Reports whether `slog.TextHandler` would put `s` in quotes.
fn needs_quoting(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }

    let mut rest = s;
    while let Some(&b) = rest.first() {
        if b.is_ascii() {
            if matches!(b, 0..=b' ' | b'"' | b'=') {
                return true;
            }

            rest = &rest[1..];

            continue;
        }

        // All spaces outside of ASCII are not printable.
        let (c, width) = decode_rune(rest);
        if c == char::REPLACEMENT_CHARACTER || !is_print(c) {
            return true;
        }

        rest = &rest[width..];
    }

    false
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(v: &'a str) -> Self {
        Self::Str(v)
    }
}

impl<'a> From<&'a String> for Value<'a> {
    fn from(v: &'a String) -> Self {
        Self::Str(v)
    }
}

impl<'a> From<&'a agh_base::ByteString> for Value<'a> {
    fn from(v: &'a agh_base::ByteString) -> Self {
        Self::ByteStr(v.as_bytes())
    }
}

impl From<bool> for Value<'_> {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<f64> for Value<'_> {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<Duration> for Value<'_> {
    fn from(v: Duration) -> Self {
        Self::Duration(v)
    }
}

impl From<std::time::Duration> for Value<'_> {
    fn from(v: std::time::Duration) -> Self {
        Self::Duration(v.into())
    }
}

macro_rules! impl_from_int {
    ($variant:ident($to:ty): $($t:ty),*) => {
        $(impl From<$t> for Value<'_> {
            fn from(v: $t) -> Self {
                Self::$variant(v as $to)
            }
        })*
    };
}

impl_from_int!(Int(i64): i8, i16, i32, i64, isize);
impl_from_int!(Uint(u64): u8, u16, u32, u64, usize);
