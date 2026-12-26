//! Encoding with the format of `json.Marshal`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use agh_base::ByteString;
use agh_base::strconv::{Float, format_float};

use crate::error::Error;
use crate::structs::Names;

/// A value that can be encoded as JSON.
///
/// The text goes directly to a buffer that the caller can use again.  Types
/// with a `MarshalJSON` or `MarshalText` method in Go implement this trait with
/// the functions of this module.
pub trait Encode {
    /// Appends the value to `out`.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error>;
}

/// A value for a field with the `omitempty` option.
pub trait OmitEmpty: Encode {
    /// Returns true for false, zero, an absent pointer, and an empty string or
    /// container.
    fn is_empty_value(&self) -> bool;
}

/// A value for a field with the `omitzero` option.
pub trait OmitZero: Encode {
    /// Returns true for the zero value of the Go type.
    fn is_zero_value(&self) -> bool;
}

/// Appends `v` to `out`, like `json.Marshal`.  `out` keeps its old contents
/// when there is an error.
pub fn append<T: Encode + ?Sized>(out: &mut Vec<u8>, v: &T) -> Result<(), Error> {
    let start = out.len();

    v.encode(out).inspect_err(|_| out.truncate(start))
}

/// Returns `v` as JSON, like `json.Marshal`.
pub fn marshal<T: Encode + ?Sized>(v: &T) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    v.encode(&mut out)?;

    Ok(out)
}

/// Appends `v` and a newline to `out`, like `json.Encoder.Encode`.  `out` keeps
/// its old contents when there is an error.
pub fn append_line<T: Encode + ?Sized>(out: &mut Vec<u8>, v: &T) -> Result<(), Error> {
    append(out, v)?;
    out.push(b'\n');

    Ok(())
}

/// Appends `v` and a newline to `out`, like `json.Encoder.Encode` after
/// `SetIndent("", indent)`.
pub fn append_indent<T: Encode + ?Sized>(
    out: &mut Vec<u8>,
    v: &T,
    indent: &str,
) -> Result<(), Error> {
    let compact = marshal(v)?;

    let new_line = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        for _ in 0..depth {
            out.extend_from_slice(indent.as_bytes());
        }
    };

    let mut depth = 0;
    let mut i = 0;
    while let Some(&b) = compact.get(i) {
        i += 1;
        match b {
            b'"' => {
                let start = i - 1;
                while compact[i] != b'"' {
                    i += if compact[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                out.extend_from_slice(&compact[start..i]);
            }
            b'{' | b'[' => {
                out.push(b);
                if compact[i] == b + 2 {
                    out.push(compact[i]);
                    i += 1;
                } else {
                    depth += 1;
                    new_line(out, depth);
                }
            }
            b'}' | b']' => {
                depth -= 1;
                new_line(out, depth);
                out.push(b);
            }
            b',' => {
                out.push(b);
                new_line(out, depth);
            }
            b':' => out.extend_from_slice(b": "),
            _ => out.push(b),
        }
    }
    out.push(b'\n');

    Ok(())
}

/// ASCII characters that are escaped in strings.
static ESCAPE: [bool; 128] = {
    let mut t = [false; 128];
    let mut i = 0;
    while i < 0x20 {
        t[i] = true;
        i += 1;
    }
    t[b'"' as usize] = true;
    t[b'\\' as usize] = true;
    t[b'<' as usize] = true;
    t[b'>' as usize] = true;
    t[b'&' as usize] = true;

    t
};

/// Returns the length of the character at the start of `s` if it has to be
/// escaped.
fn escape_len(s: &[u8]) -> Option<usize> {
    match *s {
        [b, ..] if b < 0x80 => ESCAPE[usize::from(b)].then_some(1),
        [0xe2, 0x80, 0xa8 | 0xa9, ..] => Some(3),
        _ => None,
    }
}

/// Appends the escaped form of a character that [`escape_len`] has found.
fn push_escaped(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    match *s {
        [b'"', ..] => out.extend_from_slice(b"\\\""),
        [b'\\', ..] => out.extend_from_slice(b"\\\\"),
        [0x08, ..] => out.extend_from_slice(b"\\b"),
        [0x0c, ..] => out.extend_from_slice(b"\\f"),
        [b'\n', ..] => out.extend_from_slice(b"\\n"),
        [b'\r', ..] => out.extend_from_slice(b"\\r"),
        [b'\t', ..] => out.extend_from_slice(b"\\t"),
        [0xe2, 0x80, 0xa8, ..] => out.extend_from_slice(b"\\u2028"),
        [0xe2, 0x80, 0xa9, ..] => out.extend_from_slice(b"\\u2029"),
        [b, ..] => {
            out.extend_from_slice(b"\\u00");
            out.push(HEX[usize::from(b >> 4)]);
            out.push(HEX[usize::from(b & 0xf)]);
        }
        [] => {}
    }
}

/// Appends the contents of a string without the quotes.
fn push_text(out: &mut Vec<u8>, s: &[u8]) {
    let mut start = 0;
    let mut i = 0;
    while i < s.len() {
        if let Some(n) = escape_len(&s[i..]) {
            out.extend_from_slice(&s[start..i]);
            push_escaped(out, &s[i..]);
            i += n;
            start = i;
        } else {
            i += 1;
        }
    }
    out.extend_from_slice(&s[start..]);
}

/// Appends a string.
pub fn string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    push_text(out, s.as_bytes());
    out.push(b'"');
}

/// Appends a string that may hold bytes that aren't UTF-8.  Every such byte
/// becomes U+FFFD.
pub fn byte_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for chunk in s.utf8_chunks() {
        push_text(out, chunk.valid().as_bytes());
        for _ in chunk.invalid() {
            out.extend_from_slice("\u{fffd}".as_bytes());
        }
    }
    out.push(b'"');
}

/// Appends a string with the base64 form of `data`, the format of `[]byte`.
pub fn base64(out: &mut Vec<u8>, data: &[u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    out.reserve(data.len().div_ceil(3) * 4 + 2);
    out.push(b'"');
    for chunk in data.chunks(3) {
        let byte = |i| u32::from(chunk.get(i).copied().unwrap_or_default());
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                ALPHABET[(bits >> (18 - 6 * i) & 0x3f) as usize]
            } else {
                b'='
            });
        }
    }
    out.push(b'"');
}

/// Appends formatted text that needs no escaping.
fn plain(out: &mut Vec<u8>, args: std::fmt::Arguments<'_>) {
    // Writing to a vector doesn't fail.
    _ = std::io::Write::write_fmt(out, args);
}

/// Appends an object.  Members go in the order of the calls.
pub struct Object<'a> {
    out: &'a mut Vec<u8>,
    start: usize,
}

impl<'a> Object<'a> {
    /// Starts an object.
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        out.push(b'{');
        let start = out.len();

        Self { out, start }
    }

    /// Appends a member.
    pub fn member<T: Encode + ?Sized>(&mut self, name: &str, v: &T) -> Result<(), Error> {
        self.separate();
        string(self.out, name);
        self.out.push(b':');

        v.encode(self.out)
    }

    /// Appends a member.  `prefix` is its name in quotes with a colon.
    #[doc(hidden)]
    pub fn field<T: Encode + ?Sized>(&mut self, prefix: &str, v: &T) -> Result<(), Error> {
        self.separate();
        self.out.extend_from_slice(prefix.as_bytes());

        v.encode(self.out)
    }

    /// Ends the object.
    pub fn end(self) {
        self.out.push(b'}');
    }

    fn separate(&mut self) {
        if self.out.len() > self.start {
            self.out.push(b',');
        }
    }
}

/// Encoding of the members of a struct.  Use [`crate::json_struct!`].
pub trait EncodeFields {
    /// Names of all members.
    const NAMES: Names;

    /// Appends the members to `o`.
    fn encode_fields(&self, o: &mut Object<'_>) -> Result<(), Error>;
}

/// An embedded pointer, whose members are left out when it is nil.
impl<T: EncodeFields> EncodeFields for Option<T> {
    const NAMES: Names = T::NAMES;

    fn encode_fields(&self, o: &mut Object<'_>) -> Result<(), Error> {
        self.as_ref().map_or(Ok(()), |v| v.encode_fields(o))
    }
}

/// Appends an array.
pub fn array<T: Encode>(
    out: &mut Vec<u8>,
    items: impl IntoIterator<Item = T>,
) -> Result<(), Error> {
    out.push(b'[');
    for (i, v) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        v.encode(out)?;
    }
    out.push(b']');

    Ok(())
}

macro_rules! encode_integers {
    ($($t:ty),*) => {$(
        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                plain(out, format_args!("{self}"));

                Ok(())
            }
        }

        impl OmitEmpty for $t {
            fn is_empty_value(&self) -> bool {
                *self == 0
            }
        }
    )*};
}

encode_integers!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

impl Encode for f64 {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let abs = self.abs();
        if !self.is_finite() {
            return Err(Error::Marshal(
                format!("json: unsupported value: {}", Float(*self)).into(),
            ));
        } else if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
            // Exponents have at least two digits here, unlike in JSON.
            let s = Float(*self).to_string().replace("e-0", "e-");
            out.extend_from_slice(s.as_bytes());
        } else {
            out.extend_from_slice(format_float(*self).as_bytes());
        }

        Ok(())
    }
}

impl OmitEmpty for f64 {
    fn is_empty_value(&self) -> bool {
        *self == 0.0
    }
}

impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(if *self { b"true" } else { b"false" });

        Ok(())
    }
}

impl OmitEmpty for bool {
    fn is_empty_value(&self) -> bool {
        !*self
    }
}

impl Encode for str {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        string(out, self);

        Ok(())
    }
}

impl OmitEmpty for str {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl Encode for String {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.as_str().encode(out)
    }
}

impl OmitEmpty for String {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl Encode for ByteString {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        byte_string(out, self.as_bytes());

        Ok(())
    }
}

impl OmitEmpty for ByteString {
    fn is_empty_value(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// Binary data, which JSON shows as base64 text.  It is `[]byte` in Go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Base64<T>(pub T);

impl<T: AsRef<[u8]>> Encode for Base64<T> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        base64(out, self.0.as_ref());

        Ok(())
    }
}

impl<T: AsRef<[u8]>> OmitEmpty for Base64<T> {
    fn is_empty_value(&self) -> bool {
        self.0.as_ref().is_empty()
    }
}

macro_rules! encode_through_deref {
    ($([$($generics:tt)*] $t:ty),* $(,)?) => {$(
        impl<$($generics)*> Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                (**self).encode(out)
            }
        }

        impl<$($generics)* + OmitEmpty> OmitEmpty for $t {
            fn is_empty_value(&self) -> bool {
                (**self).is_empty_value()
            }
        }
    )*};
}

encode_through_deref! {
    [T: Encode + ?Sized] &T,
    [T: Encode + ?Sized] Box<T>,
    [T: Encode + ?Sized] Arc<T>,
    [T: Encode + ToOwned + ?Sized] Cow<'_, T>,
}

/// A Go pointer.
impl<T: Encode> Encode for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Some(v) => v.encode(out),
            None => {
                out.extend_from_slice(b"null");

                Ok(())
            }
        }
    }
}

impl<T: Encode> OmitEmpty for Option<T> {
    fn is_empty_value(&self) -> bool {
        self.is_none()
    }
}

impl<T: Encode> Encode for [T] {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        array(out, self)
    }
}

impl<T: Encode> OmitEmpty for [T] {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

/// A slice that isn't nil.  Use [`crate::GoSlice`] when it may be.
impl<T: Encode> Encode for Vec<T> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        array(out, self)
    }
}

impl<T: Encode> OmitEmpty for Vec<T> {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

/// A map that isn't nil.  Use [`crate::GoMap`] when it may be.
impl<K: AsRef<str> + Ord, V: Encode> Encode for BTreeMap<K, V> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut o = Object::new(out);
        for (k, v) in self {
            o.member(k.as_ref(), v)?;
        }
        o.end();

        Ok(())
    }
}

impl<K: AsRef<str> + Ord, V: Encode> OmitEmpty for BTreeMap<K, V> {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}
