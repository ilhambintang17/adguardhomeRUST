//! A small DER reader with the strictness of Go's `cryptobyte` package.

use num_bigint::{BigInt, Sign};

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const NUMERIC_STRING: u8 = 0x12;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const T61_STRING: u8 = 0x14;
pub const IA5_STRING: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const BMP_STRING: u8 = 0x1e;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// Context specific tag.
#[must_use]
pub const fn context(n: u8) -> u8 {
    0x80 | n
}

/// Constructed context specific tag.
#[must_use]
pub const fn constructed(n: u8) -> u8 {
    0xa0 | n
}

/// One element: the tag, the whole encoding and the contents.
#[derive(Debug, Clone, Copy)]
pub struct Element<'a> {
    pub tag: u8,
    pub full: &'a [u8],
    pub body: &'a [u8],
}

/// A cursor over DER data. Every read leaves the cursor untouched on failure.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn any(&mut self) -> Option<Element<'a>> {
        let [tag, first, ..] = *self.0 else {
            return None;
        };
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (header, len) = if first & 0x80 == 0 {
            (2, usize::from(first))
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let bytes = self.0.get(2..2 + n)?;
            let len = bytes.iter().fold(0usize, |v, &b| v << 8 | usize::from(b));
            if len < 128 || bytes[0] == 0 {
                return None;
            }
            (2 + n, len)
        };
        let end = header.checked_add(len)?;
        let full = self.0.get(..end)?;
        self.0 = &self.0[end..];
        Some(Element {
            tag,
            full,
            body: &full[header..],
        })
    }

    #[must_use]
    pub fn peek(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    pub fn element(&mut self, tag: u8) -> Option<Element<'a>> {
        let mut r = *self;
        let e = r.any().filter(|e| e.tag == tag)?;
        *self = r;
        Some(e)
    }

    /// Contents of the next element, which must have the given tag.
    pub fn read(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.element(tag).map(|e| e.body)
    }

    pub fn sequence(&mut self) -> Option<Reader<'a>> {
        self.read(SEQUENCE).map(Reader)
    }

    /// An optional element: `Ok(None)` when the next tag differs.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, ()> {
        if !self.peek(tag) {
            return Ok(None);
        }
        self.read(tag).map(Some).ok_or(())
    }

    pub fn integer_bytes(&mut self) -> Option<&'a [u8]> {
        let mut r = *self;
        let body = r.read(INTEGER).filter(|b| minimal_integer(b))?;
        *self = r;
        Some(body)
    }

    pub fn big_int(&mut self) -> Option<BigInt> {
        self.integer_bytes().map(BigInt::from_signed_bytes_be)
    }

    pub fn int64(&mut self) -> Option<i64> {
        self.big_int().and_then(|v| i64::try_from(v).ok())
    }

    /// A non negative integer that fits into an `int`.
    pub fn small_uint(&mut self) -> Option<i64> {
        self.int64().filter(|&v| v >= 0)
    }

    pub fn boolean(&mut self) -> Option<bool> {
        let mut r = *self;
        let v = match r.read(BOOLEAN)? {
            [0] => false,
            [0xff] => true,
            _ => return None,
        };
        *self = r;
        Some(v)
    }

    pub fn oid(&mut self) -> Option<Oid> {
        let mut r = *self;
        let oid = Oid::parse(r.read(OID)?)?;
        *self = r;
        Some(oid)
    }

    pub fn bit_string(&mut self) -> Option<BitString<'a>> {
        let mut r = *self;
        let bits = BitString::parse(r.read(BIT_STRING)?)?;
        *self = r;
        Some(bits)
    }
}

/// Whether the contents of an INTEGER are minimally encoded.
#[must_use]
pub fn minimal_integer(b: &[u8]) -> bool {
    match b {
        [] => false,
        [0, second, ..] => second & 0x80 != 0,
        [0xff, second, ..] => second & 0x80 == 0,
        _ => true,
    }
}

/// Whether the integer is negative.
#[must_use]
pub fn is_negative(v: &BigInt) -> bool {
    v.sign() == Sign::Minus
}

#[derive(Debug, Clone, Copy)]
pub struct BitString<'a> {
    pub bytes: &'a [u8],
    pub bit_length: usize,
}

impl<'a> BitString<'a> {
    #[must_use]
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        let (&padding, bytes) = body.split_first()?;
        if padding > 7 || (bytes.is_empty() && padding != 0) {
            return None;
        }
        if let Some(&last) = bytes.last()
            && u32::from(last) & ((1 << padding) - 1) != 0
        {
            return None;
        }
        Some(Self {
            bytes,
            bit_length: bytes.len() * 8 - usize::from(padding),
        })
    }

    /// The bytes with the bits moved to the right, as Go's `RightAlign`.
    #[must_use]
    pub fn right_align(&self) -> Vec<u8> {
        let shift = (8 - self.bit_length % 8) % 8;
        if shift == 0 {
            return self.bytes.to_vec();
        }
        let mut prev = 0u8;
        self.bytes
            .iter()
            .map(|&b| {
                let out = (prev << (8 - shift)) | (b >> shift);
                prev = b;
                out
            })
            .collect()
    }

    #[must_use]
    pub fn at(&self, i: usize) -> bool {
        i < self.bit_length && self.bytes[i / 8] >> (7 - i % 8) & 1 == 1
    }
}

/// An object identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// Parses the contents of an OBJECT IDENTIFIER.
    #[must_use]
    pub fn parse(mut body: &[u8]) -> Option<Self> {
        if body.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        while !body.is_empty() {
            let mut value: u64 = 0;
            let mut read = false;
            for (i, &b) in body.iter().enumerate() {
                if i == 5 || (i == 0 && b == 0x80) {
                    return None;
                }
                value = value << 7 | u64::from(b & 0x7f);
                if b & 0x80 == 0 {
                    body = &body[i + 1..];
                    read = true;
                    break;
                }
            }
            let value = u32::try_from(value).ok().filter(|&v| v <= i32::MAX as u32);
            let value = value.filter(|_| read)?;
            if parts.is_empty() {
                if value < 80 {
                    parts.extend([value / 40, value % 40]);
                } else {
                    parts.extend([2, value - 80]);
                }
            } else {
                parts.push(value);
            }
        }
        Some(Self(parts))
    }

    #[must_use]
    pub fn is(&self, parts: &[u32]) -> bool {
        self.0 == parts
    }
}

impl std::fmt::Display for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, part) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{part}")?;
        }
        Ok(())
    }
}
