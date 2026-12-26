//! Reading and writing of numbers and character strings.

use crate::error::Error;
use crate::name::{ddd_to_byte, is_ddd, push_escaped_byte};

/// Reads a big endian number of `n` bytes.
pub(crate) fn uint(msg: &[u8], off: &mut usize, n: usize) -> Result<u64, Error> {
    let Some(b) = msg.get(*off..*off + n) else {
        return Err(Error::new(match n {
            1 => "dns: overflow unpacking uint8",
            2 => "dns: overflow unpacking uint16",
            4 => "dns: overflow unpacking uint32",
            6 => "dns: overflow unpacking uint64 as uint48",
            _ => "dns: overflow unpacking uint64",
        }));
    };
    *off += n;

    Ok(b.iter().fold(0, |v, &b| v << 8 | u64::from(b)))
}

/// Writes a big endian number of `n` bytes.
pub(crate) fn put_uint(msg: &mut [u8], off: &mut usize, v: u64, n: usize) -> Result<(), Error> {
    let Some(out) = msg.get_mut(*off..*off + n) else {
        return Err(Error::new(match n {
            1 => "dns: overflow packing uint8",
            2 => "dns: overflow packing uint16",
            4 => "dns: overflow packing uint32",
            6 => "dns: overflow packing uint64 as uint48",
            _ => "dns: overflow packing uint64",
        }));
    };
    out.copy_from_slice(&v.to_be_bytes()[8 - n..]);
    *off += n;

    Ok(())
}

pub(crate) fn put_bytes(
    msg: &mut [u8],
    off: &mut usize,
    b: &[u8],
    err: &'static str,
) -> Result<(), Error> {
    let Some(out) = msg.get_mut(*off..*off + b.len()) else {
        return Err(Error::new(err));
    };
    out.copy_from_slice(b);
    *off += b.len();

    Ok(())
}

/// Reads a length and that many bytes, and returns them escaped.
pub(crate) fn string(msg: &[u8], off: &mut usize) -> Result<Vec<u8>, Error> {
    let err = || Error::new("dns: overflow unpacking txt");
    let l = usize::from(*msg.get(*off).ok_or_else(err)?);
    *off += 1;
    let b = msg.get(*off..*off + l).ok_or_else(err)?;
    *off += l;

    let escape = |b: u8| b == b'"' || b == b'\\' || !(b' '..=b'~').contains(&b);
    if !b.iter().any(|&b| escape(b)) {
        return Ok(b.to_vec());
    }
    let mut s = Vec::with_capacity(l * 2);
    for &b in b {
        if b == b'"' || b == b'\\' {
            s.extend_from_slice(&[b'\\', b]);
        } else if escape(b) {
            push_escaped_byte(&mut s, b);
        } else {
            s.push(b);
        }
    }

    Ok(s)
}

/// Writes escaped text without its escapes.
pub(crate) fn put_unescaped(msg: &mut [u8], off: &mut usize, s: &[u8]) -> Result<(), Error> {
    let too_small = || Error::new(crate::error::ERR_BUF);
    if *off >= msg.len() || s.len() > 256 * 4 + 1 {
        return Err(too_small());
    }
    let mut i = 0;
    while i < s.len() {
        let Some(out) = msg.get_mut(*off) else {
            return Err(too_small());
        };
        let mut b = s[i];
        if b == b'\\' {
            i += 1;
            if i == s.len() {
                break;
            }
            if is_ddd(&s[i..]) {
                b = ddd_to_byte(&s[i..]);
                i += 2;
            } else {
                b = s[i];
            }
        }
        *out = b;
        *off += 1;
        i += 1;
    }

    Ok(())
}

/// Writes a character string: its length and its bytes.
pub(crate) fn put_string(msg: &mut [u8], off: &mut usize, s: &[u8]) -> Result<(), Error> {
    let at = *off;
    if at >= msg.len() || s.len() > 256 * 4 + 1 {
        return Err(Error::new(crate::error::ERR_BUF));
    }
    *off += 1;
    // Unlike `packOctetString`, an empty string may end the buffer.
    if !s.is_empty() {
        put_unescaped(msg, off, s)?;
    }
    let l = *off - at - 1;
    let Ok(l) = u8::try_from(l) else {
        return Err(Error::new("dns: string exceeded 255 bytes in txt"));
    };
    msg[at] = l;

    Ok(())
}
