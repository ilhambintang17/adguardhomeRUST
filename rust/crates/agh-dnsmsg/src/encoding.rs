//! Encoders of `encoding/hex`, `base64`, and `base32` with the hex alphabet and
//! no padding, as used in record text.

pub(crate) fn hex(out: &mut Vec<u8>, b: &[u8], upper: bool) {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    out.reserve(2 * b.len());
    for &b in b {
        out.extend_from_slice(&[digits[usize::from(b >> 4)], digits[usize::from(b & 15)]]);
    }
}

pub(crate) fn base64(out: &mut Vec<u8>, b: &[u8]) {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.reserve(base64_len(b.len()));
    for chunk in b.chunks(3) {
        let mut v = [0; 4];
        v[1..=chunk.len()].copy_from_slice(chunk);
        let v = u32::from_be_bytes(v);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(DIGITS[(v >> (18 - 6 * i)) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
}

/// The length of `n` bytes as base64 text.
pub(crate) fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

pub(crate) fn base32(out: &mut Vec<u8>, b: &[u8]) {
    const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut bits = 0_u32;
    let mut n = 0;
    for &b in b {
        bits = (bits << 8 | u32::from(b)) & 0x1fff;
        n += 8;
        while n >= 5 {
            n -= 5;
            out.push(DIGITS[(bits >> n) as usize & 31]);
        }
    }
    if n > 0 {
        out.push(DIGITS[(bits << (5 - n)) as usize & 31]);
    }
}

/// The length of `n` bytes as base32 text without padding.
pub(crate) fn base32_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}
