//! Passwords kept as bcrypt hashes, `golang.org/x/crypto/bcrypt`.

use std::fmt;

use crate::random;

/// The cost of new hashes, `bcrypt.DefaultCost`.
const DEFAULT_COST: u32 = 10;

const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The methods for the password of a web user.
pub trait Password: Send + Sync {
    /// Reports whether the password is allowed.
    fn authenticate(&self, password: &[u8]) -> bool;

    /// The hashed representation of the password.
    fn hash(&self) -> &[u8];
}

/// The bcrypt implementation of [`Password`].
pub struct DefaultPassword {
    hash: Vec<u8>,
}

impl DefaultPassword {
    /// Takes the hash as it is.  A broken one allows no password.
    pub fn new(hash: impl Into<Vec<u8>>) -> Self {
        Self { hash: hash.into() }
    }
}

impl Password for DefaultPassword {
    fn authenticate(&self, password: &[u8]) -> bool {
        compare(&self.hash, password)
    }

    fn hash(&self) -> &[u8] {
        &self.hash
    }
}

/// Why a password could not be hashed.
#[derive(Debug, PartialEq, Eq)]
pub struct HashError;

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bcrypt: password length exceeds 72 bytes")
    }
}

impl std::error::Error for HashError {}

/// `bcrypt.GenerateFromPassword` with the default cost.
pub fn hash_password(password: &[u8]) -> Result<String, HashError> {
    if password.len() > 72 {
        return Err(HashError);
    }

    let salt: [u8; 16] = random();
    let mut out = format!("$2a${DEFAULT_COST:02}$").into_bytes();
    encode(&salt, &mut out);
    encode(&digest(DEFAULT_COST, &salt, password)[..23], &mut out);

    Ok(out.iter().map(|&b| char::from(b)).collect())
}

/// `bcrypt.CompareHashAndPassword`, with its lenient parsing of the hash.
fn compare(hash: &[u8], password: &[u8]) -> bool {
    parse(hash).is_some_and(|p| {
        let mut computed = Vec::with_capacity(31);
        encode(&digest(p.cost, &p.salt, password)[..23], &mut computed);

        // Both sides are rebuilt from the same prefix and salt, so only the
        // digests can differ.
        constant_time_eq(&computed, p.digest)
    })
}

struct Parsed<'a> {
    cost: u32,
    salt: Vec<u8>,
    /// The digest of the hash, cut to what fits in 60 bytes.
    digest: &'a [u8],
}

fn parse(hash: &[u8]) -> Option<Parsed<'_>> {
    if hash.len() < 59 || hash[0] != b'$' || hash[1] > b'2' {
        return None;
    }
    // Go writes no minor version if it is absent, or if it is a zero byte.
    let skip = match hash[2] {
        b'$' => 3,
        _ => 4,
    };
    let rest = &hash[skip..];
    // `strconv.Atoi` allows a sign.
    let cost: i64 = std::str::from_utf8(&rest[..2]).ok()?.parse().ok()?;
    if !(4..=31).contains(&cost) {
        return None;
    }
    let rest = &rest[3..];
    let salt = decode_salt(&rest[..22])?;
    let digest = &rest[22..];
    let digest = &digest[..digest.len().min(31)];

    Some(Parsed {
        cost: u32::try_from(cost).ok()?,
        salt,
        digest,
    })
}

/// The digest of bcrypt.  The key is the password and a zero byte, of which
/// only 72 bytes matter.
fn digest(cost: u32, salt: &[u8], password: &[u8]) -> [u8; 24] {
    let mut key = [0_u8; 72];
    let n = password.len().min(72);
    key[..n].copy_from_slice(&password[..n]);
    let key = &key[..(n + 1).min(72)];

    // The Go bcrypt parser decodes a 22-byte salt field after ignoring CR/LF.
    // That can leave fewer than 16 bytes, and the short salt is cycled by
    // Blowfish's key expansion just like Go's implementation.
    let mut state = blowfish::Blowfish::bc_init_state();
    state.salted_expand_key(salt, key);
    for _ in 0..(1_u32 << cost) {
        state.bc_expand_key(key);
        state.bc_expand_key(salt);
    }

    // OrpheanBeholderScryDoubt, encrypted 64 times in three 64-bit blocks.
    #[allow(clippy::unreadable_literal)]
    let mut text = [
        0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274,
    ];
    for block in text.chunks_exact_mut(2) {
        for _ in 0..64 {
            let [left, right] = state.bc_encrypt([block[0], block[1]]);
            block[0] = left;
            block[1] = right;
        }
    }

    let mut output = [0; 24];
    for (chunk, word) in output.chunks_exact_mut(4).zip(text) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    output
}

/// Decodes the 22-byte salt field like Go's bcrypt base64 decoder.
///
/// Go ignores CR/LF inside the field and pads based on its original byte
/// length.  Since the field has 22 bytes, the remaining encoded characters
/// must have the same two-character final quantum as a normal bcrypt salt.
fn decode_salt(text: &[u8]) -> Option<Vec<u8>> {
    let mut salt = Vec::with_capacity(16);
    let (mut acc, mut bits, mut chars) = (0_u32, 0_u32, 0);
    for &c in text {
        if matches!(c, b'\r' | b'\n') {
            continue;
        }
        let v = ALPHABET.iter().position(|&a| a == c)?;
        chars += 1;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            salt.push((acc >> bits) as u8);
        }
    }

    (chars % 4 == 2).then_some(salt)
}

/// Appends the unpadded base64 of bcrypt.
fn encode(data: &[u8], out: &mut Vec<u8>) {
    for chunk in data.chunks(3) {
        let mut b = [0_u8; 4];
        b[..chunk.len()].copy_from_slice(chunk);
        let v = u32::from_be_bytes(b);
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(v >> (26 - 6 * i) & 63) as usize]);
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}
