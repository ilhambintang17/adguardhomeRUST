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
    encode(&digest(DEFAULT_COST, salt, password)[..23], &mut out);

    Ok(out.iter().map(|&b| char::from(b)).collect())
}

/// `bcrypt.CompareHashAndPassword`, with its lenient parsing of the hash.
fn compare(hash: &[u8], password: &[u8]) -> bool {
    parse(hash).is_some_and(|p| {
        let mut computed = Vec::with_capacity(31);
        encode(&digest(p.cost, p.salt, password)[..23], &mut computed);

        // Both sides are rebuilt from the same prefix and salt, so only the
        // digests can differ.
        constant_time_eq(&computed, p.digest)
    })
}

struct Parsed<'a> {
    cost: u32,
    salt: [u8; 16],
    /// The digest of the hash, cut to what fits in 60 bytes.
    digest: &'a [u8],
}

fn parse(hash: &[u8]) -> Option<Parsed<'_>> {
    if hash.len() < 59 || hash[0] != b'$' || hash[1] > b'2' {
        return None;
    }
    // Go writes no minor version if it is absent, or if it is a zero byte.
    let (skip, has_minor) = match hash[2] {
        b'$' => (3, false),
        0 => (4, false),
        _ => (4, true),
    };
    let rest = &hash[skip..];
    // `strconv.Atoi` allows a sign.
    let cost: i64 = std::str::from_utf8(&rest[..2]).ok()?.parse().ok()?;
    if !(4..=31).contains(&cost) {
        return None;
    }
    let rest = &rest[3..];
    let salt = decode_salt(&rest[..22])?;
    let prefix = if has_minor { 7 } else { 6 };
    let digest = &rest[22..];
    let digest = &digest[..digest.len().min(60 - prefix - 22)];

    Some(Parsed {
        cost: u32::try_from(cost).ok()?,
        salt,
        digest,
    })
}

/// The digest of bcrypt.  The key is the password and a zero byte, of which
/// only 72 bytes matter.
fn digest(cost: u32, salt: [u8; 16], password: &[u8]) -> [u8; 24] {
    let mut key = [0_u8; 72];
    let n = password.len().min(72);
    key[..n].copy_from_slice(&password[..n]);

    bcrypt::bcrypt(cost, salt, &key[..(n + 1).min(72)])
}

/// Decodes the 22 characters of a salt.  Go also allows line breaks in them,
/// which gives a shorter salt; such a hash is refused here.
fn decode_salt(text: &[u8]) -> Option<[u8; 16]> {
    let mut salt = [0; 16];
    let (mut acc, mut bits, mut n) = (0_u32, 0_u32, 0);
    for &c in text {
        let v = ALPHABET.iter().position(|&a| a == c)?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if let Some(b) = salt.get_mut(n) {
                *b = (acc >> bits) as u8;
                n += 1;
            }
        }
    }

    Some(salt)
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
