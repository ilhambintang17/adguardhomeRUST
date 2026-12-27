//! Public and private keys as Go's `crypto` packages read and check them.
//!
//! RSA and ECDSA use `num-bigint`: only public operations are done here (key
//! consistency checks and signature verification), never signing.

use num_bigint::{BigInt, BigUint, Sign};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::tls::curves::{P224, P256, P384, P521, Params};
use crate::tls::der::{self, BitString, Element, Oid, Reader};

const RSA_VERIFICATION: &str = "crypto/rsa: verification error";

fn int(v: u32) -> BigUint {
    BigUint::from(v)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P224,
    P256,
    P384,
    P521,
}

struct Domain {
    p: BigUint,
    n: BigUint,
    b: BigUint,
    g: (BigUint, BigUint),
}

/// A point in Jacobian coordinates; `z == 0` is the point at infinity.
#[derive(Clone)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Domain {
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - b % &self.p) % &self.p
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a * b % &self.p
    }

    fn double(&self, q: &Jacobian) -> Jacobian {
        if q.z == int(0) || q.y == int(0) {
            return self.infinity();
        }
        let delta = self.mul(&q.z, &q.z);
        let gamma = self.mul(&q.y, &q.y);
        let beta = self.mul(&q.x, &gamma);
        let alpha = self.mul(
            &(int(3) * self.sub(&q.x, &delta)),
            &((&q.x + &delta) % &self.p),
        );
        let x = self.sub(&self.mul(&alpha, &alpha), &(int(8) * &beta));
        let z = self.sub(&self.sub(&((&q.y + &q.z) * (&q.y + &q.z)), &gamma), &delta);
        let y = self.sub(
            &self.mul(&alpha, &self.sub(&(int(4) * &beta), &x)),
            &(int(8) * self.mul(&gamma, &gamma)),
        );
        Jacobian { x, y, z }
    }

    fn infinity(&self) -> Jacobian {
        Jacobian {
            x: int(1),
            y: int(1),
            z: int(0),
        }
    }

    fn add(&self, a: &Jacobian, b: &Jacobian) -> Jacobian {
        if a.z == int(0) {
            return b.clone();
        }
        if b.z == int(0) {
            return a.clone();
        }
        let z1z1 = self.mul(&a.z, &a.z);
        let z2z2 = self.mul(&b.z, &b.z);
        let u1 = self.mul(&a.x, &z2z2);
        let u2 = self.mul(&b.x, &z1z1);
        let s1 = self.mul(&a.y, &self.mul(&b.z, &z2z2));
        let s2 = self.mul(&b.y, &self.mul(&a.z, &z1z1));
        let h = self.sub(&u2, &u1);
        let r = self.sub(&s2, &s1);
        if h == int(0) {
            return if r == int(0) {
                self.double(a)
            } else {
                self.infinity()
            };
        }
        let hh = self.mul(&h, &h);
        let hhh = self.mul(&h, &hh);
        let v = self.mul(&u1, &hh);
        let x = self.sub(&self.sub(&self.mul(&r, &r), &hhh), &(int(2) * &v));
        let y = self.sub(&self.mul(&r, &self.sub(&v, &x)), &self.mul(&s1, &hhh));
        let z = self.mul(&h, &self.mul(&a.z, &b.z));
        Jacobian { x, y, z }
    }

    fn scalar_mult(&self, point: &(BigUint, BigUint), k: &BigUint) -> Jacobian {
        let base = Jacobian {
            x: point.0.clone(),
            y: point.1.clone(),
            z: int(1),
        };
        let mut out = self.infinity();
        for i in (0..k.bits()).rev() {
            out = self.double(&out);
            if k.bit(i) {
                out = self.add(&out, &base);
            }
        }
        out
    }

    fn affine(&self, q: &Jacobian) -> Option<(BigUint, BigUint)> {
        let zinv = q.z.modinv(&self.p)?;
        let zz = self.mul(&zinv, &zinv);
        Some((self.mul(&q.x, &zz), self.mul(&q.y, &self.mul(&zz, &zinv))))
    }
}

impl Curve {
    #[must_use]
    pub fn from_oid(oid: &Oid) -> Option<Self> {
        match oid.0[..] {
            [1, 3, 132, 0, 33] => Some(Self::P224),
            [1, 2, 840, 10045, 3, 1, 7] => Some(Self::P256),
            [1, 3, 132, 0, 34] => Some(Self::P384),
            [1, 3, 132, 0, 35] => Some(Self::P521),
            _ => None,
        }
    }

    fn domain(self) -> Domain {
        let params: &Params = match self {
            Self::P224 => &P224,
            Self::P256 => &P256,
            Self::P384 => &P384,
            Self::P521 => &P521,
        };
        // The constants are valid hexadecimal numbers.
        let hex = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).unwrap_or_default();
        Domain {
            p: hex(params.p),
            n: hex(params.n),
            b: hex(params.b),
            g: (hex(params.gx), hex(params.gy)),
        }
    }

    fn field_len(self) -> usize {
        match self {
            Self::P224 => 28,
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// An uncompressed public point that is on the curve.
    pub(crate) fn parse_point(self, data: &[u8]) -> Result<(BigUint, BigUint), String> {
        let len = self.field_len();
        let [4, rest @ ..] = data else {
            return Err("ecdsa: invalid uncompressed public key".to_owned());
        };
        if rest.len() != 2 * len {
            return Err(format!("invalid {} point encoding", self.name()));
        }
        let x = BigUint::from_bytes_be(&rest[..len]);
        let y = BigUint::from_bytes_be(&rest[len..]);
        let c = self.domain();
        if x >= c.p || y >= c.p {
            // Only P-256 has its own field implementation in Go.
            let space = if self == Self::P256 { " " } else { "" };
            return Err(format!("invalid {}{space}Element encoding", self.name())
                .replace("P256 Element", "P256 element"));
        }
        let right = c.sub(&c.mul(&c.mul(&x, &x), &x), &(int(3) * &x));
        if c.mul(&y, &y) != (right + &c.b) % &c.p {
            return Err(format!("{} point not on curve", self.name()));
        }
        Ok((x, y))
    }

    fn name(self) -> &'static str {
        match self {
            Self::P224 => "P224",
            Self::P256 => "P256",
            Self::P384 => "P384",
            Self::P521 => "P521",
        }
    }

    /// The public point of a private scalar, if the scalar is in range.
    fn public_point(self, scalar: &[u8]) -> Option<(BigUint, BigUint)> {
        let c = self.domain();
        let k = BigUint::from_bytes_be(scalar);
        if k == int(0) || k >= c.n {
            return None;
        }
        c.affine(&c.scalar_mult(&c.g, &k))
    }

    /// `ecdsa.VerifyASN1`.
    fn verify(self, q: &(BigUint, BigUint), hash: &[u8], signature: &[u8]) -> bool {
        let c = self.domain();
        let mut outer = Reader(signature);
        let Some(mut seq) = outer.sequence() else {
            return false;
        };
        let (Some(r), Some(s)) = (seq.big_int(), seq.big_int()) else {
            return false;
        };
        if !outer.is_empty() || !seq.is_empty() {
            return false;
        }
        let in_range = |v: &BigInt| v.sign() == Sign::Plus && v.magnitude() < &c.n;
        if !in_range(&r) || !in_range(&s) {
            return false;
        }
        let (r, s) = (r.magnitude().clone(), s.magnitude().clone());
        let n_bits = c.n.bits();
        let take = hash
            .len()
            .min(usize::try_from(n_bits.div_ceil(8)).unwrap_or(hash.len()));
        let mut e = BigUint::from_bytes_be(&hash[..take]);
        let have = take as u64 * 8;
        if have > n_bits {
            e >>= have - n_bits;
        }
        let Some(w) = s.modinv(&c.n) else {
            return false;
        };
        let u1 = &e * &w % &c.n;
        let u2 = &r * &w % &c.n;
        let point = c.add(&c.scalar_mult(&c.g, &u1), &c.scalar_mult(q, &u2));
        c.affine(&point).is_some_and(|(x, _)| x % &c.n == r)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaLevel {
    L44,
    L65,
    L87,
}

impl MlDsaLevel {
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }

    fn public_from_seed(self, seed: [u8; 32]) -> Vec<u8> {
        use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Seed, SigningKey};
        let seed = Seed::from(seed);
        match self {
            Self::L44 => SigningKey::<MlDsa44>::from_seed(&seed)
                .as_ref()
                .encode()
                .to_vec(),
            Self::L65 => SigningKey::<MlDsa65>::from_seed(&seed)
                .as_ref()
                .encode()
                .to_vec(),
            Self::L87 => SigningKey::<MlDsa87>::from_seed(&seed)
                .as_ref()
                .encode()
                .to_vec(),
        }
    }

    /// Signature length, number of rows and hint limit.
    fn signature_shape(self) -> (usize, usize, usize) {
        match self {
            Self::L44 => (2420, 4, 80),
            Self::L65 => (3309, 6, 55),
            Self::L87 => (4627, 8, 75),
        }
    }

    /// Whether the hint at the end of the signature is well formed.
    fn hint_valid(rows: usize, omega: usize, hint: &[u8]) -> bool {
        let mut at = 0;
        for &limit in &hint[omega..omega + rows] {
            let limit = usize::from(limit);
            if limit < at || limit > omega || !hint[at..limit].is_sorted_by(|a, b| a < b) {
                return false;
            }
            at = limit;
        }
        hint[at..omega].iter().all(|&b| b == 0)
    }

    fn verify(self, public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), &'static str> {
        use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
        fn run<P: MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
            let Ok(key) = public.try_into() else {
                return false;
            };
            let Ok(signature) = signature.try_into() else {
                return false;
            };
            Signature::<P>::decode(&signature).is_some_and(|s| {
                VerifyingKey::<P>::decode(&key).verify_with_context(message, &[], &s)
            })
        }
        let (len, rows, omega) = self.signature_shape();
        if signature.len() != len {
            return Err("mldsa: invalid signature length");
        }
        if !Self::hint_valid(rows, omega, &signature[len - omega - rows..]) {
            return Err("mldsa: invalid signature encoding");
        }
        let ok = match self {
            Self::L44 => run::<MlDsa44>(public, message, signature),
            Self::L65 => run::<MlDsa65>(public, message, signature),
            Self::L87 => run::<MlDsa87>(public, message, signature),
        };
        if ok {
            Ok(())
        } else {
            Err("mldsa: invalid signature")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Rsa {
        n: BigUint,
        e: u64,
    },
    Ecdsa {
        curve: Curve,
        point: (BigUint, BigUint),
    },
    Ed25519([u8; 32]),
    MlDsa {
        level: MlDsaLevel,
        bytes: Vec<u8>,
    },
    X25519,
    Dsa,
}

impl PublicKey {
    /// The name of the Go type, for error texts.
    #[must_use]
    pub fn go_type(&self) -> &'static str {
        match self {
            Self::Rsa { .. } => "*rsa.PublicKey",
            Self::Ecdsa { .. } => "*ecdsa.PublicKey",
            Self::Ed25519(_) => "ed25519.PublicKey",
            Self::MlDsa { .. } => "*mldsa.PublicKey",
            Self::X25519 => "*ecdh.PublicKey",
            Self::Dsa => "*dsa.PublicKey",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    #[must_use]
    pub fn sum(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// The `DigestInfo` prefix of PKCS #1 v1.5.
    fn prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => {
                b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
            }
            Self::Sha384 => {
                b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"
            }
            Self::Sha512 => {
                b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"
            }
        }
    }
}

/// `checkPublicKey` of the FIPS module.
fn check_rsa_public(n: &BigUint, e: u64) -> Result<(), String> {
    let text = if !n.bit(0) {
        "crypto/rsa: public modulus is even"
    } else if e < 2 {
        "crypto/rsa: public exponent too small or negative"
    } else if e & 1 == 0 {
        "crypto/rsa: public exponent is even"
    } else if e > (1 << 31) - 1 {
        "crypto/rsa: public exponent too large"
    } else {
        return Ok(());
    };
    Err(text.to_owned())
}

fn rsa_recover(n: &BigUint, e: u64, signature: &[u8]) -> Result<BigUint, String> {
    if n.bits() < 1024 {
        return Err(format!(
            "crypto/rsa: {}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)",
            n.bits()
        ));
    }
    check_rsa_public(n, e)?;
    let s = BigUint::from_bytes_be(signature);
    if signature.len() as u64 != n.bits().div_ceil(8) || &s >= n {
        return Err(RSA_VERIFICATION.to_owned());
    }
    Ok(s.modpow(&BigUint::from(e), n))
}

fn left_pad(v: &BigUint, len: usize) -> Option<Vec<u8>> {
    let bytes = v.to_bytes_be();
    let mut out = vec![0; len.checked_sub(bytes.len())?];
    out.extend(bytes);
    Some(out)
}

/// `rsa.VerifyPKCS1v15`.
pub(crate) fn verify_pkcs1v15(
    n: &BigUint,
    e: u64,
    hash: Hash,
    digest: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let m = rsa_recover(n, e, signature)?;
    let k = signature.len();
    let fail = || RSA_VERIFICATION.to_owned();
    let info = [hash.prefix(), digest].concat();
    let pad = k
        .checked_sub(info.len() + 3)
        .filter(|&p| p >= 8)
        .ok_or_else(fail)?;
    let mut want = vec![0, 1];
    want.extend(std::iter::repeat_n(0xff, pad));
    want.push(0);
    want.extend(info);
    (left_pad(&m, k).as_deref() == Some(&want[..]))
        .then_some(())
        .ok_or_else(fail)
}

/// `rsa.VerifyPSS` with a salt as long as the hash.
pub(crate) fn verify_pss(
    n: &BigUint,
    e: u64,
    hash: Hash,
    digest: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let m = rsa_recover(n, e, signature)?;
    let ok = || -> Option<bool> {
        let em_bits = usize::try_from(n.bits()).ok()? - 1;
        let em_len = em_bits.div_ceil(8);
        let h_len = digest.len();
        let em = left_pad(&m, em_len)?;
        if em_len < 2 * h_len + 2 || em[em_len - 1] != 0xbc {
            return Some(false);
        }
        let (masked, rest) = em.split_at(em_len - h_len - 1);
        let h = &rest[..h_len];
        let top = 0xffu8 >> (8 * em_len - em_bits);
        if masked[0] & !top != 0 {
            return Some(false);
        }
        let mut db = masked.to_vec();
        for (counter, chunk) in db.chunks_mut(h_len).enumerate() {
            let mask = hash.sum(&[h, &(counter as u32).to_be_bytes()].concat());
            chunk.iter_mut().zip(mask).for_each(|(d, m)| *d ^= m);
        }
        db[0] &= top;
        let ps = db.len().checked_sub(h_len + 1)?;
        if db[..ps].iter().any(|&b| b != 0) || db[ps] != 1 {
            return Some(false);
        }
        let message = [&[0; 8][..], digest, &db[ps + 1..]].concat();
        Some(hash.sum(&message) == h)
    };
    (ok() == Some(true))
        .then_some(())
        .ok_or_else(|| RSA_VERIFICATION.to_owned())
}

pub(crate) fn verify_ecdsa(
    curve: Curve,
    q: &(BigUint, BigUint),
    digest: &[u8],
    sig: &[u8],
) -> bool {
    curve.verify(q, digest, sig)
}

pub(crate) fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    VerifyingKey::from_bytes(public).is_ok_and(|key| key.verify(message, &signature).is_ok())
}

pub(crate) fn verify_mldsa(
    level: MlDsaLevel,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    level.verify(public, message, signature)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn der_integer(value: &BigUint) -> Vec<u8> {
        let mut bytes = value.to_bytes_be();
        if bytes.first().is_some_and(|b| b & 0x80 != 0) {
            bytes.insert(0, 0);
        }
        let mut out = vec![der::INTEGER, bytes.len() as u8];
        out.extend(bytes);
        out
    }

    fn ecdsa_signature(r: &BigUint, s: &BigUint) -> Vec<u8> {
        let mut body = der_integer(r);
        body.extend(der_integer(s));
        let mut out = vec![der::SEQUENCE, body.len() as u8];
        out.extend(body);
        out
    }

    /// Each rejected signature satisfies the verification equation, so that
    /// only the check in question rejects it.
    #[test]
    fn ecdsa_rejects_out_of_range_and_trailing_signatures() {
        let domain = Curve::P256.domain();
        // With the key and the nonce one, `r` is the x of G and `s` is e + r.
        let digest = [1; 32];
        let r = &domain.g.0 % &domain.n;
        let s = (BigUint::from_bytes_be(&digest) + &r) % &domain.n;
        let verify = |sig: &[u8]| verify_ecdsa(Curve::P256, &domain.g, &digest, sig);
        let valid = ecdsa_signature(&r, &s);
        assert!(verify(&valid));

        assert!(!verify(&ecdsa_signature(&r, &(&s + &domain.n))));
        // The same magnitudes with the sign bit set.
        for index in [0, 1] {
            let mut values = [der_integer(&r), der_integer(&s)];
            let magnitude = [&r, &s][index].to_bytes_be();
            let mut negated = vec![0; magnitude.len() + 1];
            let mut carry = 1_u16;
            for (i, b) in magnitude.iter().enumerate().rev() {
                let v = u16::from(!b) + carry;
                negated[i + 1] = v as u8;
                carry = v >> 8;
            }
            negated[0] = 0xff;
            if negated[1] & 0x80 != 0 {
                negated.remove(0);
            }
            values[index] = [&[der::INTEGER, negated.len() as u8][..], &negated].concat();
            let body = values.concat();
            assert!(!verify(
                &[&[der::SEQUENCE, body.len() as u8][..], &body].concat()
            ));
        }

        let mut after_sequence = valid.clone();
        after_sequence.push(0);
        assert!(!verify(&after_sequence));
        let mut in_sequence = valid.clone();
        in_sequence.extend(der_integer(&s));
        in_sequence[1] += der_integer(&s).len() as u8;
        assert!(!verify(&in_sequence));
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Signatures of `crypto/rsa` with a throwaway 1024-bit key, chosen so
    /// that adding the modulus still fits in its length.
    #[test]
    fn rsa_rejects_signatures_outside_the_modulus_length() {
        const N: &str = "\
        a7903a0fed852e8404328c3f680a44f8891f0becdfb11f84830f91dab765b227a6894cf746cd98a3\
        b347035387371ada33ec320f3f44094cc0f481e07e4f44c91fcfa8320148d4426d90cd000d2f0c6f\
        7bb0ec753b3ea0ca8d1f225c73097493e604393d9b506b6daa3956f86617087bae96f25f8d167faf\
        36f6ddf08768ba69";
        const PSS: &str = "\
        0ea7cfd6765c9a93d7846905cb0240592279984d7e5e81870cd915743d11ad310b7a5c8ff44a95c7\
        e58af29cd303d5744d387e91b7941269b6472415dc3a22ae2246963988a6bf5a5ba1a749ee9c61f7\
        1d3ed9a51847ff7b76f655bf638757b2e6f5eb0a5c0af7a5e9820c0dad8f5fa2df4956bee7e1b591\
        43f6a46534f08607";
        const PSS_DIGEST: &str = "\
        db3b54d8abf3be52622f6ce246b842bc6f173dfa791099121d7c31b56cf50eb6";
        const V15_DIGEST: &str = "\
        f0c1998a75e9d904fdf2ce0505331449ee785fd666c30a80add54c2b574453cc";
        const V15: &str = "\
        3b0b108308ff354db73e42e22aa79e8242b0a16b7b9b8268d2ee41e25c3f67cf3d7a4b0b128bbd8f\
        0df3403d20836bfedb16906457ad71ef8ba03296ea828ddc4b35888ba639f590b8cae3d5b3371660\
        9ee99c4ffe51e0f561dd8a4a9ee2ce723fd70255388ccb14404902d2d7d12b3349d4a9f1ce75851e\
        b3390ca4a5e206f2";
        let n = BigUint::from_bytes_be(&unhex(N));
        let e = 65537;
        let plus_n = |sig: &[u8]| (BigUint::from_bytes_be(sig) + &n).to_bytes_be();

        let (digest, sig) = (unhex(PSS_DIGEST), unhex(PSS));
        assert!(verify_pss(&n, e, Hash::Sha256, &digest, &sig).is_ok());
        let longer = [&[0][..], &sig].concat();
        assert!(verify_pss(&n, e, Hash::Sha256, &digest, &longer).is_err());
        assert_eq!(plus_n(&sig).len(), sig.len());
        assert!(verify_pss(&n, e, Hash::Sha256, &digest, &plus_n(&sig)).is_err());

        let (digest, sig) = (unhex(V15_DIGEST), unhex(V15));
        assert!(verify_pkcs1v15(&n, e, Hash::Sha256, &digest, &sig).is_ok());
        assert_eq!(plus_n(&sig).len(), sig.len());
        assert!(verify_pkcs1v15(&n, e, Hash::Sha256, &digest, &plus_n(&sig)).is_err());
    }
}

/// A parsed private key, reduced to its public half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKey {
    Public(PublicKey),
    /// X25519 keys can only be used for key exchange.
    X25519,
}

/// The header of the next element as `encoding/asn1` reads it: the header
/// length and the content length, which may exceed the data.
fn read_header(data: &[u8]) -> Option<(usize, usize)> {
    let mut bytes = data.iter().copied();
    if bytes.next()? & 0x1f == 0x1f {
        let mut number = 0u64;
        loop {
            let b = bytes.next()?;
            if number == 0 && b == 0x80 {
                return None;
            }
            number = number << 7 | u64::from(b & 0x7f);
            if number > i32::MAX as u64 {
                return None;
            }
            if b & 0x80 == 0 {
                break;
            }
        }
        if number < 0x1f {
            return None;
        }
    }
    let first = bytes.next()?;
    let mut length = usize::from(first & 0x7f);
    if first & 0x80 != 0 {
        if length == 0 {
            return None;
        }
        let count = length;
        length = 0;
        for _ in 0..count {
            if length >= 1 << 23 {
                return None;
            }
            length = length << 8 | usize::from(bytes.next()?);
            if length == 0 {
                return None;
            }
        }
        if length < 0x80 {
            return None;
        }
    }
    Some((data.len() - bytes.len(), length))
}

/// Go reads the header of the next element for every optional field that is
/// left, so a damaged one is an error.
fn header_readable(r: Reader<'_>) -> Option<()> {
    if r.is_empty() {
        return Some(());
    }
    read_header(r.0).map(drop)
}

/// An optional `explicit` field.  As in Go, the inner element may be longer
/// than its wrapper, and a wrapper of another type stays in place.
fn explicit<'a>(r: &mut Reader<'a>, n: u8, inner: u8) -> Option<Option<Element<'a>>> {
    header_readable(*r)?;
    let Some(&tag) = r.0.first() else {
        return Some(None);
    };
    if tag != der::context(n) && tag != der::constructed(n) {
        return Some(None);
    }
    let (header, length) = read_header(r.0)?;
    if length == 0 {
        return None;
    }
    if tag == der::context(n) {
        return Some(None);
    }
    let mut rest = Reader(r.0.get(header..)?);
    let (inner_header, inner_length) = read_header(rest.0)?;
    if rest.0.first() != Some(&inner) {
        return Some(None);
    }
    let full = rest.0.get(..inner_header.checked_add(inner_length)?)?;
    rest.0 = &rest.0[full.len()..];
    *r = rest;
    Some(Some(Element {
        tag: inner,
        full,
        body: &full[inner_header..],
    }))
}

/// Fields of a PKCS #1 key, in the order of the encoding.
struct Pkcs1 {
    version: i64,
    n: BigInt,
    e: i64,
    d: BigInt,
    p: BigInt,
    q: BigInt,
    crt: [Option<BigInt>; 3],
    additional: Vec<BigInt>,
}

fn pkcs1_fields(der: &[u8]) -> Option<(Pkcs1, usize)> {
    let mut outer = Reader(der);
    let mut s = outer.sequence()?;
    let version = s.int64()?;
    let n = s.big_int()?;
    let e = s.int64()?;
    let (d, p, q) = (s.big_int()?, s.big_int()?, s.big_int()?);
    let mut crt = [None, None, None];
    for slot in &mut crt {
        header_readable(s)?;
        if s.peek(der::INTEGER) {
            *slot = Some(s.big_int()?);
        }
    }
    let mut additional = Vec::new();
    header_readable(s)?;
    if s.peek(der::SEQUENCE) {
        let mut list = s.sequence()?;
        while !list.is_empty() {
            let mut prime = list.sequence()?;
            additional.push(prime.big_int()?);
            prime.big_int()?;
            prime.big_int()?;
        }
    }
    let fields = Pkcs1 {
        version,
        n,
        e,
        d,
        p,
        q,
        crt,
        additional,
    };
    Some((fields, outer.0.len()))
}

/// `rsa.PrivateKey.Validate`.
fn validate_rsa(k: &Pkcs1) -> Option<()> {
    let positive = |v: &BigInt| (v.sign() == Sign::Plus).then(|| v.magnitude().clone());
    let (n, d, p, q) = (
        positive(&k.n)?,
        positive(&k.d)?,
        positive(&k.p)?,
        positive(&k.q)?,
    );
    let e = u64::try_from(k.e).ok()?;
    let mut crt = Vec::new();
    for v in &k.crt {
        match v {
            Some(v) => crt.push(Some(positive(v)?)),
            None => crt.push(None),
        }
    }
    let primes: Vec<BigUint> = k.additional.iter().map(positive).collect::<Option<_>>()?;
    let one = int(1);
    check_rsa_public(&n, e).ok()?;
    if n <= one || d >= n {
        return None;
    }

    if !primes.is_empty() {
        // Multi-prime keys only get the legacy checks.
        let all: Vec<&BigUint> = [&p, &q].into_iter().chain(&primes).collect();
        if all.iter().any(|&x| *x <= one) {
            return None;
        }
        q.modinv(&p)?;
        let mut r = &p * &q;
        for &prime in &all[2..] {
            r.modinv(prime)?;
            r *= prime;
        }
        return Some(());
    }

    // p - 1 has to be a usable modulus as well.
    if p <= int(2) || q <= int(2) || p >= n || q >= n || (&p * &q) % &n != int(0) {
        return None;
    }
    let (p1, q1) = (&p - &one, &q - &one);
    let (dp, dq, qinv) = match (&crt[0], &crt[1], &crt[2]) {
        (Some(dp), Some(dq), Some(qinv)) => (dp.clone(), dq.clone(), qinv.clone()),
        _ => {
            if !p.bit(0) {
                return None;
            }
            (&d % &p1, &d % &q1, (&q % &p).modpow(&(&p - int(2)), &p))
        }
    };
    let e = BigUint::from(e);
    if dp >= p1 || (&e * &dp) % &p1 != one || dq >= q1 || (&e * &dq) % &q1 != one {
        return None;
    }
    if qinv >= p || (&qinv * &q) % &p != one || &d % &p1 != dp || &d % &q1 != dq {
        return None;
    }
    let diff = if p > q { &p - &q } else { &q - &p };
    let half = n.bits() / 2;
    if diff == int(0) || diff.bits() + 100 <= half || d.bits() <= half {
        return None;
    }
    Some(())
}

fn rsa_from_pkcs1(der: &[u8]) -> Option<PublicKey> {
    let (k, trailing) = pkcs1_fields(der)?;
    if trailing != 0 || k.version > 1 {
        return None;
    }
    validate_rsa(&k)?;
    Some(PublicKey::Rsa {
        n: k.n.magnitude().clone(),
        e: u64::try_from(k.e).ok()?,
    })
}

fn ec_from_sec1(der: &[u8], curve: Option<Curve>) -> Option<PublicKey> {
    let mut s = Reader(der).sequence()?;
    let version = s.int64()?;
    let mut private = s.read(der::OCTET_STRING)?;
    let named = match explicit(&mut s, 0, der::OID)? {
        Some(e) => Some(Oid::parse(e.body)?),
        None => None,
    };
    if let Some(e) = explicit(&mut s, 1, der::BIT_STRING)? {
        BitString::parse(e.body)?;
    }
    if version != 1 {
        return None;
    }
    let curve = curve.or_else(|| Curve::from_oid(&named?))?;
    let size = curve.domain().n.bits().div_ceil(8) as usize;
    while private.len() > size {
        private = private.strip_prefix(&[0])?;
    }
    let point = curve.public_point(private)?;
    Some(PublicKey::Ecdsa { curve, point })
}

fn from_pkcs8(der: &[u8]) -> Option<PrivateKey> {
    let mut s = Reader(der).sequence()?;
    s.int64()?;
    let mut algorithm = s.sequence()?;
    let oid = algorithm.oid()?;
    let params = if algorithm.is_empty() {
        None
    } else {
        Some(algorithm.any()?.full)
    };
    let key = s.read(der::OCTET_STRING)?;
    let inner32 = || -> Option<[u8; 32]> { Reader(key).read(der::OCTET_STRING)?.try_into().ok() };
    let public = match oid.0[..] {
        [1, 2, 840, 113549, 1, 1, 1] => rsa_from_pkcs1(key)?,
        [1, 2, 840, 10045, 2, 1] => {
            let curve = Curve::from_oid(&Reader(params?).oid()?)?;
            ec_from_sec1(key, Some(curve))?
        }
        [1, 3, 101, 112] if params.is_none() => {
            let seed = inner32()?;
            PublicKey::Ed25519(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            )
        }
        [1, 3, 101, 110] if params.is_none() => {
            inner32()?;
            return Some(PrivateKey::X25519);
        }
        [2, 16, 840, 1, 101, 3, 4, 3, n @ 17..=19] if params.is_none() => {
            let level = match n {
                17 => MlDsaLevel::L44,
                18 => MlDsaLevel::L65,
                _ => MlDsaLevel::L87,
            };
            let [0x80, 32, seed @ ..] = key else {
                return None;
            };
            PublicKey::MlDsa {
                level,
                bytes: level.public_from_seed(seed.try_into().ok()?),
            }
        }
        _ => return None,
    };
    Some(PrivateKey::Public(public))
}

/// Tries PKCS #1, PKCS #8 and SEC 1 in that order.
#[must_use]
pub fn parse_private_key(der: &[u8]) -> Option<PrivateKey> {
    rsa_from_pkcs1(der)
        .map(PrivateKey::Public)
        .or_else(|| from_pkcs8(der))
        .or_else(|| ec_from_sec1(der, None).map(PrivateKey::Public))
}
