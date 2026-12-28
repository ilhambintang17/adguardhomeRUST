//! DNSCrypt certificate and resolver configuration.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::fill;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Error, Stamp, StampProtocol};

const CERTIFICATE_LEN: usize = 124;
const CERTIFICATE_MAGIC: &[u8; 4] = b"DNSC";
const PROVIDER_PREFIX: &str = "2.dnscrypt-cert.";
const DEFAULT_TTL: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// DNSCrypt v2 authenticated encryption construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Construction {
    /// NaCl-compatible XSalsa20-Poly1305.
    XSalsa20Poly1305 = 1,
    /// DNSCrypt's HChaCha20-precomputed XChaCha20-Poly1305 construction.
    XChaCha20Poly1305 = 2,
}

impl Construction {
    pub(crate) fn from_wire(value: u16) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::XSalsa20Poly1305),
            2 => Ok(Self::XChaCha20Poly1305),
            _ => Err(Error::msg("unsupported es-version")),
        }
    }
}

impl fmt::Display for Construction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::XSalsa20Poly1305 => "XSalsa20Poly1305",
            Self::XChaCha20Poly1305 => "XChacha20Poly1305",
        })
    }
}

/// Encodes key bytes as uppercase hexadecimal, matching DNSCrypt's Go config format.
pub fn hex_encode_key(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Decodes hexadecimal key bytes, allowing colons between byte pairs.
pub fn hex_decode_key(value: &str) -> Result<Vec<u8>, Error> {
    let value = value.replace(':', "");
    if !value.len().is_multiple_of(2) {
        return Err(Error::msg("encoding/hex: odd length hex string"));
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair =
                std::str::from_utf8(pair).map_err(|e| Error::msg(format!("encoding/hex: {e}")))?;
            u8::from_str_radix(pair, 16).map_err(|e| Error::msg(format!("encoding/hex: {e}")))
        })
        .collect()
}

/// A DNSCrypt resolver certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// Encryption construction selected by the resolver.
    pub construction: Construction,
    /// Ed25519 signature over the signed certificate fields.
    pub signature: [u8; 64],
    /// Short-lived X25519 resolver public key.
    pub resolver_public: [u8; 32],
    /// Eight-byte query identifier for this certificate.
    pub client_magic: [u8; 8],
    /// Certificate serial number, in wire byte order when encoded.
    pub serial: u32,
    /// First valid Unix timestamp, inclusive.
    pub not_before: u32,
    /// Last valid Unix timestamp, inclusive.
    pub not_after: u32,
}

impl Certificate {
    /// Parses a DNSCrypt v2 certificate. Trailing bytes are ignored like Go's `UnmarshalBinary`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < CERTIFICATE_LEN {
            return Err(Error::msg("cert is too short"));
        }
        if &bytes[..4] != CERTIFICATE_MAGIC {
            return Err(Error::msg("invalid cert magic"));
        }
        let construction = Construction::from_wire(u16::from_be_bytes([bytes[4], bytes[5]]))?;
        let mut signature = [0; 64];
        signature.copy_from_slice(&bytes[8..72]);
        let mut resolver_public = [0; 32];
        resolver_public.copy_from_slice(&bytes[72..104]);
        let mut client_magic = [0; 8];
        client_magic.copy_from_slice(&bytes[104..112]);

        Ok(Self {
            construction,
            signature,
            resolver_public,
            client_magic,
            serial: u32::from_be_bytes(bytes[112..116].try_into().map_err(|_| invalid_cert())?),
            not_before: u32::from_be_bytes(bytes[116..120].try_into().map_err(|_| invalid_cert())?),
            not_after: u32::from_be_bytes(bytes[120..124].try_into().map_err(|_| invalid_cert())?),
        })
    }

    /// Serializes this certificate to the 124-byte DNSCrypt wire format.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![0; CERTIFICATE_LEN];
        bytes[..4].copy_from_slice(CERTIFICATE_MAGIC);
        bytes[4..6].copy_from_slice(&(self.construction as u16).to_be_bytes());
        bytes[8..72].copy_from_slice(&self.signature);
        bytes[72..104].copy_from_slice(&self.resolver_public);
        bytes[104..112].copy_from_slice(&self.client_magic);
        bytes[112..116].copy_from_slice(&self.serial.to_be_bytes());
        bytes[116..120].copy_from_slice(&self.not_before.to_be_bytes());
        bytes[120..124].copy_from_slice(&self.not_after.to_be_bytes());
        bytes
    }

    /// Signs the certificate fields with a 32-byte Ed25519 seed and returns its public key.
    pub fn sign(&mut self, seed: &[u8; 32]) -> [u8; 32] {
        let key = SigningKey::from_bytes(seed);
        self.signature = key.sign(&self.signed_fields()).to_bytes();
        key.verifying_key().to_bytes()
    }

    /// Checks the Ed25519 signature against a provider public key.
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let signature = Signature::from_bytes(&self.signature);
        key.verify(&self.signed_fields(), &signature).is_ok()
    }

    /// Checks that the certificate is currently valid and signed by `public_key`.
    pub fn validate(&self, public_key: &[u8; 32]) -> Result<(), Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::msg("cert has invalid ts-start or ts-end"))?
            .as_secs();
        self.validate_at(public_key, now)
    }

    /// Checks validity dates against a Unix timestamp and checks the signature.
    pub fn validate_at(&self, public_key: &[u8; 32], now: u64) -> Result<(), Error> {
        if !self.verify_date_at(now) {
            return Err(Error::msg("cert has invalid ts-start or ts-end"));
        }
        if !self.verify_signature(public_key) {
            return Err(Error::msg("cert has invalid signature"));
        }
        Ok(())
    }

    /// Checks the inclusive certificate date range against Unix time.
    pub fn verify_date_at(&self, now: u64) -> bool {
        self.not_before < self.not_after
            && now >= u64::from(self.not_before)
            && now <= u64::from(self.not_after)
    }

    fn signed_fields(&self) -> [u8; 52] {
        let mut bytes = [0; 52];
        bytes[..32].copy_from_slice(&self.resolver_public);
        bytes[32..40].copy_from_slice(&self.client_magic);
        bytes[40..44].copy_from_slice(&self.serial.to_be_bytes());
        bytes[44..48].copy_from_slice(&self.not_before.to_be_bytes());
        bytes[48..52].copy_from_slice(&self.not_after.to_be_bytes());
        bytes
    }
}

fn invalid_cert() -> Error {
    Error::msg("invalid certificate")
}

/// Provider signing and resolver key configuration for a DNSCrypt resolver.
#[derive(Clone, Debug)]
pub struct ResolverConfig {
    /// Fully qualified DNSCrypt provider name.
    pub provider: String,
    /// Ed25519 signing seed.
    pub signing_seed: [u8; 32],
    /// Resolver X25519 secret key.
    pub resolver_secret: [u8; 32],
    /// Certificate construction.
    pub construction: Construction,
    /// Certificate lifetime. A zero duration uses one year.
    pub certificate_ttl: Duration,
}

impl ResolverConfig {
    /// Generates signing and resolver secrets for `provider`.
    pub fn generate(
        provider: &str,
        construction: Construction,
        certificate_ttl: Duration,
    ) -> Result<Self, Error> {
        let mut signing_seed = [0; 32];
        let mut resolver_secret = [0; 32];
        fill(&mut signing_seed).map_err(|e| Error::msg(format!("generating signing key: {e}")))?;
        fill(&mut resolver_secret)
            .map_err(|e| Error::msg(format!("generating resolver key: {e}")))?;
        let provider = if provider.starts_with(PROVIDER_PREFIX) {
            provider.to_owned()
        } else {
            format!("{PROVIDER_PREFIX}{provider}")
        };
        Ok(Self {
            provider,
            signing_seed,
            resolver_secret,
            construction,
            certificate_ttl,
        })
    }

    /// Creates a generated resolver config with a specified Ed25519 signing seed.
    pub fn from_signing_seed(
        provider: &str,
        signing_seed: [u8; 32],
        construction: Construction,
        certificate_ttl: Duration,
    ) -> Result<Self, Error> {
        let mut config = Self::generate(provider, construction, certificate_ttl)?;
        config.signing_seed = signing_seed;
        Ok(config)
    }

    /// Returns the provider's Ed25519 verification key.
    pub fn provider_public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.signing_seed)
            .verifying_key()
            .to_bytes()
    }

    /// Builds and signs a certificate valid for this configuration.
    pub fn new_certificate(&self) -> Result<Certificate, Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::msg(format!("getting system time: {e}")))?
            .as_secs();
        let ttl = if self.certificate_ttl.is_zero() {
            DEFAULT_TTL
        } else {
            self.certificate_ttl
        };
        let end = now.saturating_add(ttl.as_secs());
        let mut client_magic = [0; 8];
        fill(&mut client_magic).map_err(|e| Error::msg(format!("generating client magic: {e}")))?;
        let secret = StaticSecret::from(self.resolver_secret);
        let mut certificate = Certificate {
            construction: self.construction,
            signature: [0; 64],
            resolver_public: PublicKey::from(&secret).to_bytes(),
            client_magic,
            serial: now as u32,
            not_before: now as u32,
            not_after: end as u32,
        };
        certificate.sign(&self.signing_seed);
        Ok(certificate)
    }

    /// Creates the DNS stamp for a resolver address.
    pub fn create_stamp(&self, address: &str) -> Stamp {
        Stamp {
            protocol: StampProtocol::DnsCrypt,
            properties: 0,
            address: address.as_bytes().to_vec(),
            provider: self.provider.as_bytes().to_vec(),
            public_key: self.provider_public_key().to_vec(),
            hashes: vec![],
            path: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn certificate_wire_and_signature_match_go_layout() {
        let mut cert = Certificate {
            construction: Construction::XChaCha20Poly1305,
            signature: [0; 64],
            resolver_public: [0x31; 32],
            client_magic: *b"test-onl",
            serial: 11,
            not_before: 1_700_000_000,
            not_after: 4_000_000_000,
        };
        let key = cert.sign(&[0x23; 32]);
        assert!(cert.verify_signature(&key));
        cert.validate_at(&key, 1_700_000_000).unwrap();
        assert_eq!(Certificate::decode(&cert.encode()).unwrap(), cert);
        assert_eq!(cert.encode().len(), CERTIFICATE_LEN);
    }

    #[test]
    fn certificate_rejects_bad_header_and_dates() {
        assert_eq!(
            Certificate::decode(&[0; 123]).unwrap_err().to_string(),
            "cert is too short"
        );
        let mut bytes = vec![0; CERTIFICATE_LEN];
        assert_eq!(
            Certificate::decode(&bytes).unwrap_err().to_string(),
            "invalid cert magic"
        );
        bytes[..4].copy_from_slice(CERTIFICATE_MAGIC);
        bytes[4..6].copy_from_slice(&1_u16.to_be_bytes());
        let cert = Certificate::decode(&bytes).unwrap();
        assert_eq!(
            cert.validate_at(&[0; 32], 1).unwrap_err().to_string(),
            "cert has invalid ts-start or ts-end"
        );
    }

    #[test]
    fn resolver_config_generates_keys_certificate_and_stamp() {
        let config = ResolverConfig::from_signing_seed(
            "example.test",
            [0x23; 32],
            Construction::XSalsa20Poly1305,
            Duration::from_secs(3600),
        )
        .unwrap();
        assert_eq!(config.provider, "2.dnscrypt-cert.example.test");
        assert_eq!(hex_encode_key(&[1, 2, 3, 4]), "01020304");
        assert_eq!(hex_decode_key("01:02:03:04").unwrap(), [1, 2, 3, 4]);
        let certificate = config.new_certificate().unwrap();
        certificate.validate(&config.provider_public_key()).unwrap();
        assert_eq!(
            config.create_stamp("127.0.0.1:5443").provider.as_slice(),
            config.provider.as_bytes()
        );
        assert_eq!(
            Construction::XSalsa20Poly1305.to_string(),
            "XSalsa20Poly1305"
        );
        assert_eq!(
            Construction::XChaCha20Poly1305.to_string(),
            "XChacha20Poly1305"
        );
    }
}
