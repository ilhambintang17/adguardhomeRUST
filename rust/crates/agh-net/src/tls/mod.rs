//! `internal/aghtls`: certificate loading, validation and reloading.
//!
//! The TLS listeners are configured elsewhere; this module gives them the
//! certificate chain, the key and the cipher suite ids.

mod constraints;
mod curves;
mod der;
mod keys;
mod manager;
pub mod pem;
mod policy;
mod verify;
mod x509;

pub use keys::{PrivateKey, PublicKey, parse_private_key};
pub use manager::DefaultManager;
pub use verify::{CertPool, system_roots, verify};
pub use x509::{Certificate, Name, Time, parse as parse_certificate};

use std::fmt;
use std::path::Path;

use agh_base::Error;
use agh_base::netip::Addr;
use agh_base::quote::quote;
use agh_os::fs::read_file;
use agh_os::log::{self, KEY_ERROR, Logger};

/// The warning for a certificate without IP addresses.
pub const NO_IP_IN_CERT: &str =
    "certificates has no IP addresses; DNS-over-TLS won't be advertised via DDR";

/// Cipher suites known to Go's `tls.CipherSuites`.
pub const CIPHER_SUITES: [(&str, u16); 13] = [
    ("TLS_AES_128_GCM_SHA256", 0x1301),
    ("TLS_AES_256_GCM_SHA384", 0x1302),
    ("TLS_CHACHA20_POLY1305_SHA256", 0x1303),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xc009),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xc00a),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc013),
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0xc014),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030),
    ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9),
];

/// `ParseCiphers`.
///
/// # Errors
///
/// `unknown cipher "name"`.
pub fn parse_ciphers<S: AsRef<str>>(names: &[S]) -> Result<Vec<u16>, Error> {
    names
        .iter()
        .map(|name| {
            let name = name.as_ref();
            CIPHER_SUITES
                .iter()
                .find(|s| s.0 == name)
                .map(|s| s.1)
                .ok_or_else(|| Error::msg(format!("unknown cipher {}", quote(name))))
        })
        .collect()
}

/// `SaferCipherSuites`: the suites without CBC.
#[must_use]
pub fn safer_cipher_suites() -> Vec<u16> {
    CIPHER_SUITES
        .iter()
        .filter(|s| !s.0.contains("_CBC_"))
        .map(|s| s.1)
        .collect()
}

/// `CertificateHasIP`.
#[must_use]
pub fn certificate_has_ip(cert: &Certificate) -> bool {
    !cert.ip_addresses.is_empty() || cert.dns_names.iter().any(|n| Addr::parse(n).is_ok())
}

/// `TLSConfigStatus`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsConfigStatus {
    pub subject: String,
    pub issuer: String,
    pub key_type: String,
    pub not_before: Time,
    pub not_after: Time,
    pub warning_validation: String,
    pub dns_names: Vec<String>,
    pub valid_cert: bool,
    pub valid_chain: bool,
    pub valid_key: bool,
    pub valid_pair: bool,
}

/// `ExtendedTLSConfig`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ExtendedTlsConfig {
    pub private_key_path: String,
    pub private_key: String,
    pub server_name: String,
    pub dnscrypt_config_file: String,
    pub certificate_path: String,
    pub certificate_chain: String,
    pub override_tls_ciphers: Option<Vec<String>>,
    /// `None` until the data was loaded.
    pub certificate_chain_data: Option<Vec<u8>>,
    pub private_key_data: Option<Vec<u8>>,
    pub status: TlsConfigStatus,
    pub port_dnscrypt: u16,
    pub port_dns_over_quic: u16,
    pub port_dns_over_tls: u16,
    pub port_https: u16,
    pub enabled: bool,
    pub force_https: bool,
    pub strict_sni_check: bool,
    pub serve_plain_dns: bool,
}

impl fmt::Debug for ExtendedTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedTlsConfig")
            .field("private_key_path", &self.private_key_path)
            .field("private_key", &"[REDACTED]")
            .field("server_name", &self.server_name)
            .field("dnscrypt_config_file", &self.dnscrypt_config_file)
            .field("certificate_path", &self.certificate_path)
            .field("certificate_chain", &self.certificate_chain)
            .field("override_tls_ciphers", &self.override_tls_ciphers)
            .field("certificate_chain_data", &self.certificate_chain_data)
            .field(
                "private_key_data",
                &self.private_key_data.as_ref().map(|_| "[REDACTED]"),
            )
            .field("status", &self.status)
            .field("port_dnscrypt", &self.port_dnscrypt)
            .field("port_dns_over_quic", &self.port_dns_over_quic)
            .field("port_dns_over_tls", &self.port_dns_over_tls)
            .field("port_https", &self.port_https)
            .field("enabled", &self.enabled)
            .field("force_https", &self.force_https)
            .field("strict_sni_check", &self.strict_sni_check)
            .field("serve_plain_dns", &self.serve_plain_dns)
            .finish()
    }
}

impl ExtendedTlsConfig {
    /// `UsesPrivilegedPorts`.
    #[must_use]
    pub fn uses_privileged_ports(&self, max_privileged_port: u16) -> bool {
        self.enabled
            && (self.port_https < max_privileged_port
                || self.port_dns_over_tls < max_privileged_port
                || self.port_dns_over_quic < max_privileged_port)
    }
}

/// A certificate chain with the matching key.
#[derive(Clone)]
pub struct KeyPair {
    /// DER certificates, the leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The DER of the private key.
    pub key: Vec<u8>,
    pub leaf: Certificate,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("chain", &self.chain)
            .field("key", &"[REDACTED]")
            .field("leaf", &self.leaf)
            .finish()
    }
}

/// `tls.X509KeyPair`.
///
/// # Errors
///
/// The error text of Go.
pub fn x509_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<KeyPair, String> {
    let is_key = |kind: &str| kind == "PRIVATE KEY" || kind.ends_with(" PRIVATE KEY");
    let mut chain = Vec::new();
    let mut skipped = Vec::new();
    for block in pem::blocks(cert_pem) {
        if block.kind == "CERTIFICATE" {
            chain.push(block.bytes);
        } else {
            skipped.push(block.kind);
        }
    }
    let Some(first) = chain.first() else {
        return Err(match skipped.as_slice() {
            [] => "tls: failed to find any PEM data in certificate input".to_owned(),
            [kind] if kind.ends_with("PRIVATE KEY") => "tls: failed to find certificate PEM data in certificate input, but did find a private key; PEM inputs may have been switched".to_owned(),
            _ => format!(
                "tls: failed to find \"CERTIFICATE\" PEM block in certificate input after skipping PEM blocks of the following types: [{}]",
                skipped.join(" ")
            ),
        });
    };

    let mut skipped = Vec::new();
    let mut key = None;
    for block in pem::blocks(key_pem) {
        if is_key(&block.kind) {
            key = Some(block.bytes);
            break;
        }
        skipped.push(block.kind);
    }
    let Some(key) = key else {
        return Err(match skipped.as_slice() {
            [] => "tls: failed to find any PEM data in key input".to_owned(),
            [kind] if kind == "CERTIFICATE" => {
                "tls: found a certificate rather than a key in the PEM for the private key"
                    .to_owned()
            }
            _ => format!(
                "tls: failed to find PEM block with type ending in \"PRIVATE KEY\" in key input after skipping PEM blocks of the following types: [{}]",
                skipped.join(" ")
            ),
        });
    };

    let leaf = x509::parse(first)?;
    let private = match parse_private_key(&key) {
        Some(PrivateKey::Public(public)) => public,
        Some(PrivateKey::X25519) => {
            return Err("tls: found unknown private key type in PKCS#8 wrapping".into());
        }
        None => return Err("tls: failed to parse private key".into()),
    };
    match &leaf.public_key {
        Some(
            public @ (PublicKey::Rsa { .. }
            | PublicKey::Ecdsa { .. }
            | PublicKey::Ed25519(_)
            | PublicKey::MlDsa { .. }),
        ) => {
            if std::mem::discriminant(public) != std::mem::discriminant(&private) {
                return Err("tls: private key type does not match public key type".into());
            }
            if *public != private {
                return Err("tls: private key does not match public key".into());
            }
        }
        _ => return Err("tls: unknown public key algorithm".into()),
    }
    Ok(KeyPair { chain, key, leaf })
}

fn validate_chain(
    logger: &Logger,
    roots: &CertPool,
    certs: &[Certificate],
    server_name: &str,
) -> Result<(), String> {
    let Some((main, others)) = certs.split_first() else {
        return Ok(());
    };
    let mut pool = CertPool::default();
    for cert in others {
        pool.add(cert.clone());
    }
    if !others.is_empty() {
        log::info!(logger, "verifying certificate chain: got an intermediate cert", "num" => others.len());
    }
    verify(main, server_name, roots, &pool, Time::now())
        .map_err(|e| format!("certificate does not verify: {e}"))
}

/// Parses every certificate block of the chain.
fn parse_chain(chain: &[u8]) -> Result<Vec<Certificate>, String> {
    let certs = pem::blocks(chain)
        .filter(|b| b.kind == "CERTIFICATE")
        .enumerate()
        .map(|(i, b)| {
            x509::parse(&b.bytes).map_err(|e| format!("parsing certificate at index {i}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err("empty certificate".into());
    }
    Ok(certs)
}

/// Fills the certificate part of the status.  The error may be a warning.
fn validate_certificate(
    logger: &Logger,
    roots: &CertPool,
    status: &mut TlsConfigStatus,
    chain: &[u8],
    server_name: &str,
) -> Result<(), String> {
    let certs = parse_chain(chain)?;
    status.valid_cert = true;
    let Some(main) = certs.first() else {
        return Ok(());
    };
    status.subject = main.subject.display();
    status.issuer = main.issuer.display();
    status.not_after = main.not_after;
    status.not_before = main.not_before;
    status.dns_names = main.dns_names.clone();
    validate_chain(logger, roots, &certs, server_name)?;
    status.valid_chain = true;
    if certificate_has_ip(main) {
        Ok(())
    } else {
        Err(NO_IP_IN_CERT.into())
    }
}

/// Returns the type of the key.
fn validate_key(data: &[u8]) -> Result<&'static str, String> {
    let key = pem::blocks(data)
        .find(|b| b.kind == "PRIVATE KEY" || b.kind.ends_with(" PRIVATE KEY"))
        .ok_or("no valid keys were found")?;
    let kind = match parse_private_key(&key.bytes) {
        Some(PrivateKey::Public(PublicKey::Rsa { .. })) => "RSA",
        Some(PrivateKey::Public(PublicKey::Ecdsa { .. })) => "ECDSA",
        Some(PrivateKey::Public(PublicKey::MlDsa { .. })) => "MLDSA",
        Some(PrivateKey::Public(PublicKey::Ed25519(_))) => {
            return Err("ED25519 keys are not supported by browsers".into());
        }
        Some(PrivateKey::X25519) => {
            return Err("X25519 keys are for key exchange only and cannot sign browser certificates; use an RSA, ECDSA, or MLDSA key instead".into());
        }
        _ => return Err("parsing private key: tls: failed to parse private key".into()),
    };
    Ok(kind)
}

fn validate_pair(
    logger: &Logger,
    roots: &CertPool,
    status: &mut TlsConfigStatus,
    chain: &[u8],
    key: &[u8],
    server_name: &str,
) -> Result<(), String> {
    let mut warning = Ok(());
    if !chain.is_empty() {
        warning = validate_certificate(logger, roots, status, chain, server_name);
        if !status.valid_cert {
            return warning;
        }
    }
    if !key.is_empty() {
        status.key_type = validate_key(key)?.to_owned();
        status.valid_key = true;
    }
    if !chain.is_empty() && !key.is_empty() {
        x509_key_pair(chain, key).map_err(|e| format!("certificate-key pair: {e}"))?;
        status.valid_pair = true;
    }
    warning
}

fn load_data(value: &str, path: &str, what: &str, file: &str) -> Result<Vec<u8>, Error> {
    if path.is_empty() {
        return Ok(value.as_bytes().to_vec());
    }
    if !value.is_empty() {
        return Err(Error::msg(format!(
            "{what} data and file can't be set together"
        )));
    }
    read_file(Path::new(path)).map_err(|e| e.context(format!("reading {file} file")))
}

fn load_and_validate(
    logger: &Logger,
    roots: &CertPool,
    conf: &mut ExtendedTlsConfig,
    status: &mut TlsConfigStatus,
) -> Result<(), Error> {
    conf.certificate_chain_data = Some(conf.certificate_chain.as_bytes().to_vec());
    let chain = load_data(
        &conf.certificate_chain,
        &conf.certificate_path,
        "certificate",
        "cert",
    )?;
    conf.certificate_chain_data = Some(chain);
    conf.private_key_data = Some(conf.private_key.as_bytes().to_vec());
    let key = load_data(
        &conf.private_key,
        &conf.private_key_path,
        "private key",
        "key",
    )?;
    conf.private_key_data = Some(key);
    validate_pair(
        logger,
        roots,
        status,
        conf.certificate_chain_data.as_deref().unwrap_or_default(),
        conf.private_key_data.as_deref().unwrap_or_default(),
        &conf.server_name,
    )
    .map_err(|e| Error::msg(e).context("validating certificate pair"))
}

/// `LoadTLSConfig`: loads the certificate and the key into `conf` and checks
/// them.
///
/// # Errors
///
/// Returns an error if the certificate and the key can't be used.  Problems
/// that still allow to use them only set the warning of the status.
pub fn load_tls_config(
    logger: &Logger,
    roots: &CertPool,
    conf: &mut ExtendedTlsConfig,
    status: &mut TlsConfigStatus,
) -> Result<(), Error> {
    let Err(err) = load_and_validate(logger, roots, conf, status) else {
        return Ok(());
    };
    status.warning_validation = err.to_string();
    if status.valid_cert && status.valid_key && status.valid_pair {
        log::warn!(logger, "error while loading tls configuration", KEY_ERROR => &err.to_string());
        return Ok(());
    }
    Err(err)
}

/// The roots of `SystemRootCAs`: the directory of the router firmware if it
/// has certificates, else the system store.
#[must_use]
pub fn root_cas(logger: &Logger) -> CertPool {
    let dir = Path::new("/opt/etc/ssl/certs");
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => Some(entries),
        Err(err) => {
            if err.kind() != std::io::ErrorKind::NotFound {
                log::error!(logger, "opening directory", KEY_ERROR => &err.to_string());
            }
            None
        }
    };
    let mut pool = CertPool::default();
    let mut added = false;
    for path in entries.into_iter().flatten().flatten().map(|e| e.path()) {
        match read_file(&path) {
            Ok(data) if pool.append_pem(&data) => added = true,
            Ok(_) => {
                log::error!(logger, "adding root cert failed", "file" => &path.display().to_string())
            }
            Err(err) => log::error!(logger, "reading root cert", KEY_ERROR => &err.to_string()),
        }
    }
    if added { pool } else { system_roots() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_pair_debug_redacts_private_key_material() {
        let pair = KeyPair {
            chain: Vec::new(),
            key: b"private-key-secret".to_vec(),
            leaf: Certificate::default(),
        };

        // A `Vec<u8>` is printed as numbers.
        let debug = format!("{pair:?}");
        assert!(!debug.contains(&format!("{:?}", pair.key)), "{debug}");
    }
}
