//! Port of `x509.Certificate.Verify`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::tls::der::Oid;
use crate::tls::keys::{self, Hash, MlDsaLevel, PublicKey};
use crate::tls::pem;
use crate::tls::x509::{self, Certificate, Constraints, SigAlg, Time};

const MAX_SIGNATURE_CHECKS: u32 = 100;
const SIGNATURE_LIMIT: &str =
    "x509: signature check attempts limit reached while verifying certificate chain";

/// A set of certificates that can act as issuers.
#[derive(Debug, Default, Clone)]
pub struct CertPool {
    certs: Vec<Certificate>,
    seen: HashSet<Vec<u8>>,
}

impl CertPool {
    pub fn add(&mut self, cert: Certificate) {
        if self.seen.insert(cert.raw.clone()) {
            self.certs.push(cert);
        }
    }

    /// `AppendCertsFromPEM`; returns whether a certificate was added.
    pub fn append_pem(&mut self, data: &[u8]) -> bool {
        let mut added = false;
        for block in pem::blocks(data) {
            if block.kind == "CERTIFICATE"
                && let Ok(cert) = x509::parse(&block.bytes)
            {
                self.add(cert);
                added = true;
            }
        }
        added
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    fn contains(&self, cert: &Certificate) -> bool {
        self.seen.contains(&cert.raw)
    }

    /// Certificates whose subject is the issuer of `child`, best key id first.
    fn parents(&self, child: &Certificate) -> Vec<&Certificate> {
        let mut by_match: [Vec<&Certificate>; 3] = Default::default();
        for c in self
            .certs
            .iter()
            .filter(|c| c.raw_subject == child.raw_issuer)
        {
            let (a, s) = (&child.authority_key_id, &c.subject_key_id);
            let rank = if a == s {
                0
            } else if a.is_empty() || s.is_empty() {
                1
            } else {
                2
            };
            by_match[rank].push(c);
        }
        by_match.concat()
    }
}

/// The system trust store, `x509.SystemCertPool` on Linux.
#[must_use]
pub fn system_roots() -> CertPool {
    const FILES: [&str; 6] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    let mut pool = CertPool::default();
    let env = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty());
    let files: Vec<PathBuf> = env.map_or_else(
        || FILES.iter().map(PathBuf::from).collect(),
        |f| vec![f.into()],
    );
    if let Some(data) = files.iter().find_map(|f| std::fs::read(f).ok()) {
        pool.append_pem(&data);
    }
    let dirs: Vec<PathBuf> = std::env::var_os("SSL_CERT_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || vec!["/etc/ssl/certs".into(), "/etc/pki/tls/certs".into()],
            |v| std::env::split_paths(&v).collect(),
        );
    for dir in dirs {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if let Ok(data) = std::fs::read(entry.path()) {
                pool.append_pem(&data);
            }
        }
    }
    pool
}

fn lower_ascii(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// `validHostname`.
fn valid_hostname(host: &str, pattern: bool) -> bool {
    let host = if pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    if host.is_empty() || host == "*" {
        return false;
    }
    host.split('.').enumerate().all(|(i, part)| {
        (pattern && i == 0 && part == "*")
            || (!part.is_empty()
                && part
                    .char_indices()
                    .all(|(j, c)| c.is_ascii_alphanumeric() || c == '_' || (c == '-' && j != 0)))
    })
}

/// The host split into labels, without the trailing dot.
fn split_hostname(host: &str) -> Vec<String> {
    lower_ascii(host.strip_suffix('.').unwrap_or(host))
        .split('.')
        .map(str::to_owned)
        .collect()
}

fn match_hostnames(pattern: &str, host: &[String]) -> bool {
    let pattern = lower_ascii(pattern);
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = pattern.split('.').collect();
    parts.len() == host.len()
        && parts
            .iter()
            .zip(host)
            .enumerate()
            .all(|(i, (p, h))| (i == 0 && *p == "*") || *p == h.as_str())
}

/// `HostnameError.Error`.
fn hostname_error(c: &Certificate, host: &str, parts: &[String]) -> String {
    if c.san.is_none() && match_hostnames(c.subject.common_name(), parts) {
        return "x509: certificate relies on legacy Common Name field, use SANs instead".into();
    }
    let valid = if host.parse::<IpAddr>().is_ok() {
        if c.ip_addresses.is_empty() {
            return format!(
                "x509: cannot validate certificate for {host} because it doesn't contain any IP SANs"
            );
        }
        if c.ip_addresses.len() >= 100 {
            return format!(
                "x509: certificate is valid for {} IP SANs, but none matched {host}",
                c.ip_addresses.len()
            );
        }
        let ips: Vec<String> = c.ip_addresses.iter().map(ToString::to_string).collect();
        ips.join(", ")
    } else {
        if c.dns_names.len() >= 100 {
            return format!(
                "x509: certificate is valid for {} names, but none matched {host}",
                c.dns_names.len()
            );
        }
        c.dns_names.join(", ")
    };
    if valid.is_empty() {
        format!("x509: certificate is not valid for any names, but wanted to match {host}")
    } else {
        format!("x509: certificate is valid for {valid}, not {host}")
    }
}

/// `VerifyHostname`.
fn verify_hostname(c: &Certificate, host: &str) -> Result<(), String> {
    let ip = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .filter(|h| !h.is_empty())
        .unwrap_or(host);
    if let Ok(ip) = agh_base::netip::Addr::parse(ip) {
        let text = ip.to_string();
        let bare = text.split('%').next().unwrap_or_default();
        let Ok(ip) = bare.parse::<IpAddr>() else {
            return Err(hostname_error(c, &text, &split_hostname(&text)));
        };
        let same = |a: &IpAddr| a.to_canonical() == ip.to_canonical();
        return if c.ip_addresses.iter().any(same) {
            Ok(())
        } else {
            Err(hostname_error(c, &text, &split_hostname(&text)))
        };
    }
    let name = lower_ascii(host);
    let valid_name = valid_hostname(&name, false);
    let parts = split_hostname(&name);
    for pattern in &c.dns_names {
        let ok = if valid_name && valid_hostname(pattern, true) {
            match_hostnames(pattern, &parts)
        } else {
            !pattern.is_empty()
                && !name.is_empty()
                && name != "."
                && pattern != "."
                && lower_ascii(pattern) == name
        };
        if ok {
            return Ok(());
        }
    }
    Err(hostname_error(c, host, &parts))
}

fn check_signature(child: &Certificate, key: &PublicKey) -> Result<(), String> {
    use SigAlg as A;
    let alg = child.signature_algorithm.unwrap_or(A::Unknown);
    let unsupported = || "x509: cannot verify signature: algorithm unimplemented".to_owned();
    let insecure = |name: &str| {
        Err(format!(
            "x509: cannot verify signature: insecure algorithm {name}"
        ))
    };
    // The algorithm the key has to have, and the hash.
    let (wanted, hash) = match alg {
        A::Md5Rsa => return insecure("MD5-RSA"),
        A::Sha1Rsa => return insecure("SHA1-RSA"),
        A::DsaSha1 => return insecure("DSA-SHA1"),
        A::EcdsaSha1 => return insecure("ECDSA-SHA1"),
        A::Sha256Rsa | A::Sha256RsaPss => ("RSA", Some(Hash::Sha256)),
        A::Sha384Rsa | A::Sha384RsaPss => ("RSA", Some(Hash::Sha384)),
        A::Sha512Rsa | A::Sha512RsaPss => ("RSA", Some(Hash::Sha512)),
        A::DsaSha256 => ("DSA", Some(Hash::Sha256)),
        A::EcdsaSha256 => ("ECDSA", Some(Hash::Sha256)),
        A::EcdsaSha384 => ("ECDSA", Some(Hash::Sha384)),
        A::EcdsaSha512 => ("ECDSA", Some(Hash::Sha512)),
        A::Ed25519 => ("Ed25519", None),
        A::MlDsa(_) => ("ML-DSA", None),
        A::Unknown => return Err(unsupported()),
    };
    let signed = hash.map_or_else(|| child.raw_tbs.clone(), |h| h.sum(&child.raw_tbs));
    let sig = &child.signature;
    let kind = match key {
        PublicKey::Rsa { .. } => "RSA",
        PublicKey::Ecdsa { .. } => "ECDSA",
        PublicKey::Ed25519(_) => "Ed25519",
        PublicKey::MlDsa { .. } => "ML-DSA",
        PublicKey::Dsa | PublicKey::X25519 => return Err(unsupported()),
    };
    if kind != wanted {
        return Err(format!(
            "x509: signature algorithm specifies an {wanted} public key, but have public key of type {}",
            key.go_type()
        ));
    }
    match (key, hash) {
        (PublicKey::Rsa { n, e }, Some(hash)) => {
            if matches!(alg, A::Sha256RsaPss | A::Sha384RsaPss | A::Sha512RsaPss) {
                keys::verify_pss(n, *e, hash, &signed, sig)
            } else {
                keys::verify_pkcs1v15(n, *e, hash, &signed, sig)
            }
        }
        (PublicKey::Ecdsa { curve, point }, _) => keys::verify_ecdsa(*curve, point, &signed, sig)
            .then_some(())
            .ok_or_else(|| "x509: ECDSA verification failure".to_owned()),
        (PublicKey::Ed25519(public), _) => keys::verify_ed25519(public, &signed, sig)
            .then_some(())
            .ok_or_else(|| "x509: Ed25519 verification failure".to_owned()),
        (PublicKey::MlDsa { level, bytes }, _) => {
            if alg != A::MlDsa(*level) {
                let name = |l: MlDsaLevel| match l {
                    MlDsaLevel::L44 => "ML-DSA-44",
                    MlDsaLevel::L65 => "ML-DSA-65",
                    MlDsaLevel::L87 => "ML-DSA-87",
                };
                let got = match alg {
                    A::MlDsa(l) => name(l),
                    _ => "",
                };
                return Err(format!(
                    "x509: signature algorithm specifies {got} parameters, but have public key with {} parameters",
                    name(*level)
                ));
            }
            keys::verify_mldsa(*level, bytes, &signed, sig)
                .map_err(|e| format!("x509: ML-DSA verification failure: {e}"))
        }
        _ => Err(unsupported()),
    }
}

/// `CheckSignatureFrom`.
fn signed_by(child: &Certificate, parent: &Certificate) -> Result<(), String> {
    if (parent.version == 3 && !parent.basic_constraints_valid)
        || (parent.basic_constraints_valid && !parent.is_ca)
        || (parent.key_usage != 0 && parent.key_usage & (1 << 5) == 0)
    {
        return Err(
            "x509: invalid signature: parent certificate cannot sign this kind of certificate"
                .into(),
        );
    }
    let Some(key) = &parent.public_key else {
        return Err("x509: cannot verify signature: algorithm unimplemented".into());
    };
    check_signature(child, key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    Leaf,
    Intermediate,
    Root,
}

/// `isValid`.
fn is_valid(
    c: &Certificate,
    position: Position,
    chain: &[&Certificate],
    now: Time,
) -> Result<(), String> {
    if c.unhandled_critical {
        return Err("x509: unhandled critical extension".into());
    }
    if chain
        .last()
        .is_some_and(|child| child.raw_issuer != c.raw_subject)
    {
        return Err("x509: issuer name does not match subject from issuing certificate".into());
    }
    let expired = |word: &str, limit: Time| {
        Err(format!(
            "x509: certificate has expired or is not yet valid: current time {} is {word} {}",
            now.rfc3339(),
            limit.rfc3339()
        ))
    };
    // A certificate is valid through the whole second of its bounds.
    if now.unix < c.not_before.unix {
        return expired("before", c.not_before);
    }
    if now.unix > c.not_after.unix {
        return expired("after", c.not_after);
    }
    if position == Position::Intermediate && (!c.basic_constraints_valid || !c.is_ca) {
        return Err("x509: certificate is not authorized to sign other certificates".into());
    }
    if c.basic_constraints_valid && c.max_path_len >= 0 {
        let intermediates = chain.len() as i64 - 1;
        if intermediates > c.max_path_len {
            return Err("x509: too many intermediates for path length constraint".into());
        }
    }
    Ok(())
}

struct Search<'a> {
    roots: &'a CertPool,
    intermediates: &'a CertPool,
    now: Time,
    checks: u32,
}

impl<'a> Search<'a> {
    fn already_in(chain: &[&Certificate], c: &Certificate) -> bool {
        chain
            .iter()
            .any(|x| x.raw_subject == c.raw_subject && x.raw_spki == c.raw_spki && x.san == c.san)
    }

    fn chains(&mut self, chain: &[&'a Certificate]) -> Result<Vec<Vec<&'a Certificate>>, String> {
        let Some(&child) = chain.last() else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        let mut hint: Option<(String, &Certificate)> = None;
        let mut failure = None;
        let candidates: Vec<(Position, &'a Certificate)> = self
            .roots
            .parents(child)
            .into_iter()
            .map(|c| (Position::Root, c))
            .chain(
                self.intermediates
                    .parents(child)
                    .into_iter()
                    .map(|c| (Position::Intermediate, c)),
            )
            .collect();
        for (position, candidate) in candidates {
            self.checks += 1;
            if self.checks > MAX_SIGNATURE_CHECKS {
                failure = Some(SIGNATURE_LIMIT.to_owned());
                break;
            }
            if candidate.public_key.is_none() || Self::already_in(chain, candidate) {
                continue;
            }
            if let Err(e) = signed_by(child, candidate) {
                hint.get_or_insert((e, candidate));
                continue;
            }
            // Like Go, the error of the last validity check is the result if no
            // chain is found, without the "unknown authority" wrapping.
            if let Err(e) = is_valid(candidate, position, chain, self.now) {
                failure = Some(e.clone());
                hint.get_or_insert((e, candidate));
                continue;
            }
            failure = None;
            let mut longer = chain.to_vec();
            longer.push(candidate);
            if position == Position::Root {
                found.push(longer);
            } else {
                match self.chains(&longer) {
                    Ok(more) => found.extend(more),
                    Err(e) => failure = Some(e),
                }
            }
        }
        if !found.is_empty() {
            return Ok(found);
        }
        Err(failure.unwrap_or_else(|| unknown_authority(hint)))
    }
}

fn unknown_authority(hint: Option<(String, &Certificate)>) -> String {
    let mut text = "x509: certificate signed by unknown authority".to_owned();
    if let Some((error, cert)) = hint {
        let mut name = cert.subject.common_name().to_owned();
        if name.is_empty() {
            name = cert
                .subject
                .organization()
                .map_or_else(|| format!("serial:{}", cert.serial), str::to_owned);
        }
        text.push_str(&format!(
            " (possibly because of {} while trying to verify candidate authority certificate {})",
            agh_base::quote::quote(&error),
            agh_base::quote::quote(&name)
        ));
    }
    text
}

fn contains_ip(constraints: &Constraints, ip: &IpAddr) -> Option<usize> {
    let bytes = match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    };
    constraints.ips.iter().position(|net| {
        net.ip.len() == bytes.len()
            && net
                .ip
                .iter()
                .zip(&net.mask)
                .zip(&bytes)
                .all(|((n, m), b)| n & m == b & m)
    })
}

/// Whether `name` is the constraint or one of its subdomains.
fn dns_within(name: &str, constraint: &str) -> bool {
    if constraint.is_empty() {
        return true;
    }
    let (name, constraint) = (lower_ascii(name), lower_ascii(constraint));
    if constraint.starts_with('.') {
        return name.ends_with(&constraint);
    }
    name == constraint || name.ends_with(&format!(".{constraint}"))
}

/// The DNS and address parts of `checkChainConstraints`.
fn check_constraints(chain: &[&Certificate]) -> Result<(), String> {
    let fail = |text: String| {
        Err(format!(
            "x509: a root or intermediate certificate is not authorized to sign for this name: {text}"
        ))
    };
    for (i, c) in chain.iter().enumerate() {
        for ca in chain.iter().skip(i + 1) {
            for name in &c.dns_names {
                let quoted = agh_base::quote::quote(name);
                if !ca.permitted.dns.is_empty()
                    && !ca.permitted.dns.iter().any(|p| dns_within(name, p))
                {
                    return fail(format!(
                        "DNS name {quoted} is not permitted by any constraint"
                    ));
                }
                let excluded = ca.excluded.dns.iter().find(|p| {
                    dns_within(name, p)
                        || (name.starts_with('*')
                            && p.split_once('.').is_some_and(|(_, parent)| {
                                name.split_once('.')
                                    .is_some_and(|(_, t)| t.eq_ignore_ascii_case(parent))
                            }))
                });
                if let Some(p) = excluded {
                    return fail(format!(
                        "DNS name {quoted} is excluded by constraint {}",
                        agh_base::quote::quote(p)
                    ));
                }
            }
            for ip in &c.ip_addresses {
                let quoted = agh_base::quote::quote(ip.to_string());
                if !ca.permitted.ips.is_empty() && contains_ip(&ca.permitted, ip).is_none() {
                    return fail(format!(
                        "IP address {quoted} is not permitted by any constraint"
                    ));
                }
                if contains_ip(&ca.excluded, ip).is_some() {
                    return fail(format!("IP address {quoted} is excluded by a constraint"));
                }
            }
        }
    }
    Ok(())
}

fn allows_server_auth(chain: &[&Certificate]) -> bool {
    let any = Oid(vec![2, 5, 29, 37, 0]);
    let server = Oid(vec![1, 3, 6, 1, 5, 5, 7, 3, 1]);
    chain.iter().all(|c| {
        c.ext_key_usage.is_empty()
            || c.ext_key_usage.contains(&any)
            || c.ext_key_usage.contains(&server)
    })
}

/// `Certificate.Verify` for server authentication; `dns_name` may be empty.
///
/// # Errors
///
/// The error text of Go.
pub fn verify(
    leaf: &Certificate,
    dns_name: &str,
    roots: &CertPool,
    intermediates: &CertPool,
    now: Time,
) -> Result<(), String> {
    is_valid(leaf, Position::Leaf, &[], now)?;
    if !dns_name.is_empty() {
        verify_hostname(leaf, dns_name)?;
    }
    let chains = if roots.contains(leaf) {
        vec![vec![leaf]]
    } else {
        Search {
            roots,
            intermediates,
            now,
            checks: 0,
        }
        .chains(&[leaf])?
    };
    let mut constraint_error = None;
    let usable = chains
        .iter()
        .filter(|chain| allows_server_auth(chain))
        .filter(|chain| match check_constraints(chain) {
            Ok(()) => true,
            Err(e) => {
                constraint_error.get_or_insert(e);
                false
            }
        })
        .count();
    if usable > 0 {
        return Ok(());
    }
    Err(constraint_error
        .unwrap_or_else(|| "x509: certificate specifies an incompatible key usage".into()))
}
