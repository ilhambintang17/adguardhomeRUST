//! Port of `x509.Certificate.Verify`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use crate::tls::constraints::check_chain_constraints;
use crate::tls::der::Oid;
use crate::tls::keys::{self, Hash, MlDsaLevel, PublicKey};
use crate::tls::pem;
use crate::tls::policy::policies_valid;
use crate::tls::x509::{self, Certificate, SigAlg, Time};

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
            if !block.has_headers
                && block.kind == "CERTIFICATE"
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
        // `net.IP.String` writes an IPv4-mapped address as IPv4.
        let text = ip.to_canonical().to_string();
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
    if now.unix < c.not_before.unix
        || (now.unix == c.not_before.unix && now.nanos < c.not_before.nanos)
    {
        return expired("before", c.not_before);
    }
    if now.unix > c.not_after.unix
        || (now.unix == c.not_after.unix && now.nanos > c.not_after.nanos)
    {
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
    /// `alreadyInChain`.
    fn already_in(chain: &[&Certificate], c: &Certificate) -> bool {
        // Go stops at the first certificate of this subject and key if only one
        // of the two has alternative names.
        for x in chain {
            if x.raw_subject != c.raw_subject || x.raw_spki != c.raw_spki {
                continue;
            }
            match (&c.san, &x.san) {
                (None, None) => return true,
                (Some(a), Some(b)) if a == b => return true,
                (Some(_), Some(_)) => {}
                _ => return false,
            }
        }
        false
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

fn is_distrusted_spki_hash(hash: &[u8; 32]) -> bool {
    const DISTRUSTED: [&str; 8] = [
        "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
        "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
        "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
        "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
        "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
        "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
        "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
        "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
    ];
    let mut text = String::with_capacity(64);
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    // The keys of the distrusted hashes are not at hand, so the tests add one.
    #[cfg(test)]
    if text == tests::DISTRUSTED_TEST_HASH {
        return true;
    }
    DISTRUSTED.contains(&text.as_str())
}

fn contains_distrusted_spki(chain: &[&Certificate]) -> bool {
    chain.iter().any(|cert| {
        let digest: [u8; 32] = Sha256::digest(&cert.raw_spki).into();
        is_distrusted_spki_hash(&digest)
    })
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
    let mut invalid_policies = 0;
    let mut incompatible_usage = 0;
    let mut usable = 0;
    for chain in &chains {
        if !policies_valid(chain) {
            invalid_policies += 1;
            continue;
        }
        if !allows_server_auth(chain) {
            incompatible_usage += 1;
            continue;
        }
        if let Err(e) = check_chain_constraints(chain) {
            constraint_error.get_or_insert(e);
            continue;
        }
        if contains_distrusted_spki(chain) {
            continue;
        }
        usable += 1;
    }
    if usable > 0 {
        return Ok(());
    }
    if let Some(e) = constraint_error {
        return Err(e);
    }
    if incompatible_usage > 0 && invalid_policies == 0 {
        return Err("x509: certificate specifies an incompatible key usage".into());
    }
    let mut details = Vec::new();
    if incompatible_usage > 0 {
        details.push(format!(
            "{incompatible_usage} candidate chains with incompatible key usage"
        ));
    }
    if invalid_policies > 0 {
        details.push(format!(
            "{invalid_policies} candidate chains with invalid policies"
        ));
    }
    let detail = details.join(", ");
    Err(if detail.is_empty() {
        "x509: no valid chains built".into()
    } else {
        format!("x509: no valid chains built: {detail}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::x509::Constraints;

    #[test]
    fn certificate_expires_after_the_fractional_end_time() {
        let bound = Time {
            unix: 10,
            offset: 0,
            nanos: 0,
        };
        let cert = Certificate {
            not_before: Time { unix: 0, ..bound },
            not_after: bound,
            ..Certificate::default()
        };
        let at_end = Time { unix: 10, ..bound };
        let half_second_later = Time {
            nanos: 500_000_000,
            ..at_end
        };

        assert!(is_valid(&cert, Position::Leaf, &[], at_end).is_ok());
        assert!(is_valid(&cert, Position::Leaf, &[], half_second_later).is_err());
    }

    /// SHA-256 of `distrusted test key`.
    pub(super) const DISTRUSTED_TEST_HASH: &str =
        "31ab168dbbb6c4ecb8f84d1487fd12c931afbcf833d994f6326e548606627267";

    fn names(email: Option<&str>, uri: Option<(&str, &str)>) -> Certificate {
        Certificate {
            san: Some(Vec::new()),
            email_addresses: email.into_iter().map(str::to_owned).collect(),
            uri_names: uri
                .into_iter()
                .map(|(uri, host)| x509::UriName {
                    uri: uri.to_owned(),
                    host: host.to_owned(),
                })
                .collect(),
            ..Certificate::default()
        }
    }

    fn ca(permitted: Constraints, excluded: Constraints) -> Certificate {
        Certificate {
            permitted,
            excluded,
            name_constraints_present: true,
            ..Certificate::default()
        }
    }

    fn rejection(leaf: &Certificate, ca: &Certificate) -> String {
        check_chain_constraints(&[leaf, ca])
            .err()
            .unwrap_or_default()
    }

    const PREFIX: &str =
        "x509: a root or intermediate certificate is not authorized to sign for this name: ";

    #[test]
    fn email_constraints_reject_outside_names() {
        let ca = ca(
            Constraints {
                emails: vec!["inside.test".into()],
                ..Constraints::default()
            },
            Constraints::default(),
        );
        assert_eq!(
            rejection(&names(Some("user@Outside.test"), None), &ca),
            format!(
                "{PREFIX}email address \"user@outside.test\" is not permitted by any constraint"
            )
        );
    }

    #[test]
    fn uri_constraints_reject_outside_and_excluded_names() {
        let leaf = names(None, Some(("https://outside.test/dns", "outside.test")));
        let constraint = |name: &str| Constraints {
            uris: vec![name.into()],
            ..Constraints::default()
        };
        assert_eq!(
            rejection(
                &leaf,
                &ca(constraint("inside.test"), Constraints::default())
            ),
            format!("{PREFIX}URI \"https://outside.test/dns\" is not permitted by any constraint")
        );
        assert_eq!(
            rejection(
                &leaf,
                &ca(Constraints::default(), constraint("outside.test"))
            ),
            format!(
                "{PREFIX}URI \"https://outside.test/dns\" is excluded by constraint \"outside.test\""
            )
        );
    }

    #[test]
    fn email_and_uri_constraints_allow_matching_domains_and_ports() {
        let leaf = names(
            Some("user@api.example.test"),
            Some(("https://api.example.test:8443/dns", "api.example.test:8443")),
        );
        let ca = ca(
            Constraints {
                emails: vec![".example.test".into()],
                uris: vec![".example.test".into()],
                ..Constraints::default()
            },
            Constraints::default(),
        );

        assert_eq!(check_chain_constraints(&[&leaf, &ca]), Ok(()));
    }

    #[test]
    fn uri_hosts_are_split_like_go() {
        let excluded = ca(
            Constraints::default(),
            Constraints {
                uris: vec!["bad.com".into()],
                ..Constraints::default()
            },
        );
        // An empty name before the port is no error.
        let leaf = names(None, Some(("https://:80/", ":80")));
        assert_eq!(check_chain_constraints(&[&leaf, &excluded]), Ok(()));
        // Neither is an empty port.
        let leaf = names(None, Some(("https://bad.com:/", "bad.com:")));
        assert_eq!(
            rejection(&leaf, &excluded),
            format!("{PREFIX}URI \"https://bad.com:/\" is excluded by constraint \"bad.com\"")
        );
        let leaf = names(None, Some(("https://a:b:80/", "a:b:80")));
        assert_eq!(
            rejection(&leaf, &excluded),
            format!(
                "{PREFIX}cannot parse URI host \"a:b:80\": address a:b:80: too many colons in address"
            )
        );
    }

    #[test]
    fn addresses_are_checked_before_names() {
        let leaf = Certificate {
            san: Some(Vec::new()),
            dns_names: vec!["bad.com".into()],
            ip_addresses: vec![IpAddr::from([10, 0, 0, 1])],
            ..Certificate::default()
        };
        let excluded = ca(
            Constraints::default(),
            Constraints {
                dns: vec!["bad.com".into()],
                ips: vec![x509::IpNet {
                    ip: vec![10, 1, 2, 3],
                    mask: vec![255, 0, 0, 0],
                }],
                ..Constraints::default()
            },
        );
        assert_eq!(
            rejection(&leaf, &excluded),
            format!("{PREFIX}IP address \"10.0.0.1\" is excluded by constraint \"10.0.0.0/8\"")
        );
    }

    #[test]
    fn explicit_policy_zero_rejects_leaf_without_policy() {
        let leaf = Certificate::default();
        let intermediate = Certificate {
            require_explicit_policy: Some(0),
            ..Certificate::default()
        };
        let root = Certificate::default();

        assert!(!policies_valid(&[&leaf, &intermediate, &root]));
    }

    #[test]
    fn explicit_policy_zero_accepts_a_policy_common_to_leaf_and_intermediate() {
        let policy = vec![0x2a, 3, 4];
        let leaf = Certificate {
            policies: vec![policy.clone()],
            ..Certificate::default()
        };
        let intermediate = Certificate {
            policies: vec![policy],
            require_explicit_policy: Some(0),
            ..Certificate::default()
        };
        let root = Certificate::default();

        assert!(policies_valid(&[&leaf, &intermediate, &root]));
    }

    #[test]
    fn verify_drops_chains_with_a_distrusted_key() {
        let now = Time {
            unix: 10,
            offset: 0,
            nanos: 0,
        };
        let mut cert = Certificate {
            raw: b"leaf".to_vec(),
            raw_spki: b"trusted test key".to_vec(),
            not_before: Time { unix: 0, ..now },
            not_after: Time { unix: 20, ..now },
            ..Certificate::default()
        };
        let check = |cert: &Certificate| {
            let mut roots = CertPool::default();
            roots.add(cert.clone());
            verify(cert, "", &roots, &CertPool::default(), now)
        };
        assert_eq!(check(&cert), Ok(()));

        cert.raw_spki = b"distrusted test key".to_vec();
        assert_eq!(check(&cert), Err("x509: no valid chains built".into()));
    }

    #[test]
    fn distrusted_spki_hash_is_rejected() {
        let hash = [
            0xeb, 0xed, 0x64, 0x75, 0xc2, 0xc2, 0xd8, 0x0f, 0xcb, 0x19, 0x9f, 0x3f, 0xe8, 0xdd,
            0x6e, 0x6b, 0x3c, 0xe6, 0x0b, 0x77, 0xeb, 0x15, 0xd4, 0xe4, 0x2c, 0x3d, 0xec, 0x0c,
            0x6f, 0x5b, 0x51, 0x05,
        ];
        assert!(is_distrusted_spki_hash(&hash));
    }
}
