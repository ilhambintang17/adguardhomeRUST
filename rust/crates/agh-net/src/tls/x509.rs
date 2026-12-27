//! Port of the certificate parser of Go's `crypto/x509`.

use std::net::IpAddr;

use agh_base::url::Url;
use num_bigint::{BigInt, BigUint, Sign};

use crate::tls::der::{self, Element, Oid, Reader};
use crate::tls::keys::{Curve, MlDsaLevel, PublicKey};

type Result<T> = std::result::Result<T, String>;

fn err<T>(text: impl Into<String>) -> Result<T> {
    Err(text.into())
}

/// Seconds of `0001-01-01T00:00:00Z`, Go's zero time.
const ZERO_UNIX: i64 = -62_135_596_800;

/// A point in time together with the zone offset it was written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    pub unix: i64,
    /// Nanoseconds after `unix`, from zero through 999,999,999.
    pub nanos: u32,
    /// Offset from UTC in seconds.
    pub offset: i32,
}

impl Default for Time {
    fn default() -> Self {
        Self {
            unix: ZERO_UNIX,
            nanos: 0,
            offset: 0,
        }
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl Time {
    /// The current time in the local zone.
    #[must_use]
    pub fn now() -> Self {
        let now = jiff::Timestamp::now();
        Self {
            unix: now.as_second(),
            nanos: now.subsec_nanosecond().unsigned_abs(),
            offset: agh_os::log::local_time_zone().to_offset(now).seconds(),
        }
    }

    /// `time.RFC3339`.
    #[must_use]
    pub fn rfc3339(&self) -> String {
        let local = self.unix + i64::from(self.offset);
        let (y, m, d) = civil_from_days(local.div_euclid(86_400));
        let s = local.rem_euclid(86_400);
        let mut out = format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
            s / 3600,
            s / 60 % 60,
            s % 60
        );
        if self.offset == 0 {
            out.push('Z');
        } else {
            let sign = if self.offset < 0 { '-' } else { '+' };
            let o = self.offset.unsigned_abs() / 60;
            out.push_str(&format!("{sign}{:02}:{:02}", o / 60, o % 60));
        }
        out
    }

    /// Parses the contents of a `UTCTime` or `GeneralizedTime` that Go would
    /// format back to the same text.
    fn parse(body: &[u8], generalized: bool) -> Option<Self> {
        let digits = |r: std::ops::Range<usize>| -> Option<i64> {
            body.get(r)?.iter().try_fold(0i64, |v, b| {
                b.is_ascii_digit().then(|| v * 10 + i64::from(b - b'0'))
            })
        };
        let (mut year, mut at) = if generalized {
            (digits(0..4)?, 4)
        } else {
            let y = digits(0..2)?;
            (if y >= 69 { 1900 + y } else { 2000 + y }, 2)
        };
        let mut next = || {
            let v = digits(at..at + 2);
            at += 2;
            v
        };
        let (month, day, hour, minute) = (next()?, next()?, next()?, next()?);
        let with_seconds = generalized || body.get(at).is_some_and(u8::is_ascii_digit);
        let mut second = 0;
        if with_seconds {
            second = digits(at..at + 2)?;
            at += 2;
        }
        let offset = match body.get(at..)? {
            b"Z" => 0,
            [sign @ (b'+' | b'-'), _, _, _, _] => {
                let (h, m) = (digits(at + 1..at + 3)?, digits(at + 3..at + 5)?);
                // "+0000" formats back as "Z"; out of range fields normalise.
                if h > 23 || m > 59 || (h == 0 && m == 0) {
                    return None;
                }
                let v = (h * 3600 + m * 60) as i32;
                if *sign == b'-' { -v } else { v }
            }
            _ => return None,
        };
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            2 => 28 + i64::from(leap),
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return None,
        };
        if day < 1 || day > days || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        if !generalized && year >= 2050 {
            year -= 100;
        }
        let unix = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
            - i64::from(offset);
        Some(Self {
            unix,
            nanos: 0,
            offset,
        })
    }
}

/// The value of a name attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Text(String),
    /// A value that is not a string, with its whole encoding.
    Other(Vec<u8>),
    Null,
}

/// A distinguished name as a sequence of relative names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Name(pub Vec<Vec<(Oid, AttrValue)>>);

/// Attribute types with a short name, in the order `ToRDNSequence` uses.
const STANDARD: [(u32, &str); 9] = [
    (6, "C"),
    (8, "ST"),
    (7, "L"),
    (9, "STREET"),
    (17, "POSTALCODE"),
    (10, "O"),
    (11, "OU"),
    (3, "CN"),
    (5, "SERIALNUMBER"),
];

fn standard(oid: &Oid) -> Option<u32> {
    match oid.0[..] {
        [2, 5, 4, n] if STANDARD.iter().any(|s| s.0 == n) => Some(n),
        _ => None,
    }
}

fn escape(value: &str, out: &mut String) {
    for (i, c) in value.char_indices() {
        let esc = match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => true,
            ' ' => i == 0 || i + 1 == value.len(),
            '#' => i == 0,
            _ => false,
        };
        if esc {
            out.push('\\');
        }
        out.push(c);
    }
}

impl Name {
    fn values(&self, n: u32) -> impl Iterator<Item = &str> {
        self.0.iter().flatten().filter_map(move |(oid, v)| match v {
            AttrValue::Text(s) if oid.is(&[2, 5, 4, n]) => Some(s.as_str()),
            _ => None,
        })
    }

    #[must_use]
    pub fn common_name(&self) -> &str {
        self.values(3).last().unwrap_or_default()
    }

    #[must_use]
    pub fn organization(&self) -> Option<&str> {
        self.values(10).next()
    }

    /// `pkix.Name.String` of the parsed name.
    #[must_use]
    pub fn display(&self) -> String {
        let mut rdns: Vec<Vec<(&Oid, &AttrValue)>> = self
            .0
            .iter()
            .flatten()
            .filter(|(oid, _)| standard(oid).is_none())
            .map(|(oid, v)| vec![(oid, v)])
            .collect();
        let standard_values: Vec<(Oid, AttrValue)> = STANDARD
            .iter()
            .flat_map(|&(n, _)| {
                let mut values: Vec<&str> = self.values(n).collect();
                if n == 3 || n == 5 {
                    values = values.pop().filter(|v| !v.is_empty()).into_iter().collect();
                }
                values
                    .into_iter()
                    .map(move |v| (Oid(vec![2, 5, 4, n]), AttrValue::Text(v.to_owned())))
            })
            .collect();
        rdns.extend(
            standard_values
                .chunk_by(|a, b| a.0 == b.0)
                .map(|c| c.iter().map(|(o, v)| (o, v)).collect()),
        );

        let mut out = String::new();
        for (i, rdn) in rdns.iter().rev().enumerate() {
            if i > 0 {
                out.push(',');
            }
            for (j, (oid, value)) in rdn.iter().enumerate() {
                if j > 0 {
                    out.push('+');
                }
                let name = standard(oid)
                    .and_then(|n| STANDARD.iter().find(|s| s.0 == n))
                    .map_or_else(|| oid.to_string(), |s| s.1.to_owned());
                out.push_str(&name);
                match value {
                    AttrValue::Text(s) => {
                        out.push('=');
                        escape(s, &mut out);
                    }
                    AttrValue::Other(full) => {
                        out.push_str("=#");
                        for b in full {
                            out.push_str(&format!("{b:02x}"));
                        }
                    }
                    AttrValue::Null => out.push_str("=<nil>"),
                }
            }
        }
        out
    }
}

/// `x509.SignatureAlgorithm` values this port tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    Unknown,
    Md5Rsa,
    Sha1Rsa,
    Sha256Rsa,
    Sha384Rsa,
    Sha512Rsa,
    Sha256RsaPss,
    Sha384RsaPss,
    Sha512RsaPss,
    DsaSha1,
    DsaSha256,
    EcdsaSha1,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    Ed25519,
    MlDsa(MlDsaLevel),
}

/// A name constraint on addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNet {
    pub ip: Vec<u8>,
    pub mask: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Constraints {
    pub dns: Vec<String>,
    pub ips: Vec<IpNet>,
    pub emails: Vec<String>,
    pub uris: Vec<String>,
}

/// An rfc822Name in a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub local: String,
    pub domain: String,
}

/// A URI SAN and the host used for name-constraint checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriName {
    pub uri: String,
    pub host: String,
}

/// The parts of a parsed certificate that validation needs.
#[derive(Debug, Clone, Default)]
pub struct Certificate {
    pub raw: Vec<u8>,
    pub raw_tbs: Vec<u8>,
    pub raw_issuer: Vec<u8>,
    pub raw_subject: Vec<u8>,
    pub raw_spki: Vec<u8>,
    pub version: i64,
    pub serial: BigUint,
    pub signature_algorithm: Option<SigAlg>,
    pub signature: Vec<u8>,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: Time,
    pub not_after: Time,
    /// `None` for an unknown public key algorithm.
    pub public_key: Option<PublicKey>,

    pub key_usage: u16,
    pub basic_constraints_valid: bool,
    pub is_ca: bool,
    /// -1 when there is no limit.
    pub max_path_len: i64,
    /// The value of the subject alternative name extension.
    pub san: Option<Vec<u8>>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    pub email_addresses: Vec<String>,
    pub uri_names: Vec<UriName>,
    pub permitted: Constraints,
    pub excluded: Constraints,
    pub name_constraints_present: bool,
    pub authority_key_id: Vec<u8>,
    pub subject_key_id: Vec<u8>,
    pub ext_key_usage: Vec<Oid>,
    /// Contents of the policy identifiers.
    pub policies: Vec<Vec<u8>>,
    /// Issuer and subject domain policies.
    pub policy_mappings: Vec<(Vec<u8>, Vec<u8>)>,
    pub require_explicit_policy: Option<u64>,
    pub inhibit_policy_mapping: Option<u64>,
    pub inhibit_any_policy: Option<u64>,
    pub unhandled_critical: bool,
}

/// `domainNameValid`.
pub(crate) fn domain_name_valid(s: &[u8], constraint: bool) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.ends_with(b".") {
        return false;
    }
    let s = match s {
        [b'.', rest @ ..] if constraint => rest,
        _ => s,
    };
    s.split(|&b| b == b'.')
        .all(|label| !label.is_empty() && label.iter().all(|b| (33..=126).contains(b)))
}

fn parse_string(tag: u8, value: &[u8]) -> Result<String> {
    match tag {
        der::T61_STRING => Ok(value.iter().map(|&b| char::from(b)).collect()),
        der::PRINTABLE_STRING => {
            let printable = |b: &u8| b.is_ascii_alphanumeric() || b" '()+,-./:=?*&".contains(b);
            if value.iter().all(printable) {
                Ok(String::from_utf8_lossy(value).into_owned())
            } else {
                err("invalid PrintableString")
            }
        }
        der::UTF8_STRING => {
            String::from_utf8(value.to_vec()).map_err(|_| "invalid UTF-8 string".to_owned())
        }
        der::BMP_STRING => {
            if !value.len().is_multiple_of(2) {
                return err("invalid BMPString");
            }
            let value = value.strip_suffix(&[0, 0]).unwrap_or(value);
            let units: Vec<u16> = value
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            let reserved = |&u: &u16| u >= 0xfffe || matches!(u, 0xfdd0..=0xfdef | 0xd800..=0xdfff);
            if units.iter().any(reserved) {
                return err("invalid BMPString");
            }
            Ok(String::from_utf16_lossy(&units))
        }
        der::IA5_STRING => {
            if value.is_ascii() {
                Ok(String::from_utf8_lossy(value).into_owned())
            } else {
                err("invalid IA5String")
            }
        }
        der::NUMERIC_STRING => {
            if value.iter().all(|b| b.is_ascii_digit() || *b == b' ') {
                Ok(String::from_utf8_lossy(value).into_owned())
            } else {
                err("invalid NumericString")
            }
        }
        _ => err(format!("unsupported string type: {tag}")),
    }
}

fn read_time(r: &mut Reader<'_>) -> Result<Time> {
    let (generalized, text) = if r.peek(der::UTC_TIME) {
        (false, "x509: malformed UTCTime")
    } else if r.peek(der::GENERALIZED_TIME) {
        (true, "x509: malformed GeneralizedTime")
    } else {
        return err("x509: unsupported time format");
    };
    r.any()
        .and_then(|e| Time::parse(e.body, generalized))
        .ok_or_else(|| text.to_owned())
}

fn read_value(r: &mut Reader<'_>) -> Result<AttrValue> {
    let Some(e) = r.any() else {
        return err("invalid ASN.1 element");
    };
    let mut again = Reader(e.full);
    let other = || AttrValue::Other(e.full.to_vec());
    let bad = |what: &str| format!("invalid ASN.1 {what}");
    match e.tag {
        der::T61_STRING
        | der::PRINTABLE_STRING
        | der::UTF8_STRING
        | der::BMP_STRING
        | der::IA5_STRING
        | der::NUMERIC_STRING => parse_string(e.tag, e.body).map(AttrValue::Text),
        der::INTEGER => again.int64().map(|_| other()).ok_or_else(|| bad("integer")),
        der::BIT_STRING => again
            .bit_string()
            .map(|_| other())
            .ok_or_else(|| bad("BIT STRING")),
        der::OID => again
            .oid()
            .map(|_| other())
            .ok_or_else(|| bad("OBJECT IDENTIFIER")),
        der::UTC_TIME | der::GENERALIZED_TIME => read_time(&mut again).map(|_| other()),
        der::BOOLEAN => again
            .boolean()
            .map(|_| other())
            .ok_or_else(|| bad("BOOLEAN")),
        der::NULL => Ok(AttrValue::Null),
        _ => Ok(other()),
    }
}

fn parse_name(raw: &[u8]) -> Result<Name> {
    let bad = |what: &str| format!("x509: invalid RDNSequence{what}");
    let mut seq = Reader(raw).sequence().ok_or_else(|| bad(""))?;
    let mut name = Vec::new();
    while !seq.is_empty() {
        let mut set = Reader(seq.read(der::SET).ok_or_else(|| bad(""))?);
        let mut rdn = Vec::new();
        while !set.is_empty() {
            let mut atav = set.sequence().ok_or_else(|| bad(": invalid attribute"))?;
            let oid = atav.oid().ok_or_else(|| bad(": invalid attribute type"))?;
            let value = read_value(&mut atav)
                .map_err(|e| bad(&format!(": invalid attribute value: {e}")))?;
            rdn.push((oid, value));
        }
        name.push(rdn);
    }
    Ok(Name(name))
}

/// The parsed `AlgorithmIdentifier`; `params` is the whole element or empty.
pub(crate) struct AlgorithmId<'a> {
    pub oid: Oid,
    pub params: &'a [u8],
}

fn parse_algorithm(mut r: Reader<'_>) -> Result<AlgorithmId<'_>> {
    let oid = r.oid().ok_or("x509: malformed OID")?;
    let params = if r.is_empty() {
        &[][..]
    } else {
        r.any().ok_or("x509: malformed parameters")?.full
    };
    Ok(AlgorithmId { oid, params })
}

/// DER of a NULL value.
pub(crate) const NULL_BYTES: [u8; 2] = [der::NULL, 0];

const RSA_PSS: [u32; 7] = [1, 2, 840, 113549, 1, 1, 10];

fn hash_of_pss(params: &[u8]) -> Option<SigAlg> {
    // AlgorithmIdentifier with optional parameters, as `encoding/asn1` reads it.
    fn algorithm(e: Element<'_>) -> Option<(Oid, &[u8])> {
        let mut r = Reader(e.body);
        let oid = r.oid()?;
        let params = if r.is_empty() { &[][..] } else { r.any()?.full };
        Some((oid, params))
    }
    let mut seq = Reader(params).sequence()?;
    let hash_outer = seq.read(der::constructed(0))?;
    let (hash, hash_params) = algorithm(Reader(hash_outer).element(der::SEQUENCE)?)?;
    let mgf_outer = seq.read(der::constructed(1))?;
    let (mgf, mgf_params) = algorithm(Reader(mgf_outer).element(der::SEQUENCE)?)?;
    let (mgf_hash, mgf_hash_params) = algorithm(Reader(mgf_params).element(der::SEQUENCE)?)?;
    let salt = Reader(seq.read(der::constructed(2))?).int64()?;
    let trailer = match seq.optional(der::constructed(3)).ok()? {
        Some(body) => Reader(body).int64()?,
        None => 1,
    };
    let null_or_empty = |p: &[u8]| p.is_empty() || p == NULL_BYTES;
    if !null_or_empty(hash_params)
        || !mgf.is(&[1, 2, 840, 113549, 1, 1, 8])
        || mgf_hash != hash
        || !null_or_empty(mgf_hash_params)
        || trailer != 1
    {
        return None;
    }
    match (&hash.0[..], salt) {
        ([2, 16, 840, 1, 101, 3, 4, 2, 1], 32) => Some(SigAlg::Sha256RsaPss),
        ([2, 16, 840, 1, 101, 3, 4, 2, 2], 48) => Some(SigAlg::Sha384RsaPss),
        ([2, 16, 840, 1, 101, 3, 4, 2, 3], 64) => Some(SigAlg::Sha512RsaPss),
        _ => None,
    }
}

fn signature_algorithm(ai: &AlgorithmId<'_>) -> SigAlg {
    if ai.oid.is(&RSA_PSS) {
        return hash_of_pss(ai.params).unwrap_or(SigAlg::Unknown);
    }
    let alg = match ai.oid.0[..] {
        [1, 2, 840, 113549, 1, 1, 4] => SigAlg::Md5Rsa,
        [1, 2, 840, 113549, 1, 1, 5] | [1, 3, 14, 3, 2, 29] => SigAlg::Sha1Rsa,
        [1, 2, 840, 113549, 1, 1, 11] => SigAlg::Sha256Rsa,
        [1, 2, 840, 113549, 1, 1, 12] => SigAlg::Sha384Rsa,
        [1, 2, 840, 113549, 1, 1, 13] => SigAlg::Sha512Rsa,
        [1, 2, 840, 10040, 4, 3] => SigAlg::DsaSha1,
        [2, 16, 840, 1, 101, 3, 4, 3, 2] => SigAlg::DsaSha256,
        [1, 2, 840, 10045, 4, 1] => SigAlg::EcdsaSha1,
        [1, 2, 840, 10045, 4, 3, 2] => SigAlg::EcdsaSha256,
        [1, 2, 840, 10045, 4, 3, 3] => SigAlg::EcdsaSha384,
        [1, 2, 840, 10045, 4, 3, 4] => SigAlg::EcdsaSha512,
        [1, 3, 101, 112] => SigAlg::Ed25519,
        [2, 16, 840, 1, 101, 3, 4, 3, 17] => SigAlg::MlDsa(MlDsaLevel::L44),
        [2, 16, 840, 1, 101, 3, 4, 3, 18] => SigAlg::MlDsa(MlDsaLevel::L65),
        [2, 16, 840, 1, 101, 3, 4, 3, 19] => SigAlg::MlDsa(MlDsaLevel::L87),
        _ => SigAlg::Unknown,
    };
    // For these the parameters must be absent.
    if matches!(alg, SigAlg::Ed25519 | SigAlg::MlDsa(_)) && !ai.params.is_empty() {
        return SigAlg::Unknown;
    }
    alg
}

fn parse_public_key(ai: &AlgorithmId<'_>, data: &[u8]) -> Result<Option<PublicKey>> {
    let params = ai.params;
    let key = match ai.oid.0[..] {
        [1, 2, 840, 113549, 1, 1, 1] => {
            if params != NULL_BYTES {
                return err("x509: RSA key missing NULL parameters");
            }
            let mut seq = Reader(data)
                .sequence()
                .ok_or("x509: invalid RSA public key")?;
            let n = seq.big_int().ok_or("x509: invalid RSA modulus")?;
            let e = seq.int64().ok_or("x509: invalid RSA public exponent")?;
            if n.sign() != Sign::Plus {
                return err("x509: RSA modulus is not a positive number");
            }
            if e <= 0 {
                return err("x509: RSA public exponent is not a positive number");
            }
            PublicKey::Rsa {
                n: n.magnitude().clone(),
                e: e.unsigned_abs(),
            }
        }
        [1, 2, 840, 10045, 2, 1] => {
            let oid = Reader(params)
                .oid()
                .ok_or("x509: invalid ECDSA parameters")?;
            let curve = Curve::from_oid(&oid).ok_or("x509: unsupported elliptic curve")?;
            let point = curve.parse_point(data)?;
            PublicKey::Ecdsa { curve, point }
        }
        [1, 3, 101, 112] => {
            if !params.is_empty() {
                return err("x509: Ed25519 key encoded with illegal parameters");
            }
            PublicKey::Ed25519(
                data.try_into()
                    .map_err(|_| "x509: wrong Ed25519 public key size")?,
            )
        }
        [2, 16, 840, 1, 101, 3, 4, 3, n @ 17..=19] => {
            if !params.is_empty() {
                return err("x509: ML-DSA key encoded with illegal parameters");
            }
            let level = match n {
                17 => MlDsaLevel::L44,
                18 => MlDsaLevel::L65,
                _ => MlDsaLevel::L87,
            };
            if data.len() != level.public_key_len() {
                return err("mldsa: invalid public key length");
            }
            PublicKey::MlDsa {
                level,
                bytes: data.to_vec(),
            }
        }
        [1, 3, 101, 110] => {
            if !params.is_empty() {
                return err("x509: X25519 key encoded with illegal parameters");
            }
            if data.len() != 32 {
                return err("crypto/ecdh: invalid public key");
            }
            PublicKey::X25519
        }
        [1, 2, 840, 10040, 4, 1] => {
            let mut r = Reader(data);
            let y = r.big_int().ok_or("x509: invalid DSA public key")?;
            let mut seq = Reader(params)
                .sequence()
                .ok_or("x509: invalid DSA parameters")?;
            let mut values = vec![y];
            for _ in 0..3 {
                values.push(seq.big_int().ok_or("x509: invalid DSA parameters")?);
            }
            if values.iter().any(|v: &BigInt| v.sign() != Sign::Plus) {
                return err("x509: zero or negative DSA parameter");
            }
            PublicKey::Dsa
        }
        _ => return Ok(None),
    };
    Ok(Some(key))
}

struct Extension<'a> {
    oid: Oid,
    critical: bool,
    value: &'a [u8],
}

fn parse_extension(mut r: Reader<'_>) -> Result<Extension<'_>> {
    let oid = r.oid().ok_or("x509: malformed extension OID field")?;
    let mut critical = false;
    if r.peek(der::BOOLEAN) {
        critical = r
            .boolean()
            .ok_or("x509: malformed extension critical field")?;
    }
    let value = r
        .read(der::OCTET_STRING)
        .ok_or("x509: malformed extension value field")?;
    Ok(Extension {
        oid,
        critical,
        value,
    })
}

fn ip_from_bytes(data: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(data) {
        return Some(IpAddr::from(v4));
    }
    <[u8; 16]>::try_from(data).ok().map(IpAddr::from)
}

fn is_v4_mapped(data: &[u8]) -> bool {
    data.len() == 16 && data[..10] == [0; 10] && data[10..12] == [0xff, 0xff]
}

pub(crate) fn parse_mailbox(value: &str) -> Option<Mailbox> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut local = Vec::with_capacity(bytes.len());
    let mut at = 0;
    if bytes[0] == b'"' {
        at = 1;
        let mut closed = false;
        while let Some(&b) = bytes.get(at) {
            at += 1;
            if b == b'"' {
                closed = true;
                break;
            }
            if b == b'\\' {
                let escaped = *bytes.get(at)?;
                at += 1;
                if !matches!(escaped, 1..=9 | 11 | 12 | 14..=127) {
                    return None;
                }
                local.push(escaped);
            } else if matches!(b, 11 | 12 | 32 | 33 | 127 | 1..=8 | 14..=31 | 35..=91 | 93..=126) {
                local.push(b);
            } else {
                return None;
            }
        }
        if !closed {
            return None;
        }
    } else {
        let atom = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b);
        while let Some(&b) = bytes.get(at) {
            if b == b'@' {
                break;
            }
            at += 1;
            if b == b'\\' {
                // Go takes any byte after a backslash here.
                local.push(*bytes.get(at)?);
                at += 1;
            } else if atom(b) {
                local.push(b);
            } else {
                break;
            }
        }
        if local.is_empty()
            || local[0] == b'.'
            || local.last() == Some(&b'.')
            || local.windows(2).any(|pair| pair == b"..")
        {
            return None;
        }
    }
    if bytes.get(at) != Some(&b'@') {
        return None;
    }
    let domain = &bytes[at + 1..];
    if domain.contains(&b'@') || !domain_name_valid(domain, false) {
        return None;
    }
    Some(Mailbox {
        local: String::from_utf8(local).ok()?,
        domain: String::from_utf8_lossy(domain).to_ascii_lowercase(),
    })
}

fn parse_san(cert: &mut Certificate, value: &[u8]) -> Result<bool> {
    let mut seq = Reader(value)
        .sequence()
        .ok_or("x509: invalid subject alternative names")?;
    let mut any = false;
    while !seq.is_empty() {
        let e = seq.any().ok_or("x509: invalid subject alternative name")?;
        let data = e.body;
        let text = || std::str::from_utf8(data).ok().filter(|s| s.is_ascii());
        match e.tag ^ 0x80 {
            1 => {
                let email = text().ok_or("x509: SAN rfc822Name is malformed")?;
                cert.email_addresses.push(email.to_owned());
                any = true;
            }
            2 => {
                let name = text().ok_or("x509: SAN dNSName is malformed")?;
                cert.dns_names.push(name.to_owned());
                any = true;
            }
            6 => {
                let uri = text().ok_or("x509: SAN uniformResourceIdentifier is malformed")?;
                let quoted = agh_base::quote::quote(uri);
                let url =
                    Url::parse(uri).map_err(|e| format!("x509: cannot parse URI {quoted}: {e}"))?;
                let host = url.host.as_ref();
                if !host.is_empty() && !domain_name_valid(host, false) {
                    return err(format!("x509: cannot parse URI {quoted}: invalid domain"));
                }
                cert.uri_names.push(UriName {
                    uri: url.to_string(),
                    host: String::from_utf8_lossy(host).into_owned(),
                });
                any = true;
            }
            7 => {
                if is_v4_mapped(data) {
                    return err("x509: SAN iPAddress contains IPv4-mapped IPv6 address");
                }
                let ip = ip_from_bytes(data).ok_or_else(|| {
                    format!("x509: cannot parse IP address of length {}", data.len())
                })?;
                cert.ip_addresses.push(ip);
                any = true;
            }
            _ => {}
        }
    }
    Ok(any)
}

fn valid_mask(mask: &[u8]) -> bool {
    let bits = mask.iter().fold((true, false), |(ok, zero), &b| {
        if zero {
            (ok && b == 0, true)
        } else {
            let prefix = b.leading_ones() + b.trailing_zeros() >= 8;
            (ok && prefix, b != 0xff)
        }
    });
    bits.0
}

/// Returns whether there was a constraint kind that is not understood.
fn parse_name_constraints(cert: &mut Certificate, value: &[u8]) -> Result<bool> {
    const BAD: &str = "x509: invalid NameConstraints extension";
    let mut outer = Reader(value);
    let mut top = outer.sequence().ok_or(BAD)?;
    let permitted = top.optional(der::constructed(0)).map_err(|()| BAD)?;
    let excluded = top.optional(der::constructed(1)).map_err(|()| BAD)?;
    if !outer.is_empty() || !top.is_empty() {
        return err(BAD);
    }
    let empty = |v: Option<&[u8]>| v.is_none_or(<[u8]>::is_empty);
    if empty(permitted) && empty(excluded) {
        return err("x509: empty name constraints extension");
    }

    let mut unhandled = false;
    let mut values = |subtrees: Option<&[u8]>| -> Result<Constraints> {
        let mut out = Constraints::default();
        let mut r = Reader(subtrees.unwrap_or_default());
        while !r.is_empty() {
            let mut seq = r.sequence().ok_or(BAD)?;
            let e = seq.any().ok_or(BAD)?;
            let v = e.body;
            let ia5 = || {
                std::str::from_utf8(v)
                    .ok()
                    .filter(|s| s.is_ascii())
                    .ok_or_else(|| {
                        format!(
                            "x509: invalid constraint value: x509: {} cannot be encoded as an IA5String",
                            agh_base::quote::quote(v)
                        )
                    })
            };
            match e.tag {
                t if t == der::context(2) => {
                    let domain = ia5()?;
                    if !domain_name_valid(v, true) {
                        return err(format!(
                            "x509: failed to parse dnsName constraint {}",
                            agh_base::quote::quote(domain)
                        ));
                    }
                    out.dns.push(domain.to_owned());
                }
                t if t == der::context(7) => {
                    if v.len() != 8 && v.len() != 32 {
                        return err(format!(
                            "x509: IP constraint contained value of length {}",
                            v.len()
                        ));
                    }
                    let (ip, mask) = v.split_at(v.len() / 2);
                    if !valid_mask(mask) {
                        let hex: String = mask.iter().map(|b| format!("{b:02x}")).collect();
                        return err(format!("x509: IP constraint contained invalid mask {hex}"));
                    }
                    if is_v4_mapped(ip) {
                        return err("x509: IP constraint contained IPv4-mapped IPv6 address");
                    }
                    out.ips.push(IpNet {
                        ip: ip.to_vec(),
                        mask: mask.to_vec(),
                    });
                }
                // E-mail and URI constraints are checked for encoding only;
                // checks are applied while verifying the certificate chain.
                t if t == der::context(1) => {
                    let email = ia5()?;
                    let valid = if email.contains('@') {
                        parse_mailbox(email).is_some()
                    } else {
                        domain_name_valid(v, true)
                    };
                    if !valid {
                        return err(format!(
                            "x509: failed to parse rfc822Name constraint {}",
                            agh_base::quote::quote(email)
                        ));
                    }
                    out.emails.push(email.to_owned());
                }
                t if t == der::context(6) => {
                    let domain = ia5()?;
                    if domain.parse::<IpAddr>().is_ok() {
                        return err(format!(
                            "x509: failed to parse URI constraint {}: cannot be IP address",
                            agh_base::quote::quote(domain)
                        ));
                    }
                    if !domain_name_valid(v, true) {
                        return err(format!(
                            "x509: failed to parse URI constraint {}",
                            agh_base::quote::quote(domain)
                        ));
                    }
                    out.uris.push(domain.to_owned());
                }
                _ => unhandled = true,
            }
        }
        Ok(out)
    };
    cert.permitted = values(permitted)?;
    cert.excluded = values(excluded)?;
    cert.name_constraints_present = true;
    Ok(unhandled)
}

fn parse_policies(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut seq = Reader(value).sequence()?;
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut policies = Vec::new();
    while !seq.is_empty() {
        let oid = seq.sequence()?.read(der::OID)?;
        // Go's `newOIDFromDER`: minimal base 128 numbers of any size.
        let valid = oid.last().is_some_and(|b| b & 0x80 == 0)
            && oid
                .iter()
                .enumerate()
                .all(|(i, &b)| b != 0x80 || (i > 0 && oid[i - 1] & 0x80 != 0));
        if !valid || seen.contains(&oid) {
            return None;
        }
        seen.push(oid);
        policies.push(oid.to_vec());
    }
    Some(policies)
}

/// Like Go, without checks of the identifiers or for trailing data.
fn parse_policy_mappings(value: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    const BAD: &str = "x509: invalid policy mappings extension";
    let mut seq = Reader(value).sequence().ok_or(BAD)?;
    let mut mappings = Vec::new();
    while !seq.is_empty() {
        let mut pair = seq.sequence().ok_or(BAD)?;
        let issuer = pair.read(der::OID).ok_or(BAD)?;
        let subject = pair.read(der::OID).ok_or(BAD)?;
        mappings.push((issuer.to_vec(), subject.to_vec()));
    }
    Ok(mappings)
}

fn parse_policy_constraints(value: &[u8]) -> Result<(Option<u64>, Option<u64>)> {
    const BAD: &str = "x509: invalid policy constraints extension";
    let mut seq = Reader(value).sequence().ok_or(BAD)?;
    let mut explicit = None;
    let mut mapping = None;
    for n in [0, 1] {
        if let Some(bytes) = seq.optional(der::context(n)).map_err(|()| BAD)? {
            if !der::minimal_integer(bytes) || bytes.len() > 8 {
                return err(BAD);
            }
            if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
                continue;
            }
            let value = bytes.iter().fold(0_u64, |n, b| (n << 8) | u64::from(*b));
            if n == 0 {
                explicit = Some(value);
            } else {
                mapping = Some(value);
            }
        }
    }
    Ok((explicit, mapping))
}

/// Checks an extension that only has to be well formed.
fn check_extension(kind: u32, value: &[u8]) -> Result<()> {
    match kind {
        31 => {
            const BAD: &str = "x509: invalid CRL distribution point";
            let mut seq = Reader(value)
                .sequence()
                .ok_or("x509: invalid CRL distribution points")?;
            while !seq.is_empty() {
                let mut point = seq.sequence().ok_or(BAD)?;
                let Some(name) = point.optional(der::constructed(0)).map_err(|()| BAD)? else {
                    continue;
                };
                let mut names = Reader(Reader(name).read(der::constructed(0)).ok_or(BAD)?);
                while names.peek(der::context(6)) {
                    names.read(der::context(6)).ok_or(BAD)?;
                }
            }
        }
        32 => {
            parse_policies(value).ok_or("x509: invalid certificate policies")?;
        }
        33 => {
            const BAD: &str = "x509: invalid policy mappings extension";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            while !seq.is_empty() {
                let mut pair = seq.sequence().ok_or(BAD)?;
                pair.read(der::OID).ok_or(BAD)?;
                pair.read(der::OID).ok_or(BAD)?;
            }
        }
        36 => {
            const BAD: &str = "x509: invalid policy constraints extension";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            for n in [0, 1] {
                if let Some(v) = seq.optional(der::context(n)).map_err(|()| BAD)?
                    && (!der::minimal_integer(v) || v.len() > 8)
                {
                    return err(BAD);
                }
            }
        }
        54 => {
            Reader(value)
                .int64()
                .ok_or("x509: invalid inhibit any policy extension")?;
        }
        _ => {}
    }
    Ok(())
}

fn process_extension(cert: &mut Certificate, e: &Extension<'_>) -> Result<()> {
    let value = e.value;
    let mut unhandled = false;
    match e.oid.0[..] {
        [2, 5, 29, 15] => {
            let bits = Reader(value)
                .bit_string()
                .ok_or("x509: invalid key usage")?;
            cert.key_usage = (0..9).fold(0, |v, i| v | u16::from(bits.at(i)) << i);
        }
        [2, 5, 29, 19] => {
            const BAD: &str = "x509: invalid basic constraints";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            if seq.peek(der::BOOLEAN) {
                cert.is_ca = seq.boolean().ok_or(BAD)?;
            }
            cert.max_path_len = -1;
            if seq.peek(der::INTEGER) {
                cert.max_path_len = seq.small_uint().ok_or(BAD)?;
            }
            cert.basic_constraints_valid = true;
        }
        [2, 5, 29, 17] => {
            cert.san = Some(value.to_vec());
            unhandled = !parse_san(cert, value)?;
        }
        [2, 5, 29, 30] => unhandled = parse_name_constraints(cert, value)?,
        [2, 5, 29, 31] => check_extension(31, value)?,
        [2, 5, 29, 32] => {
            cert.policies = parse_policies(value).ok_or("x509: invalid certificate policies")?;
        }
        [2, 5, 29, 33] => {
            cert.policy_mappings = parse_policy_mappings(value)?;
        }
        [2, 5, 29, 36] => {
            (cert.require_explicit_policy, cert.inhibit_policy_mapping) =
                parse_policy_constraints(value)?;
        }
        [2, 5, 29, 54] => {
            let value = Reader(value)
                .int64()
                .ok_or("x509: invalid inhibit any policy extension")?;
            cert.inhibit_any_policy = u64::try_from(value).ok();
        }
        [2, 5, 29, 35] => {
            if e.critical {
                return err("x509: authority key identifier incorrectly marked critical");
            }
            const BAD: &str = "x509: invalid authority key identifier";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            if let Some(id) = seq.optional(der::context(0)).map_err(|()| BAD)? {
                cert.authority_key_id = id.to_vec();
            }
        }
        [2, 5, 29, 37] => {
            const BAD: &str = "x509: invalid extended key usages";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            while !seq.is_empty() {
                cert.ext_key_usage.push(seq.oid().ok_or(BAD)?);
            }
        }
        [2, 5, 29, 14] => {
            if e.critical {
                return err("x509: subject key identifier incorrectly marked critical");
            }
            cert.subject_key_id = Reader(value)
                .read(der::OCTET_STRING)
                .ok_or("x509: invalid subject key identifier")?
                .to_vec();
        }
        [1, 3, 6, 1, 5, 5, 7, 1, 1] => {
            if e.critical {
                return err("x509: authority info access incorrectly marked critical");
            }
            const BAD: &str = "x509: invalid authority info access";
            let mut seq = Reader(value).sequence().ok_or(BAD)?;
            while !seq.is_empty() {
                let mut entry = seq.sequence().ok_or(BAD)?;
                entry.oid().ok_or(BAD)?;
                entry.optional(der::context(6)).map_err(|()| BAD)?;
            }
        }
        _ => unhandled = true,
    }
    if e.critical && unhandled {
        cert.unhandled_critical = true;
    }
    Ok(())
}

/// `x509.ParseCertificate`.
///
/// # Errors
///
/// The error text of Go.
pub fn parse(input: &[u8]) -> Result<Certificate> {
    let whole = input.len();
    let mut cert = Certificate {
        max_path_len: 0,
        ..Certificate::default()
    };
    let outer = Reader(input)
        .element(der::SEQUENCE)
        .ok_or("x509: malformed certificate")?;
    cert.raw = outer.full.to_vec();
    let mut input = Reader(outer.body);
    let tbs_element = input
        .element(der::SEQUENCE)
        .ok_or("x509: malformed tbs certificate")?;
    cert.raw_tbs = tbs_element.full.to_vec();
    let mut tbs = Reader(tbs_element.body);

    let version = match tbs
        .optional(der::constructed(0))
        .map_err(|()| "x509: malformed version")?
    {
        Some(body) => {
            let mut r = Reader(body);
            let v = r
                .int64()
                .filter(|_| r.is_empty())
                .ok_or("x509: malformed version")?;
            if v < 0 {
                return err("x509: malformed version");
            }
            v
        }
        None => 0,
    };
    if version >= 3 {
        return err("x509: invalid version");
    }
    cert.version = version + 1;

    let serial = tbs.big_int().ok_or("x509: malformed serial number")?;
    if der::is_negative(&serial) {
        return err("x509: negative serial number");
    }
    cert.serial = serial.magnitude().clone();

    const BAD_SIG_ID: &str = "x509: malformed signature algorithm identifier";
    let inner = tbs.read(der::SEQUENCE).ok_or(BAD_SIG_ID)?;
    let outer_id = input
        .read(der::SEQUENCE)
        .ok_or("x509: malformed algorithm identifier")?;
    if inner != outer_id {
        return err("x509: inner and outer signature algorithm identifiers don't match");
    }
    cert.signature_algorithm = Some(signature_algorithm(&parse_algorithm(Reader(inner))?));

    let issuer = tbs.element(der::SEQUENCE).ok_or("x509: malformed issuer")?;
    cert.raw_issuer = issuer.full.to_vec();
    cert.issuer = parse_name(issuer.full)?;

    let mut validity = tbs.sequence().ok_or("x509: malformed validity")?;
    cert.not_before = read_time(&mut validity)?;
    cert.not_after = read_time(&mut validity)?;

    let subject = tbs.element(der::SEQUENCE).ok_or("x509: malformed issuer")?;
    cert.raw_subject = subject.full.to_vec();
    cert.subject = parse_name(subject.full)?;

    let spki = tbs.element(der::SEQUENCE).ok_or("x509: malformed spki")?;
    cert.raw_spki = spki.full.to_vec();
    let mut spki = Reader(spki.body);
    let algorithm = spki
        .sequence()
        .ok_or("x509: malformed public key algorithm identifier")?;
    let algorithm = parse_algorithm(algorithm)?;
    let key = spki
        .bit_string()
        .ok_or("x509: malformed subjectPublicKey")?;
    cert.public_key = parse_public_key(&algorithm, &key.right_align())?;

    if cert.version > 1 {
        tbs.optional(der::context(1))
            .map_err(|()| "x509: malformed issuerUniqueID")?;
        tbs.optional(der::context(2))
            .map_err(|()| "x509: malformed subjectUniqueID")?;
        if cert.version == 3 {
            const BAD: &str = "x509: malformed extensions";
            if let Some(body) = tbs.optional(der::constructed(3)).map_err(|()| BAD)? {
                let mut list = Reader(body).sequence().ok_or(BAD)?;
                let mut extensions: Vec<Extension<'_>> = Vec::new();
                while !list.is_empty() {
                    let e = list.sequence().ok_or("x509: malformed extension")?;
                    let e = parse_extension(e)?;
                    if extensions.iter().any(|x| x.oid == e.oid) {
                        return err(format!(
                            "x509: certificate contains duplicate extension with OID \"{}\"",
                            e.oid
                        ));
                    }
                    extensions.push(e);
                }
                for e in &extensions {
                    process_extension(&mut cert, e)?;
                }
            }
        }
    }

    let signature = input.bit_string().ok_or("x509: malformed signature")?;
    cert.signature = signature.right_align();
    if cert.raw.len() != whole {
        return err("x509: trailing data");
    }
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_email_and_uri_name_constraints() {
        let value = [
            0x30, 0x23, 0xa0, 0x21, 0x30, 0x0e, 0x81, 0x0c, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', b'.', b't', b'e', b's', b't', 0x30, 0x0f, 0x86, 0x0d, b'.', b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', b'.', b't', b'e', b's', b't',
        ];
        let mut cert = Certificate::default();

        assert!(!parse_name_constraints(&mut cert, &value).unwrap());
        assert!(cert.name_constraints_present);
        assert_eq!(cert.permitted.emails, ["example.test"]);
        assert_eq!(cert.permitted.uris, [".example.test"]);
    }

    #[test]
    fn parses_policy_extensions_needed_by_chain_validation() {
        let policies = [0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00];
        let constraints = [0x30, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x01];
        let constraints_with_ignored_trailing_value = [
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];

        assert_eq!(
            parse_policies(&policies),
            Some(vec![vec![0x55, 0x1d, 0x20, 0x00]])
        );
        assert_eq!(
            parse_policy_constraints(&constraints),
            Ok((Some(0), Some(1)))
        );
        assert_eq!(
            parse_policy_constraints(&constraints_with_ignored_trailing_value),
            Ok((None, None))
        );
    }
}
