//! Host names, host and port pairs, and other parts of golibs `netutil`.
//!
//! The functions that check names take bytes, since names from filter rules may
//! not be UTF-8.  Names in other scripts are converted with [`idna`] before the
//! check, but errors show the original.

mod mac;
mod reversed;
mod subnet;

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::{self, Display};
use std::str::FromStr;

use crate::bytestring::runes;
use crate::error::Error;
use crate::netip::{self, Addr};
use crate::quote::{quote, quote_rune};
use crate::{idna, strconv};

pub use mac::{Mac, format_mac, is_valid_mac_string, validate_mac};
pub use reversed::{
    ERR_NOT_A_REVERSED_IP, ERR_NOT_A_REVERSED_SUBNET, extract_reversed_addr, ip_from_reversed_addr,
    ip_to_reversed_addr, prefix_from_reversed_addr,
};
pub use subnet::{SubnetSet, is_locally_served, is_special_purpose};

/// The most bytes in a label of a domain name.
pub const MAX_DOMAIN_LABEL_LEN: usize = 63;

/// The most bytes in a domain name.
pub const MAX_DOMAIN_NAME_LEN: usize = 253;

/// The text of an address that listens on a port chosen by the system.
pub const V4_LOCALHOST_ZERO_PORT: &str = "127.0.0.1:0";

/// The IPv6 form of [`V4_LOCALHOST_ZERO_PORT`].
pub const V6_LOCALHOST_ZERO_PORT: &str = "[::1]:0";

/// A host and port that `net` cannot parse, `net.AddrError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrError {
    /// What is wrong.
    pub kind: AddrErrorKind,
    /// The text that was parsed.
    pub addr: String,
}

/// What is wrong with an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrErrorKind {
    /// There is no port.
    MissingPort,
    /// There are colons outside of brackets.
    TooManyColons,
    /// A bracket is open.
    MissingBracket,
    /// `[` is in the middle.
    UnexpectedOpening,
    /// `]` is in the middle.
    UnexpectedClosing,
    /// The text is not a hardware address.
    InvalidMac,
}

impl Display for AddrErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingPort => "missing port in address",
            Self::TooManyColons => "too many colons in address",
            Self::MissingBracket => "missing ']' in address",
            Self::UnexpectedOpening => "unexpected '[' in address",
            Self::UnexpectedClosing => "unexpected ']' in address",
            Self::InvalidMac => "invalid MAC address",
        })
    }
}

impl Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.addr.is_empty() {
            write!(f, "address {}: ", self.addr)?;
        }

        self.kind.fmt(f)
    }
}

impl std::error::Error for AddrError {}

impl From<AddrError> for Error {
    fn from(e: AddrError) -> Self {
        Self::new(e)
    }
}

/// Splits `host:port` or `[host]:port` without a check of the port,
/// `net.SplitHostPort`.
pub fn split_host_port_text(s: &str) -> Result<(&str, &str), AddrError> {
    use AddrErrorKind as Kind;

    let err = |kind| AddrError {
        kind,
        addr: s.to_owned(),
    };

    let colon = s.rfind(':').ok_or_else(|| err(Kind::MissingPort))?;
    let port = &s[colon + 1..];

    // The parts that must not have brackets anymore.
    let (host, no_opening, no_closing) = if let Some(rest) = s.strip_prefix('[') {
        let end = 1 + rest.find(']').ok_or_else(|| err(Kind::MissingBracket))?;
        if end + 1 != colon {
            return Err(err(if s[end + 1..].starts_with(':') {
                Kind::TooManyColons
            } else {
                Kind::MissingPort
            }));
        }

        (&s[1..end], rest, &s[end + 1..])
    } else {
        let host = &s[..colon];
        if host.contains(':') {
            return Err(err(Kind::TooManyColons));
        }

        (host, s, s)
    };

    if no_opening.contains('[') {
        Err(err(Kind::UnexpectedOpening))
    } else if no_closing.contains(']') {
        Err(err(Kind::UnexpectedClosing))
    } else {
        Ok((host, port))
    }
}

/// Joins a host and a port, with brackets if the host has a colon,
/// `net.JoinHostPort`.
pub fn join_host_port_text(host: &str, port: impl Display) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Splits `host:port` or `[host]:port`, golibs `netutil.SplitHostPort`.
pub fn split_host_port(s: &str) -> Result<(&str, u16), Error> {
    let (host, port) = split_host_port_text(s)?;
    let port =
        strconv::parse_uint(port, 10, 16).map_err(|e| Error::from(e).context("parsing port"))?;

    Ok((host, port as u16))
}

/// Joins a host, which may have brackets already, and a port, golibs
/// `netutil.JoinHostPort`.
pub fn join_host_port(host: &str, port: u16) -> String {
    join_host_port_text(host.trim_matches(['[', ']']), port)
}

/// Returns the host of text that may have a port, `netutil.SplitHost`.
pub fn split_host(s: &str) -> Result<&str, Error> {
    match split_host_port_text(s) {
        Ok((host, _)) => Ok(host),
        Err(e) if e.kind == AddrErrorKind::MissingPort => Ok(s),
        Err(e) => Err(e.into()),
    }
}

/// A host, which is a name or an address, and a port.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HostPort {
    /// The host without brackets.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl HostPort {
    /// Parses text such as `example.com:53` or `[::1]:53`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match split_host_port(s) {
            Ok((host, port)) => Ok(Self {
                host: host.to_owned(),
                port,
            }),
            Err(e) => Err(bad("hostport address", s.as_bytes(), e)),
        }
    }
}

impl Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&join_host_port(&self.host, self.port))
    }
}

impl FromStr for HostPort {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

/// Wraps an error with the kind of the thing that is wrong and its text.
fn bad(kind: &str, text: &[u8], source: Error) -> Error {
    Error::wrap(format!("bad {kind} {}: {source}", quote(text)), source)
}

/// Kinds of labels as errors name them.
const LABEL_DOMAIN: &str = "domain name label";
const LABEL_HOST: &str = "hostname label";
const LABEL_TLD: &str = "top-level domain name label";

/// Returns true if `c` may be the first or the last character of a label of a
/// host name.
pub const fn is_valid_host_outer_rune(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// Returns true if `c` may be inside of a label of a host name.
pub const fn is_valid_host_inner_rune(c: char) -> bool {
    c == '-' || is_valid_host_outer_rune(c)
}

/// Returns true if the label is valid in a host name.  It must be ASCII.
pub fn is_valid_hostname_label(label: impl AsRef<[u8]>) -> bool {
    let label = label.as_ref();

    label.len() <= MAX_DOMAIN_LABEL_LEN
        && label
            .iter()
            .all(|&b| is_valid_host_inner_rune(char::from(b)))
        && label.first().is_some_and(|&b| b != b'-')
        && label.last() != Some(&b'-')
}

/// Checks a label of a host name, which must be ASCII.
pub fn validate_hostname_label(label: impl AsRef<[u8]>) -> Result<(), Error> {
    check_label(label.as_ref(), LABEL_HOST)
}

fn is_valid_tld_label(label: &[u8]) -> bool {
    is_valid_hostname_label(label) && !label.iter().all(u8::is_ascii_digit)
}

fn check_label(label: &[u8], kind: &str) -> Result<(), Error> {
    if kind == LABEL_TLD && is_valid_tld_label(label)
        || kind == LABEL_HOST && is_valid_hostname_label(label)
    {
        return Ok(());
    }

    let text = if label.is_empty() {
        format!("{kind} is empty")
    } else if label.len() > MAX_DOMAIN_LABEL_LEN {
        too_long(kind, label.len(), MAX_DOMAIN_LABEL_LEN)
    } else if kind == LABEL_DOMAIN {
        return Ok(());
    } else if let Some(c) = first_bad_rune(label) {
        format!("bad {kind} rune {}", quote_rune(c))
    } else {
        "all octets are numeric".to_owned()
    };

    Err(bad(kind, label, Error::msg(text)))
}

fn first_bad_rune(label: &[u8]) -> Option<char> {
    // Go takes the outer characters as bytes and the inner ones as UTF-8.
    let outer = |b: Option<&u8>| {
        b.map(|&b| char::from(b))
            .filter(|&c| !is_valid_host_outer_rune(c))
    };
    let inner = label.get(1..label.len().saturating_sub(1)).unwrap_or(&[]);

    outer(label.first())
        .or_else(|| runes(inner).find(|&c| !is_valid_host_inner_rune(c)))
        .or_else(|| outer(label.last()))
}

fn too_long(kind: &str, got: usize, max: usize) -> String {
    format!("{kind} is too long: got {got}, max {max}")
}

/// Checks the length of a domain name and of its labels.  Only the last label
/// must have the characters of a host name.
pub fn validate_domain_name(name: impl AsRef<[u8]>) -> Result<(), Error> {
    let name = name.as_ref();

    check_name(name, "domain name", LABEL_DOMAIN).map_err(|e| bad("domain name", name, e))
}

/// Checks a host name: letters, digits, and hyphens inside of labels, and a last
/// label that is not a number.
pub fn validate_hostname(name: impl AsRef<[u8]>) -> Result<(), Error> {
    let name = name.as_ref();

    check_name(name, "hostname", LABEL_HOST).map_err(|e| bad("hostname", name, e))
}

/// Checks a name and returns the inner error.
fn check_name(name: &[u8], kind: &str, label_kind: &str) -> Result<(), Error> {
    let (name, err) = idna::to_ascii(name);
    if let Some(e) = err {
        return Err(e);
    } else if name.is_empty() {
        return Err(Error::msg(format!("{kind} is empty")));
    } else if name.len() > MAX_DOMAIN_NAME_LEN {
        return Err(Error::msg(too_long(kind, name.len(), MAX_DOMAIN_NAME_LEN)));
    }

    let (labels, tld) = cut_tld(&name);
    for label in labels.into_iter().flat_map(|l| l.split(|&b| b == b'.')) {
        check_label(label, label_kind)?;
    }

    check_label(tld, LABEL_TLD)
}

/// Splits off the last label.
fn cut_tld(name: &[u8]) -> (Option<&[u8]>, &[u8]) {
    match name.iter().rposition(|&b| b == b'.') {
        Some(i) => (Some(&name[..i]), &name[i + 1..]),
        None => (None, name),
    }
}

/// Returns true if [`validate_hostname`] has no error, without making one.
pub fn is_valid_hostname(name: impl AsRef<[u8]>) -> bool {
    let (name, err): (Cow<'_, [u8]>, _) = idna::to_ascii(name.as_ref());
    if err.is_some() || name.is_empty() || name.len() > MAX_DOMAIN_NAME_LEN {
        return false;
    }

    let (labels, tld) = cut_tld(&name);

    labels
        .into_iter()
        .flat_map(|l| l.split(|&b| b == b'.'))
        .all(is_valid_hostname_label)
        && is_valid_tld_label(tld)
}

/// Returns true if `domain` is below `top`.  Both must have the same letter
/// case.
pub fn is_subdomain(domain: impl AsRef<[u8]>, top: impl AsRef<[u8]>) -> bool {
    let domain = domain.as_ref().strip_suffix(top.as_ref());

    matches!(domain, Some([_, .., b'.']))
}

/// Returns true if `domain` is exactly one label below `top`.
pub fn is_immediate_subdomain(domain: impl AsRef<[u8]>, top: impl AsRef<[u8]>) -> bool {
    let (domain, top) = (domain.as_ref(), top.as_ref());
    let dots = |s: &[u8]| s.iter().filter(|&&b| b == b'.').count();

    is_subdomain(domain, top) && dots(domain) == dots(top) + 1
}

/// Returns the domain itself and all domains above it.  There are none for an
/// empty domain.
pub fn subdomains(domain: &str) -> impl Iterator<Item = &str> {
    let first = Some(domain).filter(|d| !d.is_empty());

    std::iter::successors(first, |d| d.split_once('.').map(|(_, rest)| rest))
}

/// Parses an address without a zone, `net.ParseIP`.  An IPv4 address in IPv6
/// form is the same as the IPv4 address.
pub fn parse_net_ip(s: impl AsRef<[u8]>) -> Option<Addr> {
    Addr::try_parse(s)
        .filter(|a| !a.has_zone())
        .map(|a| a.unmap())
}

/// Like [`parse_net_ip`], but with an error, golibs `netutil.ParseIP`.
pub fn parse_ip(s: impl AsRef<[u8]>) -> Result<Addr, Error> {
    let s = s.as_ref();

    parse_net_ip(s).ok_or_else(|| Error::msg(format!("bad ip address {}", quote(s))))
}

/// Like [`parse_ip`], but only for IPv4 addresses.
pub fn parse_ipv4(s: impl AsRef<[u8]>) -> Result<Addr, Error> {
    let s = s.as_ref();

    parse_net_ip(s)
        .filter(|a| a.is_4())
        .ok_or_else(|| Error::msg(format!("bad ipv4 address {}", quote(s))))
}

/// Returns true if [`Addr::parse`] accepts the text.
///
/// Like the original, it also accepts seven groups before an IPv4 address, as in
/// `1:2:3:4:5:6:7:1.2.3.4`, which is too long for an address.
pub fn is_valid_ip_string(s: impl AsRef<[u8]>) -> bool {
    let s = s.as_ref();

    Addr::try_parse(s).is_some() || is_long_ip(s)
}

fn is_long_ip(s: &[u8]) -> bool {
    let (ip, zone) = match s.iter().position(|&b| b == b'%') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let mut parts = ip.rsplitn(2, |&b| b == b':');
    let (Some(v4), Some(groups)) = (parts.next(), parts.next()) else {
        return false;
    };
    let is_group = |g: &[u8]| (1..=4).contains(&g.len()) && g.iter().all(u8::is_ascii_hexdigit);

    zone != Some(b"")
        && Addr::try_parse(v4).is_some_and(|a| a.is_4())
        && groups.split(|&b| b == b':').count() == 7
        && groups.split(|&b| b == b':').all(is_group)
}

/// Returns true if the text is an address, for which [`is_valid_ip_string`] holds,
/// and a port.
pub fn is_valid_ip_port_string(s: impl AsRef<[u8]>) -> bool {
    let s = s.as_ref();
    let Some(i) = s.iter().rposition(|&b| b == b':') else {
        return false;
    };
    let (mut ip, port) = (&s[..i], &s[i + 1..]);
    if ip.contains(&b':') {
        match ip {
            [b'[', inner @ .., b']'] => ip = inner,
            _ => return false,
        }
    }

    is_uint(port, u16::MAX.into(), true) && is_valid_ip_string(ip)
}

/// Returns true if the text is an address without a zone and a number of bits.
pub fn is_valid_ip_prefix_string(s: impl AsRef<[u8]>) -> bool {
    let s = s.as_ref();
    let Some(i) = s.iter().rposition(|&b| b == b'/') else {
        return false;
    };
    let ip = &s[..i];
    if !is_valid_ip_string(ip) || ip.contains(&b'%') {
        return false;
    }
    let max = if ip.contains(&b':') { 128 } else { 32 };

    is_uint(&s[i + 1..], max, false)
}

/// Returns true if the text is a decimal number up to `max`.
fn is_uint(s: &[u8], max: u32, leading_zeros: bool) -> bool {
    if s.is_empty() || s.len() > 1 && s[0] == b'0' && !leading_zeros {
        return false;
    }

    s.iter()
        .try_fold(0_u32, |n, &b| {
            let digit = char::from(b).to_digit(10)?;

            Some(n * 10 + digit).filter(|&n| n <= max)
        })
        .is_some()
}

/// The text of the bytes of an address, which may have a wrong length,
/// `net.IP.String`.
pub fn ip_bytes_text(ip: &[u8]) -> String {
    match Addr::from_slice(ip) {
        Some(a) => a.unmap().to_string(),
        None if ip.is_empty() => "<nil>".to_owned(),
        None => ip.iter().fold("?".to_owned(), |mut s, b| {
            s.push_str(&format!("{b:02x}"));

            s
        }),
    }
}

/// Makes an address of the family from bytes, for example from a DNS record,
/// `netutil.IPToAddr`.  Empty bytes stand for the `nil` of Go.
///
/// # Panics
///
/// Panics if the family is [`AddrFamily::None`], like Go.
pub fn ip_to_addr(ip: &[u8], family: AddrFamily) -> Result<Addr, Error> {
    if ip.is_empty() {
        return Err(Error::msg("nil ip"));
    }

    let addr = Addr::from_slice(ip);
    match family {
        AddrFamily::V4 => addr
            .map(|a| a.unmap())
            .filter(|a| a.is_4())
            .ok_or_else(|| Error::msg(format!("bad ipv4 net.IP {}", ip_bytes_text(ip)))),
        // The original shows the address after a failed conversion.
        AddrFamily::V6 => addr
            .map(|a| Addr::from_16(a.as_16()))
            .ok_or_else(|| Error::msg("bad net.IP value <nil>")),
        AddrFamily::None => panic!("netutil.IPToAddr: bad address family 0"),
    }
}

/// Like [`ip_to_addr`], but an IPv4 address in IPv6 form is an IPv4 address and
/// all others are IPv6 addresses, `netutil.IPToAddrNoMapped`.
pub fn ip_to_addr_no_mapped(ip: &[u8]) -> Result<Addr, Error> {
    match Addr::from_slice(ip).map(|a| a.unmap()) {
        Some(a) if a.is_4() => Ok(a),
        _ => ip_to_addr(ip, AddrFamily::V6),
    }
}

/// An address family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AddrFamily {
    /// No family.
    #[default]
    None,
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl AddrFamily {
    /// The family of the addresses in DNS records of the type.
    pub const fn from_rr_type(rr: u16) -> Self {
        match rr {
            1 => Self::V4,
            28 => Self::V6,
            _ => Self::None,
        }
    }
}

impl Display for AddrFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::None => "none",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        })
    }
}

/// Orders IPv4 addresses before IPv6 ones, and invalid addresses last.
///
/// Like in Go, this is not a total order if both addresses are invalid.  Do not
/// pass it to [`slice::sort_by`], which may panic then; use
/// [`sort_prefer_ipv4`] or [`sort_prefer_ipv6`].
pub fn prefer_ipv4(a: &Addr, b: &Addr) -> Ordering {
    prefer(a, b, Addr::is_4)
}

/// Orders IPv6 addresses before IPv4 ones, and invalid addresses last.
///
/// Like in Go, this is not a total order if both addresses are invalid.  Do not
/// pass it to [`slice::sort_by`], which may panic then; use
/// [`sort_prefer_ipv4`] or [`sort_prefer_ipv6`].
pub fn prefer_ipv6(a: &Addr, b: &Addr) -> Ordering {
    prefer(a, b, Addr::is_6)
}

/// Sorts IPv4 addresses before IPv6 ones, and invalid addresses last, in the
/// order of Go's `slices.SortFunc` with `netutil.PreferIPv4`.
pub fn sort_prefer_ipv4(addrs: &mut [Addr]) {
    sort_prefer(addrs, prefer_ipv4);
}

/// Sorts IPv6 addresses before IPv4 ones, and invalid addresses last, in the
/// order of Go's `slices.SortFunc` with `netutil.PreferIPv6`.
pub fn sort_prefer_ipv6(addrs: &mut [Addr]) {
    sort_prefer(addrs, prefer_ipv6);
}

fn sort_prefer(addrs: &mut [Addr], cmp: fn(&Addr, &Addr) -> Ordering) {
    // Go's sort only asks whether one address is less than another, and neither
    // of two invalid ones is.  Calling them equal says the same to Rust.
    addrs.sort_by(|a, b| {
        if !a.is_valid() && !b.is_valid() {
            Ordering::Equal
        } else {
            cmp(a, b)
        }
    });
}

fn prefer(a: &Addr, b: &Addr, first: fn(&Addr) -> bool) -> Ordering {
    // Like Go, call each of two invalid addresses the greater one.
    if !a.is_valid() {
        return Ordering::Greater;
    } else if !b.is_valid() {
        return Ordering::Less;
    }

    (!first(a), a).cmp(&(!first(b), b))
}

/// A prefix whose text may be an address without the number of bits,
/// `netutil.Prefix`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix(pub netip::Prefix);

impl Prefix {
    /// Parses the text form.  Empty text is the invalid prefix.
    pub fn from_text(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();
        if s.contains(&b'/') {
            return netip::Prefix::from_text(s).map(Self);
        }

        let addr = Addr::from_text(s)?;

        let bits = addr.bit_len();

        Ok(Self(netip::Prefix::from_addr(addr, bits)))
    }
}

impl Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Returns the plain prefixes.
pub fn unembed_prefixes(prefixes: &[Prefix]) -> Vec<netip::Prefix> {
    prefixes.iter().map(|p| p.0).collect()
}

#[cfg(test)]
mod tests;
