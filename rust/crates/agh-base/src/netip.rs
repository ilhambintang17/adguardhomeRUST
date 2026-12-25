//! IP addresses like Go's `net/netip`, with its parsing, messages, text form,
//! and order.
//!
//! # Representation
//!
//! [`Addr`] is on the query path, so it is [`Copy`] and takes 32 bytes: the
//! address as two integers (an IPv4 address in its IPv4-mapped form, as in Go),
//! one byte that says what it is, and 15 bytes for the zone.  Names of Linux
//! interfaces have at most 15 bytes, so a zone needs no allocation, no lock, and
//! no reference count.  [`Prefix`] cannot have a zone and takes 24 bytes.
//!
//! A longer zone is legal, and it can only come from text, for example a
//! forged `X-Real-IP` header.  Such zones are kept in a table that never
//! shrinks, but the table has a limit, [`LONG_ZONES_LIMIT`].  Once it is full,
//! new long zones are cut to 15 bytes, so that a client cannot fill the memory.
//!
//! Like in Go, the default [`Addr`] is a value of its own: not valid, equal only
//! to itself, and sorted before all others.

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ops::Deref;
use std::str::FromStr;
use std::sync::{LazyLock, PoisonError, RwLock};

use crate::bytestring::lossy;
use crate::error::Error;
use crate::quote::quote;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    #[default]
    Invalid,
    V4,
    V6,
    /// The zone is in the address, padded with zero bytes.
    ShortZone,
    /// The first four bytes of the zone are its index in the table.
    LongZone,
}

const ZONE_LEN: usize = 15;

type Zone = [u8; ZONE_LEN];

/// An IPv4 or IPv6 address, the latter with an optional zone: `netip.Addr`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Addr {
    hi: u64,
    lo: u64,
    kind: Kind,
    zone: Zone,
}

/// The bytes that all long zones may take, including the overhead of the table.
pub const LONG_ZONES_LIMIT: usize = 1 << 20;

#[derive(Default)]
struct LongZones {
    by_index: Vec<&'static [u8]>,
    by_zone: HashMap<&'static [u8], u32>,
    size: usize,
}

static LONG_ZONES: LazyLock<RwLock<LongZones>> = LazyLock::new(RwLock::default);

impl LongZones {
    /// Returns the index of the zone, or `None` if the table is full.
    fn intern(zone: &[u8]) -> Option<u32> {
        // A rough size of an entry in the vector and the map.
        const OVERHEAD: usize = 64;

        let known = LONG_ZONES.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(&i) = known.by_zone.get(zone) {
            return Some(i);
        }
        drop(known);

        let mut zones = LONG_ZONES.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(&i) = zones.by_zone.get(zone) {
            return Some(i);
        }

        let size = zones.size + zone.len() + OVERHEAD;
        if size > LONG_ZONES_LIMIT {
            return None;
        }
        let i = u32::try_from(zones.by_index.len()).ok()?;
        let zone: &'static [u8] = Box::leak(Box::from(zone));
        zones.size = size;
        zones.by_index.push(zone);
        zones.by_zone.insert(zone, i);

        Some(i)
    }

    fn get(i: u32) -> &'static [u8] {
        let zones = LONG_ZONES.read().unwrap_or_else(PoisonError::into_inner);

        zones.by_index.get(i as usize).copied().unwrap_or_default()
    }
}

/// The bytes of an address: none, 4, or 16.
#[derive(Clone, Copy, Debug)]
pub struct Octets {
    buf: [u8; 16],
    len: usize,
}

impl Deref for Octets {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Why and where parsing failed.  The message is only made if it is needed,
/// because many callers use the parser to tell addresses from names.
struct Failure<'a> {
    msg: &'static str,
    at: &'a [u8],
}

impl<'a> Failure<'a> {
    fn new(msg: &'static str) -> Self {
        Self { msg, at: b"" }
    }

    fn at(msg: &'static str, at: &'a [u8]) -> Self {
        Self { msg, at }
    }

    fn message(&self, input: &[u8]) -> String {
        let mut s = format!("ParseAddr({}): {}", quote(input), self.msg);
        if !self.at.is_empty() {
            s.push_str(" (at ");
            s.push_str(&quote(self.at));
            s.push(')');
        }

        s
    }
}

impl Addr {
    /// The zero value of Go's type, which is not an address.
    pub const INVALID: Self = Self {
        hi: 0,
        lo: 0,
        kind: Kind::Invalid,
        zone: [0; ZONE_LEN],
    };
    /// `0.0.0.0`.
    pub const V4_UNSPECIFIED: Self = Self::from_4([0; 4]);
    /// `::`.
    pub const V6_UNSPECIFIED: Self = Self::from_16([0; 16]);
    /// `127.0.0.1`.
    pub const V4_LOCALHOST: Self = Self::from_4([127, 0, 0, 1]);
    /// `::1`.
    pub const V6_LOCALHOST: Self = Self::from_16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    const fn new(hi: u64, lo: u64, kind: Kind) -> Self {
        Self {
            hi,
            lo,
            kind,
            zone: [0; ZONE_LEN],
        }
    }

    /// An IPv4 address.
    pub const fn from_4(b: [u8; 4]) -> Self {
        Self::new(0, 0xffff_0000_0000 | u32::from_be_bytes(b) as u64, Kind::V4)
    }

    /// An IPv6 address.  An IPv4-mapped one stays an IPv6 address.
    pub const fn from_16(b: [u8; 16]) -> Self {
        let n = u128::from_be_bytes(b);

        Self::new((n >> 64) as u64, n as u64, Kind::V6)
    }

    /// An address from 4 or 16 bytes, `netip.AddrFromSlice`.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        if let Ok(b) = <[u8; 4]>::try_from(b) {
            Some(Self::from_4(b))
        } else {
            <[u8; 16]>::try_from(b).ok().map(Self::from_16)
        }
    }

    /// Parses an address, `netip.ParseAddr`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();

        parse_addr(s).map_err(|e| Error::msg(e.message(s)))
    }

    /// Like [`Addr::parse`], but does not make an error message.
    pub fn try_parse(s: impl AsRef<[u8]>) -> Option<Self> {
        parse_addr(s.as_ref()).ok()
    }

    /// Like [`Addr::parse`], but empty text is the invalid address:
    /// `Addr.UnmarshalText`.
    pub fn from_text(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();
        if s.is_empty() {
            return Ok(Self::INVALID);
        }

        Self::parse(s)
    }

    const fn bits(self) -> u128 {
        (self.hi as u128) << 64 | self.lo as u128
    }

    const fn with_bits(self, bits: u128) -> Self {
        Self {
            hi: (bits >> 64) as u64,
            lo: bits as u64,
            ..self
        }
    }

    const fn v4_octets(self) -> [u8; 4] {
        (self.lo as u32).to_be_bytes()
    }

    const fn first_group(self) -> u16 {
        (self.hi >> 48) as u16
    }

    /// Returns true if this is an address.
    pub const fn is_valid(self) -> bool {
        !matches!(self.kind, Kind::Invalid)
    }

    /// Returns true for an IPv4 address, but not for an IPv4-mapped one.
    pub const fn is_4(self) -> bool {
        matches!(self.kind, Kind::V4)
    }

    /// Returns true for an IPv6 address, including IPv4-mapped ones.
    pub const fn is_6(self) -> bool {
        !matches!(self.kind, Kind::Invalid | Kind::V4)
    }

    /// Returns true for an IPv6 address in `::ffff:0:0/96`.
    pub const fn is_4_in_6(self) -> bool {
        self.is_6() && self.hi == 0 && self.lo >> 32 == 0xffff
    }

    /// The length of the address: 0, 32, or 128.
    pub const fn bit_len(self) -> i32 {
        match self.kind {
            Kind::Invalid => 0,
            Kind::V4 => 32,
            Kind::V6 | Kind::ShortZone | Kind::LongZone => 128,
        }
    }

    /// Turns an IPv4-mapped address into the IPv4 one, without the zone.
    #[must_use]
    pub const fn unmap(self) -> Self {
        if self.is_4_in_6() {
            Self::new(self.hi, self.lo, Kind::V4)
        } else {
            self
        }
    }

    /// The zone, or nothing.
    pub fn zone(&self) -> &[u8] {
        match self.kind {
            Kind::ShortZone => {
                let len = self.zone.iter().position(|&b| b == 0);

                &self.zone[..len.unwrap_or(ZONE_LEN)]
            }
            Kind::LongZone => {
                let [a, b, c, d, ..] = self.zone;

                LongZones::get(u32::from_ne_bytes([a, b, c, d]))
            }
            Kind::Invalid | Kind::V4 | Kind::V6 => b"",
        }
    }

    /// Returns true if there is a zone.
    pub const fn has_zone(self) -> bool {
        matches!(self.kind, Kind::ShortZone | Kind::LongZone)
    }

    /// Replaces the zone.  An empty one removes it.  Does nothing for an IPv4
    /// address.
    #[must_use]
    pub fn with_zone(self, zone: impl AsRef<[u8]>) -> Self {
        let mut zone = zone.as_ref();
        let addr = self.without_zone();
        if !self.is_6() || zone.is_empty() {
            return addr;
        }

        let mut buf = [0; ZONE_LEN];
        if zone.len() > ZONE_LEN || zone.contains(&0) {
            if let Some(i) = LongZones::intern(zone) {
                buf[..4].copy_from_slice(&i.to_ne_bytes());

                return Self {
                    kind: Kind::LongZone,
                    zone: buf,
                    ..addr
                };
            }
            zone = &zone[..zone.len().min(ZONE_LEN)];
        }
        buf[..zone.len()].copy_from_slice(zone);

        Self {
            kind: Kind::ShortZone,
            zone: buf,
            ..addr
        }
    }

    /// Removes the zone.
    #[must_use]
    pub const fn without_zone(self) -> Self {
        if self.is_6() {
            Self::new(self.hi, self.lo, Kind::V6)
        } else {
            self
        }
    }

    /// `Addr.IsLinkLocalUnicast`.
    pub const fn is_link_local_unicast(self) -> bool {
        let ip = self.unmap();
        if ip.is_4() {
            matches!(ip.v4_octets(), [169, 254, ..])
        } else {
            ip.is_6() && ip.first_group() & 0xffc0 == 0xfe80
        }
    }

    /// `Addr.IsLoopback`.
    pub const fn is_loopback(self) -> bool {
        let ip = self.unmap();
        if ip.is_4() {
            ip.v4_octets()[0] == 127
        } else {
            ip.is_6() && ip.hi == 0 && ip.lo == 1
        }
    }

    /// `Addr.IsMulticast`.
    pub const fn is_multicast(self) -> bool {
        let ip = self.unmap();
        if ip.is_4() {
            ip.v4_octets()[0] & 0xf0 == 0xe0
        } else {
            ip.is_6() && ip.hi >> 56 == 0xff
        }
    }

    /// `Addr.IsInterfaceLocalMulticast`.
    pub const fn is_interface_local_multicast(self) -> bool {
        self.is_6() && !self.is_4_in_6() && self.first_group() & 0xff0f == 0xff01
    }

    /// `Addr.IsLinkLocalMulticast`.
    pub const fn is_link_local_multicast(self) -> bool {
        let ip = self.unmap();
        if ip.is_4() {
            matches!(ip.v4_octets(), [224, 0, 0, _])
        } else {
            ip.is_6() && ip.first_group() & 0xff0f == 0xff02
        }
    }

    /// `Addr.IsGlobalUnicast`.
    pub fn is_global_unicast(self) -> bool {
        let ip = self.unmap();

        ip.is_valid()
            && ip != Self::V4_UNSPECIFIED
            && ip != Self::from_4([255; 4])
            && ip != Self::V6_UNSPECIFIED
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_link_local_unicast()
    }

    /// `Addr.IsPrivate`: RFC 1918 and RFC 4193 addresses.
    pub const fn is_private(self) -> bool {
        let ip = self.unmap();
        if ip.is_4() {
            matches!(
                ip.v4_octets(),
                [10, ..] | [172, 16..=31, ..] | [192, 168, ..]
            )
        } else {
            ip.is_6() && ip.first_group() & 0xfe00 == 0xfc00
        }
    }

    /// Returns true for `0.0.0.0` and for `::` without a zone.
    pub fn is_unspecified(self) -> bool {
        self == Self::V4_UNSPECIFIED || self == Self::V6_UNSPECIFIED
    }

    /// The network of the given length that has this address, `Addr.Prefix`.
    pub fn prefix(self, bits: i32) -> Result<Prefix, Error> {
        if bits < 0 {
            return Err(Error::msg("negative Prefix bits"));
        } else if !self.is_valid() {
            return Ok(Prefix::INVALID);
        } else if bits > self.bit_len() {
            let fam = if self.is_4() { 4 } else { 6 };

            return Err(Error::msg(format!(
                "prefix length {bits} too large for IPv{fam}"
            )));
        }

        let mask = mask(bits + 128 - self.bit_len());

        Ok(Prefix::from_addr(self.with_bits(self.bits() & mask), bits))
    }

    /// The 16 bytes of the address, IPv4-mapped for an IPv4 one.
    pub const fn as_16(self) -> [u8; 16] {
        self.bits().to_be_bytes()
    }

    /// The 4 bytes of an IPv4 or IPv4-mapped address.
    pub const fn as_4(self) -> Option<[u8; 4]> {
        if self.is_4() || self.is_4_in_6() {
            Some(self.v4_octets())
        } else {
            None
        }
    }

    /// The bytes of the address in its own length, `Addr.AsSlice`.
    pub fn octets(self) -> Octets {
        let mut buf = self.as_16();
        let len = self.bit_len() as usize / 8;
        if self.is_4() {
            buf.copy_within(12.., 0);
        }

        Octets { buf, len }
    }

    /// The next address, or the invalid one.
    #[must_use]
    pub fn next(self) -> Self {
        let last = if self.is_4() {
            self.lo as u32 == u32::MAX
        } else {
            self.bits() == u128::MAX
        };
        if last || !self.is_valid() {
            return Self::INVALID;
        }

        self.with_bits(self.bits() + 1)
    }

    /// The previous address, or the invalid one.
    #[must_use]
    pub fn prev(self) -> Self {
        let first = if self.is_4() {
            self.lo as u32 == 0
        } else {
            self.bits() == 0
        };
        if first || !self.is_valid() {
            return Self::INVALID;
        }

        self.with_bits(self.bits() - 1)
    }

    /// Appends the text of the address, or nothing if it is not valid:
    /// `Addr.AppendTo` and `Addr.MarshalText`.
    pub fn append_to(&self, out: &mut Vec<u8>) {
        if self.is_valid() {
            let (buf, len) = self.format();
            out.extend_from_slice(&buf[..len]);
            if self.has_zone() {
                out.push(b'%');
                out.extend_from_slice(self.zone());
            }
        }
    }

    /// The text of the address, or an empty string if it is not valid.
    pub fn to_text(&self) -> String {
        if self.is_valid() {
            self.to_string()
        } else {
            String::new()
        }
    }

    /// The text with all zeros, `Addr.StringExpanded`.
    pub fn to_string_expanded(&self) -> String {
        if !self.is_6() {
            return self.to_string();
        }

        let mut s = String::with_capacity(39);
        for (i, g) in self.groups().into_iter().enumerate() {
            if i > 0 {
                s.push(':');
            }
            s.push_str(&format!("{g:04x}"));
        }
        if self.has_zone() {
            s.push('%');
            s.push_str(&lossy(self.zone()));
        }

        s
    }

    fn groups(self) -> [u16; 8] {
        Ipv6Addr::from_bits(self.bits()).segments()
    }

    /// Writes the text without the zone into a buffer.
    fn format(self) -> ([u8; TEXT_LEN], usize) {
        let mut w = TextBuf {
            buf: [0; TEXT_LEN],
            len: 0,
        };
        if self.is_4() || self.is_4_in_6() {
            if self.is_6() {
                w.push_all(b"::ffff:");
            }
            for (i, b) in self.v4_octets().into_iter().enumerate() {
                if i > 0 {
                    w.push(b'.');
                }
                w.push_decimal(b);
            }

            return (w.buf, w.len);
        }

        let groups = self.groups();
        let zeros = longest_zeros(&groups);
        let mut i = 0;
        while i < groups.len() {
            if i == zeros.start && !zeros.is_empty() {
                w.push_all(b"::");
                i = zeros.end;
                if i == groups.len() {
                    break;
                }
            } else if i > 0 {
                w.push(b':');
            }
            w.push_hex(groups[i]);
            i += 1;
        }

        (w.buf, w.len)
    }

    /// The address without the zone.
    pub fn to_std(self) -> Option<IpAddr> {
        match self.kind {
            Kind::Invalid => None,
            Kind::V4 => Some(Ipv4Addr::from(self.v4_octets()).into()),
            Kind::V6 | Kind::ShortZone | Kind::LongZone => {
                Some(Ipv6Addr::from_bits(self.bits()).into())
            }
        }
    }
}

/// The first of the longest runs of at least two zero groups, or an empty range.
fn longest_zeros(groups: &[u16; 8]) -> std::ops::Range<usize> {
    let mut best = 0..0;
    let mut start = 0;
    for (i, &g) in groups.iter().enumerate() {
        if g != 0 {
            start = i + 1;
        } else if i + 1 - start > best.len().max(1) {
            best = start..i + 1;
        }
    }

    best
}

const TEXT_LEN: usize = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".len();

struct TextBuf {
    buf: [u8; TEXT_LEN],
    len: usize,
}

impl TextBuf {
    fn push(&mut self, b: u8) {
        self.buf[self.len] = b;
        self.len += 1;
    }

    fn push_all(&mut self, b: &[u8]) {
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    fn push_decimal(&mut self, n: u8) {
        if n >= 100 {
            self.push(b'0' + n / 100);
        }
        if n >= 10 {
            self.push(b'0' + n / 10 % 10);
        }
        self.push(b'0' + n % 10);
    }

    fn push_hex(&mut self, n: u16) {
        let mut shift = (15 - (n | 1).leading_zeros()) / 4 * 4;
        loop {
            self.push(b"0123456789abcdef"[usize::from(n >> shift & 0xf)]);
            if shift == 0 {
                break;
            }
            shift -= 4;
        }
    }
}

/// A mask with the first `n` bits set.
const fn mask(n: i32) -> u128 {
    match n {
        1..=128 => u128::MAX << (128 - n),
        _ => 0,
    }
}

impl Hash for Addr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hi);
        state.write_u64(self.lo);
        state.write_u8(self.kind as u8);
        if self.has_zone() {
            state.write(&self.zone);
        }
    }
}

impl Ord for Addr {
    /// `Addr.Compare`: by length, then by value, then by zone.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bit_len()
            .cmp(&other.bit_len())
            .then(self.hi.cmp(&other.hi))
            .then(self.lo.cmp(&other.lo))
            .then_with(|| self.zone().cmp(other.zone()))
    }
}

impl PartialOrd for Addr {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Display for Addr {
    /// `Addr.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_valid() {
            return f.pad("invalid IP");
        }

        let (buf, len) = self.format();
        let text = lossy(&buf[..len]);
        if self.has_zone() {
            f.pad(&format!("{text}%{}", lossy(self.zone())))
        } else {
            f.pad(&text)
        }
    }
}

impl fmt::Debug for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl FromStr for Addr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

impl From<Ipv4Addr> for Addr {
    fn from(ip: Ipv4Addr) -> Self {
        Self::from_4(ip.octets())
    }
}

impl From<Ipv6Addr> for Addr {
    fn from(ip: Ipv6Addr) -> Self {
        Self::from_16(ip.octets())
    }
}

impl From<IpAddr> for Addr {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => ip.into(),
            IpAddr::V6(ip) => ip.into(),
        }
    }
}

fn parse_addr(s: &[u8]) -> Result<Addr, Failure<'_>> {
    match s.iter().find(|b| matches!(b, b'.' | b':' | b'%')) {
        Some(b'.') => {
            let mut octets = [0; 4];
            parse_v4_fields(s, &mut octets)?;

            Ok(Addr::from_4(octets))
        }
        Some(b':') => parse_v6(s),
        Some(_) => Err(Failure::new("missing IPv6 address")),
        None => Err(Failure::new("unable to parse IP")),
    }
}

fn parse_v4_fields<'a>(s: &'a [u8], octets: &mut [u8]) -> Result<(), Failure<'a>> {
    let mut val = 0_u32;
    let mut pos = 0;
    let mut digits = 0;
    for (i, &c) in s.iter().enumerate() {
        match c {
            b'0'..=b'9' => {
                if digits == 1 && val == 0 {
                    return Err(Failure::new("IPv4 field has octet with leading zero"));
                }
                val = val * 10 + u32::from(c - b'0');
                digits += 1;
                if val > 255 {
                    return Err(Failure::new("IPv4 field has value >255"));
                }
            }
            b'.' => {
                if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                    return Err(Failure::at(
                        "IPv4 field must have at least one digit",
                        &s[i..],
                    ));
                } else if pos == 3 {
                    return Err(Failure::new("IPv4 address too long"));
                }
                octets[pos] = val as u8;
                pos += 1;
                val = 0;
                digits = 0;
            }
            _ => return Err(Failure::at("unexpected character", &s[i..])),
        }
    }
    if pos < 3 {
        return Err(Failure::new("IPv4 address too short"));
    }
    octets[3] = val as u8;

    Ok(())
}

fn parse_v6(input: &[u8]) -> Result<Addr, Failure<'_>> {
    let (mut s, zone) = match input.iter().position(|&b| b == b'%') {
        Some(i) if i + 1 == input.len() => {
            return Err(Failure::new("zone must be a non-empty string"));
        }
        Some(i) => (&input[..i], &input[i + 1..]),
        None => (input, &b""[..]),
    };

    let mut ip = [0; 16];
    let mut ellipsis = None;
    if let [b':', b':', rest @ ..] = s {
        ellipsis = Some(0);
        s = rest;
        if s.is_empty() {
            return Ok(Addr::V6_UNSPECIFIED.with_zone(zone));
        }
    }

    let mut i = 0;
    while i < 16 {
        let mut group = 0_u32;
        let mut len = 0;
        while let Some(d) = s.get(len).and_then(|&c| char::from(c).to_digit(16)) {
            if len > 3 {
                return Err(Failure::at("each group must have 4 or less digits", s));
            }
            group = group << 4 | d;
            len += 1;
        }
        if len == 0 {
            return Err(Failure::at(
                "each colon-separated field must have at least one digit",
                s,
            ));
        }

        if s.get(len) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                return Err(Failure::at(
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    s,
                ));
            } else if i + 4 > 16 {
                return Err(Failure::at(
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    s,
                ));
            }
            parse_v4_fields(s, &mut ip[i..i + 4])?;
            s = b"";
            i += 4;

            break;
        }

        ip[i] = (group >> 8) as u8;
        ip[i + 1] = group as u8;
        i += 2;

        s = &s[len..];
        match s {
            [] => break,
            [b':'] => {
                return Err(Failure::at("colon must be followed by more characters", s));
            }
            [b':', rest @ ..] => s = rest,
            _ => return Err(Failure::at("unexpected character, want colon", s)),
        }

        if let [b':', rest @ ..] = s {
            if ellipsis.is_some() {
                return Err(Failure::at("multiple :: in address", s));
            }
            ellipsis = Some(i);
            s = rest;
            if s.is_empty() {
                break;
            }
        }
    }

    if !s.is_empty() {
        return Err(Failure::at("trailing garbage after address", s));
    }

    match ellipsis {
        None if i < 16 => return Err(Failure::new("address string too short")),
        Some(_) if i == 16 => {
            return Err(Failure::new(
                "the :: must expand to at least one field of zeros",
            ));
        }
        Some(start) => {
            // The groups after the ellipsis go to the end, and the bytes behind
            // them are still zero.
            ip[start..].rotate_right(16 - i);
        }
        None => {}
    }

    Ok(Addr::from_16(ip).with_zone(zone))
}

/// An IP address and a port, `netip.AddrPort`.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddrPort {
    addr: Addr,
    port: u16,
}

impl AddrPort {
    /// Joins an address and a port.
    pub const fn new(addr: Addr, port: u16) -> Self {
        Self { addr, port }
    }

    /// The address.
    pub const fn addr(self) -> Addr {
        self.addr
    }

    /// The port.
    pub const fn port(self) -> u16 {
        self.port
    }

    /// Returns true if the address is valid.
    pub const fn is_valid(self) -> bool {
        self.addr.is_valid()
    }

    /// Parses text such as `1.2.3.4:53` or `[::1]:53`, `netip.ParseAddrPort`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        fn inner(s: &[u8]) -> Result<AddrPort, Error> {
            let i = s
                .iter()
                .rposition(|&b| b == b':')
                .ok_or_else(|| Error::msg("not an ip:port"))?;
            let (mut ip, port) = (&s[..i], &s[i + 1..]);
            if ip.is_empty() {
                return Err(Error::msg("no IP"));
            } else if port.is_empty() {
                return Err(Error::msg("no port"));
            }

            let brackets = ip[0] == b'[';
            if brackets {
                ip = match ip {
                    [_, ip @ .., b']'] => ip,
                    _ => return Err(Error::msg("missing ]")),
                };
            }

            let port = crate::strconv::parse_uint(port, 10, 16)
                .ok()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| {
                    Error::msg(format!("invalid port {} parsing {}", quote(port), quote(s)))
                })?;

            let addr = Addr::parse(ip)?;
            if brackets && addr.is_4() {
                return Err(Error::msg(format!(
                    "invalid ip:port {}, square brackets can only be used with IPv6 addresses",
                    quote(s)
                )));
            } else if !brackets && addr.is_6() {
                return Err(Error::msg(format!(
                    "invalid ip:port {}, IPv6 addresses must be surrounded by square brackets",
                    quote(s)
                )));
            }

            Ok(AddrPort { addr, port })
        }

        inner(s.as_ref())
    }

    /// Like [`AddrPort::parse`], but empty text is the invalid value.
    pub fn from_text(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();
        if s.is_empty() {
            return Ok(Self::default());
        }

        Self::parse(s)
    }

    /// The text, or an empty string if the address is not valid.
    pub fn to_text(&self) -> String {
        if self.is_valid() {
            self.to_string()
        } else {
            String::new()
        }
    }

    /// The socket address without the zone.  Turning a zone into a scope ID
    /// needs the list of interfaces, which this crate does not read.
    pub fn to_std(self) -> Option<SocketAddr> {
        Some(match self.addr.to_std()? {
            IpAddr::V4(ip) => SocketAddrV4::new(ip, self.port).into(),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, self.port, 0, 0).into(),
        })
    }
}

impl From<SocketAddr> for AddrPort {
    /// Leaves out the scope ID, see [`AddrPort::to_std`].
    fn from(a: SocketAddr) -> Self {
        Self::new(a.ip().into(), a.port())
    }
}

impl Display for AddrPort {
    /// `AddrPort.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_valid() {
            f.pad("invalid AddrPort")
        } else if self.addr.is_4() {
            f.pad(&format!("{}:{}", self.addr, self.port))
        } else {
            f.pad(&format!("[{}]:{}", self.addr, self.port))
        }
    }
}

impl fmt::Debug for AddrPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl FromStr for AddrPort {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Family {
    #[default]
    None,
    V4,
    V6,
}

/// An IP network, `netip.Prefix`.  Bits of the address after the prefix are
/// kept.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Prefix {
    hi: u64,
    lo: u64,
    family: Family,
    /// Zero if the prefix is not valid.
    bits_plus_one: u8,
}

impl Prefix {
    /// The zero value of Go's type, which is not a network.
    pub const INVALID: Self = Self {
        hi: 0,
        lo: 0,
        family: Family::None,
        bits_plus_one: 0,
    };

    /// The network of an address, `netip.PrefixFrom`.  The zone is left out.  If
    /// `bits` does not fit the address, the prefix is not valid.
    pub const fn from_addr(addr: Addr, bits: i32) -> Self {
        let ok = addr.is_valid() && 0 <= bits && bits <= addr.bit_len();

        Self {
            hi: addr.hi,
            lo: addr.lo,
            family: match addr.kind {
                Kind::Invalid => Family::None,
                Kind::V4 => Family::V4,
                Kind::V6 | Kind::ShortZone | Kind::LongZone => Family::V6,
            },
            bits_plus_one: if ok { bits as u8 + 1 } else { 0 },
        }
    }

    /// Parses text such as `192.0.2.0/24`, `netip.ParsePrefix`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        fn inner(s: &[u8]) -> Result<Prefix, Error> {
            let fail = |msg: &str| Error::msg(format!("netip.ParsePrefix({}): {msg}", quote(s)));

            let i = s
                .iter()
                .rposition(|&b| b == b'/')
                .ok_or_else(|| fail("no '/'"))?;
            let (ip, bits) = (&s[..i], &s[i + 1..]);

            let addr = parse_addr(ip).map_err(|e| fail(&e.message(ip)))?;
            if addr.has_zone() {
                return Err(fail("IPv6 zones cannot be present in a prefix"));
            }

            // Signs and leading zeros are not allowed.
            let n = match bits {
                [_] | [b'1'..=b'9', ..] => crate::strconv::atoi(bits).ok(),
                _ => None,
            };
            let n = n.ok_or_else(|| fail(&format!("bad bits after slash: {}", quote(bits))))?;

            i32::try_from(n)
                .ok()
                .filter(|n| (0..=addr.bit_len()).contains(n))
                .map(|n| Prefix::from_addr(addr, n))
                .ok_or_else(|| fail("prefix length out of range"))
        }

        inner(s.as_ref())
    }

    /// Like [`Prefix::parse`], but empty text is the invalid prefix.
    pub fn from_text(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();
        if s.is_empty() {
            return Ok(Self::INVALID);
        }

        Self::parse(s)
    }

    /// The address.
    pub const fn addr(self) -> Addr {
        let kind = match self.family {
            Family::None => Kind::Invalid,
            Family::V4 => Kind::V4,
            Family::V6 => Kind::V6,
        };

        Addr::new(self.hi, self.lo, kind)
    }

    /// The length, or -1 if the prefix is not valid.
    pub const fn bits(self) -> i32 {
        self.bits_plus_one as i32 - 1
    }

    /// Returns true if this is a network.
    pub const fn is_valid(self) -> bool {
        self.bits_plus_one > 0
    }

    /// Returns true if the network has one address.
    pub const fn is_single_ip(self) -> bool {
        self.is_valid() && self.bits() == self.addr().bit_len()
    }

    /// Clears the bits after the prefix.
    #[must_use]
    pub fn masked(self) -> Self {
        if !self.is_valid() {
            return Self::INVALID;
        }

        let addr = self.addr();
        let mask = mask(self.bits() + 128 - addr.bit_len());

        Self::from_addr(addr.with_bits(addr.bits() & mask), self.bits())
    }

    /// `Prefix.Contains`.  An IPv4-mapped address is not in an IPv4 network, and
    /// an address with a zone is in none.
    pub const fn contains(self, ip: Addr) -> bool {
        match (self.family, ip.kind) {
            (Family::V4, Kind::V4) if self.is_valid() => {
                let diff = (self.lo ^ ip.lo) as u32 as u64;

                diff >> (33 - self.bits_plus_one) == 0
            }
            (Family::V6, Kind::V6) if self.is_valid() => {
                (self.addr().bits() ^ ip.bits()) & mask(self.bits()) == 0
            }
            _ => false,
        }
    }

    /// Returns true if the networks have an address in common.
    pub fn overlaps(self, other: Self) -> bool {
        if !self.is_valid() || !other.is_valid() || self.family != other.family {
            return false;
        }

        let bits = self.bits().min(other.bits());
        let mask = mask(bits + 128 - self.addr().bit_len());

        bits == 0 || (self.addr().bits() ^ other.addr().bits()) & mask == 0
    }

    /// The text, or an empty string for the zero value: `Prefix.MarshalText`.
    pub fn to_text(&self) -> String {
        if *self == Self::INVALID {
            String::new()
        } else {
            self.to_string()
        }
    }
}

impl Ord for Prefix {
    /// `Prefix.Compare`: by validity, family, masked address, length, and
    /// address.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.masked()
            .addr()
            .cmp(&other.masked().addr())
            .then_with(|| self.bits().cmp(&other.bits()))
            .then_with(|| self.addr().cmp(&other.addr()))
    }
}

impl PartialOrd for Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Display for Prefix {
    /// `Prefix.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_valid() {
            f.pad(&format!("{}/{}", self.addr(), self.bits()))
        } else {
            f.pad("invalid Prefix")
        }
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl FromStr for Prefix {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Addr {
        Addr::parse(s).unwrap()
    }

    #[test]
    fn sizes() {
        assert_eq!(size_of::<Addr>(), 32);
        assert_eq!(size_of::<Option<Addr>>(), 32);
        assert_eq!(size_of::<Prefix>(), 24);
    }

    // Cases of netip_test.go.
    #[test]
    fn parse_and_format() {
        for (input, want) in [
            ("192.140.255.0", "192.140.255.0"),
            ("::", "::"),
            ("::1", "::1"),
            (
                "fd7a:115c:a1e0:ab12:4843:cd96:626b:430b",
                "fd7a:115c:a1e0:ab12:4843:cd96:626b:430b",
            ),
            ("fd7a:115c::626b:430b", "fd7a:115c::626b:430b"),
            (
                "fd7a:115c:a1e0:ab12:4843:cd96::",
                "fd7a:115c:a1e0:ab12:4843:cd96::",
            ),
            ("::ffff:192.168.140.255", "::ffff:192.168.140.255"),
            ("::ffff:192.168.140.255%eth1", "::ffff:192.168.140.255%eth1"),
            ("::ffff:c0a8:8cff", "::ffff:192.168.140.255"),
            (
                "fd7a:115c:a1e0:ab12:4843:cd96:626b:430b%eth0",
                "fd7a:115c:a1e0:ab12:4843:cd96:626b:430b%eth0",
            ),
            ("1:2::ffff:192.168.140.255%eth1", "1:2::ffff:c0a8:8cff%eth1"),
            ("FD9E:1A04:F01D::1", "fd9e:1a04:f01d::1"),
            ("0:0:1:0:0:0:1:0", "0:0:1::1:0"),
            ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
        ] {
            assert_eq!(ip(input).to_string(), want);
            let mut text = vec![];
            ip(input).append_to(&mut text);
            assert_eq!(text, want.as_bytes());
        }
        assert_eq!(Addr::INVALID.to_string(), "invalid IP");
        assert_eq!(Addr::INVALID.to_text(), "");
        assert_eq!(
            ip("2001:db8::1%z").to_string_expanded(),
            "2001:0db8:0000:0000:0000:0000:0000:0001%z"
        );
    }

    #[test]
    fn parse_errors() {
        for (input, want) in [
            ("", r#"ParseAddr(""): unable to parse IP"#),
            ("bad", r#"ParseAddr("bad"): unable to parse IP"#),
            ("1234", r#"ParseAddr("1234"): unable to parse IP"#),
            ("%eth0", r#"ParseAddr("%eth0"): missing IPv6 address"#),
            (
                "1.2.3.4%eth1",
                r#"ParseAddr("1.2.3.4%eth1"): unexpected character (at "%eth1")"#,
            ),
            (
                ".1.2.3",
                r#"ParseAddr(".1.2.3"): IPv4 field must have at least one digit (at ".1.2.3")"#,
            ),
            (
                "1..2.3",
                r#"ParseAddr("1..2.3"): IPv4 field must have at least one digit (at ".2.3")"#,
            ),
            ("1.2.3", r#"ParseAddr("1.2.3"): IPv4 address too short"#),
            (
                "1.2.3.4.5",
                r#"ParseAddr("1.2.3.4.5"): IPv4 address too long"#,
            ),
            (
                "127.0.0.256",
                r#"ParseAddr("127.0.0.256"): IPv4 field has value >255"#,
            ),
            (
                "0300.0250.0214.0377",
                r#"ParseAddr("0300.0250.0214.0377"): IPv4 field has octet with leading zero"#,
            ),
            (
                "1:2:3:4:5:6:7",
                r#"ParseAddr("1:2:3:4:5:6:7"): address string too short"#,
            ),
            (
                "1:2:3:4:5:6:7::8",
                r#"ParseAddr("1:2:3:4:5:6:7::8"): the :: must expand to at least one field of zeros"#,
            ),
            (
                "1:2::3::4",
                r#"ParseAddr("1:2::3::4"): multiple :: in address (at ":4")"#,
            ),
            (
                "fe80:12345::",
                r#"ParseAddr("fe80:12345::"): each group must have 4 or less digits (at "12345::")"#,
            ),
            (
                "fe80::1%",
                r#"ParseAddr("fe80::1%"): zone must be a non-empty string"#,
            ),
            (
                "::1.2.3.4x%z",
                r#"ParseAddr("::1.2.3.4x%z"): unexpected character (at "x")"#,
            ),
        ] {
            assert_eq!(Addr::parse(input).unwrap_err().to_string(), want);
            assert!(Addr::try_parse(input).is_none());
        }
    }

    #[test]
    fn zones() {
        let long = "a zone with more than fifteen bytes";
        for zone in ["eth0", "123456789012345", "1234567890123456", long, "a\0b"] {
            let a = ip("fe80::1").with_zone(zone);
            assert_eq!(a.zone(), zone.as_bytes());
            assert_eq!(a, ip("fe80::1").with_zone(zone));
            assert_ne!(a, ip("fe80::1"));
            assert!(a > ip("fe80::1") && a < ip("fe80::2"));
            assert_eq!(a.without_zone(), ip("fe80::1"));
            assert_eq!(a.with_zone(""), ip("fe80::1"));
        }
        assert_eq!(ip("1.2.3.4").with_zone("x"), ip("1.2.3.4"));
        assert_eq!(ip("::ffff:1.2.3.4%x").unmap(), ip("1.2.3.4"));

        // The table is shared by the process, so its limit is tested here, after
        // the zones that need it.
        let zone = |i: usize| format!("{i:0>1000}");
        for i in 0..2 * LONG_ZONES_LIMIT / 1000 {
            let a = ip("fe80::1").with_zone(zone(i));
            assert!(zone(i).as_bytes().starts_with(a.zone()));
            assert!(a.has_zone());
        }
        let size = LONG_ZONES.read().unwrap().size;
        assert!(size <= LONG_ZONES_LIMIT);
    }

    #[test]
    fn order() {
        // The order of TestAddrLessCompare.
        let sorted = [
            Addr::INVALID,
            ip("1.2.3.4"),
            ip("8.8.8.8"),
            ip("::1"),
            ip("::1%foo"),
            ip("::1%foz"),
            ip("::2"),
        ];
        let mut got = sorted;
        got.reverse();
        got.sort();
        assert_eq!(got, sorted);
    }

    #[test]
    fn steps() {
        assert_eq!(ip("10.0.0.255").next(), ip("10.0.1.0"));
        assert_eq!(ip("255.255.255.255").next(), Addr::INVALID);
        assert_eq!(ip("0.0.0.0").prev(), Addr::INVALID);
        assert_eq!(ip("::").prev(), Addr::INVALID);
        assert_eq!(
            ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").next(),
            Addr::INVALID
        );
        assert_eq!(ip("::ffff").next(), ip("::1:0"));
    }

    #[test]
    fn addr_port() {
        for s in [
            "1.2.3.4:80",
            "[::]:80",
            "[::1%6]:0",
            "[::ffff:1.2.3.4]:65535",
        ] {
            assert_eq!(AddrPort::parse(s).unwrap().to_string(), s);
        }
        for (input, want) in [
            ("1.2.3.4", "not an ip:port"),
            (":80", "no IP"),
            ("1.2.3.4:", "no port"),
            ("[::1:80", "missing ]"),
            ("[:80", "missing ]"),
            ("1.2.3.4:x", r#"invalid port "x" parsing "1.2.3.4:x""#),
            (
                "1.2.3.4:65536",
                r#"invalid port "65536" parsing "1.2.3.4:65536""#,
            ),
            ("x:1", r#"ParseAddr("x"): unable to parse IP"#),
            (
                "[1.2.3.4]:1",
                r#"invalid ip:port "[1.2.3.4]:1", square brackets can only be used with IPv6 addresses"#,
            ),
            (
                "::1:1",
                r#"invalid ip:port "::1:1", IPv6 addresses must be surrounded by square brackets"#,
            ),
        ] {
            assert_eq!(AddrPort::parse(input).unwrap_err().to_string(), want);
        }
        assert_eq!(AddrPort::default().to_string(), "invalid AddrPort");
    }

    #[test]
    fn prefixes() {
        let p = |s: &str| Prefix::parse(s).unwrap();

        assert_eq!(p("192.168.1.5/24").to_string(), "192.168.1.5/24");
        assert_eq!(p("192.168.1.5/24").masked(), p("192.168.1.0/24"));
        assert!(p("0.0.0.0/0").contains(ip("1.2.3.4")));
        assert!(!p("0.0.0.0/0").contains(ip("::ffff:1.2.3.4")));
        assert!(!p("::/0").contains(ip("::1%z")));
        assert!(p("::1/128").contains(ip("::1")) && !p("::1/128").contains(ip("::2")));
        assert!(p("1.2.0.0/16").overlaps(p("1.2.3.0/24")));
        assert!(!p("1.2.0.0/16").overlaps(p("1.3.3.0/24")));
        assert_eq!(Prefix::from_addr(ip("1.2.3.4"), 33).bits(), -1);
        assert_eq!(
            Prefix::from_addr(ip("1.2.3.4"), 33).to_text(),
            "invalid Prefix"
        );
        assert_eq!(
            ip("::1").prefix(129).unwrap_err().to_string(),
            "prefix length 129 too large for IPv6"
        );

        for (input, want) in [
            ("1.1.1.0", r#"netip.ParsePrefix("1.1.1.0"): no '/'"#),
            (
                "1.257.1.1/24",
                r#"netip.ParsePrefix("1.257.1.1/24"): ParseAddr("1.257.1.1"): IPv4 field has value >255"#,
            ),
            (
                "1.1.1.0/q",
                r#"netip.ParsePrefix("1.1.1.0/q"): bad bits after slash: "q""#,
            ),
            (
                "1.1.1.0/+32",
                r#"netip.ParsePrefix("1.1.1.0/+32"): bad bits after slash: "+32""#,
            ),
            (
                "1.1.1.0/032",
                r#"netip.ParsePrefix("1.1.1.0/032"): bad bits after slash: "032""#,
            ),
            (
                "1.1.1.0/33",
                r#"netip.ParsePrefix("1.1.1.0/33"): prefix length out of range"#,
            ),
            (
                "::1%a/1",
                r#"netip.ParsePrefix("::1%a/1"): IPv6 zones cannot be present in a prefix"#,
            ),
        ] {
            assert_eq!(Prefix::parse(input).unwrap_err().to_string(), want);
        }
    }
}
