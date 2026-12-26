//! Resource records and questions.

use std::io::Write as _;

use crate::edns::{algorithm_name, ip_text, number_or_name};
use crate::encoding::{base32, base64, hex};
use crate::error::Error;
use crate::name::{self, Compression, Name, Seen, next_byte, push_escaped_byte};
use crate::rdata::{AplPrefix, RData, Value};
use crate::svcb::svcb_key_text;
use crate::tables::*;
use crate::wire;

const DO_BIT: u32 = 1 << 15;
const CO_BIT: u32 = 1 << 14;

/// One entry of the question section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

/// A resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// The length of the data as it was read.  `pack` does not use it.
    pub rdlength: u16,
    pub data: RData,
}

impl Question {
    /// Appends the text of the question, as `dns.Question.String`.
    pub fn text(&self, out: &mut Vec<u8>) {
        out.push(b';');
        name::sprint(out, &self.name);
        let _ = write!(
            out,
            "\t{}\t {}",
            class_text(self.qclass),
            type_text(self.qtype)
        );
    }

    pub(crate) fn wire_len<'a>(&'a self, off: usize, seen: Option<&mut Seen<'a>>) -> usize {
        name::wire_len(&self.name, off, seen, true) + 4
    }

    pub(crate) fn pack<'a>(
        &'a self,
        msg: &mut [u8],
        off: &mut usize,
        compression: Option<&mut Compression<'a>>,
        compress: bool,
    ) -> Result<(), Error> {
        *off = name::pack(&self.name, msg, *off, compression, compress)?;
        wire::put_uint(msg, off, self.qtype.into(), 2)?;

        wire::put_uint(msg, off, self.qclass.into(), 2)
    }

    /// Reads a question.  It may end after the name or the type.
    pub(crate) fn unpack(msg: &[u8], off: &mut usize) -> Result<Self, Error> {
        let mut q = Self::default();
        let (name, after) = name::unpack(msg, *off).map_err(|e| e.wrap("bad question name"))?;
        q.name = name;
        *off = after;
        if *off == msg.len() {
            return Ok(q);
        }
        q.qtype = wire::uint(msg, off, 2).map_err(|e| e.wrap("bad question qtype"))? as u16;
        if *off == msg.len() {
            return Ok(q);
        }
        q.qclass = wire::uint(msg, off, 2).map_err(|e| e.wrap("bad question qclass"))? as u16;

        Ok(q)
    }
}

impl Record {
    /// Returns a record of class IN.
    pub fn new(name: Name, rtype: u16, ttl: u32, data: RData) -> Self {
        Self {
            name,
            rtype,
            class: CLASS_INET,
            ttl,
            rdlength: 0,
            data,
        }
    }

    /// Returns an OPT record as `dns.Msg.SetEdns0` adds it.
    pub fn opt(udp_size: u16, do_bit: bool) -> Self {
        Self {
            name: b".".to_vec(),
            rtype: TYPE_OPT,
            class: udp_size,
            ttl: if do_bit { DO_BIT } else { 0 },
            rdlength: 0,
            data: RData::Opt(vec![]),
        }
    }

    /// The UDP payload size of an OPT record.
    pub fn udp_size(&self) -> u16 {
        self.class
    }

    pub fn set_udp_size(&mut self, size: u16) {
        self.class = size;
    }

    /// The DNSSEC OK bit of an OPT record.
    pub fn do_bit(&self) -> bool {
        self.ttl & DO_BIT != 0
    }

    pub fn set_do(&mut self, do_bit: bool) {
        self.ttl = self.ttl & !DO_BIT | if do_bit { DO_BIT } else { 0 };
    }

    /// The EDNS version of an OPT record.
    pub fn version(&self) -> u8 {
        (self.ttl >> 16) as u8
    }

    /// The upper bits of the response code that an OPT record holds.
    pub fn extended_rcode(&self) -> u16 {
        ((self.ttl >> 24) << 4) as u16
    }

    pub(crate) fn wire_len<'a>(&'a self, off: usize, mut seen: Option<&mut Seen<'a>>) -> usize {
        let header = name::wire_len(&self.name, off, seen.as_deref_mut(), true) + 10;

        header + self.data.wire_len(self.rtype, off + header, seen)
    }

    /// Writes the record with the given TTL.
    pub(crate) fn pack<'a>(
        &'a self,
        ttl: u32,
        msg: &mut [u8],
        off: &mut usize,
        mut compression: Option<&mut Compression<'a>>,
        compress: bool,
    ) -> Result<(), Error> {
        if *off != msg.len() {
            *off = name::pack(&self.name, msg, *off, compression.as_deref_mut(), compress)?;
            wire::put_uint(msg, off, self.rtype.into(), 2)?;
            wire::put_uint(msg, off, self.class.into(), 2)?;
            wire::put_uint(msg, off, ttl.into(), 4)?;
            wire::put_uint(msg, off, 0, 2)?;
        }
        let header_end = *off;
        self.data
            .pack(self.rtype, msg, off, compression, compress)?;
        let Ok(len) = u16::try_from(*off - header_end) else {
            return Err(Error::new(crate::error::ERR_RDATA));
        };
        if let Some(at) = header_end.checked_sub(2)
            && let Some(out) = msg.get_mut(at..header_end)
        {
            out.copy_from_slice(&len.to_be_bytes());
        }

        Ok(())
    }

    /// Reads a record at `off`, as `dns.UnpackRR`.
    pub(crate) fn unpack(msg: &[u8], off: &mut usize) -> Result<Self, Error> {
        if *off == msg.len() {
            return Ok(Self {
                name: vec![],
                rtype: 0,
                class: 0,
                ttl: 0,
                rdlength: 0,
                data: RData::empty(0),
            });
        }
        let (name, after) = name::unpack(msg, *off)?;
        *off = after;
        let rtype = wire::uint(msg, off, 2)? as u16;
        let class = wire::uint(msg, off, 2)? as u16;
        let ttl = wire::uint(msg, off, 4)? as u32;
        let rdlength = wire::uint(msg, off, 2)? as u16;
        let end = *off + usize::from(rdlength);
        let Some(msg) = msg.get(..end) else {
            return Err(Error::new("dns: overflowing header size"));
        };
        let data = if rdlength == 0 {
            RData::empty(rtype)
        } else {
            let data = RData::unpack(rtype, msg, off)?;
            if *off != end {
                return Err(Error::new("dns: bad rdlength"));
            }
            data
        };

        Ok(Self {
            name,
            rtype,
            class,
            ttl,
            rdlength,
            data,
        })
    }

    /// Appends the header text, as `dns.RR_Header.String`.  The query log
    /// removes it from the text of the record.
    pub fn header_text(&self, out: &mut Vec<u8>) {
        if self.rtype == TYPE_OPT {
            out.push(b';');
        }
        name::sprint(out, &self.name);
        let _ = write!(
            out,
            "\t{}\t{}\t{}\t",
            self.ttl,
            class_text(self.class),
            type_text(self.rtype)
        );
    }

    /// Returns the text of the record, as the `String` method of `dns.RR`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        self.text(&mut out);

        out
    }

    /// Returns the text of the data alone, as the query log shows it.
    pub fn data_bytes(&self) -> Vec<u8> {
        let mut header = vec![];
        self.header_text(&mut header);
        let mut text = self.to_bytes();
        if text.starts_with(&header) {
            text.drain(..header.len());
        }

        text
    }

    /// Appends the text of the record.
    pub fn text(&self, out: &mut Vec<u8>) {
        if matches!(self.data, RData::Opt(_)) {
            self.opt_text(out);
            return;
        }
        match &self.data {
            RData::Other(_) if crate::rdata::schema(self.rtype).is_none() => {
                name::sprint(out, &self.name);
                let _ = write!(
                    out,
                    "\t{}\tCLASS{}\tTYPE{}\t",
                    self.ttl, self.class, self.rtype
                );
            }
            RData::Other(_) if self.rtype == TYPE_TSIG => {
                out.extend_from_slice(b"\n;; TSIG PSEUDOSECTION:\n; ");
                self.header_text(out);
            }
            RData::Other(_) if matches!(self.rtype, TYPE_NULL | TYPE_TKEY) => {
                out.push(b';');
                self.header_text(out);
            }
            _ => self.header_text(out),
        }

        match &self.data {
            RData::A(a) => {
                if let Some(a) = a {
                    ip_text(out, (*a).into());
                }
            }
            RData::Aaaa(a) => {
                if let Some(a) = a {
                    if a.to_ipv4_mapped().is_some() {
                        out.extend_from_slice(b"::ffff:");
                    }
                    ip_text(out, (*a).into());
                }
            }
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => name::sprint(out, n),
            RData::Mx { preference, mx } => {
                let _ = write!(out, "{preference} ");
                name::sprint(out, mx);
            }
            RData::Soa(s) => {
                name::sprint(out, &s.ns);
                out.push(b' ');
                name::sprint(out, &s.mbox);
                let _ = write!(
                    out,
                    " {} {} {} {} {}",
                    s.serial, s.refresh, s.retry, s.expire, s.minttl
                );
            }
            RData::Txt(t) => txt_text(out, t),
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let _ = write!(out, "{priority} {weight} {port} ");
                name::sprint(out, target);
            }
            RData::Svcb(s) => {
                let _ = write!(out, "{} ", s.priority);
                name::sprint(out, &s.target);
                for p in &s.value {
                    out.push(b' ');
                    svcb_key_text(out, p.key());
                    out.extend_from_slice(b"=\"");
                    p.text(out);
                    out.push(b'"');
                }
            }
            RData::Opt(_) => {}
            RData::Other(values) if crate::rdata::schema(self.rtype).is_none() => {
                if let Some(Value::Bytes(b)) = values.first() {
                    let _ = write!(out, "\\# {} ", b.len());
                    hex(out, b, false);
                }
            }
            RData::Other(values) => fields_text(out, self.rtype, values),
        }
    }

    fn opt_text(&self, out: &mut Vec<u8>) {
        let _ = write!(
            out,
            "\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:",
            self.version()
        );
        if self.do_bit() {
            out.extend_from_slice(b" do");
        }
        if self.ttl & CO_BIT != 0 {
            out.extend_from_slice(b" co");
        }
        out.extend_from_slice(b"; ");
        let z = self.ttl & 0x3fff;
        if z != 0 {
            let _ = write!(out, "MBZ: 0x{z:04x}, ");
        }
        let _ = write!(out, "udp: {}", self.udp_size());
        if let RData::Opt(options) = &self.data {
            for o in options {
                o.line(out);
            }
        }
    }
}

/// Appends the byte of a quoted string.
fn txt_byte(out: &mut Vec<u8>, b: u8) {
    match b {
        b'"' | b'\\' => out.extend_from_slice(&[b'\\', b]),
        b' '..=b'~' => out.push(b),
        _ => push_escaped_byte(out, b),
    }
}

fn txt_text(out: &mut Vec<u8>, list: &[Vec<u8>]) {
    for (i, s) in list.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.push(b'"');
        let mut j = 0;
        while j < s.len() {
            let (b, n) = next_byte(s, j);
            if n == 0 {
                break;
            }
            txt_byte(out, b);
            j += n;
        }
        out.push(b'"');
    }
}

fn octet_text(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(br"\.") {
            out.extend_from_slice(br"\.");
            i += 2;
            continue;
        }
        let (b, n) = next_byte(s, i);
        if n == 0 {
            i += 1;
        } else {
            txt_byte(out, b);
        }
        i += n;
    }
    out.push(b'"');
}

/// Appends a time in the form `20060102150405`.  For the 32 bit times the serial
/// number arithmetic of the original changes nothing before the year 2106.
fn time_text(out: &mut Vec<u8>, t: u64) {
    let (days, secs) = (t / 86400, t % 86400);
    // Days to a date of the proleptic Gregorian calendar, with years that start
    // in March.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let _ = write!(
        out,
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
}

/// The size and precision octets of LOC, in meters.
fn cm_to_m(out: &mut Vec<u8>, x: u8) {
    let mut m = x >> 4;
    let e = x & 0x0f;
    if e < 2 {
        if e == 1 {
            m = m.wrapping_mul(10);
        }
        let _ = write!(out, "0.{m:02}");
        return;
    }
    let _ = write!(out, "{m}");
    out.resize(out.len() + usize::from(e - 2), b'0');
}

fn loc_angle(out: &mut Vec<u8>, v: u32, positive: char, negative: char) {
    const MIDDLE: u32 = 1 << 31;
    const HOUR: u32 = 60 * 1000;
    let (mut v, side) = if v > MIDDLE {
        (v - MIDDLE, positive)
    } else {
        (MIDDLE - v, negative)
    };
    let degrees = v / (60 * HOUR);
    v %= 60 * HOUR;
    let minutes = v / HOUR;
    v %= HOUR;
    let _ = write!(
        out,
        "{degrees:02} {minutes:02} {:.3} {side} ",
        f64::from(v) / 1000.0
    );
}

fn apl_text(out: &mut Vec<u8>, p: &AplPrefix) {
    if p.negation {
        out.push(b'!');
    }
    out.extend_from_slice(if p.addr.is_ipv4() { b"1:" } else { b"2:" });
    if p.addr.is_ipv6() && p.addr.to_canonical().is_ipv4() {
        out.extend_from_slice(b"::ffff:");
    }
    ip_text(out, p.addr);
    let _ = write!(out, "/{}", p.prefix);
}

fn types_text(out: &mut Vec<u8>, types: &[u16]) {
    for &t in types {
        out.push(b' ');
        out.extend_from_slice(type_text(t).as_bytes());
    }
}

/// Appends the data of the types without their own variant.
fn fields_text(out: &mut Vec<u8>, t: u16, v: &[Value]) {
    let int = |i: usize| match v.get(i) {
        Some(&Value::Int(n)) => n,
        _ => 0,
    };
    let bytes = |i: usize| match v.get(i) {
        Some(Value::Bytes(b)) => b.as_slice(),
        _ => &[],
    };
    let list = |i: usize| match v.get(i) {
        Some(Value::List(l)) => l.as_slice(),
        _ => &[],
    };
    let types = |i: usize| match v.get(i) {
        Some(Value::Types(t)) => t.as_slice(),
        _ => &[],
    };
    // Appends the numbers of the first `n` fields with spaces between them.
    let ints = |out: &mut Vec<u8>, n: usize| {
        for i in 0..n {
            if i > 0 {
                out.push(b' ');
            }
            let _ = write!(out, "{}", int(i));
        }
    };
    let salt = |out: &mut Vec<u8>, i: usize| {
        if bytes(i).is_empty() {
            out.push(b'-');
        } else {
            hex(out, bytes(i), true);
        }
    };

    match t {
        TYPE_HINFO | TYPE_ISDN => txt_text(out, &[bytes(0).to_vec(), bytes(1).to_vec()]),
        TYPE_UINFO => txt_text(out, &[bytes(0).to_vec()]),
        TYPE_MB | TYPE_MG | TYPE_MR | TYPE_MF | TYPE_MD | TYPE_DNAME | TYPE_NSAPPTR => {
            name::sprint(out, bytes(0));
        }
        TYPE_MINFO | TYPE_RP | TYPE_TALINK => {
            name::sprint(out, bytes(0));
            out.push(b' ');
            name::sprint(out, bytes(1));
        }
        TYPE_AFSDB | TYPE_RT | TYPE_KX | TYPE_LP => {
            ints(out, 1);
            out.push(b' ');
            name::sprint(out, bytes(1));
        }
        TYPE_X25 | TYPE_NULL => out.extend_from_slice(bytes(0)),
        TYPE_PX => {
            ints(out, 1);
            out.push(b' ');
            name::sprint(out, bytes(1));
            out.push(b' ');
            name::sprint(out, bytes(2));
        }
        TYPE_GPOS => {
            out.extend_from_slice(bytes(0));
            out.push(b' ');
            out.extend_from_slice(bytes(1));
            out.push(b' ');
            out.extend_from_slice(bytes(2));
        }
        TYPE_LOC => {
            loc_angle(out, int(4) as u32, 'N', 'S');
            loc_angle(out, int(5) as u32, 'E', 'W');
            let alt = int(6) as f64 / 100.0 - 100_000.0;
            if !int(6).is_multiple_of(100) {
                let _ = write!(out, "{alt:.2}m ");
            } else {
                let _ = write!(out, "{alt:.0}m ");
            }
            cm_to_m(out, int(1) as u8);
            out.extend_from_slice(b"m ");
            cm_to_m(out, int(2) as u8);
            out.extend_from_slice(b"m ");
            cm_to_m(out, int(3) as u8);
            out.push(b'm');
        }
        TYPE_SIG | TYPE_RRSIG => {
            out.extend_from_slice(type_text(int(0) as u16).as_bytes());
            let _ = write!(out, " {} {} {} ", int(1), int(2), int(3));
            time_text(out, u64::from(int(4) as u32));
            out.push(b' ');
            time_text(out, u64::from(int(5) as u32));
            let _ = write!(out, " {} ", int(6));
            name::sprint(out, bytes(7));
            out.push(b' ');
            base64(out, bytes(8));
        }
        TYPE_NSEC | TYPE_NXT => {
            name::sprint(out, bytes(0));
            types_text(out, types(1));
        }
        TYPE_DS | TYPE_CDS | TYPE_DLV | TYPE_TA => {
            ints(out, 3);
            out.push(b' ');
            hex(out, bytes(3), true);
        }
        TYPE_SSHFP => {
            ints(out, 2);
            out.push(b' ');
            hex(out, bytes(2), true);
        }
        TYPE_DNSKEY | TYPE_KEY | TYPE_CDNSKEY | TYPE_RKEY => {
            ints(out, 3);
            out.push(b' ');
            base64(out, bytes(3));
        }
        TYPE_NSEC3 => {
            ints(out, 3);
            out.push(b' ');
            salt(out, 4);
            out.push(b' ');
            base32(out, bytes(6));
            types_text(out, types(7));
        }
        TYPE_NSEC3PARAM => {
            ints(out, 3);
            out.push(b' ');
            salt(out, 4);
        }
        TYPE_TKEY => {
            out.push(b' ');
            out.extend_from_slice(bytes(0));
            out.push(b' ');
            time_text(out, u64::from(int(1) as u32));
            out.push(b' ');
            time_text(out, u64::from(int(2) as u32));
            let _ = write!(out, " {} {} {} ", int(3), int(4), int(5));
            hex(out, bytes(6), false);
            let _ = write!(out, " {} ", int(7));
            hex(out, bytes(8), false);
        }
        TYPE_TSIG => {
            out.push(b' ');
            out.extend_from_slice(bytes(0));
            out.push(b' ');
            time_text(out, int(1));
            let _ = write!(out, " {} {} ", int(2), int(3));
            hex(out, bytes(4), true);
            let _ = write!(out, " {} {} {} ", int(5), int(6), int(7));
            hex(out, bytes(8), false);
        }
        TYPE_URI => {
            ints(out, 2);
            out.push(b' ');
            octet_text(out, bytes(2));
        }
        TYPE_DHCID | TYPE_OPENPGPKEY => base64(out, bytes(0)),
        TYPE_TLSA => {
            ints(out, 3);
            out.push(b' ');
            hex(out, bytes(3), false);
        }
        TYPE_SMIMEA => {
            ints(out, 3);
            out.push(b' ');
            let mut cert = vec![];
            hex(&mut cert, bytes(3), false);
            // `splitN` leaves an empty last part, hence the space after a
            // certificate that fills its parts.
            if cert.len() < 1024 {
                out.extend_from_slice(&cert);
            } else {
                for (i, part) in cert.chunks(1024).enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(part);
                }
                if cert.len().is_multiple_of(1024) {
                    out.push(b' ');
                }
            }
        }
        TYPE_HIP => {
            let _ = write!(out, "{} ", int(1));
            hex(out, bytes(3), false);
            out.push(b' ');
            base64(out, bytes(4));
            for n in list(5) {
                out.push(b' ');
                name::sprint(out, n);
            }
        }
        TYPE_NINFO | TYPE_SPF | TYPE_AVC | TYPE_RESINFO => txt_text(out, list(0)),
        TYPE_NID | TYPE_L64 => {
            ints(out, 1);
            let mut id = vec![];
            if t == TYPE_NID {
                hex(&mut id, &int(1).to_be_bytes(), false);
            } else {
                hex(&mut id, &int(1).to_be_bytes(), true);
            }
            for (i, group) in id.chunks(4).enumerate() {
                out.push(if i == 0 { b' ' } else { b':' });
                out.extend_from_slice(group);
            }
        }
        TYPE_L32 => {
            ints(out, 1);
            if let Some(&Value::Ipv4(Some(a))) = v.get(1) {
                out.push(b' ');
                ip_text(out, a.into());
            }
        }
        TYPE_EUI48 | TYPE_EUI64 => {
            let bytes = int(0).to_be_bytes();
            let skip = if t == TYPE_EUI48 { 2 } else { 0 };
            for (i, b) in bytes[skip..].iter().enumerate() {
                if i > 0 {
                    out.push(b'-');
                }
                let _ = write!(out, "{b:02x}");
            }
        }
        TYPE_CAA => {
            ints(out, 1);
            out.push(b' ');
            out.extend_from_slice(bytes(1));
            out.push(b' ');
            octet_text(out, bytes(2));
        }
        TYPE_UID | TYPE_GID => ints(out, 1),
        TYPE_EID | TYPE_NIMLOC => hex(out, bytes(0), true),
        TYPE_CERT => {
            let cert_type = match int(0) {
                1 => Some("PKIX"),
                2 => Some("SPKI"),
                3 => Some("PGP"),
                4 => Some("IPIX"),
                5 => Some("ISPKI"),
                6 => Some("IPGP"),
                7 => Some("ACPKIX"),
                8 => Some("IACPKIX"),
                253 => Some("URI"),
                254 => Some("OID"),
                _ => None,
            };
            number_or_name(out, int(0), cert_type);
            let _ = write!(out, " {} ", int(1));
            number_or_name(out, int(2), algorithm_name(int(2) as u8));
            out.push(b' ');
            base64(out, bytes(3));
        }
        TYPE_CSYNC => {
            ints(out, 2);
            types_text(out, types(2));
        }
        TYPE_ZONEMD => {
            ints(out, 3);
            out.push(b' ');
            hex(out, bytes(3), false);
        }
        TYPE_APL => {
            if let Some(Value::Apl(prefixes)) = v.first() {
                for (i, p) in prefixes.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    apl_text(out, p);
                }
            }
        }
        TYPE_NAPTR => {
            ints(out, 2);
            for i in 2..5 {
                out.extend_from_slice(b" \"");
                out.extend_from_slice(bytes(i));
                out.push(b'"');
            }
            out.push(b' ');
            out.extend_from_slice(bytes(5));
        }
        TYPE_IPSECKEY | TYPE_AMTRELAY => {
            let relay = t == TYPE_AMTRELAY;
            let gateway_type = if relay { int(1) & 0x7f } else { int(1) };
            let _ = write!(out, "{} ", int(0));
            if relay {
                let _ = write!(out, "{} ", int(1) >> 7 & 1);
                let _ = write!(out, "{gateway_type} ");
            } else {
                let _ = write!(out, "{gateway_type} {} ", int(2));
            }
            let gateway = v.get(if relay { 2 } else { 3 });
            match (gateway_type, gateway) {
                (1 | 2, Some(Value::Gateway { addr, .. })) => match addr {
                    Some(a) => ip_text(out, *a),
                    None => out.extend_from_slice(b"<nil>"),
                },
                (3, Some(Value::Gateway { host, .. })) => out.extend_from_slice(host),
                _ => out.push(b'.'),
            }
            if !relay {
                out.push(b' ');
                base64(out, bytes(4));
            }
        }
        // The other types of `Other` have no data.
        _ => {}
    }
}
