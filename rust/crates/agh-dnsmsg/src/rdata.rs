//! Record data: the common types have their own variants, the rest is a list of
//! fields described by `schema`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::edns::{Edns0, mask};
use crate::encoding::{base32_len, base64_len};
use crate::error::{ERR_RDATA, Error};
use crate::name::{self, Compression, Name, Seen};
use crate::svcb::SvcbParam;
use crate::tables::*;
use crate::wire;

/// The data of a record.  A record without data on the wire has the empty
/// value of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Option<Ipv4Addr>),
    Aaaa(Option<Ipv6Addr>),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Mx {
        preference: u16,
        mx: Name,
    },
    Soa(Box<Soa>),
    /// Strings in presentation form, with escapes.
    Txt(Vec<Vec<u8>>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    /// SVCB and HTTPS.
    Svcb(Box<Svcb>),
    Opt(Vec<Edns0>),
    /// Every other type, field by field.  Unknown types have one field with the
    /// bytes of the data.
    Other(Vec<Value>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Soa {
    pub ns: Name,
    pub mbox: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minttl: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Svcb {
    pub priority: u16,
    pub target: Name,
    pub value: Vec<SvcbParam>,
}

/// A field of a record without its own variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(u64),
    /// A name, a string with escapes, or the bytes behind hex and base64 text.
    Bytes(Vec<u8>),
    List(Vec<Vec<u8>>),
    Types(Vec<u16>),
    Gateway {
        addr: Option<IpAddr>,
        host: Name,
    },
    Ipv4(Option<Ipv4Addr>),
    Apl(Vec<AplPrefix>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AplPrefix {
    pub negation: bool,
    pub prefix: u8,
    pub addr: IpAddr,
}

/// How a field is written.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    U8,
    U16,
    U32,
    U48,
    U64,
    /// A name that may be compressed.
    CName,
    DName,
    Str,
    Octet,
    Any,
    Txt,
    Hex,
    B64,
    /// Data whose length is an earlier field.
    HexLen(usize),
    B64Len(usize),
    B32Len(usize),
    Nsec,
    Ipv4,
    /// The gateway type is an earlier field.
    Gateway(usize),
    Names,
    Apl,
}

macro_rules! fields {
    ($t:literal $($kind:expr => $field:literal),* $(,)?) => {{
        const FIELDS: &[(Kind, &str)] = &[$(($kind, concat!($t, ".", $field))),*];
        Some(FIELDS)
    }};
}

/// The fields of the types that are in `RData::Other`.  `None` is a type that
/// is unknown, as not in `dns.TypeToRR`.
pub(crate) fn schema(t: u16) -> Option<&'static [(Kind, &'static str)]> {
    use Kind::*;
    macro_rules! ds {
        ($t:literal) => {
            fields!($t U16 => "KeyTag", U8 => "Algorithm", U8 => "DigestType", Hex => "Digest")
        };
    }
    macro_rules! dnskey {
        ($t:literal) => {
            fields!($t U16 => "Flags", U8 => "Protocol", U8 => "Algorithm", B64 => "PublicKey")
        };
    }
    macro_rules! rrsig {
        ($t:literal) => {
            fields!($t U16 => "TypeCovered", U8 => "Algorithm", U8 => "Labels", U32 => "OrigTtl",
                U32 => "Expiration", U32 => "Inception", U16 => "KeyTag", DName => "SignerName",
                B64 => "Signature")
        };
    }
    macro_rules! cert {
        ($t:literal) => {
            fields!($t U8 => "Usage", U8 => "Selector", U8 => "MatchingType", Hex => "Certificate")
        };
    }

    match t {
        TYPE_AFSDB => fields!("AFSDB" U16 => "Subtype", DName => "Hostname"),
        TYPE_AMTRELAY => fields!("AMTRELAY" U8 => "Precedence", U8 => "GatewayType",
            Gateway(1) => "GatewayHost"),
        TYPE_ANY => fields!("ANY"),
        TYPE_APL => fields!("APL" Apl => "Prefixes"),
        TYPE_AVC => fields!("AVC" Txt => "Txt"),
        TYPE_CAA => fields!("CAA" U8 => "Flag", Str => "Tag", Octet => "Value"),
        TYPE_CDNSKEY => dnskey!("CDNSKEY"),
        TYPE_CDS => ds!("CDS"),
        TYPE_CERT => fields!("CERT" U16 => "Type", U16 => "KeyTag", U8 => "Algorithm",
            B64 => "Certificate"),
        TYPE_CSYNC => fields!("CSYNC" U32 => "Serial", U16 => "Flags", Nsec => "TypeBitMap"),
        TYPE_DHCID => fields!("DHCID" B64 => "Digest"),
        TYPE_DLV => ds!("DLV"),
        TYPE_DNAME => fields!("DNAME" DName => "Target"),
        TYPE_DNSKEY => dnskey!("DNSKEY"),
        TYPE_DS => ds!("DS"),
        TYPE_EID => fields!("EID" Hex => "Endpoint"),
        TYPE_EUI48 => fields!("EUI48" U48 => "Address"),
        TYPE_EUI64 => fields!("EUI64" U64 => "Address"),
        TYPE_GID => fields!("GID" U32 => "Gid"),
        TYPE_GPOS => fields!("GPOS" Str => "Longitude", Str => "Latitude", Str => "Altitude"),
        TYPE_HINFO => fields!("HINFO" Str => "Cpu", Str => "Os"),
        TYPE_HIP => fields!("HIP" U8 => "HitLength", U8 => "PublicKeyAlgorithm",
            U16 => "PublicKeyLength", HexLen(0) => "Hit", B64Len(2) => "PublicKey",
            Names => "RendezvousServers"),
        TYPE_IPSECKEY => fields!("IPSECKEY" U8 => "Precedence", U8 => "GatewayType",
            U8 => "Algorithm", Gateway(1) => "GatewayHost", B64 => "PublicKey"),
        TYPE_ISDN => fields!("ISDN" Str => "Address", Str => "SubAddress"),
        TYPE_KEY => dnskey!("KEY"),
        TYPE_KX => fields!("KX" U16 => "Preference", DName => "Exchanger"),
        TYPE_L32 => fields!("L32" U16 => "Preference", Ipv4 => "Locator32"),
        TYPE_L64 => fields!("L64" U16 => "Preference", U64 => "Locator64"),
        TYPE_LOC => fields!("LOC" U8 => "Version", U8 => "Size", U8 => "HorizPre",
            U8 => "VertPre", U32 => "Latitude", U32 => "Longitude", U32 => "Altitude"),
        TYPE_LP => fields!("LP" U16 => "Preference", DName => "Fqdn"),
        TYPE_MB => fields!("MB" CName => "Mb"),
        TYPE_MD => fields!("MD" CName => "Md"),
        TYPE_MF => fields!("MF" CName => "Mf"),
        TYPE_MG => fields!("MG" CName => "Mg"),
        TYPE_MINFO => fields!("MINFO" CName => "Rmail", CName => "Email"),
        TYPE_MR => fields!("MR" CName => "Mr"),
        TYPE_NAPTR => fields!("NAPTR" U16 => "Order", U16 => "Preference", Str => "Flags",
            Str => "Service", Str => "Regexp", DName => "Replacement"),
        TYPE_NID => fields!("NID" U16 => "Preference", U64 => "NodeID"),
        TYPE_NIMLOC => fields!("NIMLOC" Hex => "Locator"),
        TYPE_NINFO => fields!("NINFO" Txt => "ZSData"),
        TYPE_NSAPPTR => fields!("NSAPPTR" DName => "Ptr"),
        TYPE_NSEC => fields!("NSEC" DName => "NextDomain", Nsec => "TypeBitMap"),
        TYPE_NSEC3 => fields!("NSEC3" U8 => "Hash", U8 => "Flags", U16 => "Iterations",
            U8 => "SaltLength", HexLen(3) => "Salt", U8 => "HashLength",
            B32Len(5) => "NextDomain", Nsec => "TypeBitMap"),
        TYPE_NSEC3PARAM => fields!("NSEC3PARAM" U8 => "Hash", U8 => "Flags",
            U16 => "Iterations", U8 => "SaltLength", HexLen(3) => "Salt"),
        TYPE_NULL => fields!("NULL" Any => "Data"),
        TYPE_NXNAME => fields!("NXNAME"),
        TYPE_NXT => fields!("NXT" DName => "NextDomain", Nsec => "TypeBitMap"),
        TYPE_OPENPGPKEY => fields!("OPENPGPKEY" B64 => "PublicKey"),
        TYPE_PX => fields!("PX" U16 => "Preference", DName => "Map822", DName => "Mapx400"),
        TYPE_RESINFO => fields!("RESINFO" Txt => "Txt"),
        TYPE_RKEY => dnskey!("RKEY"),
        TYPE_RP => fields!("RP" DName => "Mbox", DName => "Txt"),
        TYPE_RRSIG => rrsig!("RRSIG"),
        TYPE_RT => fields!("RT" U16 => "Preference", DName => "Host"),
        TYPE_SIG => rrsig!("SIG"),
        TYPE_SMIMEA => cert!("SMIMEA"),
        TYPE_SPF => fields!("SPF" Txt => "Txt"),
        TYPE_SSHFP => fields!("SSHFP" U8 => "Algorithm", U8 => "Type", Hex => "FingerPrint"),
        TYPE_TA => ds!("TA"),
        TYPE_TALINK => fields!("TALINK" DName => "PreviousName", DName => "NextName"),
        TYPE_TKEY => fields!("TKEY" DName => "Algorithm", U32 => "Inception",
            U32 => "Expiration", U16 => "Mode", U16 => "Error", U16 => "KeySize",
            HexLen(5) => "Key", U16 => "OtherLen", HexLen(7) => "OtherData"),
        TYPE_TLSA => cert!("TLSA"),
        TYPE_TSIG => fields!("TSIG" DName => "Algorithm", U48 => "TimeSigned", U16 => "Fudge",
            U16 => "MACSize", HexLen(3) => "MAC", U16 => "OrigId", U16 => "Error",
            U16 => "OtherLen", HexLen(7) => "OtherData"),
        TYPE_UID => fields!("UID" U32 => "Uid"),
        TYPE_UINFO => fields!("UINFO" Str => "Uinfo"),
        TYPE_URI => fields!("URI" U16 => "Priority", U16 => "Weight", Octet => "Target"),
        TYPE_X25 => fields!("X25" Str => "PSDNAddress"),
        TYPE_ZONEMD => fields!("ZONEMD" U32 => "Serial", U8 => "Scheme", U8 => "Hash",
            Hex => "Digest"),
        _ => None,
    }
}

/// Fields of a type that is not known.
const UNKNOWN: &[(Kind, &str)] = &[(Kind::Hex, "RFC3597.Rdata")];

fn fields_of(t: u16) -> &'static [(Kind, &'static str)] {
    schema(t).unwrap_or(UNKNOWN)
}

impl Kind {
    fn empty(self) -> Value {
        match self {
            Self::U8 | Self::U16 | Self::U32 | Self::U48 | Self::U64 => Value::Int(0),
            Self::Txt | Self::Names => Value::List(vec![]),
            Self::Nsec => Value::Types(vec![]),
            Self::Ipv4 => Value::Ipv4(None),
            Self::Gateway(_) => Value::Gateway {
                addr: None,
                host: vec![],
            },
            Self::Apl => Value::Apl(vec![]),
            _ => Value::Bytes(vec![]),
        }
    }

    fn width(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U48 => 6,
            _ => 8,
        }
    }
}

fn int_of(values: &[Value], i: usize) -> u64 {
    match values.get(i) {
        Some(&Value::Int(n)) => n,
        _ => 0,
    }
}

fn unpack_ipv4(msg: &[u8], off: &mut usize) -> Result<Ipv4Addr, Error> {
    let Some(&[a, b, c, d]) = msg.get(*off..*off + 4) else {
        return Err(Error::new("dns: overflow unpacking a"));
    };
    *off += 4;

    Ok(Ipv4Addr::new(a, b, c, d))
}

fn unpack_ipv6(msg: &[u8], off: &mut usize) -> Result<Ipv6Addr, Error> {
    let Some(b) = msg.get(*off..*off + 16) else {
        return Err(Error::new("dns: overflow unpacking aaaa"));
    };
    let mut a = [0; 16];
    a.copy_from_slice(b);
    *off += 16;

    Ok(a.into())
}

fn unpack_name(msg: &[u8], off: &mut usize) -> Result<Name, Error> {
    let (name, after) = name::unpack(msg, *off)?;
    *off = after;

    Ok(name)
}

fn unpack_strings(msg: &[u8], off: &mut usize) -> Result<Vec<Vec<u8>>, Error> {
    let mut list = vec![];
    while *off < msg.len() {
        list.push(wire::string(msg, off)?);
    }

    Ok(list)
}

fn unpack_types(msg: &[u8], off: &mut usize) -> Result<Vec<u16>, Error> {
    let err = |text| Err(Error::new(text));
    let mut types = vec![];
    let mut last = None;
    while *off < msg.len() {
        let Some(&[window, len]) = msg.get(*off..*off + 2) else {
            return err("dns: overflow unpacking NSEC(3)");
        };
        *off += 2;
        let len = usize::from(len);
        if last.is_some_and(|last| window <= last) {
            return err("dns: out of order NSEC(3) block in type bitmap");
        }
        if len == 0 {
            return err("dns: empty NSEC(3) block in type bitmap");
        }
        if len > 32 {
            return err("dns: NSEC(3) block too long in type bitmap");
        }
        let Some(bits) = msg.get(*off..*off + len) else {
            return err("dns: overflowing NSEC(3) block in type bitmap");
        };
        for (j, &b) in bits.iter().enumerate() {
            for bit in 0..8 {
                if b & 0x80 >> bit != 0 {
                    types.push(u16::from(window) * 256 + (j * 8 + bit) as u16);
                }
            }
        }
        *off += len;
        last = Some(window);
    }

    Ok(types)
}

fn unpack_apl_prefix(msg: &[u8], off: &mut usize) -> Result<AplPrefix, Error> {
    let short = |_| Error::new("dns: overflow unpacking APL prefix");
    let family = wire::uint(msg, off, 2).map_err(short)?;
    let prefix = wire::uint(msg, off, 1).map_err(short)? as u8;
    let nlen = wire::uint(msg, off, 1).map_err(short)? as u8;
    let size = match family {
        1 => 4,
        2 => 16,
        _ => return Err(Error::new("dns: unrecognized APL address family")),
    };
    if usize::from(prefix) > 8 * size {
        return Err(Error::new("dns: APL prefix too long"));
    }
    let n = usize::from(nlen & 0x7f);
    if n > size {
        return Err(Error::new("dns: APL length too long"));
    }
    let Some(b) = msg.get(*off..*off + n) else {
        return Err(Error::new("dns: overflow unpacking APL address"));
    };
    let mut ip = [0; 16];
    ip[..n].copy_from_slice(b);
    *off += n;
    if b.last() == Some(&0) {
        return Err(Error::new("dns: extra APL address bits"));
    }
    let addr = if size == 4 {
        IpAddr::from([ip[0], ip[1], ip[2], ip[3]])
    } else {
        IpAddr::from(ip)
    };

    Ok(AplPrefix {
        negation: nlen & 0x80 != 0,
        prefix,
        addr,
    })
}

fn pack_apl_prefix(p: &AplPrefix, msg: &mut [u8], off: &mut usize) -> Result<(), Error> {
    let mut buf = [0; 16];
    let (family, addr) = match p.addr {
        IpAddr::V4(ip) => {
            buf[..4].copy_from_slice(&mask(ip.octets(), p.prefix));
            (1, &buf[..4])
        }
        IpAddr::V6(ip) => {
            buf = mask(ip.octets(), p.prefix);
            (2, &buf[..])
        }
    };
    let addr = &addr[..usize::from(p.prefix).div_ceil(8).min(addr.len())];
    let n = addr.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    wire::put_uint(msg, off, family, 2)?;
    wire::put_uint(msg, off, p.prefix.into(), 1)?;
    let negation = if p.negation { 0x80 } else { 0 };
    wire::put_uint(msg, off, negation | n as u64, 1)?;

    wire::put_bytes(msg, off, &addr[..n], "dns: overflow packing APL prefix")
}

/// The length that the type bit maps take, as `typeBitMapLen`.
fn types_len(types: &[u16]) -> usize {
    let mut l = 0;
    let (mut last_window, mut last_len) = (0, 0_u16);
    for &t in types {
        let (window, len) = (t / 256, t % 256 / 8 + 1);
        if window > last_window && last_len != 0 {
            l += usize::from(last_len) + 2;
            last_len = 0;
        }
        if window < last_window || len < last_len {
            continue;
        }
        (last_window, last_len) = (window, len);
    }

    l + usize::from(last_len) + 2
}

fn pack_types(types: &[u16], msg: &mut [u8], off: &mut usize) -> Result<(), Error> {
    if types.is_empty() {
        return Ok(());
    }
    let zero = types_len(types).min(msg.len() - *off);
    msg[*off..*off + zero].fill(0);
    let (mut last_window, mut last_len) = (0, 0_u16);
    for &t in types {
        let (window, len) = (t / 256, t % 256 / 8 + 1);
        if window > last_window && last_len != 0 {
            *off += usize::from(last_len) + 2;
            last_len = 0;
        }
        if window < last_window || len < last_len {
            return Err(Error::new("dns: nsec bits out of order"));
        }
        let Some(block) = msg.get_mut(*off..*off + 2 + usize::from(len)) else {
            return Err(Error::new("dns: overflow packing nsec"));
        };
        block[0] = window as u8;
        block[1] = len as u8;
        block[1 + usize::from(len)] |= 0x80 >> (t % 8);
        (last_window, last_len) = (window, len);
    }
    *off += usize::from(last_len) + 2;

    Ok(())
}

fn pack_name<'a>(
    name: &'a [u8],
    msg: &mut [u8],
    off: &mut usize,
    compression: Option<&mut Compression<'a>>,
    compress: bool,
) -> Result<(), Error> {
    *off = name::pack(name, msg, *off, compression, compress)?;

    Ok(())
}

fn pack_strings(list: &[Vec<u8>], msg: &mut [u8], off: &mut usize) -> Result<(), Error> {
    if list.is_empty() {
        let Some(b) = msg.get_mut(*off) else {
            return Err(Error::new(crate::error::ERR_BUF));
        };
        *b = 0;
        return Ok(());
    }

    list.iter().try_for_each(|s| wire::put_string(msg, off, s))
}

fn pack_options(options: &[Edns0], msg: &mut [u8], off: &mut usize) -> Result<(), Error> {
    const ERR: &str = "dns: overflow packing opt";
    for o in options {
        let b = o.pack().map_err(|_| Error::new(ERR))?;
        if *off + 4 > msg.len() {
            return Err(Error::new(ERR));
        }
        wire::put_uint(msg, off, o.code().into(), 2)?;
        wire::put_uint(msg, off, b.len() as u64 & 0xffff, 2)?;
        wire::put_bytes(msg, off, &b, ERR)?;
    }

    Ok(())
}

fn pack_params(params: &[SvcbParam], msg: &mut [u8], off: &mut usize) -> Result<(), Error> {
    const ERR: &str = "dns: overflow packing SVCB";
    let mut params: Vec<_> = params.iter().collect();
    params.sort_by_key(|p| p.key());
    let mut prev = u16::MAX;
    for p in params {
        if p.key() == prev {
            return Err(Error::new("dns: repeated SVCB keys are not allowed"));
        }
        prev = p.key();
        let b = p.pack()?;
        let err = |_| Error::new(ERR);
        wire::put_uint(msg, off, p.key().into(), 2).map_err(err)?;
        wire::put_uint(msg, off, b.len() as u64 & 0xffff, 2).map_err(err)?;
        wire::put_bytes(msg, off, &b, ERR)?;
    }

    Ok(())
}

impl RData {
    /// Returns the value of a record of type `t` without data.
    pub fn empty(t: u16) -> Self {
        match t {
            TYPE_A => Self::A(None),
            TYPE_AAAA => Self::Aaaa(None),
            TYPE_NS => Self::Ns(vec![]),
            TYPE_CNAME => Self::Cname(vec![]),
            TYPE_PTR => Self::Ptr(vec![]),
            TYPE_MX => Self::Mx {
                preference: 0,
                mx: vec![],
            },
            TYPE_SOA => Self::Soa(Box::default()),
            TYPE_TXT => Self::Txt(vec![]),
            TYPE_SRV => Self::Srv {
                priority: 0,
                weight: 0,
                port: 0,
                target: vec![],
            },
            TYPE_SVCB | TYPE_HTTPS => Self::Svcb(Box::default()),
            TYPE_OPT => Self::Opt(vec![]),
            _ => Self::Other(fields_of(t).iter().map(|(k, _)| k.empty()).collect()),
        }
    }

    /// Reads the data of a record of type `t` that starts at `off` and ends at
    /// the end of `msg`.  Data that ends between two fields is accepted.
    pub(crate) fn unpack(t: u16, msg: &[u8], off: &mut usize) -> Result<Self, Error> {
        let mut data = Self::empty(t);

        // Reads a field and stops if it was the last of the data.
        macro_rules! field {
            ($dst:expr, $read:expr, $name:literal) => {
                $dst = $read.map_err(|e: Error| e.wrap($name))?;
                if *off == msg.len() {
                    return Ok(data);
                }
            };
        }
        macro_rules! last {
            ($dst:expr, $read:expr, $name:literal) => {
                $dst = $read.map_err(|e: Error| e.wrap($name))?;
            };
        }
        macro_rules! uint {
            ($n:literal) => {
                wire::uint(msg, off, $n).map(|v| v as _)
            };
        }

        match &mut data {
            Self::A(a) => {
                last!(*a, unpack_ipv4(msg, off).map(Some), "A.A");
            }
            Self::Aaaa(a) => {
                last!(*a, unpack_ipv6(msg, off).map(Some), "AAAA.AAAA");
            }
            Self::Ns(n) => {
                last!(*n, unpack_name(msg, off), "NS.Ns");
            }
            Self::Cname(n) => {
                last!(*n, unpack_name(msg, off), "CNAME.Target");
            }
            Self::Ptr(n) => {
                last!(*n, unpack_name(msg, off), "PTR.Ptr");
            }
            Self::Mx { preference, mx } => {
                field!(*preference, uint!(2), "MX.Preference");
                last!(*mx, unpack_name(msg, off), "MX.Mx");
            }
            Self::Soa(s) => {
                let mut soa = Soa::default();
                let res = (|| {
                    macro_rules! soa_field {
                        ($dst:ident, $read:expr, $name:literal) => {
                            soa.$dst = $read.map_err(|e: Error| e.wrap($name))?;
                            if *off == msg.len() {
                                return Ok(());
                            }
                        };
                    }
                    soa_field!(ns, unpack_name(msg, off), "SOA.Ns");
                    soa_field!(mbox, unpack_name(msg, off), "SOA.Mbox");
                    soa_field!(serial, uint!(4), "SOA.Serial");
                    soa_field!(refresh, uint!(4), "SOA.Refresh");
                    soa_field!(retry, uint!(4), "SOA.Retry");
                    soa_field!(expire, uint!(4), "SOA.Expire");
                    soa.minttl = uint!(4).map_err(|e: Error| e.wrap("SOA.Minttl"))?;
                    Ok::<_, Error>(())
                })();
                res?;
                **s = soa;
            }
            Self::Txt(t) => {
                last!(*t, unpack_strings(msg, off), "TXT.Txt");
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                field!(*priority, uint!(2), "SRV.Priority");
                field!(*weight, uint!(2), "SRV.Weight");
                field!(*port, uint!(2), "SRV.Port");
                last!(*target, unpack_name(msg, off), "SRV.Target");
            }
            Self::Svcb(s) => {
                unpack_svcb(t, msg, off, s)?;
            }
            Self::Opt(options) => {
                last!(*options, unpack_options(msg, off), "OPT.Option");
            }
            Self::Other(values) => unpack_fields(fields_of(t), msg, off, values)?,
        }

        Ok(data)
    }

    pub(crate) fn pack<'a>(
        &'a self,
        t: u16,
        msg: &mut [u8],
        off: &mut usize,
        mut compression: Option<&mut Compression<'a>>,
        compress: bool,
    ) -> Result<(), Error> {
        macro_rules! name {
            ($n:expr, $compress:expr) => {
                pack_name($n, msg, off, compression.as_deref_mut(), $compress)?
            };
        }
        macro_rules! uint {
            ($v:expr, $n:literal) => {
                wire::put_uint(msg, off, u64::from($v), $n)?
            };
        }

        match self {
            Self::A(a) => {
                if let Some(a) = a {
                    wire::put_bytes(msg, off, &a.octets(), "dns: overflow packing a")?;
                }
            }
            Self::Aaaa(a) => {
                if let Some(a) = a {
                    wire::put_bytes(msg, off, &a.octets(), "dns: overflow packing aaaa")?;
                }
            }
            Self::Ns(n) | Self::Cname(n) | Self::Ptr(n) => name!(n, compress),
            Self::Mx { preference, mx } => {
                uint!(*preference, 2);
                name!(mx, compress);
            }
            Self::Soa(s) => {
                name!(&s.ns, compress);
                name!(&s.mbox, compress);
                uint!(s.serial, 4);
                uint!(s.refresh, 4);
                uint!(s.retry, 4);
                uint!(s.expire, 4);
                uint!(s.minttl, 4);
            }
            Self::Txt(t) => pack_strings(t, msg, off)?,
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                uint!(*priority, 2);
                uint!(*weight, 2);
                uint!(*port, 2);
                name!(target, false);
            }
            Self::Svcb(s) => {
                uint!(s.priority, 2);
                name!(&s.target, false);
                pack_params(&s.value, msg, off)?;
            }
            Self::Opt(options) => pack_options(options, msg, off)?,
            Self::Other(values) => {
                let mut gateway_type = 0;
                for (&(kind, _), value) in fields_of(t).iter().zip(values) {
                    if let Kind::Gateway(i) = kind {
                        gateway_type = int_of(values, i);
                    }
                    match (kind, value) {
                        (_, &Value::Int(v)) => wire::put_uint(msg, off, v, kind.width())?,
                        (Kind::CName, Value::Bytes(n)) => name!(n, compress),
                        (Kind::DName, Value::Bytes(n)) => name!(n, false),
                        (Kind::Str, Value::Bytes(s)) => wire::put_string(msg, off, s)?,
                        (Kind::Octet, Value::Bytes(s)) => wire::put_unescaped(msg, off, s)?,
                        (Kind::Any, Value::Bytes(b)) => {
                            wire::put_bytes(msg, off, b, "dns: overflow packing anything")?;
                        }
                        (Kind::Hex | Kind::HexLen(_), Value::Bytes(b)) => {
                            wire::put_bytes(msg, off, b, "dns: overflow packing hex")?;
                        }
                        (Kind::B64 | Kind::B64Len(_), Value::Bytes(b)) => {
                            wire::put_bytes(msg, off, b, "dns: overflow packing base64")?;
                        }
                        (Kind::B32Len(_), Value::Bytes(b)) => {
                            wire::put_bytes(msg, off, b, "dns: overflow packing base32")?;
                        }
                        (Kind::Txt, Value::List(l)) => pack_strings(l, msg, off)?,
                        (Kind::Names, Value::List(l)) => {
                            for n in l {
                                name!(n, false);
                            }
                        }
                        (Kind::Nsec, Value::Types(t)) => pack_types(t, msg, off)?,
                        (Kind::Ipv4, Value::Ipv4(a)) => {
                            if let Some(a) = a {
                                wire::put_bytes(msg, off, &a.octets(), "dns: overflow packing a")?;
                            }
                        }
                        (Kind::Gateway(_), Value::Gateway { addr, host }) => {
                            match (gateway_type, addr) {
                                (1, Some(IpAddr::V4(a))) => wire::put_bytes(
                                    msg,
                                    off,
                                    &a.octets(),
                                    "dns: overflow packing a",
                                )?,
                                (2, Some(IpAddr::V6(a))) => wire::put_bytes(
                                    msg,
                                    off,
                                    &a.octets(),
                                    "dns: overflow packing aaaa",
                                )?,
                                (3, _) => name!(host, false),
                                _ => {}
                            }
                        }
                        (Kind::Apl, Value::Apl(prefixes)) => {
                            for p in prefixes {
                                pack_apl_prefix(p, msg, off)?;
                            }
                        }
                        _ => return Err(Error::new(ERR_RDATA)),
                    }
                }
            }
        }

        Ok(())
    }

    /// The length that the data adds to a message, as the `len` methods.  It is
    /// not less than the packed length for data that was unpacked.  `off` is
    /// the offset of the data, `at` the sum of the earlier fields.
    pub(crate) fn wire_len<'a>(
        &'a self,
        t: u16,
        off: usize,
        mut seen: Option<&mut Seen<'a>>,
    ) -> usize {
        let mut l = 0;
        macro_rules! name {
            ($n:expr, $compress:expr) => {
                l += name::wire_len($n, off + l, seen.as_deref_mut(), $compress)
            };
        }

        match self {
            Self::A(a) => l += a.map_or(0, |_| 4),
            Self::Aaaa(a) => l += a.map_or(0, |_| 16),
            Self::Ns(n) | Self::Cname(n) | Self::Ptr(n) => name!(n, true),
            Self::Mx { mx, .. } => {
                l += 2;
                name!(mx, true);
            }
            Self::Soa(s) => {
                name!(&s.ns, true);
                name!(&s.mbox, true);
                l += 20;
            }
            Self::Txt(t) => l += t.iter().map(|s| s.len() + 1).sum::<usize>(),
            Self::Srv { target, .. } => {
                l += 6;
                name!(target, false);
            }
            Self::Svcb(s) => {
                l += 2;
                name!(&s.target, false);
                l += s.value.iter().map(|p| 4 + p.wire_len()).sum::<usize>();
            }
            Self::Opt(options) => {
                l += options
                    .iter()
                    .map(|o| 4 + o.pack().map_or(0, |b| b.len()))
                    .sum::<usize>();
            }
            Self::Other(values) => {
                let mut gateway_type = 0;
                for (&(kind, _), value) in fields_of(t).iter().zip(values) {
                    if let Kind::Gateway(i) = kind {
                        gateway_type = int_of(values, i);
                    }
                    match (kind, value) {
                        (_, Value::Int(_)) => l += kind.width(),
                        (Kind::CName, Value::Bytes(n)) => name!(n, true),
                        (Kind::DName, Value::Bytes(n)) => name!(n, false),
                        (Kind::Str, Value::Bytes(s)) => l += s.len() + 1,
                        (Kind::B64 | Kind::B64Len(_), Value::Bytes(b)) => {
                            l += base64_len(b.len()) / 4 * 3;
                        }
                        (Kind::B32Len(_), Value::Bytes(b)) => l += base32_len(b.len()),
                        (_, Value::Bytes(b)) => l += b.len(),
                        (Kind::Names, Value::List(list)) => {
                            for n in list {
                                name!(n, false);
                            }
                        }
                        (_, Value::List(list)) => {
                            l += list.iter().map(|s| s.len() + 1).sum::<usize>();
                        }
                        (_, Value::Types(types)) => l += types_len(types),
                        (_, Value::Ipv4(a)) => l += a.map_or(0, |_| 4),
                        (_, Value::Gateway { host, .. }) => {
                            l += match gateway_type {
                                1 => 4,
                                2 => 16,
                                3 => host.len() + 1,
                                _ => 0,
                            };
                        }
                        (_, Value::Apl(prefixes)) => {
                            l += prefixes
                                .iter()
                                .map(|p| 4 + usize::from(p.prefix).div_ceil(8))
                                .sum::<usize>();
                        }
                    }
                }
                // Go counts two octets more than the fields of NSEC3 take.
                if t == TYPE_NSEC3 {
                    l += 2;
                }
            }
        }

        l
    }
}

fn unpack_svcb(t: u16, msg: &[u8], off: &mut usize, s: &mut Svcb) -> Result<(), Error> {
    let https = t == TYPE_HTTPS;
    let wrap = |svcb, https_text| move |e: Error| e.wrap(if https { https_text } else { svcb });
    s.priority = wire::uint(msg, off, 2).map_err(wrap("SVCB.Priority", "HTTPS.Priority"))? as u16;
    if *off == msg.len() {
        return Ok(());
    }
    s.target = unpack_name(msg, off).map_err(wrap("SVCB.Target", "HTTPS.Target"))?;
    if *off == msg.len() {
        return Ok(());
    }
    s.value = unpack_params(msg, off).map_err(wrap("SVCB.Value", "HTTPS.Value"))?;

    Ok(())
}

fn unpack_params(msg: &[u8], off: &mut usize) -> Result<Vec<SvcbParam>, Error> {
    let short = || Error::new("dns: overflow unpacking SVCB");
    let mut params: Vec<SvcbParam> = vec![];
    while *off < msg.len() {
        let code = wire::uint(msg, off, 2).map_err(|_| short())? as u16;
        let len = wire::uint(msg, off, 2).map_err(|_| short())? as usize;
        let b = msg.get(*off..*off + len).ok_or_else(short)?;
        let p = SvcbParam::unpack(code, b)?;
        if params.last().is_some_and(|last| p.key() <= last.key()) {
            return Err(Error::new(
                "dns: SVCB keys not in strictly increasing order",
            ));
        }
        params.push(p);
        *off += len;
    }

    Ok(params)
}

fn unpack_options(msg: &[u8], off: &mut usize) -> Result<Vec<Edns0>, Error> {
    let short = || Error::new("dns: overflow unpacking opt");
    let mut options = vec![];
    while *off < msg.len() {
        let code = wire::uint(msg, off, 2).map_err(|_| short())? as u16;
        let len = wire::uint(msg, off, 2).map_err(|_| short())? as usize;
        let b = msg.get(*off..*off + len).ok_or_else(short)?;
        options.push(Edns0::unpack(code, b)?);
        *off += len;
    }

    Ok(options)
}

fn unpack_fields(
    fields: &[(Kind, &str)],
    msg: &[u8],
    off: &mut usize,
    values: &mut [Value],
) -> Result<(), Error> {
    for (i, &(kind, field)) in fields.iter().enumerate() {
        let wrap = |e: Error| e.wrap(field);
        // Data with a length field is not followed by a check for the end, and
        // its errors have no field name.
        let mut sized = None;
        let value = match kind {
            Kind::U8 | Kind::U16 | Kind::U32 | Kind::U48 | Kind::U64 => {
                Value::Int(wire::uint(msg, off, kind.width()).map_err(wrap)?)
            }
            Kind::CName | Kind::DName => Value::Bytes(unpack_name(msg, off).map_err(wrap)?),
            Kind::Str => Value::Bytes(wire::string(msg, off).map_err(wrap)?),
            Kind::Octet | Kind::Any | Kind::Hex | Kind::B64 => {
                let b = msg[*off..].to_vec();
                *off = msg.len();
                Value::Bytes(b)
            }
            Kind::HexLen(len) => {
                sized = Some((len, "dns: overflow unpacking hex"));
                Value::Int(0)
            }
            Kind::B64Len(len) => {
                sized = Some((len, "dns: overflow unpacking base64"));
                Value::Int(0)
            }
            Kind::B32Len(len) => {
                sized = Some((len, "dns: overflow unpacking base32"));
                Value::Int(0)
            }
            Kind::Txt => Value::List(unpack_strings(msg, off).map_err(wrap)?),
            Kind::Names => {
                let mut names = vec![];
                while *off < msg.len() {
                    names.push(unpack_name(msg, off).map_err(wrap)?);
                }
                Value::List(names)
            }
            Kind::Nsec => Value::Types(unpack_types(msg, off).map_err(wrap)?),
            Kind::Ipv4 => Value::Ipv4(Some(unpack_ipv4(msg, off).map_err(wrap)?)),
            Kind::Gateway(t) => {
                let (mut addr, mut host) = (None, vec![]);
                match int_of(values, t) {
                    1 => addr = Some(unpack_ipv4(msg, off).map_err(wrap)?.into()),
                    2 => addr = Some(unpack_ipv6(msg, off).map_err(wrap)?.into()),
                    3 => host = unpack_name(msg, off).map_err(wrap)?,
                    _ => {}
                }
                Value::Gateway { addr, host }
            }
            Kind::Apl => {
                let mut prefixes = vec![];
                while *off < msg.len() {
                    prefixes.push(unpack_apl_prefix(msg, off).map_err(wrap)?);
                }
                Value::Apl(prefixes)
            }
        };
        if let Some((len, err)) = sized {
            let end = *off + int_of(values, len) as usize;
            let Some(b) = msg.get(*off..end) else {
                return Err(Error::new(err));
            };
            values[i] = Value::Bytes(b.to_vec());
            *off = end;
            continue;
        }
        values[i] = value;
        if *off == msg.len() {
            break;
        }
    }

    Ok(())
}
