//! Numbers and names of types, classes, opcodes, and response codes.

use std::borrow::Cow;

macro_rules! types {
    ($($konst:ident = $num:literal $name:literal,)*) => {
        $(
            #[doc = concat!("Record type ", $name, ".")]
            pub const $konst: u16 = $num;
        )*

        /// Returns the name of a record type, as `dns.TypeToString`.
        pub fn type_to_string(t: u16) -> Option<&'static str> {
            match t {
                $($num => Some($name),)*
                _ => None,
            }
        }

        /// Returns the record type of a name, as `dns.StringToType`.
        pub fn string_to_type(s: &[u8]) -> Option<u16> {
            [$(($name, $num)),*]
                .iter()
                .find(|(name, _)| name.as_bytes() == s)
                .map(|&(_, t)| t)
        }
    };
}

types! {
    TYPE_NONE = 0 "None",
    TYPE_A = 1 "A",
    TYPE_NS = 2 "NS",
    TYPE_MD = 3 "MD",
    TYPE_MF = 4 "MF",
    TYPE_CNAME = 5 "CNAME",
    TYPE_SOA = 6 "SOA",
    TYPE_MB = 7 "MB",
    TYPE_MG = 8 "MG",
    TYPE_MR = 9 "MR",
    TYPE_NULL = 10 "NULL",
    TYPE_PTR = 12 "PTR",
    TYPE_HINFO = 13 "HINFO",
    TYPE_MINFO = 14 "MINFO",
    TYPE_MX = 15 "MX",
    TYPE_TXT = 16 "TXT",
    TYPE_RP = 17 "RP",
    TYPE_AFSDB = 18 "AFSDB",
    TYPE_X25 = 19 "X25",
    TYPE_ISDN = 20 "ISDN",
    TYPE_RT = 21 "RT",
    TYPE_NSAPPTR = 23 "NSAP-PTR",
    TYPE_SIG = 24 "SIG",
    TYPE_KEY = 25 "KEY",
    TYPE_PX = 26 "PX",
    TYPE_GPOS = 27 "GPOS",
    TYPE_AAAA = 28 "AAAA",
    TYPE_LOC = 29 "LOC",
    TYPE_NXT = 30 "NXT",
    TYPE_EID = 31 "EID",
    TYPE_NIMLOC = 32 "NIMLOC",
    TYPE_SRV = 33 "SRV",
    TYPE_ATMA = 34 "ATMA",
    TYPE_NAPTR = 35 "NAPTR",
    TYPE_KX = 36 "KX",
    TYPE_CERT = 37 "CERT",
    TYPE_DNAME = 39 "DNAME",
    TYPE_OPT = 41 "OPT",
    TYPE_APL = 42 "APL",
    TYPE_DS = 43 "DS",
    TYPE_SSHFP = 44 "SSHFP",
    TYPE_IPSECKEY = 45 "IPSECKEY",
    TYPE_RRSIG = 46 "RRSIG",
    TYPE_NSEC = 47 "NSEC",
    TYPE_DNSKEY = 48 "DNSKEY",
    TYPE_DHCID = 49 "DHCID",
    TYPE_NSEC3 = 50 "NSEC3",
    TYPE_NSEC3PARAM = 51 "NSEC3PARAM",
    TYPE_TLSA = 52 "TLSA",
    TYPE_SMIMEA = 53 "SMIMEA",
    TYPE_HIP = 55 "HIP",
    TYPE_NINFO = 56 "NINFO",
    TYPE_RKEY = 57 "RKEY",
    TYPE_TALINK = 58 "TALINK",
    TYPE_CDS = 59 "CDS",
    TYPE_CDNSKEY = 60 "CDNSKEY",
    TYPE_OPENPGPKEY = 61 "OPENPGPKEY",
    TYPE_CSYNC = 62 "CSYNC",
    TYPE_ZONEMD = 63 "ZONEMD",
    TYPE_SVCB = 64 "SVCB",
    TYPE_HTTPS = 65 "HTTPS",
    TYPE_SPF = 99 "SPF",
    TYPE_UINFO = 100 "UINFO",
    TYPE_UID = 101 "UID",
    TYPE_GID = 102 "GID",
    TYPE_UNSPEC = 103 "UNSPEC",
    TYPE_NID = 104 "NID",
    TYPE_L32 = 105 "L32",
    TYPE_L64 = 106 "L64",
    TYPE_LP = 107 "LP",
    TYPE_EUI48 = 108 "EUI48",
    TYPE_EUI64 = 109 "EUI64",
    TYPE_NXNAME = 128 "NXNAME",
    TYPE_TKEY = 249 "TKEY",
    TYPE_TSIG = 250 "TSIG",
    TYPE_IXFR = 251 "IXFR",
    TYPE_AXFR = 252 "AXFR",
    TYPE_MAILB = 253 "MAILB",
    TYPE_MAILA = 254 "MAILA",
    TYPE_ANY = 255 "ANY",
    TYPE_URI = 256 "URI",
    TYPE_CAA = 257 "CAA",
    TYPE_AVC = 258 "AVC",
    TYPE_AMTRELAY = 260 "AMTRELAY",
    TYPE_RESINFO = 261 "RESINFO",
    TYPE_TA = 32768 "TA",
    TYPE_DLV = 32769 "DLV",
    TYPE_RESERVED = 65535 "Reserved",
}

pub const CLASS_INET: u16 = 1;
pub const CLASS_CSNET: u16 = 2;
pub const CLASS_CHAOS: u16 = 3;
pub const CLASS_HESIOD: u16 = 4;
pub const CLASS_NONE: u16 = 254;
pub const CLASS_ANY: u16 = 255;

pub const OPCODE_QUERY: u8 = 0;
pub const OPCODE_IQUERY: u8 = 1;
pub const OPCODE_STATUS: u8 = 2;
pub const OPCODE_NOTIFY: u8 = 4;
pub const OPCODE_UPDATE: u8 = 5;

macro_rules! rcodes {
    ($($konst:ident = $num:literal $name:literal,)*) => {
        $(
            #[doc = concat!("Response code ", $name, ".")]
            pub const $konst: u16 = $num;
        )*

        /// Returns the name of a response code, as `dns.RcodeToString`.
        pub fn rcode_to_string(rcode: u16) -> Option<&'static str> {
            match rcode {
                $($num => Some($name),)*
                _ => None,
            }
        }

        /// Returns the response code of a name, as `dns.StringToRcode`.
        pub fn string_to_rcode(s: &[u8]) -> Option<u16> {
            // An old misspelling that is still accepted.
            if s == b"NOTIMPL" {
                return Some(RCODE_NOT_IMPLEMENTED);
            }

            [$(($name, $num)),*]
                .iter()
                .find(|(name, _)| name.as_bytes() == s)
                .map(|&(_, r)| r)
        }
    };
}

rcodes! {
    RCODE_SUCCESS = 0 "NOERROR",
    RCODE_FORMAT_ERROR = 1 "FORMERR",
    RCODE_SERVER_FAILURE = 2 "SERVFAIL",
    RCODE_NAME_ERROR = 3 "NXDOMAIN",
    RCODE_NOT_IMPLEMENTED = 4 "NOTIMP",
    RCODE_REFUSED = 5 "REFUSED",
    RCODE_YX_DOMAIN = 6 "YXDOMAIN",
    RCODE_YX_RRSET = 7 "YXRRSET",
    RCODE_NX_RRSET = 8 "NXRRSET",
    RCODE_NOT_AUTH = 9 "NOTAUTH",
    RCODE_NOT_ZONE = 10 "NOTZONE",
    RCODE_STATEFUL_TYPE_NOT_IMPLEMENTED = 11 "DSOTYPENI",
    RCODE_BAD_SIG = 16 "BADSIG",
    RCODE_BAD_KEY = 17 "BADKEY",
    RCODE_BAD_TIME = 18 "BADTIME",
    RCODE_BAD_MODE = 19 "BADMODE",
    RCODE_BAD_NAME = 20 "BADNAME",
    RCODE_BAD_ALG = 21 "BADALG",
    RCODE_BAD_TRUNC = 22 "BADTRUNC",
    RCODE_BAD_COOKIE = 23 "BADCOOKIE",
}

/// Returns the name of an opcode, as `dns.OpcodeToString`.
pub fn opcode_to_string(opcode: u8) -> Option<&'static str> {
    match opcode {
        OPCODE_QUERY => Some("QUERY"),
        OPCODE_IQUERY => Some("IQUERY"),
        OPCODE_STATUS => Some("STATUS"),
        OPCODE_NOTIFY => Some("NOTIFY"),
        OPCODE_UPDATE => Some("UPDATE"),
        _ => None,
    }
}

/// Returns the name of a class, as `dns.ClassToString`.
pub fn class_to_string(class: u16) -> Option<&'static str> {
    match class {
        CLASS_INET => Some("IN"),
        CLASS_CSNET => Some("CS"),
        CLASS_CHAOS => Some("CH"),
        CLASS_HESIOD => Some("HS"),
        CLASS_NONE => Some("NONE"),
        CLASS_ANY => Some("ANY"),
        _ => None,
    }
}

/// Returns the text of a type as `dns.Type.String`.
pub fn type_text(t: u16) -> Cow<'static, str> {
    type_to_string(t).map_or_else(|| format!("TYPE{t}").into(), Cow::Borrowed)
}

/// Returns the text of a class as `dns.Class.String`.  A class named like a
/// type, such as ANY, is shown as a number.
pub fn class_text(class: u16) -> Cow<'static, str> {
    match class_to_string(class) {
        Some(s) if string_to_type(s.as_bytes()).is_none() => s.into(),
        _ => format!("CLASS{class}").into(),
    }
}
