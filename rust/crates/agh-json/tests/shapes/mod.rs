//! The types of the oracle.  Their files have the names of the Go packages.

use std::collections::BTreeMap;
use std::io::Read;

use agh_base::duration::Duration;
use agh_base::netip::{Addr, AddrPort, Prefix};
use agh_json::encode::OmitEmpty;
use agh_json::schedule::Weekly;
use agh_json::{
    Base64, Decode, Decoder, Encode, Error, GoMap, GoSlice, JsonDuration, JsonTime, NullBool,
    Reader, Time, Value, append_indent, go_type, json_struct, marshal, unmarshal,
};

mod dhcpd;
mod dnsforward;
pub mod filtering;
mod home;
pub mod querylog;
mod shapes;
mod stats;

/// Source of the decoded data.
pub type Input = Box<dyn Read>;

/// A value of one of the types.
pub trait Shape {
    fn decode_from(&mut self, dec: &mut Decoder<Input>) -> Result<(), Error>;
    fn unmarshal(&mut self, data: &[u8]) -> Result<(), Error>;
    fn marshal(&self) -> Result<Vec<u8>, Error>;
    fn indent(&self) -> Result<Vec<u8>, Error>;
}

impl<T: Decode + Encode> Shape for T {
    fn decode_from(&mut self, dec: &mut Decoder<Input>) -> Result<(), Error> {
        dec.decode(self)
    }

    fn unmarshal(&mut self, data: &[u8]) -> Result<(), Error> {
        unmarshal(data, self)
    }

    fn marshal(&self) -> Result<Vec<u8>, Error> {
        marshal(self)
    }

    fn indent(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        append_indent(&mut out, self, "  ")?;

        Ok(out)
    }
}

macro_rules! constructors {
    ($($name:literal: $t:ty,)*) => {
        /// Names of all types that can be decoded.
        pub const NAMES: &[&str] = &[$($name),*];

        pub fn new_value(name: &str) -> Box<dyn Shape> {
            if name == "home.tlsConfigSettingsExt" {
                // The handler has a pointer to an existing value.
                return Box::new(Some(home::TlsConfigSettingsExt::default()));
            }

            match name {
                $($name => Box::new(<$t>::default()),)*
                _ => panic!("bad shape {name:?}"),
            }
        }
    };
}

constructors! {
    "dhcpd.dhcpServerConfigJSON": dhcpd::DhcpServerConfigJson,
    "dhcpd.findActiveServerReq": dhcpd::FindActiveServerReq,
    "dhcpd.leaseStatic": dhcpd::LeaseStatic,
    "dnsforward.accessListJSON": dnsforward::AccessListJson,
    "dnsforward.jsonDNSConfig": dnsforward::JsonDnsConfig,
    "dnsforward.protectionJSON": dnsforward::ProtectionJson,
    "dnsforward.upstreamJSON": dnsforward::UpstreamJson,
    "filtering.BlockedServices": filtering::BlockedServices,
    "filtering.Req": filtering::Req,
    "filtering.SafeSearchConfig": filtering::SafeSearchConfig,
    "filtering.filterAddJSON": filtering::FilterAddJson,
    "filtering.filterURLReq": filtering::FilterUrlReq,
    "filtering.filteringConfig": filtering::FilteringConfig,
    "filtering.filteringRulesReq": filtering::FilteringRulesReq,
    "filtering.request": filtering::Request,
    "filtering.rewriteEntryJSON": filtering::RewriteEntryJson,
    "filtering.rewriteSettings": filtering::RewriteSettings,
    "filtering.rewriteUpdateJSON": filtering::RewriteUpdateJson,
    "filtering.settings": filtering::Settings,
    "home.applyConfigReq": home::ApplyConfigReq,
    "home.checkConfReq": home::CheckConfReq,
    "home.clientJSON": home::ClientJson,
    "home.loginJSON": home::LoginJson,
    "home.profileJSON": home::ProfileJson,
    "home.recheck": home::Recheck,
    "home.searchQueryJSON": home::SearchQueryJson,
    "home.tlsConfig": home::TlsConfigInput,
    "home.tlsConfigSettingsExt": Option<home::TlsConfigSettingsExt>,
    "home.updateJSON": home::UpdateJson,
    "querylog.getConfigResp": querylog::GetConfigResp,
    "shapes.addr": Addr,
    "shapes.any": Value,
    "shapes.containers": shapes::Containers,
    "shapes.custom": shapes::Custom,
    "shapes.embedding": shapes::Embedding,
    "shapes.inners": GoSlice<shapes::Inner>,
    "shapes.int": isize,
    "shapes.map": GoMap<GoSlice<shapes::Inner>>,
    "shapes.null_bool": NullBool,
    "shapes.optional": shapes::Optional,
    "shapes.ptr": Option<shapes::Inner>,
    "shapes.scalars": shapes::Scalars,
    "shapes.string": String,
    "shapes.strings": GoSlice<String>,
    "shapes.time": Time,
    "shapes.weekly": Weekly,
    "stats.getConfigResp": stats::GetConfigResp,
}

/// Declares types that are strings or numbers in Go.
macro_rules! newtypes {
    ($($t:ident($inner:ty) = $pkg:literal . $name:literal;)*) => {$(
        #[derive(Clone, Debug, Default)]
        pub struct $t(pub $inner);

        go_type!($t = $pkg . $name);

        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                self.0.encode(out)
            }
        }

        impl OmitEmpty for $t {
            fn is_empty_value(&self) -> bool {
                self.0.is_empty_value()
            }
        }
    )*};
}

newtypes! {
    ApiId(i64) = "rulelist"."APIID";
    BlockingMode(String) = "configmgr"."BlockingMode";
    ClientProto(String) = "querylog"."ClientProto";
    JsonUpstreamMode(String) = "dnsforward"."jsonUpstreamMode";
    Theme(String) = "configmgr"."Theme";
}

impl Decode for ApiId {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(n) = r.number::<Self, i64>() {
            self.0 = n;
        }
    }
}

impl Decode for BlockingMode {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(s) = r.text::<Self>() {
            self.0 = s.into_owned();
        }
    }
}

impl Decode for JsonUpstreamMode {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(s) = r.text::<Self>() {
            self.0 = s.into_owned();
        }
    }
}

impl Decode for Theme {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.unmarshal_text::<Self, _>(|s| {
            let ok = matches!(s, "auto" | "light" | "dark");
            s[..if ok { s.len() } else { 0 }].clone_into(&mut self.0);

            if ok {
                Ok(())
            } else {
                Err(agh_base::Error::msg(format!(
                    "bad enum value: {}, supported: [\"auto\" \"light\" \"dark\"]",
                    agh_base::quote::quote(s.as_bytes()),
                )))
            }
        });
    }
}

#[derive(Clone, Debug, Default)]
pub struct WhoisInfo {
    pub city: String,
    pub country: String,
    pub orgname: String,
}

json_struct! {
    decode encode WhoisInfo = "whois"."Info" {
        city: "city" omitempty,
        country: "country" omitempty,
        orgname: "orgname" omitempty,
    }
}
