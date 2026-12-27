//! `client.Persistent`: identifiers, settings and validation.

use std::any::Any;
use std::sync::Arc;

use agh_base::{
    Error,
    netip::{Addr, Prefix},
    netutil,
    quote::quote,
};

/// Settings values that another component owns and this crate only carries.
pub type Opaque = Arc<dyn Any + Send + Sync>;

/// The tags a client may have, sorted.
pub const ALLOWED_TAGS: [&str; 21] = [
    "device_audio",
    "device_camera",
    "device_gameconsole",
    "device_laptop",
    "device_nas",
    "device_other",
    "device_pc",
    "device_phone",
    "device_printer",
    "device_securityalarm",
    "device_tablet",
    "device_tv",
    "os_android",
    "os_ios",
    "os_linux",
    "os_macos",
    "os_other",
    "os_windows",
    "user_admin",
    "user_child",
    "user_regular",
];

/// A persistent client: the identifiers that match DNS requests to it and its
/// settings.
#[derive(Clone, Debug, Default)]
pub struct PersistentClient {
    name: String,
    uid: String,
    pub(crate) ips: Vec<Addr>,
    pub(crate) subnets: Vec<Prefix>,
    pub(crate) macs: Vec<Vec<u8>>,
    pub(crate) client_ids: Vec<String>,
    /// Categories of the client, from [`ALLOWED_TAGS`].
    pub tags: Vec<String>,
    /// Custom upstream servers.
    pub upstreams: Vec<String>,
    /// Size of the cache of the custom upstreams.
    pub upstreams_cache_size: u32,
    /// Whether the custom upstreams have a cache.
    pub upstreams_cache_enabled: bool,
    /// Whether the filtering settings below replace the global ones.
    pub use_own_settings: bool,
    /// Whether filtering is enabled.
    pub filtering_enabled: bool,
    /// Whether safe search is enabled.
    pub safe_search_enabled: bool,
    /// The safe search rewriter and its configuration.
    pub safe_search: Option<Opaque>,
    /// Whether safe browsing is enabled.
    pub safe_browsing_enabled: bool,
    /// Whether parental control is enabled.
    pub parental_enabled: bool,
    /// Whether `blocked_services` replaces the global ones.
    pub use_own_blocked_services: bool,
    /// The blocked services of the client.
    pub blocked_services: Option<Opaque>,
    /// Whether requests of the client are left out of the query log.
    pub ignore_query_log: bool,
    /// Whether requests of the client are left out of the statistics.
    pub ignore_statistics: bool,
}

impl PersistentClient {
    /// Creates a client with no identifiers.  An empty `uid` is Go's zero UID.
    pub fn new(name: impl Into<String>, uid: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            uid: uid.into(),
            ..Self::default()
        }
    }

    /// `Persistent.SetIDs`: parses and appends identifiers, then sorts each
    /// identifier category.
    pub fn set_ids<I, S>(&mut self, ids: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for (index, id) in ids.into_iter().enumerate() {
            self.set_id(id.as_ref())
                .map_err(|err| err.context(format!("setting id: at index {index}")))?;
        }

        self.ips.sort_by(Addr::cmp);
        self.subnets.sort_by(|left, right| {
            right
                .bits()
                .cmp(&left.bits())
                .then_with(|| left.addr().cmp(&right.addr()))
        });
        self.macs.sort();
        self.client_ids.sort();

        Ok(())
    }

    fn set_id(&mut self, id: &str) -> Result<(), Error> {
        if id.is_empty() {
            return Err(Error::msg("id: empty value"));
        }
        if let Ok(ip) = Addr::parse(id) {
            self.ips.push(ip);
        } else if let Ok(subnet) = Prefix::parse(id) {
            self.subnets.push(subnet);
        } else if let Some(mac) = parse_mac(id) {
            self.macs.push(mac);
        } else {
            validate_client_id(id)?;
            self.client_ids.push(id.to_ascii_lowercase());
        }

        Ok(())
    }

    /// Returns identifiers grouped and sorted by IP, subnet, MAC, and client ID.
    pub fn identifiers(&self) -> Vec<String> {
        let mut identifiers = Vec::with_capacity(self.identifiers_len());
        identifiers.extend(self.ips.iter().map(ToString::to_string));
        identifiers.extend(self.subnets.iter().map(ToString::to_string));
        identifiers.extend(self.macs.iter().map(|mac| format_mac(mac)));
        identifiers.extend(self.client_ids.iter().cloned());
        identifiers
    }

    fn identifiers_len(&self) -> usize {
        self.ips.len() + self.subnets.len() + self.macs.len() + self.client_ids.len()
    }

    /// Reports whether the two clients have identical normalized identifier sets.
    pub fn equal_ids(&self, other: &Self) -> bool {
        self.ips == other.ips
            && self.subnets == other.subnets
            && self.macs == other.macs
            && self.client_ids == other.client_ids
    }

    /// The persistent client's display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The persistent client's unique identifier.
    pub fn uid(&self) -> &str {
        &self.uid
    }

    pub(crate) fn set_uid(&mut self, uid: &str) {
        uid.clone_into(&mut self.uid);
    }

    /// The checks of `Persistent.validate` that do not need the upstreams.
    pub(crate) fn validate_identity(&self, require_uid: bool) -> Result<(), Error> {
        if self.name.is_empty() {
            Err(Error::msg("empty name"))
        } else if self.identifiers_len() == 0 {
            Err(Error::msg("id required"))
        } else if self.uid.is_empty() && require_uid {
            Err(Error::msg("uid required"))
        } else {
            Ok(())
        }
    }

    /// Checks the tags and sorts them.
    pub(crate) fn validate_tags(&mut self) -> Result<(), Error> {
        for tag in &self.tags {
            if ALLOWED_TAGS.binary_search(&tag.as_str()).is_err() {
                return Err(Error::msg(format!("invalid tag: {}", quote(tag))));
            }
        }
        self.tags.sort();

        Ok(())
    }
}

/// `client.ValidateClientID`.
pub fn validate_client_id(id: &str) -> Result<(), Error> {
    netutil::validate_hostname_label(id).map_err(|err| {
        // Replace the wrapper for domain name labels, as Go does.
        let reason = err.unwrap_one().unwrap_or(&err);

        Error::msg(format!("invalid clientid {}: {reason}", quote(id)))
    })
}

/// `net.ParseMAC`.
pub(crate) fn parse_mac(id: &str) -> Option<Vec<u8>> {
    let text = id.as_bytes();
    if text.len() < 12 {
        return None;
    }

    let mut bytes = Vec::new();
    if matches!(text[2], b':' | b'-') {
        for group in text.split(|b| *b == text[2]) {
            bytes.push(parse_hex_byte(group)?);
        }
    } else if text[4] == b'.' {
        for group in text.split(|b| *b == b'.') {
            let [a, b, c, d] = group else {
                return None;
            };
            bytes.push(parse_hex_byte(&[*a, *b])?);
            bytes.push(parse_hex_byte(&[*c, *d])?);
        }
    } else {
        if !text.len().is_multiple_of(2) {
            return None;
        }
        for pair in text.chunks_exact(2) {
            bytes.push(parse_hex_byte(pair)?);
        }
    }

    matches!(bytes.len(), 6 | 8 | 20).then_some(bytes)
}

fn parse_hex_byte(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some(hex(*high)? * 16 + hex(*low)?)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `net.HardwareAddr.String`.
pub(crate) fn format_mac(mac: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut out = String::with_capacity(mac.len() * 3);
    for (index, byte) in mac.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ALLOWED_TAGS, format_mac, parse_mac};

    #[test]
    fn mac_byte_order_and_format_match_go() {
        let short = parse_mac("00:11:22:33:44:55").unwrap_or_default();
        let long = parse_mac("00:11:22:33:44:55:66:77").unwrap_or_default();

        assert!(short.as_slice() < long.as_slice());
        assert_eq!(format_mac(&long), "00:11:22:33:44:55:66:77");
    }

    #[test]
    fn allowed_tags_are_sorted_for_the_binary_search() {
        assert!(ALLOWED_TAGS.is_sorted());
    }
}
