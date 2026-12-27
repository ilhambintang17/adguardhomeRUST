//! WHOIS response parsing and client information projection.

use std::collections::BTreeMap;
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use agh_base::{Error, netip::Addr, netutil};

/// The default ARIN WHOIS server.
pub const DEFAULT_SERVER: &str = "whois.arin.net";
/// The default WHOIS TCP port.
pub const DEFAULT_PORT: u16 = 43;

/// The subset of WHOIS data exposed for a runtime client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WhoisInfo {
    /// City reported by the registry.
    pub city: String,
    /// Country reported by the registry.
    pub country: String,
    /// Organization or network name reported by the registry.
    pub orgname: String,
}

impl WhoisInfo {
    /// Builds frontend WHOIS fields from the supported registry keys.
    pub fn from_response(data: &[u8], max_info_len: usize) -> Self {
        let fields = parse_response(data, max_info_len);
        Self {
            city: fields.get("city").cloned().unwrap_or_default(),
            country: fields.get("country").cloned().unwrap_or_default(),
            orgname: fields.get("orgname").cloned().unwrap_or_default(),
        }
    }

    /// Returns true when all exposed fields are empty.
    pub fn is_empty(&self) -> bool {
        self.city.is_empty() && self.country.is_empty() && self.orgname.is_empty()
    }
}

/// Parses the supported WHOIS response fields, including redirect metadata.
///
/// This follows `internal/whois.whoisParse`: comments are recognized only when
/// the first byte of a line is `#` or `%`; the first colon splits key and value.
pub fn parse_response(data: &[u8], max_info_len: usize) -> BTreeMap<String, String> {
    let mut info = BTreeMap::new();
    let mut orgname = String::new();

    for line in data.split(|byte| *byte == b'\n') {
        if line.is_empty() || matches!(line.first(), Some(b'#' | b'%')) {
            continue;
        }
        let Some(separator) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };

        let key = String::from_utf8_lossy(&line[..separator]).to_lowercase();
        let value = String::from_utf8_lossy(&line[separator + 1..])
            .trim()
            .to_owned();
        if value.is_empty() {
            continue;
        }

        let (key, value) = match key.as_str() {
            "orgname" | "org-name" => {
                let value = trim_value(&value, max_info_len);
                orgname.clone_from(&value);
                ("orgname", value)
            }
            "city" | "country" => (key.as_str(), trim_value(&value, max_info_len)),
            "descr" | "netname" => {
                let value = if orgname.is_empty() {
                    value
                } else {
                    orgname.clone()
                };
                orgname.clone_from(&value);
                ("orgname", value)
            }
            "whois" => ("whois", value),
            "referralserver" => (
                "whois",
                value.strip_prefix("whois://").unwrap_or(&value).to_owned(),
            ),
            _ => continue,
        };
        info.insert(key.to_owned(), value);
    }

    info
}

fn trim_value(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        return value.to_owned();
    }

    let cut = max_len.saturating_sub(3);
    let mut bytes = value.as_bytes()[..cut.min(value.len())].to_vec();
    bytes.extend_from_slice(b"...");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A transport boundary for WHOIS queries.
pub trait WhoisDialer: Send + Sync + 'static {
    /// Sends `target` to `server_addr` and reads at most `max_read_size` bytes.
    fn query(
        &self,
        server_addr: &str,
        target: &str,
        timeout: Duration,
        max_read_size: usize,
    ) -> Result<Vec<u8>, Error>;
}

/// A TCP WHOIS transport.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpWhoisDialer;

impl WhoisDialer for TcpWhoisDialer {
    fn query(
        &self,
        server_addr: &str,
        target: &str,
        timeout: Duration,
        max_read_size: usize,
    ) -> Result<Vec<u8>, Error> {
        let addresses = server_addr
            .to_socket_addrs()
            .map_err(|err| Error::msg(format!("resolving WHOIS server: {err}")))?;
        let mut stream = connect_first(addresses, |address| {
            TcpStream::connect_timeout(&address, timeout)
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| Error::msg(format!("setting WHOIS read timeout: {err}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| Error::msg(format!("setting WHOIS write timeout: {err}")))?;
        stream
            .write_all(format!("{target}\r\n").as_bytes())
            .map_err(|err| Error::msg(format!("writing WHOIS query: {err}")))?;

        let mut data = Vec::new();
        (&mut stream)
            .take(max_read_size as u64)
            .read_to_end(&mut data)
            .map_err(|err| Error::msg(format!("reading WHOIS response: {err}")))?;
        Ok(data)
    }
}

fn connect_first<T, E, I, F>(addresses: I, mut connect: F) -> Result<T, Error>
where
    E: std::error::Error + Send + Sync + 'static,
    I: IntoIterator<Item = SocketAddr>,
    F: FnMut(SocketAddr) -> Result<T, E>,
{
    let mut errors = Vec::new();
    for address in addresses {
        match connect(address) {
            Ok(connection) => return Ok(connection),
            Err(err) => errors.push(Error::new(err).context(address)),
        }
    }

    Error::join(errors)
        .map(|err| Err(err.context("connecting to WHOIS server")))
        .unwrap_or_else(|| Err(Error::msg("WHOIS server has no resolved address")))
}

/// WHOIS resolver settings.
#[derive(Clone, Debug)]
pub struct ResolverConfig {
    /// Server hostname or address.
    pub server_addr: String,
    /// Server TCP port.
    pub port: u16,
    /// Connection, read, and write timeout.
    pub timeout: Duration,
    /// Maximum bytes read from one response.
    pub max_conn_read_size: usize,
    /// Maximum number of server queries, including the initial request.
    pub max_redirects: usize,
    /// Maximum number of cached IP addresses.
    pub cache_size: usize,
    /// Maximum byte length of each exposed information field.
    pub max_info_len: usize,
    /// Lifetime of positive and empty cache entries.
    pub cache_ttl: Duration,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            server_addr: DEFAULT_SERVER.to_owned(),
            port: DEFAULT_PORT,
            timeout: Duration::from_secs(5),
            max_conn_read_size: 64 * 1024,
            max_redirects: 5,
            cache_size: 10_000,
            max_info_len: 250,
            cache_ttl: Duration::from_secs(60 * 60),
        }
    }
}

#[derive(Clone)]
struct CacheEntry {
    expires_at: Instant,
    accessed_at: Instant,
    info: WhoisInfo,
}

/// WHOIS lookup with Go-compatible redirects, bounded responses, and caching.
pub struct Resolver {
    config: ResolverConfig,
    dialer: Arc<dyn WhoisDialer>,
    cache: Mutex<HashMap<Addr, CacheEntry>>,
}

impl Resolver {
    /// Creates a resolver with the supplied transport.
    pub fn new(config: ResolverConfig, dialer: Arc<dyn WhoisDialer>) -> Self {
        Self {
            config,
            dialer,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Processes one address at the provided monotonic time.
    ///
    /// `changed` is true when the response changes cached data, or when lookup
    /// fails. Special-purpose addresses are skipped exactly as in Go.
    pub fn process_at(&self, ip: &Addr, now: Instant) -> (Option<WhoisInfo>, bool) {
        if netutil::is_special_purpose(ip.clone()) {
            return (None, false);
        }

        let cached = self.cache.lock().ok().and_then(|mut cache| {
            cache.get_mut(ip).map(|entry| {
                entry.accessed_at = now;
                entry.clone()
            })
        });
        if let Some(entry) = &cached
            && now <= entry.expires_at
        {
            return ((!entry.info.is_empty()).then(|| entry.info.clone()), false);
        }

        let result = self.query_all(&ip.to_string());
        let (info, changed) = match result {
            Ok(fields) => {
                let info = WhoisInfo {
                    city: fields.get("city").cloned().unwrap_or_default(),
                    country: fields.get("country").cloned().unwrap_or_default(),
                    orgname: fields.get("orgname").cloned().unwrap_or_default(),
                };
                let changed = cached.as_ref().is_none_or(|entry| entry.info != info);
                (info, changed)
            }
            Err(_) => (WhoisInfo::default(), true),
        };
        if let Ok(mut cache) = self.cache.lock()
            && self.config.cache_size > 0
        {
            if !cache.contains_key(ip) && cache.len() >= self.config.cache_size {
                let oldest = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.accessed_at)
                    .map(|(key, _)| key.clone());
                if let Some(oldest) = oldest {
                    cache.remove(&oldest);
                }
            }
            cache.insert(
                ip.clone(),
                CacheEntry {
                    expires_at: now + self.config.cache_ttl,
                    accessed_at: now,
                    info: info.clone(),
                },
            );
        }

        ((!info.is_empty()).then_some(info), changed)
    }

    /// Queries the initial server and follows WHOIS redirects.
    pub fn query_all(&self, target: &str) -> Result<BTreeMap<String, String>, Error> {
        let mut server = join_host_port(&self.config.server_addr, self.config.port);
        for _ in 0..self.config.max_redirects {
            let query = if host_from_host_port(&server) == DEFAULT_SERVER {
                format!("n + {target}")
            } else {
                target.to_owned()
            };
            let mut data = self.dialer.query(
                &server,
                &query,
                self.config.timeout,
                self.config.max_conn_read_size,
            )?;
            data.truncate(self.config.max_conn_read_size);
            let fields = parse_response(&data, self.config.max_info_len);
            let Some(redirect) = fields.get("whois") else {
                return Ok(fields);
            };

            let redirect = redirect.to_lowercase();
            server = if has_host_port(&redirect) {
                redirect
            } else {
                join_host_port(&redirect, self.config.port)
            };
        }

        Err(Error::msg("whois: redirect loop"))
    }
}

impl crate::address_processor::WhoisProcessor for Resolver {
    fn process(&self, ip: &Addr) -> (Option<WhoisInfo>, bool) {
        self.process_at(ip, Instant::now())
    }
}

fn join_host_port(host: &str, port: u16) -> String {
    if host.starts_with('[') && host.ends_with(']') {
        format!("{host}:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn has_host_port(address: &str) -> bool {
    if let Some(rest) = address.strip_prefix('[') {
        return rest
            .split_once("]:")
            .is_some_and(|(_, port)| !port.is_empty());
    }

    let mut parts = address.split(':');
    matches!((parts.next(), parts.next(), parts.next()), (Some(host), Some(port), None) if !host.is_empty() && !port.is_empty())
}

fn host_from_host_port(address: &str) -> &str {
    if let Some(rest) = address.strip_prefix('[') {
        return rest.split_once(']').map_or(address, |(host, _)| host);
    }
    address.split_once(':').map_or(address, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use agh_base::{Error, netip::Addr};

    use super::{Resolver, ResolverConfig, WhoisDialer, WhoisInfo, connect_first, parse_response};

    #[test]
    fn tcp_dialer_tries_each_resolved_address_until_one_connects() -> Result<(), Error> {
        let first = SocketAddr::from(([127, 0, 0, 1], 43));
        let second = SocketAddr::from(([127, 0, 0, 1], 44));
        let mut attempted = Vec::new();

        let connected = connect_first([first, second], |address| {
            attempted.push(address);
            if address == first {
                Err(std::io::Error::other("first address refused"))
            } else {
                Ok(address)
            }
        })?;

        assert_eq!(connected, second);
        assert_eq!(attempted, [first, second]);

        Ok(())
    }

    #[test]
    fn supported_fields_and_redirect_follow_go_key_rules() {
        let fields = parse_response(
            b"% comment\norg-name: Example Org\ncity: Metro\ncountry: ZZ\nreferralserver: whois://registry.example\nignored: value\n",
            250,
        );
        assert_eq!(
            fields.get("orgname").map(String::as_str),
            Some("Example Org")
        );
        assert_eq!(fields.get("city").map(String::as_str), Some("Metro"));
        assert_eq!(fields.get("country").map(String::as_str), Some("ZZ"));
        assert_eq!(
            fields.get("whois").map(String::as_str),
            Some("registry.example")
        );
        assert!(!fields.contains_key("ignored"));
    }

    #[test]
    fn descriptions_fill_orgname_until_explicit_orgname_arrives() {
        let info = WhoisInfo::from_response(
            b"descr: network label\nnetname: ignored label\nOrgName: final label\n",
            250,
        );
        assert_eq!(info.orgname, "final label");
    }

    #[test]
    fn empty_and_comment_only_responses_have_no_information() {
        assert!(WhoisInfo::from_response(b"", 250).is_empty());
        assert!(WhoisInfo::from_response(b"% comment\n# second\n", 250).is_empty());
    }

    #[test]
    fn values_are_trimmed_and_limited_in_bytes() {
        let fields = parse_response(b"city:  abcdefgh  \r\ncountry: ZZ\n", 6);
        assert_eq!(fields.get("city").map(String::as_str), Some("abc..."));
        assert_eq!(fields.get("country").map(String::as_str), Some("ZZ"));
    }

    struct FakeDialer {
        calls: Mutex<Vec<(String, String)>>,
        responses: Mutex<VecDeque<Vec<u8>>>,
    }

    impl FakeDialer {
        fn new(responses: impl IntoIterator<Item = &'static [u8]>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .map(<[u8]>::to_vec)
                        .collect::<VecDeque<_>>(),
                ),
            }
        }
    }

    impl WhoisDialer for FakeDialer {
        fn query(
            &self,
            server_addr: &str,
            target: &str,
            _timeout: Duration,
            _max_read_size: usize,
        ) -> Result<Vec<u8>, Error> {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push((server_addr.to_owned(), target.to_owned()));
            }
            self.responses
                .lock()
                .map_err(|_| Error::msg("test response lock poisoned"))?
                .pop_front()
                .ok_or_else(|| Error::msg("no fake WHOIS response"))
        }
    }

    #[test]
    fn resolver_follows_lowercase_redirect_and_uses_arin_query_prefix() -> Result<(), Error> {
        let dialer = Arc::new(FakeDialer::new([
            b"referralserver: whois://Registry.Example\n".as_slice(),
            b"orgname: Example Org\n".as_slice(),
        ]));
        let resolver = Resolver::new(ResolverConfig::default(), dialer.clone());
        let fields = resolver.query_all("1.2.3.4")?;

        assert_eq!(
            fields.get("orgname").map(String::as_str),
            Some("Example Org")
        );
        assert_eq!(
            dialer
                .calls
                .lock()
                .map(|calls| calls.clone())
                .unwrap_or_default(),
            [
                ("whois.arin.net:43".to_owned(), "n + 1.2.3.4".to_owned()),
                ("registry.example:43".to_owned(), "1.2.3.4".to_owned()),
            ]
        );

        Ok(())
    }

    #[test]
    fn resolver_cache_avoids_queries_until_expiry_and_special_addresses_skip() -> Result<(), Error>
    {
        let dialer = Arc::new(FakeDialer::new([
            b"orgname: Example Org\n".as_slice(),
            b"orgname: Example Org\n".as_slice(),
        ]));
        let config = ResolverConfig {
            cache_ttl: Duration::from_secs(10),
            ..ResolverConfig::default()
        };
        let resolver = Resolver::new(config, dialer.clone());
        let ip = Addr::parse("8.8.8.8")?;
        let now = Instant::now();

        let (info, changed) = resolver.process_at(&ip, now);
        assert_eq!(
            info.map(|value| value.orgname),
            Some("Example Org".to_owned())
        );
        assert!(changed);
        let (info, changed) = resolver.process_at(&ip, now + Duration::from_secs(9));
        assert_eq!(
            info.map(|value| value.orgname),
            Some("Example Org".to_owned())
        );
        assert!(!changed);
        let (info, changed) = resolver.process_at(&ip, now + Duration::from_secs(11));
        assert_eq!(
            info.map(|value| value.orgname),
            Some("Example Org".to_owned())
        );
        assert!(!changed);

        let special = Addr::parse("192.0.2.1")?;
        assert_eq!(resolver.process_at(&special, now), (None, false));
        assert_eq!(
            dialer
                .calls
                .lock()
                .map(|calls| calls.len())
                .unwrap_or_default(),
            2
        );

        Ok(())
    }

    #[test]
    fn resolver_reports_redirect_loop_after_query_limit() -> Result<(), Error> {
        let dialer = Arc::new(FakeDialer::new([b"whois: next.example\n".as_slice()]));
        let resolver = Resolver::new(
            ResolverConfig {
                max_redirects: 1,
                ..ResolverConfig::default()
            },
            dialer.clone(),
        );

        assert_eq!(
            resolver
                .query_all("1.2.3.4")
                .err()
                .map(|err| err.to_string()),
            Some("whois: redirect loop".to_owned())
        );
        Ok(())
    }
}
