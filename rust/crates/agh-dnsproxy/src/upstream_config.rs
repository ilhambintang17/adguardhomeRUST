//! Address and DNS stamp selection for encrypted upstream transports.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use agh_dnscrypt::{Stamp, StampProtocol, Transport as DnsCryptTransport};
use rustls::ClientConfig;
use tokio::net::lookup_host;

use crate::upstream::PlainUpstream;
use crate::upstream_tls::redacted_userinfo;
use crate::{
    DnsCryptUpstream, Doh3Upstream, DohUpstream, DohVersion, DoqUpstream, DotUpstream, Error,
    Upstream,
};

struct AddressedUpstream {
    address: String,
    inner: Box<dyn Upstream>,
}

/// A bootstrap lookup result for a host name.
pub type BootstrapFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, Error>> + Send + 'a>>;

/// Resolves upstream names without using the resolver configured on the host.
pub trait BootstrapResolver: Send + Sync {
    /// Returns all IP addresses for `host` in resolver preference order.
    fn resolve<'a>(&'a self, host: &'a str) -> BootstrapFuture<'a>;
}

struct SystemBootstrapResolver;

impl BootstrapResolver for SystemBootstrapResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BootstrapFuture<'a> {
        Box::pin(async move {
            let addresses = lookup_host((host, 0))
                .await
                .map_err(|error| Error::new(error.to_string()))?;
            Ok(addresses.map(|address| address.ip()).collect())
        })
    }
}

struct FallbackUpstream {
    candidates: Vec<Box<dyn Upstream>>,
}

impl Upstream for FallbackUpstream {
    fn address(&self) -> &str {
        self.candidates
            .first()
            .map_or("", |candidate| candidate.address())
    }

    fn exchange<'a>(&'a self, request: &'a agh_dnsmsg::Msg) -> crate::Exchange<'a> {
        Box::pin(async move {
            let mut last_error = None;
            for candidate in &self.candidates {
                match candidate.exchange(request).await {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(last_error.unwrap_or_else(|| Error::new("no bootstrap addresses")))
        })
    }
}

impl Upstream for AddressedUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a agh_dnsmsg::Msg) -> crate::Exchange<'a> {
        self.inner.exchange(request)
    }
}

/// A DNS-over-HTTPS upstream that picks HTTP/3 or HTTP/2 and HTTP/1.1.
///
/// As Go, it probes both once and keeps the one that connected first until an
/// exchange fails.
pub struct DohRaceUpstream {
    address: String,
    http: DohUpstream,
    http3: Doh3Upstream,
    /// Whether HTTP/3 won the last probe.
    use_http3: tokio::sync::Mutex<Option<bool>>,
}

impl DohRaceUpstream {
    /// Creates the upstream for one resolved service address.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        path: &str,
        tls: ClientConfig,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let server_name = server_name.into();
        let http = DohUpstream::new(
            target,
            server_name.clone(),
            path,
            tls.clone(),
            DohVersion::Auto,
            deadline,
        );
        let http3 = Doh3Upstream::new(target, server_name, path, tls, deadline)?;
        let address = http.address().to_owned();
        Ok(Self {
            address,
            http,
            http3,
            use_http3: tokio::sync::Mutex::default(),
        })
    }

    pub(crate) fn with_userinfo(mut self, userinfo: &str) -> Self {
        self.http = self.http.with_userinfo(userinfo);
        self.http3 = self.http3.with_userinfo(userinfo);
        self.address = self.http.address().to_owned();
        self
    }

    async fn probe(&self) -> bool {
        tokio::select! {
            quic = self.http3.probe() => quic.is_ok(),
            tls = self.http.probe() => tls.is_err(),
        }
    }

    async fn request(&self, request: &agh_dnsmsg::Msg) -> Result<agh_dnsmsg::Msg, Error> {
        let mut retried = false;
        loop {
            // The lock is held over the probe, so concurrent requests share it.
            let (use_http3, cached) = {
                let mut choice = self.use_http3.lock().await;
                match *choice {
                    Some(use_http3) => (use_http3, true),
                    None => {
                        let use_http3 = self.probe().await;
                        *choice = Some(use_http3);
                        (use_http3, false)
                    }
                }
            };
            let result = if use_http3 {
                self.http3.exchange(request).await
            } else {
                self.http.exchange(request).await
            };
            let Err(error) = result else {
                return result;
            };
            *self.use_http3.lock().await = None;
            if retried || !cached || !is_go_retry_error(&error.to_string()) {
                return Err(error);
            }
            retried = true;
        }
    }
}

/// Go's `shouldRetry`: a timeout, or a QUIC connection the server dropped.
fn is_go_retry_error(text: &str) -> bool {
    ["i/o timeout", "timed out", "reset by peer", "H3_NO_ERROR"]
        .iter()
        .any(|sign| text.contains(sign))
}

impl Upstream for DohRaceUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a agh_dnsmsg::Msg) -> crate::Exchange<'a> {
        Box::pin(self.request(request))
    }
}

/// Builds a DNS upstream from an `sdns://` stamp.
///
/// The address in the stamp is resolved locally. DNSCrypt uses the supplied
/// UDP or TCP transport; the other stamp protocols use TLS with the supplied
/// client configuration. DNSCrypt UDP truncation retries over TCP.
pub async fn upstream_from_stamp(
    text: &str,
    tls: ClientConfig,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
) -> Result<Box<dyn Upstream>, Error> {
    upstream_from_stamp_inner(
        text,
        tls,
        dnscrypt_transport,
        dnscrypt_udp_size,
        deadline,
        None,
    )
    .await
}

/// Builds an upstream from an `sdns://` stamp using a caller-provided resolver
/// for provider names when the stamp has no bootstrap address.
pub async fn upstream_from_stamp_with_bootstrap(
    text: &str,
    tls: ClientConfig,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: &dyn BootstrapResolver,
) -> Result<Box<dyn Upstream>, Error> {
    upstream_from_stamp_inner(
        text,
        tls,
        dnscrypt_transport,
        dnscrypt_udp_size,
        deadline,
        Some(bootstrap),
    )
    .await
}

async fn upstream_from_stamp_inner(
    text: &str,
    tls: ClientConfig,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<Box<dyn Upstream>, Error> {
    let stamp = decode_stamp(text)?;
    let stamp_ip = check_stamp_address(&stamp)?;
    match stamp.protocol {
        StampProtocol::DnsCrypt => Ok(Box::new(
            DnsCryptUpstream::from_stamp(text, dnscrypt_transport, dnscrypt_udp_size, deadline)
                .await?,
        )),
        StampProtocol::Plain => {
            let target = resolve_plain_stamp_address(&stamp)?;
            Ok(Box::new(PlainUpstream::udp(target, deadline)))
        }
        StampProtocol::Dot => {
            let (target, server_name) =
                resolve_stamp_target(&stamp, stamp_ip, 853, bootstrap).await?;
            Ok(Box::new(DotUpstream::new(
                target,
                server_name,
                tls,
                deadline,
            )))
        }
        StampProtocol::Doh => {
            let (target, server_name) =
                resolve_stamp_target(&stamp, stamp_ip, 443, bootstrap).await?;
            let path = std::str::from_utf8(&stamp.path)
                .map_err(|error| Error::new(format!("invalid stamp path: {error}")))?;
            Ok(Box::new(DohUpstream::new(
                target,
                server_name,
                path,
                tls,
                DohVersion::Auto,
                deadline,
            )))
        }
        StampProtocol::Doq => {
            let (target, server_name) =
                resolve_stamp_target(&stamp, stamp_ip, 853, bootstrap).await?;
            Ok(Box::new(DoqUpstream::new(
                target,
                server_name,
                tls,
                deadline,
            )?))
        }
    }
}

fn decode_stamp(text: &str) -> Result<Stamp, Error> {
    // Go's url.Parse normalizes an empty `sdns://` authority to `sdns:` before
    // parseStamp sees it. Preserve that error text along with parseStamp's
    // wrapper for all malformed stamps.
    let parsed = if text == "sdns://" { "sdns:" } else { text };
    Stamp::decode(parsed).map_err(|error| Error::new(format!("failed to parse {parsed}: {error}")))
}

fn resolve_plain_stamp_address(stamp: &Stamp) -> Result<SocketAddr, Error> {
    let address = std::str::from_utf8(&stamp.address)
        .map_err(|error| Error::new(format!("invalid stamp address: {error}")))?;
    let authority = address
        .parse::<http::uri::Authority>()
        .map_err(|error| Error::new(format!("invalid stamp address {address:?}: {error}")))?;
    let port = port_for_authority(address, 53)?;
    let host = authority.host().trim_matches(['[', ']']);
    let ip = host
        .parse::<IpAddr>()
        .map_err(|_| Error::new(format!("invalid server stamp address {address}")))?;
    Ok(SocketAddr::new(ip, port))
}

/// Builds an upstream from a DNS address or a DNS stamp.
///
/// Supported addresses are plain UDP, `tcp://`, `tls://`, `https://`,
/// `h3://`, `quic://`, and `sdns://`. Names are resolved with the system
/// resolver. `https://` negotiates HTTP/2 and falls back to HTTP/1.1; `h3://`
/// uses HTTP/3.
pub async fn upstream_from_address(
    address: &str,
    tls: ClientConfig,
    doh_version: DohVersion,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
) -> Result<Box<dyn Upstream>, Error> {
    upstream_from_address_inner(
        address,
        tls,
        doh_version,
        dnscrypt_transport,
        dnscrypt_udp_size,
        deadline,
        None,
    )
    .await
}

/// Builds an upstream using `bootstrap` to resolve domain names. IP literals
/// bypass the resolver, and all returned addresses are tried in resolver order.
pub async fn upstream_from_address_with_bootstrap(
    address: &str,
    tls: ClientConfig,
    doh_version: DohVersion,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: &dyn BootstrapResolver,
) -> Result<Box<dyn Upstream>, Error> {
    upstream_from_address_inner(
        address,
        tls,
        doh_version,
        dnscrypt_transport,
        dnscrypt_udp_size,
        deadline,
        Some(bootstrap),
    )
    .await
}

/// Builds a DNS-over-TLS upstream with an owned bootstrap resolver.
///
/// The resolver runs before the connection-pool check on each exchange. A
/// healthy pooled connection remains reusable across resolver-answer changes;
/// reconnects use the targets resolved for that exchange.
pub async fn dot_upstream_with_owned_bootstrap(
    address: &str,
    tls: ClientConfig,
    deadline: Duration,
    bootstrap: Arc<dyn BootstrapResolver>,
) -> Result<Box<dyn Upstream>, Error> {
    let parsed = parse_upstream_address(address)?;
    if parsed.scheme != "tls" {
        return Err(Error::new("owned bootstrap is supported only for DoT"));
    }
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        return Ok(Box::new(DotUpstream::new(
            SocketAddr::new(ip, parsed.port),
            parsed.host,
            tls,
            deadline,
        )));
    }

    Ok(Box::new(DotUpstream::with_bootstrap(
        parsed.host,
        parsed.port,
        tls,
        deadline,
        bootstrap,
    )))
}

async fn upstream_from_address_inner(
    address: &str,
    tls: ClientConfig,
    doh_version: DohVersion,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<Box<dyn Upstream>, Error> {
    if address.starts_with("sdns://") {
        return upstream_from_stamp_inner(
            address,
            tls,
            dnscrypt_transport,
            dnscrypt_udp_size,
            deadline,
            bootstrap,
        )
        .await;
    }
    let parsed = parse_upstream_address(address)?;
    let targets = resolve_upstream_targets(&parsed.host, parsed.port, bootstrap).await?;
    let mut candidates = Vec::with_capacity(targets.len());
    for target in targets {
        let candidate = match parsed.scheme.as_str() {
            "udp" => Box::new(PlainUpstream::udp(target, deadline)) as Box<dyn Upstream>,
            "tcp" => Box::new(PlainUpstream::tcp(target, deadline)),
            "tls" => Box::new(DotUpstream::new(
                target,
                &parsed.host,
                tls.clone(),
                deadline,
            )),
            "https" if doh_version == DohVersion::RaceHttp3 => {
                let mut upstream = DohRaceUpstream::new(
                    target,
                    &parsed.host,
                    &parsed.path,
                    tls.clone(),
                    deadline,
                )?;
                if let Some(info) = &parsed.userinfo {
                    upstream = upstream.with_userinfo(info);
                }
                Box::new(upstream)
            }
            "https" => {
                let mut upstream = DohUpstream::new(
                    target,
                    &parsed.host,
                    &parsed.path,
                    tls.clone(),
                    doh_version,
                    deadline,
                );
                if let Some(info) = &parsed.userinfo {
                    upstream = upstream.with_userinfo(info);
                }
                Box::new(upstream)
            }
            "h3" => {
                let mut upstream =
                    Doh3Upstream::new(target, &parsed.host, &parsed.path, tls.clone(), deadline)?;
                if let Some(info) = &parsed.userinfo {
                    upstream = upstream.with_userinfo(info);
                }
                Box::new(upstream)
            }
            "quic" => Box::new(DoqUpstream::new(
                target,
                &parsed.host,
                tls.clone(),
                deadline,
            )?),
            _ => return Err(Error::new("unreachable upstream scheme")),
        };
        candidates.push(candidate);
    }
    let inner = if candidates.len() == 1 {
        candidates
            .pop()
            .ok_or_else(|| Error::new("no bootstrap addresses"))?
    } else {
        Box::new(FallbackUpstream { candidates }) as Box<dyn Upstream>
    };
    Ok(Box::new(AddressedUpstream {
        address: parsed.normalized,
        inner,
    }))
}

struct ParsedUpstreamAddress {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    normalized: String,
    userinfo: Option<String>,
}

fn parse_upstream_address(address: &str) -> Result<ParsedUpstreamAddress, Error> {
    let (scheme, address) = address
        .split_once("://")
        .map_or(("udp", address), |(scheme, address)| (scheme, address));
    let path_start = address.find(['/', '?', '#']).unwrap_or(address.len());
    let (userinfo, authority_text) = match address[..path_start].rsplit_once('@') {
        Some((userinfo, host)) => (Some(userinfo), host),
        None => (None, &address[..path_start]),
    };
    let path_tail = &address[path_start..];
    if path_tail.starts_with('#') {
        return Err(Error::new("upstream address fragments are unsupported"));
    }
    let path = if path_tail.starts_with('?') {
        format!("/{path_tail}")
    } else {
        path_tail.to_owned()
    };
    let authority = authority_text
        .parse::<http::uri::Authority>()
        .map_err(|error| Error::new(format!("invalid upstream address: {error}")))?;
    let host = authority.host().trim_matches(['[', ']']);
    let explicit_port = authority_port(authority_text).map(parse_port).transpose()?;
    validate_upstream_host(host)?;
    let default_port = match scheme {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" | "h3" => 443,
        other => return Err(Error::new(format!("unsupported url scheme: {other}"))),
    };
    let port = explicit_port.unwrap_or(default_port);
    let display_host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_owned(),
    };
    let display_authority = format!("{display_host}:{port}");
    // Go's address keeps the userinfo, redacted for DoH; plain UDP has none.
    let display_authority = match userinfo {
        Some(info) if matches!(scheme, "https" | "h3") => {
            format!("{}@{display_authority}", redacted_userinfo(info))
        }
        Some(info) if scheme != "udp" => format!("{info}@{display_authority}"),
        _ => display_authority,
    };
    let normalized = match scheme {
        "udp" => display_authority,
        "tcp" => format!("tcp://{display_authority}"),
        "tls" => format!("tls://{display_authority}"),
        "https" | "h3" => format!("https://{display_authority}{path}"),
        "quic" => format!("quic://{display_authority}"),
        _ => return Err(Error::new("unreachable upstream scheme")),
    };
    Ok(ParsedUpstreamAddress {
        scheme: scheme.to_owned(),
        host: host.to_owned(),
        port,
        path,
        normalized,
        userinfo: userinfo.map(str::to_owned),
    })
}

fn provider_name(stamp: &Stamp) -> Result<String, Error> {
    std::str::from_utf8(&stamp.provider)
        .map(str::to_owned)
        .map_err(|error| Error::new(format!("invalid stamp provider name: {error}")))
}

/// Go's `parseStamp` check for every protocol: a stamp's server address, if
/// any, must be an IP address.  Its port is not used.
pub(crate) fn check_stamp_address(stamp: &Stamp) -> Result<Option<IpAddr>, Error> {
    if stamp.address.is_empty() {
        return Ok(None);
    }
    let address = std::str::from_utf8(&stamp.address)
        .map_err(|error| Error::new(format!("invalid stamp address: {error}")))?;
    let host = match authority_port(address) {
        Some(port)
            if port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok() =>
        {
            address[..address.len() - port.len() - 1].trim_matches(['[', ']'])
        }
        _ => address,
    };
    host.parse()
        .map(Some)
        .map_err(|_| Error::new(format!("invalid server stamp address {address}")))
}

/// The server address and name of an encrypted stamp.  Go takes the port from
/// the provider name, which may be `host:port`.
async fn resolve_stamp_target(
    stamp: &Stamp,
    stamp_ip: Option<IpAddr>,
    default_port: u16,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<(SocketAddr, String), Error> {
    let provider = provider_name(stamp)?;
    let (host, port) = match authority_port(&provider) {
        Some(port) => (
            &provider[..provider.len() - port.len() - 1],
            parse_port(port)?,
        ),
        None => (provider.as_str(), default_port),
    };
    let host = host.trim_matches(['[', ']']).to_owned();
    let ip = match stamp_ip {
        Some(ip) => ip,
        None => resolve_ip_addresses(&host, bootstrap)
            .await
            .map_err(|error| Error::new(format!("resolving stamp address {host:?}: {error}")))?
            .into_iter()
            .next()
            .ok_or_else(|| Error::new(format!("resolving stamp address {host:?}: no addresses")))?,
    };
    Ok((SocketAddr::new(ip, port), host))
}

fn validate_upstream_host(host: &str) -> Result<(), Error> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    agh_base::netutil::validate_domain_name(host)
        .map_err(|error| Error::new(format!("invalid address {host}: {error}")))
}

async fn resolve_upstream_targets(
    host: &str,
    port: u16,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<Vec<SocketAddr>, Error> {
    let ips = resolve_ip_addresses(host, bootstrap)
        .await
        .map_err(|error| Error::new(format!("resolving upstream {host}: {error}")))?;
    if ips.is_empty() {
        return Err(Error::new(format!(
            "resolving upstream {host}: no addresses"
        )));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

async fn resolve_ip_addresses(
    host: &str,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<Vec<IpAddr>, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let system = SystemBootstrapResolver;
    bootstrap.unwrap_or(&system).resolve(host).await
}

fn authority_port(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        authority
            .split_once(']')
            .and_then(|(_, rest)| rest.strip_prefix(':'))
    } else if authority.bytes().filter(|&byte| byte == b':').count() == 1 {
        authority.rsplit_once(':').map(|(_, port)| port)
    } else {
        None
    }
}

fn port_for_authority(authority: &str, default_port: u16) -> Result<u16, Error> {
    match authority_port(authority) {
        Some(port) => parse_port(port),
        None => Ok(default_port),
    }
}

fn parse_port(port: &str) -> Result<u16, Error> {
    let parse_error = |reason| {
        Error::new(format!(
            "invalid port {port}: strconv.ParseUint: parsing {port:?}: {reason}"
        ))
    };
    let digits = port.strip_prefix('+').unwrap_or(port);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(parse_error("invalid syntax"));
    }
    let value = digits
        .parse::<u64>()
        .map_err(|_| parse_error("value out of range"))?;
    if value > u64::from(u16::MAX) {
        return Err(parse_error("value out of range"));
    }
    Ok(value as u16)
}

#[cfg(test)]
mod tests {
    #[test]
    fn race_retries_only_on_go_retry_errors() {
        assert!(super::is_go_retry_error(
            "exchanging: requesting u: i/o timeout"
        ));
        assert!(super::is_go_retry_error(
            "exchanging: requesting u: timed out"
        ));
        assert!(!super::is_go_retry_error(
            "exchanging: requesting u: Connection refused (os error 111)"
        ));
        assert!(!super::is_go_retry_error(
            "exchanging: expected status 200, got 500 from u"
        ));
    }
}
