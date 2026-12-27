//! Address and DNS stamp selection for encrypted upstream transports.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use agh_dnscrypt::{Stamp, StampProtocol, Transport as DnsCryptTransport};
use rustls::ClientConfig;
use tokio::net::lookup_host;
use tokio::sync::OnceCell;

use crate::upstream::PlainUpstream;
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

struct OwnedBootstrapUpstream {
    address: String,
    source_address: String,
    bootstrap_host: Option<String>,
    tls: ClientConfig,
    doh_version: DohVersion,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: Arc<dyn BootstrapResolver>,
    direct_inner: OnceCell<Arc<dyn Upstream>>,
    resolved_inner: tokio::sync::Mutex<Option<(Vec<IpAddr>, Arc<dyn Upstream>)>>,
}

struct StaticBootstrapResolver(Vec<IpAddr>);

impl BootstrapResolver for StaticBootstrapResolver {
    fn resolve<'a>(&'a self, _host: &'a str) -> BootstrapFuture<'a> {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

impl OwnedBootstrapUpstream {
    async fn inner_for_addresses(
        &self,
        addresses: Vec<IpAddr>,
    ) -> Result<Arc<dyn Upstream>, Error> {
        let cached = {
            let current = self.resolved_inner.lock().await;
            current.as_ref().and_then(|(cached_addresses, inner)| {
                (cached_addresses == &addresses).then(|| inner.clone())
            })
        };
        if let Some(inner) = cached {
            return Ok(inner);
        }

        let resolver = StaticBootstrapResolver(addresses.clone());
        let built = upstream_from_address_inner(
            &self.source_address,
            self.tls.clone(),
            self.doh_version,
            self.dnscrypt_transport,
            self.dnscrypt_udp_size,
            self.deadline,
            Some(&resolver),
        )
        .await?;
        let built: Arc<dyn Upstream> = Arc::from(built);

        let mut current = self.resolved_inner.lock().await;
        if let Some((cached_addresses, inner)) = current.as_ref()
            && cached_addresses == &addresses
        {
            return Ok(inner.clone());
        }
        *current = Some((addresses, built.clone()));
        Ok(built)
    }

    async fn inner_for_exchange(&self) -> Result<Arc<dyn Upstream>, Error> {
        let Some(host) = &self.bootstrap_host else {
            let inner = self
                .direct_inner
                .get_or_try_init(|| async {
                    let inner = upstream_from_address_inner(
                        &self.source_address,
                        self.tls.clone(),
                        self.doh_version,
                        self.dnscrypt_transport,
                        self.dnscrypt_udp_size,
                        self.deadline,
                        Some(self.bootstrap.as_ref()),
                    )
                    .await?;
                    let inner: Arc<dyn Upstream> = Arc::from(inner);
                    Ok::<Arc<dyn Upstream>, Error>(inner)
                })
                .await?;
            return Ok(inner.clone());
        };

        let addresses = if self.deadline.is_zero() {
            self.bootstrap.resolve(host).await?
        } else {
            tokio::time::timeout(self.deadline, self.bootstrap.resolve(host))
                .await
                .map_err(|_| Error::new("i/o timeout"))??
        };
        self.inner_for_addresses(addresses).await
    }
}

impl Upstream for OwnedBootstrapUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a agh_dnsmsg::Msg) -> crate::Exchange<'a> {
        Box::pin(async move {
            let inner = self.inner_for_exchange().await?;
            inner.exchange(request).await
        })
    }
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

/// A DNS-over-HTTPS upstream that races HTTP/3 against HTTP/2 and HTTP/1.1.
pub struct DohRaceUpstream {
    address: String,
    http: DohUpstream,
    http3: Doh3Upstream,
}

impl DohRaceUpstream {
    /// Creates an HTTP version race for one resolved service address.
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
        })
    }
}

impl Upstream for DohRaceUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a agh_dnsmsg::Msg) -> crate::Exchange<'a> {
        Box::pin(async move {
            let http = self.http.exchange(request);
            let http3 = self.http3.exchange(request);
            race_http_exchanges(http, http3).await
        })
    }
}

async fn race_http_exchanges(
    http: crate::Exchange<'_>,
    http3: crate::Exchange<'_>,
) -> Result<agh_dnsmsg::Msg, Error> {
    tokio::pin!(http, http3);
    tokio::select! {
        result = &mut http3 => match result {
            Ok(response) => Ok(response),
            Err(http3_error) => match http.await {
                Ok(response) => Ok(response),
                Err(http_error) => Err(Error::new(format!("DoH HTTP/3 failed: {http3_error}; HTTP fallback failed: {http_error}"))),
            },
        },
        result = &mut http => match result {
            Ok(response) => Ok(response),
            Err(http_error) => match http3.await {
                Ok(response) => Ok(response),
                Err(http3_error) => Err(Error::new(format!("DoH HTTP fallback failed: {http_error}; HTTP/3 failed: {http3_error}"))),
            },
        },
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
            let target = resolve_stamp_address(&stamp, 853, bootstrap).await?;
            let server_name = provider_name(&stamp)?;
            Ok(Box::new(DotUpstream::new(
                target,
                server_name,
                tls,
                deadline,
            )))
        }
        StampProtocol::Doh => {
            let target = resolve_stamp_address(&stamp, 443, bootstrap).await?;
            let server_name = provider_name(&stamp)?;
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
            let target = resolve_stamp_address(&stamp, 853, bootstrap).await?;
            let server_name = provider_name(&stamp)?;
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

/// Builds an upstream from an owned resolver. Bootstrap lookup is deferred
/// until each exchange and bounded by `deadline`.
pub async fn upstream_from_address_with_owned_bootstrap(
    address: &str,
    tls: ClientConfig,
    doh_version: DohVersion,
    dnscrypt_transport: DnsCryptTransport,
    dnscrypt_udp_size: usize,
    deadline: Duration,
    bootstrap: Arc<dyn BootstrapResolver>,
) -> Result<Box<dyn Upstream>, Error> {
    let (display_address, bootstrap_host) = if address.starts_with("sdns://") {
        let stamp = decode_stamp(address)?;
        let bootstrap_host = if stamp.address.is_empty()
            && matches!(
                stamp.protocol,
                StampProtocol::Dot | StampProtocol::Doh | StampProtocol::Doq
            ) {
            Some(provider_name(&stamp)?)
        } else {
            None
        };
        (address.to_owned(), bootstrap_host)
    } else {
        let parsed = parse_upstream_address(address)?;
        let bootstrap_host = parsed
            .host
            .parse::<IpAddr>()
            .is_err()
            .then(|| parsed.host.clone());
        (parsed.normalized, bootstrap_host)
    };
    Ok(Box::new(OwnedBootstrapUpstream {
        address: display_address,
        source_address: address.to_owned(),
        bootstrap_host,
        tls,
        doh_version,
        dnscrypt_transport,
        dnscrypt_udp_size,
        deadline,
        bootstrap,
        direct_inner: OnceCell::new(),
        resolved_inner: tokio::sync::Mutex::new(None),
    }))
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
            "https" if doh_version == DohVersion::RaceHttp3 => Box::new(DohRaceUpstream::new(
                target,
                &parsed.host,
                &parsed.path,
                tls.clone(),
                deadline,
            )?),
            "https" => Box::new(DohUpstream::new(
                target,
                &parsed.host,
                &parsed.path,
                tls.clone(),
                doh_version,
                deadline,
            )),
            "h3" => Box::new(Doh3Upstream::new(
                target,
                &parsed.host,
                &parsed.path,
                tls.clone(),
                deadline,
            )?),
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
}

fn parse_upstream_address(address: &str) -> Result<ParsedUpstreamAddress, Error> {
    let (scheme, address) = address
        .split_once("://")
        .map_or(("udp", address), |(scheme, address)| (scheme, address));
    let path_start = address.find(['/', '?', '#']).unwrap_or(address.len());
    let authority_text = &address[..path_start];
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
    })
}

fn provider_name(stamp: &Stamp) -> Result<String, Error> {
    std::str::from_utf8(&stamp.provider)
        .map(str::to_owned)
        .map_err(|error| Error::new(format!("invalid stamp provider name: {error}")))
}

async fn resolve_stamp_address(
    stamp: &Stamp,
    default_port: u16,
    bootstrap: Option<&dyn BootstrapResolver>,
) -> Result<SocketAddr, Error> {
    let provider = provider_name(stamp)?;
    if !stamp.address.is_empty() {
        let address = std::str::from_utf8(&stamp.address)
            .map_err(|error| Error::new(format!("invalid stamp address: {error}")))?;
        let ip = match address.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => address
                .parse::<http::uri::Authority>()
                .ok()
                .and_then(|authority| {
                    authority
                        .host()
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .ok()
                })
                .ok_or_else(|| Error::new(format!("invalid server stamp address {address}")))?,
        };
        return Ok(SocketAddr::new(ip, default_port));
    }

    resolve_ip_addresses(&provider, bootstrap)
        .await
        .map_err(|error| Error::new(format!("resolving stamp address {provider:?}: {error}")))?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::new(format!(
                "resolving stamp address {provider:?}: no addresses"
            ))
        })
        .map(|ip| SocketAddr::new(ip, default_port))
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
    use std::future::pending;

    use agh_dnsmsg::Msg;

    use super::race_http_exchanges;
    use crate::{Error, Exchange};

    fn response_after(id: u16, wait: bool) -> Exchange<'static> {
        Box::pin(async move {
            if wait {
                pending::<()>().await;
            }
            let response = Msg {
                id,
                ..Msg::default()
            };
            Ok(response)
        })
    }

    #[tokio::test]
    async fn doh_race_returns_the_lower_latency_protocol_response() -> Result<(), Error> {
        let response =
            race_http_exchanges(response_after(2, true), response_after(3, false)).await?;
        assert_eq!(response.id, 3, "HTTP/3 completed first");

        let response =
            race_http_exchanges(response_after(2, false), response_after(3, true)).await?;
        assert_eq!(response.id, 2, "HTTP/2 completed first");
        Ok(())
    }
}
