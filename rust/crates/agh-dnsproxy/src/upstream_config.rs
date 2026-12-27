//! Address and DNS stamp selection for encrypted upstream transports.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use agh_dnscrypt::{Stamp, StampProtocol, Transport as DnsCryptTransport};
use rustls::ClientConfig;
use tokio::net::lookup_host;

use crate::upstream::PlainUpstream;
use crate::{
    DnsCryptUpstream, Doh3Upstream, DohUpstream, DohVersion, DoqUpstream, DotUpstream, Error,
    Upstream,
};

struct AddressedUpstream {
    address: String,
    inner: Box<dyn Upstream>,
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
        })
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
    let stamp = Stamp::decode(text).map_err(|error| Error::new(error.to_string()))?;
    match stamp.protocol {
        StampProtocol::DnsCrypt => Ok(Box::new(
            DnsCryptUpstream::from_stamp(text, dnscrypt_transport, dnscrypt_udp_size, deadline)
                .await?,
        )),
        StampProtocol::Plain => {
            let target = resolve_plain_stamp_address(&stamp).await?;
            Ok(Box::new(PlainUpstream::udp(target, deadline)))
        }
        StampProtocol::Dot => {
            let target = resolve_stamp_address(&stamp, 853).await?;
            let server_name = provider_name(&stamp)?;
            Ok(Box::new(DotUpstream::new(
                target,
                server_name,
                tls,
                deadline,
            )))
        }
        StampProtocol::Doh => {
            let target = resolve_stamp_address(&stamp, 443).await?;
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
            let target = resolve_stamp_address(&stamp, 853).await?;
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

async fn resolve_plain_stamp_address(stamp: &Stamp) -> Result<SocketAddr, Error> {
    let address = std::str::from_utf8(&stamp.address)
        .map_err(|error| Error::new(format!("invalid stamp address: {error}")))?;
    let authority = address
        .parse::<http::uri::Authority>()
        .map_err(|error| Error::new(format!("invalid stamp address {address:?}: {error}")))?;
    let port = port_for_authority(address, 53)?;
    let host = authority.host().trim_matches(['[', ']']);
    lookup_host((host, port))
        .await
        .map_err(|error| Error::new(format!("resolving stamp address {address:?}: {error}")))?
        .next()
        .ok_or_else(|| Error::new(format!("resolving stamp address {address:?}: no addresses")))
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
    if address.starts_with("sdns://") {
        return upstream_from_stamp(
            address,
            tls,
            dnscrypt_transport,
            dnscrypt_udp_size,
            deadline,
        )
        .await;
    }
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
    let default_port = match scheme {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" | "h3" => 443,
        other => return Err(Error::new(format!("unsupported url scheme: {other}"))),
    };
    let port = port_for_authority(authority_text, default_port)?;
    let target = lookup_host((host, port))
        .await
        .map_err(|error| Error::new(format!("resolving upstream {host}: {error}")))?
        .next()
        .ok_or_else(|| Error::new(format!("resolving upstream {host}: no addresses")))?;
    let display_host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_owned(),
    };
    let display_authority = format!("{display_host}:{port}");
    let (inner, normalized) = match scheme {
        "udp" => (
            Box::new(PlainUpstream::udp(target, deadline)) as Box<dyn Upstream>,
            display_authority,
        ),
        "tcp" => (
            Box::new(PlainUpstream::tcp(target, deadline)) as Box<dyn Upstream>,
            format!("tcp://{display_authority}"),
        ),
        "tls" => (
            Box::new(DotUpstream::new(target, host, tls, deadline)) as Box<dyn Upstream>,
            format!("tls://{display_authority}"),
        ),
        "https" => (
            if doh_version == DohVersion::RaceHttp3 {
                Box::new(DohRaceUpstream::new(target, host, &path, tls, deadline)?)
                    as Box<dyn Upstream>
            } else {
                Box::new(DohUpstream::new(
                    target,
                    host,
                    &path,
                    tls,
                    doh_version,
                    deadline,
                )) as Box<dyn Upstream>
            },
            format!("https://{display_authority}{path}"),
        ),
        "h3" => (
            Box::new(Doh3Upstream::new(target, host, &path, tls, deadline)?) as Box<dyn Upstream>,
            format!("https://{display_authority}{path}"),
        ),
        "quic" => (
            Box::new(DoqUpstream::new(target, host, tls, deadline)?) as Box<dyn Upstream>,
            format!("quic://{display_authority}"),
        ),
        _ => return Err(Error::new("unreachable upstream scheme")),
    };
    Ok(Box::new(AddressedUpstream {
        address: normalized,
        inner,
    }))
}

fn provider_name(stamp: &Stamp) -> Result<String, Error> {
    std::str::from_utf8(&stamp.provider)
        .map(str::to_owned)
        .map_err(|error| Error::new(format!("invalid stamp provider name: {error}")))
}

async fn resolve_stamp_address(stamp: &Stamp, default_port: u16) -> Result<SocketAddr, Error> {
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

    lookup_host((provider.as_str(), default_port))
        .await
        .map_err(|error| Error::new(format!("resolving stamp address {provider:?}: {error}")))?
        .next()
        .ok_or_else(|| {
            Error::new(format!(
                "resolving stamp address {provider:?}: no addresses"
            ))
        })
}

fn port_for_authority(authority: &str, default_port: u16) -> Result<u16, Error> {
    let port_text = if authority.starts_with('[') {
        authority
            .split_once(']')
            .and_then(|(_, rest)| rest.strip_prefix(':'))
    } else if authority.bytes().filter(|&byte| byte == b':').count() == 1 {
        authority.rsplit_once(':').map(|(_, port)| port)
    } else {
        None
    };
    match port_text {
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
