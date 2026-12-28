//! ClientID extraction: `clientid.go` and `middleware.go`.

use agh_base::netutil::{is_immediate_subdomain, split_host};
use agh_base::quote::quote;
use agh_dnsproxy::Protocol;

use crate::access::validate_client_id;

/// What the listener knows about the connection of a request.
#[derive(Debug, Clone, Default)]
pub struct Transport {
    /// The server name of the TLS or QUIC handshake, for HTTPS too.  `None`
    /// for plain DNS, and for DoH without TLS.
    pub tls_server_name: Option<String>,
    /// The HTTP `Host` header of a DoH request.
    pub http_host: String,
    /// The `{ClientID}` part of the path, if the matched route has one.
    pub path_client_id: Option<String>,
}

impl Transport {
    /// Builds the transport from what a listener knows: the server name of the
    /// handshake, the authority or `Host` header, and the still
    /// percent-encoded path of a DoH request.
    pub fn from_connection(
        tls_server_name: Option<String>,
        http_host: String,
        http_path: &str,
    ) -> Self {
        Self::from_matched_route(
            tls_server_name,
            http_host,
            http_path,
            "/dns-query/{ClientID}",
        )
    }

    /// Builds transport after the outer HTTP router matched a DoH route.
    /// `route_path` is the path pattern, such as `/dns-query/{ClientID}/`.
    /// Passing the matched pattern preserves Go's `Request.PathValue` behavior
    /// for routes with and without a trailing slash.
    pub fn from_matched_route(
        tls_server_name: Option<String>,
        http_host: String,
        http_path: &str,
        route_path: &str,
    ) -> Self {
        let path_client_id = route_client_id(route_path, http_path).map(unescape);

        Self {
            tls_server_name,
            http_host,
            path_client_id,
        }
    }
}

fn route_client_id<'a>(route_path: &str, http_path: &'a str) -> Option<&'a str> {
    let (prefix, suffix) = route_path.split_once("{ClientID}")?;
    if !prefix.ends_with('/') {
        return None;
    }

    let path = http_path.strip_prefix(prefix)?;
    // Go ServeMux treats any pattern ending in `/` as a subtree, including
    // patterns with a fixed suffix after the wildcard. The wildcard still
    // captures only the first path segment; the fixed suffix must match before
    // the remaining subtree path is ignored.
    let id = if suffix.ends_with('/') {
        let (id, _) = path.split_once('/')?;
        if !path.strip_prefix(id)?.starts_with(suffix) {
            return None;
        }
        id
    } else {
        path.strip_suffix(suffix)?
    };
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

/// Decodes a path segment; broken escapes are left, and fail validation.
fn unescape(segment: &str) -> String {
    let mut out = Vec::with_capacity(segment.len());
    let mut rest = segment.as_bytes();
    while let [first, tail @ ..] = rest {
        let decoded = match (first, tail) {
            (b'%', [a, b, ..]) => (*a as char)
                .to_digit(16)
                .zip((*b as char).to_digit(16))
                .and_then(|(a, b)| u8::try_from(a * 16 + b).ok()),
            _ => None,
        };
        rest = match decoded {
            Some(_) => &tail[2..],
            None => tail,
        };
        out.push(decoded.unwrap_or(*first));
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// TLS settings the ClientID depends on.
#[derive(Debug, Clone, Default)]
pub struct ServerName {
    pub name: String,
    pub strict: bool,
}

/// `clientIDFromClientServerName`.
pub fn client_id_from_server_name(
    host: &str,
    client: &str,
    strict: bool,
) -> Result<String, String> {
    if host == client {
        return Ok(String::new());
    }
    if !is_immediate_subdomain(client, host) {
        if !strict {
            return Ok(String::new());
        }

        return Err(format!(
            "client server name {} doesn't match host server name {}",
            quote(client),
            quote(host)
        ));
    }
    let id = &client[..client.len() - host.len() - 1];
    validate_client_id(id)?;

    Ok(id.to_lowercase())
}

/// `clientIDFromDNSContext`.
pub fn client_id(
    server: &ServerName,
    protocol: Protocol,
    transport: &Transport,
) -> Result<String, String> {
    extract(server, protocol, transport, &mut false)
}

/// [`client_id`], which also reports whether the client's server name was read,
/// for the trace.
pub(crate) fn extract(
    server: &ServerName,
    protocol: Protocol,
    transport: &Transport,
    read_name: &mut bool,
) -> Result<String, String> {
    match protocol {
        Protocol::Https => {
            if let Some(id) = &transport.path_client_id {
                validate_client_id(id)
                    .map_err(|err| format!("checking url: clientid check: {err}"))?;
                if !id.is_empty() {
                    return Ok(id.to_lowercase());
                }
            }
        }
        Protocol::Tls | Protocol::Quic => {}
        Protocol::Udp | Protocol::Tcp | Protocol::Dnscrypt => return Ok(String::new()),
    }
    if server.name.is_empty() {
        return Ok(String::new());
    }
    let client = match (&transport.tls_server_name, protocol) {
        (Some(name), _) => name.as_str(),
        (None, Protocol::Https) if !transport.http_host.is_empty() => {
            split_host(&transport.http_host).map_err(|err| {
                format!("getting client server-name: from http: parsing host: {err}")
            })?
        }
        _ => "",
    };
    *read_name = true;

    client_id_from_server_name(&server.name, client, server.strict)
        .map_err(|err| format!("clientid check: {err}"))
}
