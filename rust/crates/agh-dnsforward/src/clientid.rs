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
