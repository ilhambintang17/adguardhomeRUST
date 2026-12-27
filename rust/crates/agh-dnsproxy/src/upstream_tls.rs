//! TLS and HTTPS DNS upstream transports.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::Bytes;
use http::header::{ACCEPT, HOST};
use http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::upstream::{read_frame, validate_question, write_frame};
use crate::upstream_quic::encode_base64url;
use crate::{Error, Exchange, Upstream};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_MESSAGE: &str = "application/dns-message";

/// A DNS-over-TLS upstream.
pub struct DotUpstream {
    target: SocketAddr,
    server_name: String,
    address: String,
    tls: Arc<ClientConfig>,
    deadline: Duration,
}

impl DotUpstream {
    /// Creates a DNS-over-TLS upstream for a resolved server address.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        mut tls: ClientConfig,
        deadline: Duration,
    ) -> Self {
        tls.alpn_protocols = vec![b"dot".to_vec()];
        let server_name = server_name.into();
        Self {
            target,
            address: format!("tls://{}", authority(&server_name, target.port())),
            server_name,
            tls: Arc::new(tls),
            deadline: effective_timeout(deadline),
        }
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        let random_id = random_id()?;
        wire[..2].copy_from_slice(&random_id.to_be_bytes());
        timeout(self.deadline, async {
            let stream = TcpStream::connect(self.target)
                .await
                .map_err(|error| Error::new(format!("dialing TLS upstream: {error}")))?;
            stream
                .set_nodelay(true)
                .map_err(|error| Error::new(format!("setting TLS socket: {error}")))?;
            let server_name = ServerName::try_from(self.server_name.clone())
                .map_err(|error| Error::new(format!("invalid TLS server name: {error}")))?;
            let mut stream = TlsConnector::from(self.tls.clone())
                .connect(server_name, stream)
                .await
                .map_err(|error| Error::new(format!("TLS handshake: {error}")))?;
            write_frame(&mut stream, &wire)
                .await
                .map_err(|error| Error::new(format!("writing TLS query: {error}")))?;
            let mut packet = Vec::new();
            read_frame(&mut stream, &mut packet)
                .await
                .map_err(|error| Error::new(format!("reading TLS response: {error}")))?;
            validate_response(request, random_id, &packet, "tls")
        })
        .await
        .map_err(|_| Error::new("exchanging over tls: i/o timeout"))?
    }
}

impl Upstream for DotUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

/// HTTP version used for a DNS-over-HTTPS upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohVersion {
    Auto,
    Http1,
    Http2,
    /// Races HTTP/3 against the automatic HTTP/2 then HTTP/1.1 path.
    RaceHttp3,
}

/// A DNS-over-HTTPS HTTP/1.1 or HTTP/2 upstream.
pub struct DohUpstream {
    target: SocketAddr,
    server_name: String,
    host: String,
    path: String,
    address: String,
    tls: Arc<ClientConfig>,
    version: DohVersion,
    deadline: Duration,
}

impl DohUpstream {
    /// Creates a DoH upstream with a resolved server address and explicit HTTP
    /// version. `path` is the handler path, such as `/dns-query`.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        path: &str,
        mut tls: ClientConfig,
        version: DohVersion,
        deadline: Duration,
    ) -> Self {
        let server_name = server_name.into();
        let version = if version == DohVersion::RaceHttp3 {
            DohVersion::Auto
        } else {
            version
        };
        tls.alpn_protocols = match version {
            DohVersion::Auto | DohVersion::RaceHttp3 => {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
            DohVersion::Http1 => vec![b"http/1.1".to_vec()],
            DohVersion::Http2 => vec![b"h2".to_vec()],
        };
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let host = authority(&server_name, target.port());
        Self {
            target,
            address: format!("https://{host}{path}"),
            server_name,
            host,
            path,
            tls: Arc::new(tls),
            version,
            deadline: effective_timeout(deadline),
        }
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        wire[..2].copy_from_slice(&0u16.to_be_bytes());
        let encoded = encode_base64url(&wire);
        let separator = if self.path.contains('?') { "&" } else { "?" };
        let target = format!("{}{separator}dns={encoded}", self.path);
        timeout(self.deadline, async {
            let stream = TcpStream::connect(self.target)
                .await
                .map_err(|error| Error::new(format!("dialing doh upstream: {error}")))?;
            stream
                .set_nodelay(true)
                .map_err(|error| Error::new(format!("setting doh socket: {error}")))?;
            let server_name = ServerName::try_from(self.server_name.clone())
                .map_err(|error| Error::new(format!("invalid TLS server name: {error}")))?;
            let stream = TlsConnector::from(self.tls.clone())
                .connect(server_name, stream)
                .await
                .map_err(|error| Error::new(format!("TLS handshake: {error}")))?;
            let version = match self.version {
                DohVersion::Auto if stream.get_ref().1.alpn_protocol() == Some(b"h2") => {
                    DohVersion::Http2
                }
                DohVersion::Auto => DohVersion::Http1,
                version => version,
            };
            let response = match version {
                DohVersion::Auto | DohVersion::Http1 | DohVersion::RaceHttp3 => {
                    self.send_http1(stream, target).await?
                }
                DohVersion::Http2 => self.send_http2(stream, target).await?,
            };
            response_to_message(request, 0, response, "doh").await
        })
        .await
        .map_err(|_| Error::new("exchanging over doh: i/o timeout"))?
    }

    async fn send_http1(
        &self,
        stream: tokio_rustls::client::TlsStream<TcpStream>,
        target: String,
    ) -> Result<HttpResponse<Incoming>, Error> {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| Error::new(format!("starting HTTP/1 connection: {error}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = HttpRequest::builder()
            .method(Method::GET)
            .uri(target)
            .header(HOST, &self.host)
            .header(ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::new()))
            .map_err(|error| Error::new(format!("building doh request: {error}")))?;
        sender
            .send_request(request)
            .await
            .map_err(|error| Error::new(format!("sending doh request: {error}")))
    }

    async fn send_http2(
        &self,
        stream: tokio_rustls::client::TlsStream<TcpStream>,
        target: String,
    ) -> Result<HttpResponse<Incoming>, Error> {
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(|error| Error::new(format!("starting HTTP/2 connection: {error}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let uri = format!("https://{}{target}", self.host);
        let request = HttpRequest::builder()
            .method(Method::GET)
            .uri(uri)
            .header(ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::new()))
            .map_err(|error| Error::new(format!("building doh request: {error}")))?;
        sender
            .send_request(request)
            .await
            .map_err(|error| Error::new(format!("sending doh request: {error}")))
    }
}

impl Upstream for DohUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

async fn response_to_message(
    request: &Msg,
    random_id: u16,
    response: HttpResponse<Incoming>,
    protocol: &str,
) -> Result<Msg, Error> {
    if response.status() != StatusCode::OK {
        return Err(Error::new(format!(
            "{protocol}: status {}",
            response.status().as_u16()
        )));
    }
    let packet = Limited::new(response.into_body(), MAX_MSG_SIZE)
        .collect()
        .await
        .map_err(|error| Error::new(format!("reading {protocol} response body: {error}")))?
        .to_bytes();
    validate_response(request, random_id, &packet, protocol)
}

fn validate_response(
    request: &Msg,
    random_id: u16,
    packet: &[u8],
    protocol: &str,
) -> Result<Msg, Error> {
    let mut response = Msg::unpack(packet)
        .map_err(|error| Error::new(format!("unpacking {protocol} response: {error}")))?;
    if response.id != random_id {
        return Err(Error::new(format!(
            "exchanging over {protocol}: dns: id mismatch"
        )));
    }
    if !response.response {
        return Err(Error::new("dns: upstream returned a query"));
    }
    validate_question(request, &response)?;
    response.id = request.id;
    Ok(response)
}

pub(crate) fn authority(server_name: &str, port: u16) -> String {
    if server_name.starts_with('[') || !server_name.contains(':') {
        format!("{server_name}:{port}")
    } else {
        format!("[{server_name}]:{port}")
    }
}

fn random_id() -> Result<u16, Error> {
    getrandom::u32()
        .map(|value| value as u16)
        .map_err(|error| Error::new(format!("generating upstream DNS ID: {error}")))
}

fn effective_timeout(deadline: Duration) -> Duration {
    if deadline.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        deadline
    }
}
