//! TLS and HTTPS DNS upstream transports.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::Bytes;
use http::header::{ACCEPT, HOST};
use http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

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
    /// Idle connections, the most recently used last.
    idle: Mutex<Vec<TlsStream<TcpStream>>>,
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
            idle: Mutex::default(),
        }
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        let random_id = random_id()?;
        wire[..2].copy_from_slice(&random_id.to_be_bytes());
        let pooled = lock(&self.idle).pop();
        if let Some(mut stream) = pooled {
            let attempt = self.exchange_stream(&mut stream, request, &wire, random_id);
            if let Ok(Ok(response)) = timeout(self.deadline, attempt).await {
                lock(&self.idle).push(stream);
                return Ok(response);
            }
            // The server may have closed it; dnsproxy dials a new one.
        }
        timeout(self.deadline, async {
            let mut stream = connect(self.target, &self.server_name, &self.tls, "TLS").await?;
            let response = self
                .exchange_stream(&mut stream, request, &wire, random_id)
                .await?;
            lock(&self.idle).push(stream);
            Ok(response)
        })
        .await
        .map_err(|_| Error::new("exchanging over tls: i/o timeout"))?
    }

    async fn exchange_stream(
        &self,
        stream: &mut TlsStream<TcpStream>,
        request: &Msg,
        wire: &[u8],
        random_id: u16,
    ) -> Result<Msg, Error> {
        write_frame(stream, wire)
            .await
            .map_err(|error| Error::new(format!("writing TLS query: {error}")))?;
        let mut packet = Vec::new();
        read_frame(stream, &mut packet)
            .await
            .map_err(|error| Error::new(format!("reading TLS response: {error}")))?;
        validate_response(request, random_id, &packet, "tls")
    }
}

async fn connect(
    target: SocketAddr,
    server_name: &str,
    tls: &Arc<ClientConfig>,
    protocol: &str,
) -> Result<TlsStream<TcpStream>, Error> {
    let stream = TcpStream::connect(target)
        .await
        .map_err(|error| Error::new(format!("dialing {protocol} upstream: {error}")))?;
    stream
        .set_nodelay(true)
        .map_err(|error| Error::new(format!("setting {protocol} socket: {error}")))?;
    let server_name = ServerName::try_from(server_name.to_owned())
        .map_err(|error| Error::new(format!("invalid TLS server name: {error}")))?;
    TlsConnector::from(tls.clone())
        .connect(server_name, stream)
        .await
        .map_err(|error| Error::new(format!("TLS handshake: {error}")))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

/// dnsproxy's `dohMaxIdleConns`.
const DOH_MAX_IDLE: usize = 2;

/// An established DoH connection.
enum Client {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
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
    /// Either one shared HTTP/2 connection or idle HTTP/1.1 ones.
    idle: Mutex<Vec<Client>>,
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
            idle: Mutex::default(),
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
        if let Some(mut client) = self.take_client() {
            let attempt = self.send(&mut client, &target);
            if let Ok(Ok(answer)) = timeout(self.deadline, attempt).await {
                self.keep_client(client);
                return answer.into_message(request);
            }
            // As dnsproxy resets its HTTP client and tries once more.
            lock(&self.idle).clear();
        }
        let answer = timeout(self.deadline, async {
            let mut client = self.dial().await?;
            let answer = self.send(&mut client, &target).await?;
            self.keep_client(client);
            Ok::<_, Error>(answer)
        })
        .await
        .map_err(|_| Error::new("exchanging over doh: i/o timeout"))??;
        answer.into_message(request)
    }

    /// An HTTP/2 connection stays shared; an HTTP/1.1 one is taken out.
    fn take_client(&self) -> Option<Client> {
        let mut idle = lock(&self.idle);
        match idle.last()? {
            Client::Http2(sender) => Some(Client::Http2(sender.clone())),
            Client::Http1(_) => idle.pop(),
        }
    }

    fn keep_client(&self, client: Client) {
        let mut idle = lock(&self.idle);
        let room = match client {
            Client::Http1(_) => idle.len() < DOH_MAX_IDLE,
            Client::Http2(_) => idle.is_empty(),
        };
        if room {
            idle.push(client);
        }
    }

    async fn dial(&self) -> Result<Client, Error> {
        let stream = connect(self.target, &self.server_name, &self.tls, "doh").await?;
        let h2 = match self.version {
            DohVersion::Auto | DohVersion::RaceHttp3 => {
                stream.get_ref().1.alpn_protocol() == Some(b"h2")
            }
            version => version == DohVersion::Http2,
        };
        if h2 {
            let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(|error| Error::new(format!("starting HTTP/2 connection: {error}")))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Client::Http2(sender))
        } else {
            let (sender, connection) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|error| Error::new(format!("starting HTTP/1 connection: {error}")))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Client::Http1(sender))
        }
    }

    /// One request and its whole answer, after which the connection is free.
    async fn send(&self, client: &mut Client, target: &str) -> Result<Answer, Error> {
        let builder = HttpRequest::builder()
            .method(Method::GET)
            .header(ACCEPT, DNS_MESSAGE);
        let builder = match client {
            Client::Http1(_) => builder.uri(target).header(HOST, &self.host),
            Client::Http2(_) => builder.uri(format!("https://{}{target}", self.host)),
        };
        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|error| Error::new(format!("building doh request: {error}")))?;
        let response: Result<HttpResponse<Incoming>, hyper::Error> = match client {
            Client::Http1(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(error) => Err(error),
            },
            Client::Http2(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(error) => Err(error),
            },
        };
        let response =
            response.map_err(|error| Error::new(format!("sending doh request: {error}")))?;
        let status = response.status();
        let packet = if status == StatusCode::OK {
            Limited::new(response.into_body(), MAX_MSG_SIZE)
                .collect()
                .await
                .map_err(|error| Error::new(format!("reading doh response body: {error}")))?
                .to_bytes()
        } else {
            Bytes::new()
        };
        Ok(Answer { status, packet })
    }
}

struct Answer {
    status: StatusCode,
    packet: Bytes,
}

impl Answer {
    fn into_message(self, request: &Msg) -> Result<Msg, Error> {
        if self.status != StatusCode::OK {
            return Err(Error::new(format!("doh: status {}", self.status.as_u16())));
        }
        validate_response(request, 0, &self.packet, "doh")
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
