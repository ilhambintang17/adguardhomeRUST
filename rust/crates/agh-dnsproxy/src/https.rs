//! DNS-over-HTTPS (RFC 8484) over HTTP/1.1 and HTTP/2, as dnsproxy serves it.

use std::convert::Infallible;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::Bytes;
use http::header::{ALLOW, CONTENT_LENGTH, CONTENT_TYPE, HOST, SERVER, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, Request as HttpRequest, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::server::ACCEPT_RETRY;
use crate::{ConnectionInfo, Protocol, Proxy, Request};

/// dnsproxy sets no limit on the handshake or on HTTP/1 headers; this one only
/// drops clients that never finish them.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
/// The limits of Go's HTTP/2 server for the client preface and, after it, for
/// the first frame.
const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
const PREFACE_LEN: usize = 24;
const FRAME_HEADER_LEN: usize = 9;
const DNS_MESSAGE: &str = "application/dns-message";

pub(crate) async fn serve_https(proxy: Arc<Proxy>, listener: TcpListener, tls: TlsAcceptor) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = children.join_next(), if !children.is_empty() => {}
            incoming = listener.accept() => match incoming {
                Ok((stream, peer)) => {
                    children.spawn(connection(proxy.clone(), stream, peer, tls.clone()));
                }
                // Such as running out of descriptors. Go's server waits and
                // tries again.
                Err(_) => sleep(ACCEPT_RETRY).await,
            }
        }
    }
}

async fn connection(proxy: Arc<Proxy>, stream: TcpStream, peer: SocketAddr, tls: TlsAcceptor) {
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let Ok(Ok(stream)) = timeout(HEADER_TIMEOUT, tls.accept(stream)).await else {
        return;
    };
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let server_name: Arc<str> = stream.get_ref().1.server_name().unwrap_or_default().into();
    let service = service_fn(move |request| {
        let proxy = proxy.clone();
        let server_name = server_name.clone();
        async move { Ok::<_, Infallible>(answer(&proxy, request, peer, local, &server_name).await) }
    });
    // A failed connection only concerns its client.
    if h2 {
        if let Some(stream) = read_hello(stream).await {
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    } else {
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }
}

/// Reads the start of an HTTP/2 connection under Go's time limits, which hyper
/// does not have, and returns a stream that yields those bytes again.
async fn read_hello<S: AsyncRead + Unpin>(mut stream: S) -> Option<Rewound<S>> {
    let mut head = [0; PREFACE_LEN + FRAME_HEADER_LEN];
    let (preface, frame) = head.split_at_mut(PREFACE_LEN);
    timeout(PREFACE_TIMEOUT, stream.read_exact(preface))
        .await
        .ok()?
        .ok()?;
    timeout(SETTINGS_TIMEOUT, stream.read_exact(frame))
        .await
        .ok()?
        .ok()?;
    Some(Rewound {
        head,
        read: 0,
        stream,
    })
}

struct Rewound<S> {
    head: [u8; PREFACE_LEN + FRAME_HEADER_LEN],
    read: usize,
    stream: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewound<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let rest = &this.head[this.read..];
        if rest.is_empty() {
            return Pin::new(&mut this.stream).poll_read(cx, buf);
        }
        let count = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..count]);
        this.read += count;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewound<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn answer(
    proxy: &Arc<Proxy>,
    request: HttpRequest<Incoming>,
    peer: SocketAddr,
    local: SocketAddr,
    server_name: &str,
) -> Response<Full<Bytes>> {
    let head = request.method() == Method::HEAD;
    let peer = proxy.doh_client_address(request.headers(), peer);
    let info = connection_info(&request, server_name);
    let packet = match read_packet(request).await {
        Ok(packet) => packet,
        Err(status) if head => return head_error(status),
        Err(status) => return error(status),
    };
    let Ok(message) = Msg::unpack(&packet) else {
        return error(StatusCode::BAD_REQUEST);
    };
    let response = proxy
        .handle(Request {
            message,
            protocol: Protocol::Https,
            peer,
            local,
            connection: info,
            custom_upstream: None,
        })
        .await;
    // Go writes nothing for a request it drops, which is an empty 200.
    let Some(response) = response else {
        let mut reply = Response::new(Full::default());
        reply
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        return reply;
    };
    let Ok(wire) = response.pack() else {
        return error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut reply = Response::new(Full::new(wire.into()));
    reply
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    if let Some(value) = server_header(proxy) {
        reply.headers_mut().insert(SERVER, value);
    }
    reply
}

/// The names of a DoH request. Go's `r.Host` is the authority of the URI and
/// only then the `Host` header.
pub(crate) fn connection_info<B>(request: &HttpRequest<B>, server_name: &str) -> ConnectionInfo {
    let host = request.uri().authority().map_or_else(
        || {
            request
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
        },
        http::uri::Authority::as_str,
    );
    ConnectionInfo {
        tls_server_name: Some(server_name.into()),
        http_host: host.into(),
        http_path: request.uri().path().into(),
    }
}

pub(crate) fn server_header(proxy: &Proxy) -> Option<HeaderValue> {
    let name = &proxy.config.http_server_header;
    (!name.is_empty())
        .then(|| HeaderValue::from_str(name).ok())
        .flatten()
}

/// The DNS message of a request, or the status that refuses it. Every path is
/// served, because dnsproxy registers `/` besides `/dns-query`.
async fn read_packet(request: HttpRequest<Incoming>) -> Result<Bytes, StatusCode> {
    let (parts, body) = request.into_parts();
    let content_type = parts.headers.get(CONTENT_TYPE);
    match parts.method {
        Method::GET => decode_doh_packet(&parts.method, &parts.uri, content_type, Bytes::new()),
        Method::POST => {
            let packet = Limited::new(body, MAX_MSG_SIZE)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            decode_doh_packet(&parts.method, &parts.uri, content_type, packet)
        }
        method => decode_doh_packet(&method, &parts.uri, content_type, Bytes::new()),
    }
}

/// Decodes the common HTTP/1, HTTP/2, and HTTP/3 DoH request forms.
pub(crate) fn decode_doh_packet(
    method: &Method,
    uri: &Uri,
    content_type: Option<&HeaderValue>,
    body: Bytes,
) -> Result<Bytes, StatusCode> {
    match *method {
        Method::GET => uri
            .query()
            .and_then(|query| query_value(query, b"dns"))
            .and_then(|value| decode_base64url(&value))
            .filter(|packet| !packet.is_empty())
            .map(Bytes::from)
            .ok_or(StatusCode::BAD_REQUEST),
        Method::POST if content_type.map(HeaderValue::as_bytes) == Some(DNS_MESSAGE.as_bytes()) => {
            (body.len() <= MAX_MSG_SIZE)
                .then_some(body)
                .ok_or(StatusCode::BAD_REQUEST)
        }
        Method::POST => Err(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

/// An error page in the form of Go's `http.Error`.
fn error(status: StatusCode) -> Response<Full<Bytes>> {
    let mut reply = Response::new(Full::new(error_text(status).into()));
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Go's router names the methods; its handler, which sees HEAD, does not.
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("GET, HEAD, POST"));
    }
    reply
}

/// The same without the body, which hyper would send over HTTP/2.
fn head_error(status: StatusCode) -> Response<Full<Bytes>> {
    let mut reply = error(status);
    *reply.body_mut() = Full::default();
    let headers = reply.headers_mut();
    headers.remove(ALLOW);
    headers.insert(CONTENT_LENGTH, error_text(status).len().into());
    reply
}

fn error_text(status: StatusCode) -> String {
    format!("{}\n", status.canonical_reason().unwrap_or_default())
}

/// The first value of `key`, as Go's `url.Values` reads a query: a pair with a
/// semicolon or a bad escape does not count.
fn query_value(query: &str, key: &[u8]) -> Option<Vec<u8>> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.contains(';'))
        .find_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = unescape(value)?;
            (unescape(name)? == key).then_some(value)
        })
}

/// Go's `url.QueryUnescape`.
fn unescape(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => (digit(bytes.next())? * 16 + digit(bytes.next())?) as u8,
            _ => byte,
        });
    }
    Some(out)
}

/// Unpadded URL-safe base64, as Go's `base64.RawURLEncoding` reads it: line
/// breaks are skipped and unused bits of the last character are ignored.
fn decode_base64url(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut word = 0_u32;
    let mut bits = 0;
    let mut count = 0_usize;
    for &byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'\r' | b'\n' => continue,
            _ => return None,
        };
        count += 1;
        word = (word << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((word >> bits) as u8);
        }
    }
    (count % 4 != 1).then_some(out)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::Method;

    use super::{decode_base64url, decode_doh_packet};

    #[test]
    fn base64url_without_padding() {
        assert_eq!(decode_base64url(b"").as_deref(), Some(&b""[..]));
        assert_eq!(decode_base64url(b"Zg").as_deref(), Some(&b"f"[..]));
        assert_eq!(decode_base64url(b"Zm9vYg").as_deref(), Some(&b"foob"[..]));
        assert_eq!(decode_base64url(b"-_8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode_base64url(b"Zm\n9v").as_deref(), Some(&b"foo"[..]));
        for bad in ["Z", "Zg==", "Zm9vY", "a+b/", "%2D"] {
            assert_eq!(decode_base64url(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn doh_get_decoder_accepts_go_raw_url_query_at_h3_handler_boundary() {
        // The H3 client sends GET on the wire after its GET_0RTT request has
        // been rewritten by quic-go. This tests the shared request decoder,
        // not QUIC early-data or listener behavior.
        let uri =
            http::Uri::from_static("/dns-query?dns=RlcBAAABAAAAAAAAA2dldAdleGFtcGxlBHRlc3QAAAEAAQ");
        let wire = [
            0x46, 0x57, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, b'g', b'e', b't', 7, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
        ];
        assert_eq!(
            decode_doh_packet(&Method::GET, &uri, None, Bytes::new()),
            Ok(Bytes::copy_from_slice(&wire))
        );
    }
}
