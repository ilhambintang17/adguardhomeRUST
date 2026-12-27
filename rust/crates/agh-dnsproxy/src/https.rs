//! DNS-over-HTTPS (RFC 8484) over HTTP/1.1 and HTTP/2, as dnsproxy serves it.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::Bytes;
use http::header::{ALLOW, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, Request as HttpRequest, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::{Protocol, Proxy, Request};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Go sets no limit; this one only drops clients that never finish a request.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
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
    let Ok(Ok(stream)) = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await else {
        return;
    };
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let service = service_fn(move |request| {
        let proxy = proxy.clone();
        async move { Ok::<_, Infallible>(answer(&proxy, request, peer, local).await) }
    });
    let io = TokioIo::new(stream);
    // A failed connection only concerns its client.
    if h2 {
        let _ = http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await;
    } else {
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(io, service)
            .await;
    }
}

async fn answer(
    proxy: &Arc<Proxy>,
    request: HttpRequest<Incoming>,
    peer: SocketAddr,
    local: SocketAddr,
) -> Response<Full<Bytes>> {
    let head = request.method() == Method::HEAD;
    let packet = match read_packet(request).await {
        Ok(packet) => packet,
        Err(status) => {
            let mut reply = error(status);
            if head {
                // HTTP/2 forbids a body here, and hyper would send it.
                *reply.body_mut() = Full::default();
            }
            return reply;
        }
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
            custom_upstream: None,
        })
        .await;
    // Go writes nothing for a request it drops, which is an empty 200.
    let Some(response) = response else {
        return Response::new(Full::default());
    };
    let Ok(wire) = response.pack() else {
        return error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut reply = Response::new(Full::new(wire.into()));
    reply
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    reply
}

/// The DNS message of a request, or the status that refuses it. Every path is
/// served, because dnsproxy registers `/` besides `/dns-query`.
async fn read_packet(request: HttpRequest<Incoming>) -> Result<Bytes, StatusCode> {
    match *request.method() {
        Method::GET => request
            .uri()
            .query()
            .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("dns=")))
            .and_then(decode_base64url)
            .filter(|packet| !packet.is_empty())
            .map(Bytes::from)
            .ok_or(StatusCode::BAD_REQUEST),
        Method::POST => {
            if request
                .headers()
                .get(CONTENT_TYPE)
                .map(HeaderValue::as_bytes)
                != Some(DNS_MESSAGE.as_bytes())
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            Limited::new(request.into_body(), MAX_MSG_SIZE)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .map_err(|_| StatusCode::BAD_REQUEST)
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

/// An error page in the form of Go's `http.Error`.
fn error(status: StatusCode) -> Response<Full<Bytes>> {
    let text = status.canonical_reason().unwrap_or_default();
    let mut reply = Response::new(Full::new(format!("{text}\n").into()));
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("GET, HEAD, POST"));
    }
    reply
}

/// Unpadded URL-safe base64, as Go's `base64.RawURLEncoding` reads it: line
/// breaks are skipped and unused bits of the last character are ignored.
fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut word = 0_u32;
    let mut bits = 0;
    let mut count = 0_usize;
    for byte in text.bytes() {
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
    use super::decode_base64url;

    #[test]
    fn base64url_without_padding() {
        assert_eq!(decode_base64url("").as_deref(), Some(&b""[..]));
        assert_eq!(decode_base64url("Zg").as_deref(), Some(&b"f"[..]));
        assert_eq!(decode_base64url("Zm9vYg").as_deref(), Some(&b"foob"[..]));
        assert_eq!(decode_base64url("-_8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode_base64url("Zm\n9v").as_deref(), Some(&b"foo"[..]));
        for bad in ["Z", "Zg==", "Zm9vY", "a+b/", "%2D"] {
            assert_eq!(decode_base64url(bad), None, "{bad}");
        }
    }
}
