//! DNS-over-HTTP/3 on a QUIC endpoint.

use std::net::SocketAddr;
use std::sync::Arc;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::{Buf, Bytes};
use http::header::{ALLOW, CONTENT_TYPE, SERVER, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, Request as HttpRequest, Response, StatusCode};
use quinn::Connection;
use tokio::task::JoinSet;

use crate::https::{connection_info, decode_doh_packet, server_header};
use crate::{Protocol, Proxy, Request};

pub(crate) async fn serve_https3(
    proxy: Arc<Proxy>,
    connection: Connection,
    peer: SocketAddr,
    local: SocketAddr,
    server_name: String,
) {
    let server_name: Arc<str> = server_name.into();
    let Ok(mut http3) = h3::server::builder()
        .build(h3_quinn::Connection::new(connection))
        .await
    else {
        return;
    };
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = requests.join_next(), if !requests.is_empty() => {}
            incoming = http3.accept() => match incoming {
                Ok(Some(resolver)) => {
                    let proxy = proxy.clone();
                    let server_name = server_name.clone();
                    requests.spawn(async move {
                        if let Ok((request, stream)) = resolver.resolve_request().await {
                            answer(proxy, request, stream, peer, local, &server_name).await;
                        }
                    });
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
}

async fn answer<C>(
    proxy: Arc<Proxy>,
    request: HttpRequest<()>,
    mut stream: h3::server::RequestStream<C, Bytes>,
    peer: SocketAddr,
    local: SocketAddr,
    server_name: &str,
) where
    C: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    let peer = proxy.doh_client_address(request.headers(), peer);
    let info = connection_info(&request, server_name);
    let method = request.method().clone();
    let uri = request.uri().clone();
    let content_type = request.headers().get(CONTENT_TYPE).cloned();
    let packet = if method == Method::POST {
        let mut body = Vec::new();
        loop {
            match stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    if chunk.remaining() > MAX_MSG_SIZE.saturating_sub(body.len()) {
                        send_error(&mut stream, StatusCode::BAD_REQUEST).await;
                        return;
                    }
                    let part = chunk.copy_to_bytes(chunk.remaining());
                    body.extend_from_slice(&part);
                }
                Ok(None) => break,
                Err(_) => {
                    send_error(&mut stream, StatusCode::BAD_REQUEST).await;
                    return;
                }
            }
        }
        decode_doh_packet(&method, &uri, content_type.as_ref(), Bytes::from(body))
    } else {
        decode_doh_packet(&method, &uri, content_type.as_ref(), Bytes::new())
    };
    let packet = match packet {
        Ok(packet) => packet,
        Err(status) => {
            send_error(&mut stream, status).await;
            return;
        }
    };
    let message = match Msg::unpack(&packet) {
        Ok(message) => message,
        Err(_) => {
            send_error(&mut stream, StatusCode::BAD_REQUEST).await;
            return;
        }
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
    let mut server = None;
    let (status, content_type, body) = match response {
        Some(response) => match response.pack() {
            Ok(packet) => (
                {
                    server = server_header(&proxy);
                    StatusCode::OK
                },
                Some(HeaderValue::from_static("application/dns-message")),
                Bytes::from(packet),
            ),
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, None, Bytes::new()),
        },
        None => (StatusCode::OK, None, Bytes::new()),
    };
    send_response(&mut stream, status, content_type, server, body).await;
}

async fn send_error<C>(stream: &mut h3::server::RequestStream<C, Bytes>, status: StatusCode)
where
    C: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    let mut response = Response::builder().status(status);
    response = response.header(CONTENT_TYPE, "text/plain; charset=utf-8");
    response = response.header(X_CONTENT_TYPE_OPTIONS, "nosniff");
    if status == StatusCode::METHOD_NOT_ALLOWED {
        response = response.header(ALLOW, "GET, HEAD, POST");
    }
    let body = format!("{}\n", status.canonical_reason().unwrap_or_default());
    if let Ok(response) = response.body(()) {
        let _ = stream.send_response(response).await;
        let _ = stream.send_data(Bytes::from(body)).await;
        let _ = stream.finish().await;
    }
}

async fn send_response<C>(
    stream: &mut h3::server::RequestStream<C, Bytes>,
    status: StatusCode,
    content_type: Option<HeaderValue>,
    server: Option<HeaderValue>,
    body: Bytes,
) where
    C: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    let mut response = Response::builder().status(status);
    if let Some(content_type) = content_type {
        response = response.header(CONTENT_TYPE, content_type);
    }
    if let Some(server) = server {
        response = response.header(SERVER, server);
    }
    if let Ok(response) = response.body(())
        && stream.send_response(response).await.is_ok()
    {
        if !body.is_empty() && stream.send_data(body).await.is_err() {
            return;
        }
        let _ = stream.finish().await;
    }
}
