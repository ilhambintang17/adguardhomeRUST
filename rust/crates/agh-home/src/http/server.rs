//! Serving over hyper with the time limits and the graceful shutdown of
//! `http.Server`.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::{TcpListener, TcpStream};

use super::{After, Request, Response, error, gzip, url};
use crate::web::Web;

/// `readTimeout` and `readHdrTimeout`.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// `writeTimeout`.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Makes the request of the handlers out of a hyper one.
async fn convert(
    req: hyper::Request<Incoming>,
    remote: SocketAddr,
) -> Result<Request, Response> {
    let (parts, mut body) = req.into_parts();
    let bad = || error("400 Bad Request", 400);

    let raw_path = parts.uri.path();
    let connect = parts.method == http::Method::CONNECT;
    let star = raw_path == "*";
    let decoded = url::unescape(raw_path).ok_or_else(bad)?;
    let path = String::from_utf8_lossy(&decoded).into_owned();
    let raw_query = parts.uri.query().unwrap_or_default().to_owned();
    let uri = if star {
        "*".to_owned()
    } else if connect {
        parts.uri.to_string()
    } else {
        parts
            .uri
            .path_and_query()
            .map(ToString::to_string)
            .unwrap_or_default()
    };
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .or_else(|| parts.uri.authority().map(ToString::to_string))
        .unwrap_or_default();

    let content_length = hyper::body::Body::size_hint(&body)
        .exact()
        .and_then(|n| i64::try_from(n).ok())
        .unwrap_or(-1);

    let limit = crate::web::body_limit(parts.method.as_str(), &path);
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut data = Vec::new();
    let mut over_limit = None;
    let read = async {
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else { break };
            if let Some(chunk) = frame.data_ref() {
                let remaining = limit_usize.saturating_sub(data.len());
                if chunk.len() > remaining {
                    data.extend_from_slice(&chunk[..remaining]);
                    over_limit = Some(limit);

                    break;
                }
                data.extend_from_slice(chunk);
            }
        }
    };
    tokio::time::timeout(READ_TIMEOUT, read)
        .await
        .map_err(|_| bad())?;

    let mut headers = parts.headers;
    headers.remove(http::header::HOST);

    Ok(Request {
        method: parts.method.as_str().to_owned(),
        escaped_path: url::escaped_path(raw_path, &decoded),
        path,
        raw_query,
        uri,
        host,
        headers,
        body: data.into(),
        over_limit,
        content_length,
        remote_addr: remote.to_string(),
        tls: false,
        proto11: parts.version >= http::Version::HTTP_11,
        user: None,
    })
}

/// Fills in what Go's server adds to a response.
fn finish(method: &str, resp: Response) -> hyper::Response<Full<Bytes>> {
    let Response {
        status,
        mut headers,
        mut body,
        ..
    } = resp;

    let bodiless = status == 304 || status == 204 || status < 200;
    if bodiless {
        body.clear();
        headers.remove(http::header::CONTENT_LENGTH);
    } else if !body.is_empty() {
        if !headers.contains_key(http::header::CONTENT_TYPE)
            && !headers.contains_key(http::header::CONTENT_ENCODING)
        {
            headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static(gzip::detect_content_type(&body)),
            );
        }
    }
    if method == "HEAD" {
        if !body.is_empty() && !headers.contains_key(http::header::CONTENT_LENGTH) {
            headers.insert(http::header::CONTENT_LENGTH, body.len().into());
        }
        body.clear();
    } else if !bodiless && !headers.contains_key(http::header::CONTENT_LENGTH) {
        headers.insert(http::header::CONTENT_LENGTH, body.len().into());
    }

    let mut out = hyper::Response::new(Full::new(Bytes::from(body)));
    *out.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    *out.headers_mut() = headers;

    out
}

/// What ended [`serve`].
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// The shutdown future has completed.
    Shutdown,
    /// A handler has asked for a restart on a new address.
    Restart,
}

/// Serves `listener` until `shutdown` completes or a handler asks for a
/// restart.  Requests in progress get `grace` to finish.
pub async fn serve(
    web: Arc<Web>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()>,
    grace: Duration,
) -> Stopped {
    let graceful = GracefulShutdown::new();
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(READ_TIMEOUT)
        .title_case_headers(true);

    let (restart_tx, mut restart_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::pin!(shutdown);

    let stopped = loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            () = &mut shutdown => break Stopped::Shutdown,
            Some(()) = restart_rx.recv() => break Stopped::Restart,
        };
        let (stream, remote): (TcpStream, SocketAddr) = match accepted {
            Ok(v) => v,
            Err(_) => {
                // Such as running out of descriptors: wait, as Go does.
                tokio::time::sleep(Duration::from_millis(50)).await;

                continue;
            }
        };

        let web = Arc::clone(&web);
        let restart = restart_tx.clone();
        let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let web = Arc::clone(&web);
            let restart = restart.clone();

            async move {
                let method = req.method().as_str().to_owned();
                let resp = match convert(req, remote).await {
                    Ok(request) => {
                        tokio::time::timeout(WRITE_TIMEOUT, web.serve(request))
                            .await
                            .unwrap_or_else(|_| Response::status(503))
                    }
                    Err(resp) => resp,
                };
                if resp.after == Some(After::RestartHttp) {
                    // A full channel means that a restart is already due.
                    let _ = restart.try_send(());
                }

                Ok::<_, Infallible>(finish(&method, resp))
            }
        });

        let conn = builder.serve_connection(TokioIo::new(stream), service);
        let conn = graceful.watch(conn.into_owned());
        tokio::spawn(async move {
            // The errors of a connection are those of its client.
            let _ = conn.await;
        });
    };

    drop(listener);
    // What is still open after the grace period dies with the runtime.
    let _ = tokio::time::timeout(grace, graceful.shutdown()).await;

    stopped
}
