//! The behaviour of Go's `net/http` that clients can see.

pub mod cookie;
pub mod files;
pub mod gzip;
pub mod mux;
pub mod server;
pub mod url;

pub use files::Files;
pub use mux::Mux;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;

/// A request as a handler sees it, `http.Request`.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    /// `URL.Path`: percent-decoded.
    pub path: String,
    /// `URL.EscapedPath()`.
    pub escaped_path: String,
    /// `URL.RawQuery`.
    pub raw_query: String,
    /// `RequestURI`.
    pub uri: String,
    pub host: String,
    pub headers: http::HeaderMap,
    /// The body, at most as long as the limit of the request.
    pub body: Bytes,
    /// Set when the body is longer than the limit; reading past `body` then
    /// fails with this limit.
    pub over_limit: Option<u64>,
    /// -1 when unknown.
    pub content_length: i64,
    pub remote_addr: String,
    /// Whether the connection is encrypted.
    pub tls: bool,
    /// Whether the version is at least HTTP/1.1.
    pub proto11: bool,
    /// The user that the authentication middleware has found.
    pub user: Option<agh_user::Login>,
}

impl Request {
    /// The first value of a header, or an empty string, `Header.Get`.
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    /// Decodes the body as `json.NewDecoder(r.Body).Decode` does.
    pub fn decode_json<T: agh_json::Decode>(&self, v: &mut T) -> Result<(), agh_json::Error> {
        let reader = BodyReader {
            data: &self.body,
            over_limit: self.over_limit,
        };

        agh_json::Decoder::new(reader).decode(v)
    }
}

/// A body that fails after its last byte when it was cut at the limit.
struct BodyReader<'a> {
    data: &'a [u8],
    over_limit: Option<u64>,
}

impl std::io::Read for BodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = std::io::Read::read(&mut self.data, buf)?;
        match self.over_limit {
            Some(limit) if n == 0 && !buf.is_empty() => Err(std::io::Error::other(
                agh_os::ioutil::LimitError { limit },
            )),
            _ => Ok(n),
        }
    }
}

/// What a handler answers, the sum of its writes to `http.ResponseWriter`.
#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
    /// `http.FileServer` clears Cache-Control on its error path.
    pub clear_cache_control: bool,
    /// Work to do once the response has been handed to the connection.
    pub after: Option<After>,
}

/// An action that runs after the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Restart the plain HTTP server, after a new address has been set.
    RestartHttp,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            status: 200,
            headers: http::HeaderMap::new(),
            body: Vec::new(),
            clear_cache_control: false,
            after: None,
        }
    }
}

impl Response {
    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// `Header.Set`.  A value that cannot be sent is dropped, as Go's server
    /// sanitizes it.
    pub fn set(&mut self, name: &'static str, value: &str) {
        let clean = value.replace(['\r', '\n'], " ");
        if let Ok(v) = http::HeaderValue::from_bytes(clean.as_bytes()) {
            self.headers.insert(http::HeaderName::from_static(name), v);
        }
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
}

/// `http.Error`.
pub fn error(text: &str, status: u16) -> Response {
    let mut resp = Response::status(status);
    resp.set("content-type", "text/plain; charset=utf-8");
    resp.set("x-content-type-options", "nosniff");
    resp.body = format!("{text}\n").into_bytes();

    resp
}

/// `http.NotFound`.
pub fn not_found() -> Response {
    error("404 page not found", 404)
}

/// `http.StatusText` for the statuses in use.
pub fn status_text(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or_default()
}

/// `http.Redirect`.
pub fn redirect(r: &Request, target: &str, status: u16) -> Response {
    let mut location = target.to_owned();
    if !has_scheme_or_host(target) {
        let old = if r.escaped_path.is_empty() {
            "/"
        } else {
            &r.escaped_path
        };
        if !location.starts_with('/') {
            let dir = old.rfind('/').map_or("", |i| &old[..=i]);
            location = format!("{dir}{location}");
        }

        let query = location.find('?').map(|i| location.split_off(i));
        let trailing = location.ends_with('/');
        location = url::path_clean(&location);
        if trailing && !location.ends_with('/') {
            location.push('/');
        }
        location.push_str(query.as_deref().unwrap_or_default());
    }

    let mut resp = Response::status(status);
    resp.set("location", &url::escape_non_ascii(&location));
    if r.method == "GET" || r.method == "HEAD" {
        resp.set("content-type", "text/html; charset=utf-8");
    }
    if r.method == "GET" {
        resp.body = format!(
            "<a href=\"{}\">{}</a>.\n\n",
            html_escape(&location),
            status_text(status)
        )
        .into_bytes();
    }

    resp
}

/// Whether `url.Parse` gives a URL with a scheme or a host.
fn has_scheme_or_host(s: &str) -> bool {
    let scheme = s.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });

    scheme || s.starts_with("//")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// The future of a handler.
pub type HandlerFuture = Pin<Box<dyn Future<Output = Response> + Send>>;

/// `http.Handler`.
pub type Handler = Arc<dyn Fn(Request) -> HandlerFuture + Send + Sync>;

/// Makes a [`Handler`] of an asynchronous function.
pub fn handler<F, Fut>(f: F) -> Handler
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    Arc::new(move |r| Box::pin(f(r)))
}
