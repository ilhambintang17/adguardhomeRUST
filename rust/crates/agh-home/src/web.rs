//! HTTP dispatch shared by the plain and encrypted web listeners.

use parking_lot::RwLock;

use crate::http::{Files, Handler, Mux, Request, Response, handler};

const DEFAULT_BODY_LIMIT: u64 = 64 * 1024;
const LARGE_BODY_LIMIT: u64 = 4 * 1024 * 1024;

/// The registered web routes and embedded frontend.
pub struct Web {
    mux: RwLock<Mux>,
}

impl Web {
    /// Creates a web dispatcher with the frontend as its catch-all route.
    pub fn new(files: Files) -> Self {
        let mut mux = Mux::default();
        mux.handle(
            "/",
            handler(move |r| {
                let files = files.clone();
                async move { files.serve(&r) }
            }),
        );

        Self {
            mux: RwLock::new(mux),
        }
    }

    /// Registers a path or `METHOD /path` handler.
    pub fn register(&self, pattern: &str, h: Handler) {
        self.mux.write().handle(pattern, h);
    }

    /// Runs the matching handler and applies the shared cache headers.
    pub async fn serve(&self, r: Request) -> Response {
        let resolved = self.mux.read().resolve(&r);
        let mut resp = match resolved {
            Ok(h) => h(r.clone()).await,
            Err(resp) => resp,
        };

        if r.path.starts_with("/control/") || r.path.starts_with("/apple/") {
            if !resp.headers.contains_key("cache-control") {
                resp.set(
                    "cache-control",
                    "no-store, no-cache, must-revalidate, proxy-revalidate",
                );
            }
            if !resp.headers.contains_key("pragma") {
                resp.set("pragma", "no-cache");
            }
            if !resp.headers.contains_key("expires") {
                resp.set("expires", "0");
            }
        }
        if resp.clear_cache_control {
            resp.headers.remove("cache-control");
        }

        resp
    }
}

/// The request-body limit used by `limitRequestBody` in Go.
pub fn body_limit(method: &str, path: &str) -> u64 {
    if method == "POST"
        && matches!(path, "/control/access/set" | "/control/filtering/set_rules")
    {
        LARGE_BODY_LIMIT
    } else {
        DEFAULT_BODY_LIMIT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_server_error_clears_no_cache_header() {
        let web = Web::new(Files::default());
        let r = Request {
            method: "GET".to_owned(),
            path: "/control/missing".to_owned(),
            escaped_path: "/control/missing".to_owned(),
            uri: "/control/missing".to_owned(),
            ..Request::default()
        };

        let resp = web.serve(r).await;

        assert_eq!(resp.status, 404);
        assert_eq!(resp.header("cache-control"), "");
    }

    #[tokio::test]
    async fn range_error_clears_no_cache_header() {
        let files = Files::new([("control/file.txt".to_owned(), &b"hello"[..])]);
        let web = Web::new(files);
        let mut r = Request {
            method: "GET".to_owned(),
            path: "/control/file.txt".to_owned(),
            escaped_path: "/control/file.txt".to_owned(),
            uri: "/control/file.txt".to_owned(),
            ..Request::default()
        };
        r.headers.insert(
            "range",
            http::HeaderValue::from_static("bytes=99-100"),
        );

        let resp = web.serve(r).await;

        assert_eq!(resp.status, 416);
        assert_eq!(resp.header("cache-control"), "");
    }

    #[tokio::test]
    async fn handler_cache_control_overrides_shared_default() {
        let web = Web::new(Files::default());
        web.register(
            "GET /control/custom",
            handler(|_| async {
                let mut resp = Response::default();
                resp.set("cache-control", "private");
                resp
            }),
        );
        let r = Request {
            method: "GET".to_owned(),
            path: "/control/custom".to_owned(),
            escaped_path: "/control/custom".to_owned(),
            uri: "/control/custom".to_owned(),
            ..Request::default()
        };

        let resp = web.serve(r).await;

        assert_eq!(resp.header("cache-control"), "private");
    }

    #[test]
    fn body_limit_exceptions_match_go() {
        assert_eq!(body_limit("POST", "/control/access/set"), 4 * 1024 * 1024);
        assert_eq!(
            body_limit("POST", "/control/filtering/set_rules"),
            4 * 1024 * 1024
        );
        assert_eq!(body_limit("PUT", "/control/access/set"), 64 * 1024);
        assert_eq!(body_limit("POST", "/control/status"), 64 * 1024);
    }
}
