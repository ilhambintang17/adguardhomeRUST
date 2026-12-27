//! `http.ServeMux` for the patterns that AdGuard Home registers: an optional
//! method and a literal path, where a trailing slash matches the whole tree.

use super::{Handler, Request, Response, error, not_found, redirect, url};

struct Route {
    method: Option<String>,
    path: String,
    handler: Handler,
}

impl Route {
    /// The precedence of this route for the request, if it matches at all.
    fn rank(&self, method: &str, path: &str) -> Option<(usize, bool)> {
        let matches = if self.path.ends_with('/') {
            path.starts_with(&self.path)
        } else {
            path == self.path
        };
        if !matches {
            return None;
        }

        match &self.method {
            None => Some((self.path.len(), false)),
            Some(m) if m == method || (m == "GET" && method == "HEAD") => {
                Some((self.path.len(), true))
            }
            Some(_) => None,
        }
    }
}

/// The routes.
#[derive(Default)]
pub struct Mux {
    routes: Vec<Route>,
}

impl Mux {
    /// Registers `pattern`, which is "/path" or "METHOD /path".  A pattern
    /// registered again replaces the old handler.
    pub fn handle(&mut self, pattern: &str, handler: Handler) {
        let (method, path) = match pattern.split_once(' ') {
            Some((m, p)) => (Some(m.to_owned()), p.to_owned()),
            None => (None, pattern.to_owned()),
        };
        self.routes
            .retain(|r| r.method != method || r.path != path);
        self.routes.push(Route {
            method,
            path,
            handler,
        });
    }

    fn find(&self, method: &str, path: &str) -> Option<&Route> {
        self.routes
            .iter()
            .filter_map(|r| r.rank(method, path).map(|rank| (rank, r)))
            .max_by_key(|&(rank, _)| rank)
            .map(|(_, r)| r)
    }

    /// Returns the handler of the request, or the answer of the mux itself.
    pub fn resolve(&self, r: &Request) -> Result<Handler, Response> {
        if r.uri == "*" {
            let mut resp = Response::status(400);
            if r.proto11 {
                resp.set("connection", "close");
            }

            return Err(resp);
        }

        let connect = r.method == "CONNECT";
        let path = if connect {
            r.escaped_path.clone()
        } else {
            url::clean_request_path(&r.escaped_path)
        };
        let decoded = url::unescape(&path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| path.clone());
        let found = self.find(&r.method, &decoded);
        let query = if r.raw_query.is_empty() {
            String::new()
        } else {
            format!("?{}", r.raw_query)
        };

        // A tree pattern also catches its own path without the slash.
        let exact = found.is_some_and(|f| !f.path.ends_with('/') || decoded.ends_with('/'));
        if !exact && !decoded.ends_with('/') && !decoded.is_empty() {
            let slashed = format!("{decoded}/");
            if self
                .find(&r.method, &slashed)
                .is_some_and(|f| f.path == slashed)
            {
                return Err(redirect_to(r, &format!("{path}/{query}")));
            }
        }

        if !connect && path != r.escaped_path {
            return Err(redirect_to(r, &format!("{path}{query}")));
        }

        if let Some(route) = found {
            return Ok(route.handler.clone());
        }

        let mut allowed: Vec<&str> = self
            .routes
            .iter()
            .filter(|route| route.path == decoded)
            .filter_map(|route| route.method.as_deref())
            .collect();
        if allowed.is_empty() {
            return Err(not_found());
        }
        if allowed.contains(&"GET") {
            allowed.push("HEAD");
        }
        allowed.sort_unstable();
        allowed.dedup();

        let mut resp = error("Method Not Allowed", 405);
        resp.set("allow", &allowed.join(", "));

        Err(resp)
    }
}

/// `RedirectHandler` with a 307, as the mux of Go 1.27 does: the target is
/// already clean.
fn redirect_to(r: &Request, target: &str) -> Response {
    redirect(r, target, 307)
}
