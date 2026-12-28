//! `http.FileServer` over an `embed.FS`, which has no modification times and no
//! entity tags, and `mime.TypeByExtension`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::{Request, Response, not_found, url};
use crate::http::gzip::detect_content_type;

include!(concat!(env!("OUT_DIR"), "/frontend.rs"));

/// The files of the frontend, keyed by their paths under its root.
#[derive(Clone, Default)]
pub struct Files {
    files: Arc<BTreeMap<String, &'static [u8]>>,
    types: Arc<MimeTypes>,
}

impl Files {
    pub fn new(files: impl IntoIterator<Item = (String, &'static [u8])>) -> Self {
        Self {
            files: Arc::new(files.into_iter().collect()),
            types: Arc::new(MimeTypes::system()),
        }
    }

    /// The frontend built into the binary.
    pub fn embedded() -> Self {
        Self::new(EMBEDDED.iter().map(|&(n, d)| (n.to_owned(), d)))
    }

    fn is_dir(&self, name: &str) -> bool {
        if name.is_empty() {
            return true;
        }
        let prefix = format!("{name}/");

        self.files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    /// Serves the file of the request path.
    pub fn serve(&self, r: &Request) -> Response {
        const INDEX: &str = "/index.html";

        let upath = if r.path.starts_with('/') {
            r.path.clone()
        } else {
            format!("/{}", r.path)
        };
        if upath.ends_with(INDEX) {
            return local_redirect(r, "./");
        }

        let cleaned = url::path_clean(&upath);
        let name = cleaned.trim_start_matches('/');
        let file = self.files.get(name);
        let dir = self.is_dir(name);
        if file.is_none() && !dir {
            return file_error(not_found());
        }

        let base = url::path_clean(&upath)
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        if dir && !upath.ends_with('/') {
            return local_redirect(r, &format!("{base}/"));
        }
        if !dir && upath.ends_with('/') {
            return local_redirect(r, &format!("../{base}"));
        }

        if let Some(data) = file {
            return self.content(r, name, data);
        }

        let index = if name.is_empty() {
            "index.html".to_owned()
        } else {
            format!("{name}/index.html")
        };
        match self.files.get(&index) {
            Some(data) => self.content(r, "index.html", data),
            None => self.list(name),
        }
    }

    fn list(&self, dir: &str) -> Response {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let entries: BTreeSet<(&str, bool)> = self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .map(|rest| match rest.split_once('/') {
                Some((d, _)) => (d, true),
                None => (rest, false),
            })
            .collect();

        let mut body =
            "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n"
                .to_owned();
        for (name, is_dir) in entries {
            let slash = if is_dir { "/" } else { "" };
            let full = format!("{name}{slash}");
            let mut link = url::escaped_path("\u{1}", full.as_bytes());
            if link.split('/').next().is_some_and(|s| s.contains(':')) {
                link = format!("./{link}");
            }
            let text = full
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
                .replace('\'', "&#39;");
            body.push_str(&format!("<a href=\"{link}\">{text}</a>\n"));
        }
        body.push_str("</pre>\n");

        let mut resp = Response::default();
        resp.set("content-type", "text/html; charset=utf-8");
        resp.body = body.into_bytes();

        resp
    }

    fn content(&self, r: &Request, name: &str, data: &'static [u8]) -> Response {
        if !r.header("if-match").is_empty() && !r.header("if-match").trim().starts_with('*') {
            return Response::status(412);
        }
        let read = r.method == "GET" || r.method == "HEAD";
        if r.header("if-none-match").trim().starts_with('*') {
            return Response::status(if read { 304 } else { 412 });
        }

        let file = name.rsplit('/').next().unwrap_or(name);
        let ext = file.rfind('.').map_or("", |i| &file[i..]);
        let ctype = self
            .types
            .by_extension(ext)
            .unwrap_or_else(|| detect_content_type(data).to_owned());

        let range = if r.headers.contains_key("if-range") && read {
            ""
        } else {
            r.header("range")
        };
        let size = data.len();
        let ranges = match parse_range(range, size) {
            Ok(v) => v,
            Err(err) => {
                let mut resp = file_error(crate::http::error(err.text(), 416));
                if err == RangeError::NoOverlap {
                    if size == 0 {
                        return full(r, &ctype, data);
                    }
                    resp.set("content-range", &format!("bytes */{size}"));
                }

                return resp;
            }
        };
        if ranges.iter().map(|&(_, n)| n).sum::<usize>() > size {
            return full(r, &ctype, data);
        }

        let content_range = |(start, n): (usize, usize)| {
            format!(
                "bytes {start}-{}/{size}",
                (start + n).wrapping_sub(1) as isize
            )
        };
        let (mut resp, body) = match ranges.as_slice() {
            [] => return full(r, &ctype, data),
            [(start, n)] => {
                let mut resp = Response::status(206);
                resp.set("content-type", &ctype);
                resp.set("content-range", &content_range((*start, *n)));

                (resp, data[*start..start + n].to_vec())
            }
            many => {
                let boundary = boundary();
                let mut body = Vec::new();
                for (i, &(start, n)) in many.iter().enumerate() {
                    let sep = if i == 0 { "" } else { "\r\n" };
                    body.extend_from_slice(
                        format!(
                            "{sep}--{boundary}\r\nContent-Range: {}\r\nContent-Type: {ctype}\r\n\r\n",
                            content_range((start, n))
                        )
                        .as_bytes(),
                    );
                    body.extend_from_slice(&data[start..start + n]);
                }
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

                let mut resp = Response::status(206);
                resp.set(
                    "content-type",
                    &format!("multipart/byteranges; boundary={boundary}"),
                );

                (resp, body)
            }
        };
        resp.set("accept-ranges", "bytes");
        resp.set("content-length", &body.len().to_string());
        if r.method != "HEAD" {
            resp.body = body;
        }

        resp
    }
}

fn full(r: &Request, ctype: &str, data: &[u8]) -> Response {
    let mut resp = Response::default();
    resp.set("content-type", ctype);
    resp.set("accept-ranges", "bytes");
    resp.set("content-length", &data.len().to_string());
    if r.method != "HEAD" {
        resp.body = data.to_vec();
    }

    resp
}

fn boundary() -> String {
    use std::hash::{BuildHasher, Hasher};

    (0..4)
        .map(|i| {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u32(i);
            format!("{:016x}", h.finish())
        })
        .collect::<String>()[..60]
        .to_owned()
}

#[derive(Debug, PartialEq, Eq)]
enum RangeError {
    Invalid,
    NoOverlap,
}

impl RangeError {
    fn text(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid range",
            Self::NoOverlap => "invalid range: failed to overlap",
        }
    }
}

/// `parseRange`: the start and length of each range.
fn parse_range(s: &str, size: usize) -> Result<Vec<(usize, usize)>, RangeError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let list = s.strip_prefix("bytes=").ok_or(RangeError::Invalid)?;
    if list.matches(',').count() + 1 > 200 {
        return Ok(Vec::new());
    }

    let size_i = i64::try_from(size).unwrap_or(i64::MAX);
    let number = |v: &str| {
        v.parse::<i64>()
            .ok()
            .filter(|&n| n >= 0)
            .ok_or(RangeError::Invalid)
    };
    let mut ranges = Vec::new();
    let mut no_overlap = false;
    let trim = |v: &str| v.trim_matches([' ', '\t', '\r', '\n']).to_owned();
    for part in list.split(',') {
        let part = trim(part);
        if part.is_empty() {
            continue;
        }
        let (start, end) = part.split_once('-').ok_or(RangeError::Invalid)?;
        let (start, end) = (trim(start), trim(end));
        let (from, len) = if start.is_empty() {
            if end.is_empty() || end.starts_with('-') {
                return Err(RangeError::Invalid);
            }
            let n = number(&end)?.min(size_i);

            (size_i - n, n)
        } else {
            let from = number(&start)?;
            if from >= size_i {
                no_overlap = true;

                continue;
            }
            if end.is_empty() {
                (from, size_i - from)
            } else {
                let to = number(&end)?;
                if from > to {
                    return Err(RangeError::Invalid);
                }

                (from, to.min(size_i - 1) - from + 1)
            }
        };
        ranges.push((
            usize::try_from(from).unwrap_or_default(),
            usize::try_from(len).unwrap_or_default(),
        ));
    }

    if no_overlap && ranges.is_empty() {
        return Err(RangeError::NoOverlap);
    }

    Ok(ranges)
}

/// The table of `mime`.
#[derive(Default)]
pub struct MimeTypes {
    exact: BTreeMap<String, String>,
    lower: BTreeMap<String, String>,
}

/// The built-in types of Go that a frontend can contain.
const BUILTIN: &[(&str, &str)] = &[
    (".apng", "image/apng"),
    (".avif", "image/avif"),
    (".bin", "application/octet-stream"),
    (".bmp", "image/bmp"),
    (".css", "text/css; charset=utf-8"),
    (".csv", "text/csv; charset=utf-8"),
    (".gif", "image/gif"),
    (".gz", "application/gzip"),
    (".htm", "text/html; charset=utf-8"),
    (".html", "text/html; charset=utf-8"),
    (".ico", "image/vnd.microsoft.icon"),
    (".jpeg", "image/jpeg"),
    (".jpg", "image/jpeg"),
    (".js", "text/javascript; charset=utf-8"),
    (".json", "application/json"),
    (".mjs", "text/javascript; charset=utf-8"),
    (".mp4", "video/mp4"),
    (".pdf", "application/pdf"),
    (".png", "image/png"),
    (".svg", "image/svg+xml"),
    (".txt", "text/plain; charset=utf-8"),
    (".wasm", "application/wasm"),
    (".webm", "video/webm"),
    (".webp", "image/webp"),
    (".xhtml", "application/xhtml+xml"),
    (".xml", "text/xml; charset=utf-8"),
    (".zip", "application/zip"),
];

impl MimeTypes {
    fn set(&mut self, ext: &str, typ: &str) {
        let mut typ = typ.to_owned();
        if typ.starts_with("text/") && !typ.contains("charset=") {
            typ.push_str("; charset=utf-8");
        }
        self.lower.insert(ext.to_lowercase(), typ.clone());
        self.exact.insert(ext.to_owned(), typ);
    }

    /// The built-in types and those of the system, as Go loads them.
    pub fn system() -> Self {
        let mut types = Self::default();
        for (ext, typ) in BUILTIN {
            types.set(ext, typ);
        }

        let globs = [
            "/usr/local/share/mime/globs2",
            "/usr/share/mime/globs2",
        ];
        for path in globs {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            for line in text.lines() {
                let f: Vec<&str> = line.split(':').collect();
                let [weight, typ, glob, ..] = f.as_slice() else {
                    continue;
                };
                if weight.is_empty() || weight.starts_with('#') || !glob.starts_with("*.") {
                    continue;
                }
                let ext = &glob[1..];
                if ext.len() < 2 || ext.contains(['?', '*', '[']) || types.exact.contains_key(ext) {
                    continue;
                }
                types.set(ext, typ);
            }

            return types;
        }

        let files = [
            "/etc/mime.types",
            "/etc/apache2/mime.types",
            "/etc/apache/mime.types",
            "/etc/httpd/conf/mime.types",
        ];
        for path in files {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            for line in text.lines() {
                let mut fields = line.split_whitespace();
                let Some(typ) = fields.next().filter(|t| !t.starts_with('#')) else {
                    continue;
                };
                for ext in fields.take_while(|e| !e.starts_with('#')) {
                    types.set(&format!(".{ext}"), typ);
                }
            }
        }

        types
    }

    pub fn by_extension(&self, ext: &str) -> Option<String> {
        self.exact
            .get(ext)
            .or_else(|| self.lower.get(&ext.to_lowercase()))
            .cloned()
    }
}

fn local_redirect(r: &Request, target: &str) -> Response {
    if r.escaped_path.contains("%2f") || r.escaped_path.contains("%2F") {
        return file_error(not_found());
    }

    let mut location = target.to_owned();
    if !r.raw_query.is_empty() {
        location.push('?');
        location.push_str(&r.raw_query);
    }
    let mut resp = Response::status(301);
    resp.set("location", &location);

    resp
}

/// Marks a `FileServer` error so the outer no-cache middleware can preserve
/// Go's `serveError` behavior when it clears `Cache-Control`.
fn file_error(mut resp: Response) -> Response {
    resp.clear_cache_control = true;

    resp
}
