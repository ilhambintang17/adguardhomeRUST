//! `gziphandler.GzipHandler` of NYTimes, and the content sniffing of Go.

use std::io::Write as _;

use super::{Request, Response};

/// `gziphandler.DefaultMinSize`.
const MIN_SIZE: usize = 1400;

fn accepts_gzip(r: &Request) -> bool {
    let mut q = 0.0;
    for coding in r.header("accept-encoding").split(',') {
        let mut parts = coding.split(';').map(str::trim);
        let name = parts.next().unwrap_or_default().to_lowercase();
        let mut value = Some(1.0);
        for part in parts {
            if let Some(v) = part.strip_prefix("q=") {
                value = v.parse::<f64>().ok().map(|v| v.clamp(0.0, 1.0));
            }
        }
        if name == "gzip" {
            if let Some(v) = value {
                q = v;
            }
        }
    }

    q > 0.0
}

/// Compresses the response of a handler as the wrapper does.
pub fn apply(r: &Request, mut resp: Response) -> Response {
    let mut vary = vec!["Accept-Encoding".to_owned()];
    vary.extend(
        resp.headers
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned)),
    );
    resp.headers.remove("vary");
    for v in vary {
        if let Ok(v) = http::HeaderValue::from_str(&v) {
            resp.headers.append("vary", v);
        }
    }

    let length = resp.header("content-length").parse::<usize>().unwrap_or(0);
    if !accepts_gzip(r)
        || resp.body.len() < MIN_SIZE
        || !resp.header("content-encoding").is_empty()
        || (length != 0 && length < MIN_SIZE)
    {
        return resp;
    }

    if resp.header("content-type").is_empty() {
        resp.set("content-type", detect_content_type(&resp.body));
    }

    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if enc.write_all(&resp.body).is_err() {
        return resp;
    }
    if let Ok(body) = enc.finish() {
        resp.body = body;
        resp.set("content-encoding", "gzip");
        resp.headers.remove("content-length");
    }

    resp
}

/// `http.DetectContentType`.
pub fn detect_content_type(data: &[u8]) -> &'static str {
    let data = &data[..data.len().min(512)];
    let start = data
        .iter()
        .position(|c| !b"\t\n\x0c\r ".contains(c))
        .unwrap_or(data.len());
    let text = &data[start..];

    const HTML: &[&str] = &[
        "<!DOCTYPE HTML",
        "<HTML",
        "<HEAD",
        "<SCRIPT",
        "<IFRAME",
        "<H1",
        "<DIV",
        "<FONT",
        "<TABLE",
        "<A",
        "<STYLE",
        "<TITLE",
        "<B",
        "<BODY",
        "<BR",
        "<P",
        "<!--",
    ];
    let html = HTML.iter().any(|sig| {
        text.len() > sig.len()
            && text[..sig.len()].eq_ignore_ascii_case(sig.as_bytes())
            && b" >".contains(&text[sig.len()])
    });
    if html {
        return "text/html; charset=utf-8";
    }
    if text.starts_with(b"<?xml") {
        return "text/xml; charset=utf-8";
    }

    const EXACT: &[(&[u8], &str)] = &[
        (b"%PDF-", "application/pdf"),
        (b"%!PS-Adobe-", "application/postscript"),
        (b"\xfe\xff", "text/plain; charset=utf-16be"),
        (b"\xff\xfe", "text/plain; charset=utf-16le"),
        (b"\xef\xbb\xbf", "text/plain; charset=utf-8"),
        (b"\x00\x00\x01\x00", "image/x-icon"),
        (b"\x00\x00\x02\x00", "image/x-icon"),
        (b"BM", "image/bmp"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"\x1f\x8b\x08", "application/x-gzip"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x00asm", "application/wasm"),
        (b"wOFF", "font/woff"),
        (b"wOF2", "font/woff2"),
    ];
    if let Some((_, t)) = EXACT.iter().find(|(sig, _)| data.starts_with(sig)) {
        return t;
    }

    let binary = text
        .iter()
        .any(|&c| c <= 0x08 || c == 0x0b || (0x0e..=0x1a).contains(&c) || (0x1c..=0x1f).contains(&c));
    if binary {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    }
}
