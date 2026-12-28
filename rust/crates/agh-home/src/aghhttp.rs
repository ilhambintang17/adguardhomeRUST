//! `internal/aghhttp`: the helpers of the handlers.

use agh_os::log::{Level, Logger, Value};

use crate::http::{Request, Response, error};

/// `aghhttp.OK`.
pub fn ok() -> Response {
    Response {
        body: b"OK\n".to_vec(),
        ..Response::default()
    }
}

/// `aghhttp.UserAgent`.
pub fn user_agent() -> String {
    format!("AdGuardHome/{}", agh_os::version::version())
}

/// `aghhttp.ErrorAndLog`.
pub fn error_and_log(l: &Logger, r: &Request, status: u16, text: &str) -> Response {
    let status_text = status.to_string();
    l.log(
        Level::Warn,
        "http error",
        &[
            ("host", Value::Str(r.host.as_str())),
            ("method", Value::Str(r.method.as_str())),
            ("raddr", Value::Str(r.remote_addr.as_str())),
            ("request_uri", Value::Str(r.uri.as_str())),
            ("status", Value::Str(status_text.as_str())),
            ("err", Value::Str(text)),
        ],
    );

    error(text, status)
}

/// `aghhttp.WriteJSONResponse`.
pub fn json<T: agh_json::Encode>(l: &Logger, status: u16, v: &T) -> Response {
    let mut resp = Response::status(status);
    resp.set("content-type", "application/json");
    resp.set("server", &user_agent());
    match agh_json::marshal(v) {
        Ok(mut body) => {
            body.push(b'\n');
            resp.body = body;
        }
        Err(err) => {
            let text = err.to_string();
            l.log(
                Level::Error,
                "writing json response",
                &[("err", Value::Str(text.as_str()))],
            );
        }
    }

    resp
}
