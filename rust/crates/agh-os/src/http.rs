//! The parts of the HTTP API that need no HTTP library: header values, numbers
//! in JSON, and log messages.

use std::fmt::{self, Display};

use agh_base::duration::Duration;
use agh_base::strconv::{format_float, parse_float};
use agh_base::{Error, ResultExt as _};

use crate::log::{self, KEY_ERROR, Logger};
use crate::version;

/// The value of the header `Content-Type` for JSON.
pub const HDR_VAL_APPLICATION_JSON: &str = "application/json";

/// The value of the header `Strict-Transport-Security`.
pub const HDR_VAL_STRICT_TRANSPORT_SECURITY: &str = "max-age=31536000; includeSubDomains";

/// The body of the responses that have no other data.
pub const OK_BODY: &str = "OK\n";

/// Returns the value of the headers `User-Agent` and `Server`.
pub fn user_agent() -> String {
    format!("AdGuardHome/{}", version::version())
}

const NANOS_PER_MILLI: f64 = 1e6;

/// Formats nanoseconds as a JSON number in milliseconds.
fn fmt_millis(nanos: i64, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&format_float(nanos as f64 / NANOS_PER_MILLI))
}

/// Parses a JSON number in milliseconds into nanoseconds.
fn parse_millis(json: &[u8]) -> Result<i64, Error> {
    let millis = parse_float(json).context("parsing json time")?;
    let nanos = millis * NANOS_PER_MILLI;

    // Go on x86-64 turns numbers that don't fit into the smallest one.
    let is_in_range = (i64::MIN as f64..-(i64::MIN as f64)).contains(&nanos);

    Ok(if is_in_range { nanos as i64 } else { i64::MIN })
}

/// A duration in the HTTP API, which is a number of milliseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JsonDuration(pub Duration);

impl JsonDuration {
    /// Parses a JSON value.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        parse_millis(json).map(|nanos| Self(Duration(nanos)))
    }
}

impl Display for JsonDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_millis(self.0.nanoseconds(), f)
    }
}

/// A point in time in the HTTP API, which is a number of milliseconds since the
/// Unix epoch.  The value here is in nanoseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JsonTime(pub i64);

impl JsonTime {
    /// Parses a JSON value.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        parse_millis(json).map(Self)
    }
}

impl Display for JsonTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_millis(self.0, f)
    }
}

/// The parts of a request that are in log messages.
#[derive(Clone, Copy, Debug)]
pub struct RequestInfo<'a> {
    /// The value of the header `Host`.
    pub host: &'a str,

    /// The method, for example `GET`.
    pub method: &'a str,

    /// The address of the client.
    pub remote_addr: &'a str,

    /// The target of the request as the client has sent it.
    pub uri: &'a str,

    /// The decoded path from the target.
    pub path: &'a str,
}

impl RequestInfo<'_> {
    /// Logs a request that gets a response with an error in plain text.  The body
    /// of that response is `text` with a line break.
    pub fn log_error(&self, l: &Logger, status: u16, text: &str) {
        log::warn!(
            l,
            "http error",
            "host" => self.host,
            "method" => self.method,
            "raddr" => self.remote_addr,
            "request_uri" => self.uri,
            "status" => status,
            KEY_ERROR => text,
        );
    }

    /// Logs a request that gets a response with an error in JSON.  That response
    /// has the status 422 and the body `{"code":"","msg":"<err>"}`.
    pub fn log_json_error(&self, l: &Logger, err: &Error) {
        log::error!(
            l,
            "writing json error",
            "method" => self.method,
            "path" => self.path,
            KEY_ERROR => %err,
        );
    }

    /// Logs that the JSON response could not be sent.
    pub fn log_write_error(&self, l: &Logger, err: &Error) {
        log::error!(
            l,
            "writing json response",
            "method" => self.method,
            "path" => self.path,
            KEY_ERROR => %err,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_time_format() {
        for (nanos, want) in [
            (0, "0"),
            // The time.Time zero value.
            (-6_795_364_578_871_345_152, "-6795364578871.345"),
            (1_234_567_890_123_456_000, "1234567890123.456"),
        ] {
            assert_eq!(JsonTime(nanos).to_string(), want);
        }
    }

    #[test]
    fn json_time_parse() {
        assert_eq!(
            JsonTime::parse(b"1234567890123.456").unwrap(),
            JsonTime(1_234_567_890_123_456_000),
        );
        assert_eq!(
            JsonTime::parse(b"{}").unwrap_err().text(),
            r#"parsing json time: strconv.ParseFloat: parsing "{}": invalid syntax"#,
        );
    }
}
