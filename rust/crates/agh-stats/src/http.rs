//! The bodies of the `/control/stats` routes.  The web server calls these and
//! writes the status, the content type and the body.

use std::time::Duration;

use agh_base::strconv::parse_int;
use agh_json::encode::{self, Object};
use agh_json::{Decoder, Encode, Error as JsonError, GoSlice, NullBool, json_struct};
use agh_net::ignore::IgnoreEngine;

use crate::{Stats, StatsResp, hours, validate_interval};

/// A response of a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";
const MILLIS_IN_HOUR: i64 = 60 * 60 * 1000;

impl Response {
    fn empty() -> Self {
        Self {
            status: 200,
            content_type: "",
            body: Vec::new(),
        }
    }

    /// `http.Error`.
    fn error(status: u16, text: &str) -> Self {
        Self {
            status,
            content_type: TEXT,
            body: format!("{text}\n").into_bytes(),
        }
    }

    fn json(value: &impl Encode) -> Self {
        let mut body = Vec::new();
        match agh_json::append_line(&mut body, value) {
            Ok(()) => Self {
                status: 200,
                content_type: JSON,
                body,
            },
            Err(e) => Self::error(500, &e.to_string()),
        }
    }
}

/// An array of objects with one member each.
struct Tops<'a, T>(&'a [(Vec<u8>, T)]);

impl<T: Encode> Encode for Tops<'_, T> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        out.push(b'[');
        for (i, (name, value)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.push(b'{');
            encode::byte_string(out, name);
            out.push(b':');
            value.encode(out)?;
            out.push(b'}');
        }
        out.push(b']');

        Ok(())
    }
}

impl Encode for StatsResp {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let mut o = Object::new(out);
        o.member("time_units", self.time_units)?;
        o.member("top_queried_domains", &Tops(&self.top_queried_domains))?;
        o.member("top_clients", &Tops(&self.top_clients))?;
        o.member("top_blocked_domains", &Tops(&self.top_blocked_domains))?;
        o.member(
            "top_upstreams_responses",
            &Tops(&self.top_upstreams_responses),
        )?;
        o.member(
            "top_upstreams_avg_time",
            &Tops(&self.top_upstreams_avg_time),
        )?;
        o.member("dns_queries", &self.dns_queries)?;
        o.member("blocked_filtering", &self.blocked_filtering)?;
        o.member("replaced_safebrowsing", &self.replaced_safebrowsing)?;
        o.member("replaced_parental", &self.replaced_parental)?;
        o.member("num_dns_queries", &self.num_dns_queries)?;
        o.member("num_blocked_filtering", &self.num_blocked_filtering)?;
        o.member("num_replaced_safebrowsing", &self.num_replaced_safebrowsing)?;
        o.member("num_replaced_safesearch", &self.num_replaced_safesearch)?;
        o.member("num_replaced_parental", &self.num_replaced_parental)?;
        o.member("avg_processing_time", &self.avg_processing_time)?;
        o.end();

        Ok(())
    }
}

#[derive(Default)]
struct ConfigBody {
    ignored: GoSlice<String>,
    interval: f64,
    enabled: NullBool,
    ignored_enabled: NullBool,
}

json_struct! {
    decode encode ConfigBody = "stats"."getConfigResp" {
        ignored: "ignored",
        interval: "interval",
        enabled: "enabled",
        ignored_enabled: "ignored_enabled",
    }
}

/// `parseRecent`.
fn parse_recent(recent: &[u8], limit: Duration) -> Result<Duration, String> {
    if recent.is_empty() {
        return Ok(limit);
    }
    let ms = parse_int(recent, 10, 64).map_err(|e| format!("recent: parsing interval: {e}"))?;
    let max = limit.as_millis() as i64;
    if ms < MILLIS_IN_HOUR {
        return Err(format!(
            "recent: out of range: must be no less than {MILLIS_IN_HOUR}, got {ms}"
        ));
    }
    if ms > max {
        return Err(format!(
            "recent: out of range: must be no greater than {max}, got {ms}"
        ));
    }
    if ms % MILLIS_IN_HOUR != 0 {
        return Err("recent: must be a multiple of 1 hour".to_owned());
    }

    Ok(Duration::from_millis(ms as u64))
}

impl Stats {
    /// `GET /control/stats`; `query` is the part after `?`.
    pub fn handle_stats(&self, query: &[u8]) -> Response {
        let (values, _) = agh_base::url::Values::parse(query);
        let limit = self.settings().limit;
        let limit = match parse_recent(values.get("recent"), limit) {
            Ok(l) => l,
            Err(e) => return Response::error(400, &e),
        };
        match self.data(hours(limit)) {
            Some(resp) => Response::json(&resp),
            None => Response::error(500, "Couldn't get statistics data"),
        }
    }

    /// `POST /control/stats_reset`.
    pub fn handle_reset(&self) -> Response {
        match self.clear() {
            Ok(()) => Response::empty(),
            Err(e) => Response::error(500, &format!("stats: clearing: {e}")),
        }
    }

    /// `GET /control/stats/config`.
    pub fn handle_get_config(&self) -> Response {
        let s = self.settings();

        Response::json(&ConfigBody {
            ignored: (!s.ignored_nil).then(|| s.ignored.values().to_vec()).into(),
            interval: s.limit.as_millis() as f64,
            enabled: s.enabled.into(),
            ignored_enabled: s.ignored.is_enabled().into(),
        })
    }

    /// `PUT /control/stats/config/update`.  On status 200 the caller saves the
    /// configuration.
    pub fn handle_put_config(&self, body: &[u8]) -> Response {
        let mut req = ConfigBody::default();
        if let Err(e) = Decoder::new(body).decode(&mut req) {
            return Response::error(400, &format!("json decode: {e}"));
        }
        let list = req.ignored.as_slice().to_vec();
        let ignored_enabled = match req.ignored_enabled {
            NullBool::Null => !list.is_empty(),
            b => b == NullBool::True,
        };
        let engine = match IgnoreEngine::new(list, ignored_enabled) {
            Ok(e) => e,
            Err(e) => return Response::error(422, &format!("ignored: {e}")),
        };
        // `time.Duration(float) * time.Millisecond`.
        let nanos = (req.interval as i64).wrapping_mul(1_000_000);
        let limit = Duration::from_nanos(nanos.max(0) as u64);
        if let Err(e) = validate_interval(limit) {
            return Response::error(422, &format!("unsupported interval: {e}"));
        }
        if req.enabled == NullBool::Null {
            return Response::error(422, "enabled is null");
        }
        self.apply_config(
            (engine, req.ignored.is_nil()),
            limit,
            req.enabled == NullBool::True,
        );

        Response::empty()
    }
}
