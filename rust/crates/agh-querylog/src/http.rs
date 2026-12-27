//! The bodies of the `/control/querylog` routes.  The web server calls these
//! and writes the status, the content type and the body.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use agh_dnsmsg::{Msg, class_text, rcode_to_string, type_text};
use agh_json::encode::{self, Object};
use agh_json::{Decoder, Encode, Error as JsonError, GoSlice, NullBool, json_struct};
use agh_net::ignore::IgnoreEngine;

use crate::search::{Found, SearchParams, SearchResult};
use crate::{QueryLog, anonymize_ip, validate_interval};

/// A response of a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";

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

#[derive(Default)]
struct ConfigBody {
    ignored: GoSlice<String>,
    interval: f64,
    enabled: NullBool,
    ignored_enabled: NullBool,
    anonymize_client_ip: NullBool,
}

json_struct! {
    decode encode ConfigBody = "querylog"."getConfigResp" {
        ignored: "ignored",
        interval: "interval",
        enabled: "enabled",
        ignored_enabled: "ignored_enabled",
        anonymize_client_ip: "anonymize_client_ip",
    }
}

impl QueryLog {
    /// `GET /control/querylog`; `query` is the part after `?`.
    pub fn handle_query_log(&self, query: &[u8]) -> Response {
        let params = match SearchParams::parse(query) {
            Ok(p) => p,
            Err(e) => return Response::error(400, &format!("parsing params: {e}")),
        };
        match self.search(&params) {
            // Go panics here and drops the connection.
            Err(_) => Response::error(500, "index out of range"),
            Ok(found) => Response::json(&ResultJson {
                result: &found,
                anonymize: self.settings().anonymize_client_ip,
            }),
        }
    }

    /// `POST /control/querylog_clear`.
    pub fn handle_clear(&self) -> Response {
        self.clear();

        Response::empty()
    }

    /// `GET /control/querylog/config`.
    pub fn handle_get_config(&self) -> Response {
        let s = self.settings();
        let ignored = s.ignored.values();

        Response::json(&ConfigBody {
            ignored: (!s.ignored_nil).then(|| ignored.to_vec()).into(),
            interval: s.rotation_interval.as_millis() as f64,
            enabled: s.enabled.into(),
            ignored_enabled: s.ignored.is_enabled().into(),
            anonymize_client_ip: s.anonymize_client_ip.into(),
        })
    }

    /// `PUT /control/querylog/config/update`.  On status 200 the caller saves
    /// the configuration.
    pub fn handle_put_config(&self, body: &[u8]) -> Response {
        let mut req = ConfigBody::default();
        if let Err(e) = Decoder::new(body).decode(&mut req) {
            return Response::error(400, &e.to_string());
        }
        if req.enabled == NullBool::Null {
            return Response::error(422, "enabled is null");
        }
        if req.anonymize_client_ip == NullBool::Null {
            return Response::error(422, "anonymize_client_ip is null");
        }
        let ignored_nil = req.ignored.is_nil();
        let list = req.ignored.as_slice().to_vec();
        let enabled = match req.ignored_enabled {
            NullBool::Null => !list.is_empty(),
            b => b == NullBool::True,
        };
        let engine = match IgnoreEngine::new(list, enabled) {
            Ok(e) => e,
            Err(e) => return Response::error(422, &format!("ignored: {e}")),
        };
        // `time.Duration(float) * time.Millisecond`.
        let nanos = (req.interval as i64).wrapping_mul(1_000_000);
        let interval = Duration::from_nanos(nanos.max(0) as u64);
        if let Err(e) = validate_interval(interval) {
            return Response::error(422, &format!("unsupported interval: {e}"));
        }
        self.apply_config(
            (engine, ignored_nil),
            interval,
            req.enabled == NullBool::True,
            req.anonymize_client_ip == NullBool::True,
        );

        Response::empty()
    }
}

struct ResultJson<'a> {
    result: &'a SearchResult,
    anonymize: bool,
}

impl Encode for ResultJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let data: Vec<EntryJson<'_>> = self
            .result
            .entries
            .iter()
            .map(|found| EntryJson {
                found,
                anonymize: self.anonymize,
            })
            .collect();
        let oldest = &self.result.oldest;
        let oldest = if oldest.is_zero() {
            String::new()
        } else {
            oldest.to_rfc3339_nano()
        };
        let mut o = Object::new(out);
        o.member("data", &data)?;
        o.member("oldest", &oldest)?;
        o.end();

        Ok(())
    }
}

/// `entryToJSON`.  Go builds a map, so the members are in the order of their
/// names.
struct EntryJson<'a> {
    found: &'a Found,
    anonymize: bool,
}

struct Answer(Msg);

impl Encode for Answer {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        out.push(b'[');
        for (i, rr) in self.0.answer.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let mut o = Object::new(out);
            o.member("type", agh_dnsmsg::type_to_string(rr.rtype).unwrap_or(""))?;
            let mut value = Vec::new();
            encode::byte_string(&mut value, &rr.data_bytes());
            o.member("value", &Raw(value))?;
            o.member("ttl", &rr.ttl)?;
            o.end();
        }
        out.push(b']');

        Ok(())
    }
}

struct Raw(Vec<u8>);

impl Encode for Raw {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        out.extend_from_slice(&self.0);

        Ok(())
    }
}

fn unpack(data: &[u8]) -> Option<Msg> {
    (!data.is_empty()).then(|| Msg::unpack(data).ok()).flatten()
}

struct Question<'a> {
    class: &'a str,
    name: &'a str,
    type_: &'a str,
}

impl Encode for Question<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let (unicode, err) = agh_base::idna::to_unicode(self.name.as_bytes());
        let mut o = Object::new(out);
        o.member("class", self.class)?;
        o.member("name", self.name)?;
        o.member("type", self.type_)?;
        if err.is_none() && !unicode.is_empty() && *unicode != *self.name.as_bytes() {
            let mut value = Vec::new();
            encode::byte_string(&mut value, &unicode);
            o.member("unicode_name", &Raw(value))?;
        }
        o.end();

        Ok(())
    }
}

impl Encode for EntryJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let e = &*self.found.entry;
        let ip: Option<IpAddr> = match e.ip {
            Some(ip) if self.anonymize => Some(anonymize_ip(ip)),
            ip => ip,
        };
        let msg = unpack(&e.answer);
        let original = unpack(&e.orig_answer).filter(|m| !m.answer.is_empty());

        let mut o = Object::new(out);
        let status = msg.as_ref().map(|m| {
            (
                rcode_to_string(m.rcode).unwrap_or(""),
                e.authenticated_data || m.authenticated_data,
            )
        });
        let answer = msg.filter(|m| !m.answer.is_empty()).map(Answer);
        if let Some(a) = &answer {
            o.member("answer", a)?;
        }
        if let Some((_, dnssec)) = status {
            o.member("answer_dnssec", &dnssec)?;
        }
        o.member("cached", &e.cached)?;
        let client = ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();
        o.member("client", &client)?;
        if !e.client_id.is_empty() {
            o.member("client_id", &e.client_id)?;
        }
        if ip == e.ip {
            o.member("client_info", &self.found.client.as_deref())?;
        }
        o.member("client_proto", &e.client_proto)?;
        if !e.req_ecs.is_empty() {
            o.member("ecs", &e.req_ecs)?;
        }
        // `Duration.Seconds`, then milliseconds.
        let seconds = (e.elapsed / 1_000_000_000) as f64 + (e.elapsed % 1_000_000_000) as f64 / 1e9;
        o.member(
            "elapsedMs",
            &agh_base::strconv::format_float(seconds * 1000.0),
        )?;
        if let Some(a) = original.map(Answer) {
            o.member("original_answer", &a)?;
        }
        o.member(
            "question",
            &Question {
                class: &e.qclass,
                name: &e.qhost,
                type_: &e.qtype,
            },
        )?;
        o.member("reason", crate::entry::reason_name(e.result.reason))?;
        let rules: Vec<BTreeMap<&str, Raw>> = e
            .result
            .rules
            .iter()
            .map(|r| {
                let mut text = Vec::new();
                encode::string(&mut text, &r.text);
                BTreeMap::from([
                    ("filter_list_id", Raw(r.filter_list_id.to_string().into())),
                    ("text", Raw(text)),
                ])
            })
            .collect();
        o.member("rules", &rules)?;
        if !e.result.service_name.is_empty() {
            o.member("service_name", &e.result.service_name)?;
        }
        if let Some((status, _)) = status {
            o.member("status", status)?;
        }
        o.member("time", &e.time.to_rfc3339_nano())?;
        o.member("upstream", &e.upstream)?;
        o.end();

        Ok(())
    }
}

/// `dns.Type(t).String()` and `dns.Class(c).String()`.
pub(crate) fn question_texts(qtype: u16, qclass: u16) -> (String, String) {
    (
        type_text(qtype).into_owned(),
        class_text(qclass).into_owned(),
    )
}
