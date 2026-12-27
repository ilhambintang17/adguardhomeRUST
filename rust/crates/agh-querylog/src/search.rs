//! `searchParams`, `searchCriterion`, and the search over memory and files.

use std::collections::HashMap;
use std::sync::Arc;

use agh_base::lower::{equal_fold, to_lower_bytes};
use agh_base::quote::quote;
use agh_base::strconv::parse_uint;
use agh_base::stringutil::contains_fold;
use agh_base::url::Values;
use agh_json::Time;
use agh_json::location::Location;

use crate::entry::{DecodePanic, LogEntry, REASON_NAMES, ip_text, reason_name};
use crate::file::{self, Reader};
use crate::{Client, QueryLog, Settings};

const DEFAULT_LIMIT: i64 = 500;
const DEFAULT_MAX_FILE_SCAN: usize = 50_000;

const STATUSES: [&str; 10] = [
    "all",
    "blocked",
    "blocked_parental",
    "blocked_safebrowsing",
    "blocked_services",
    "filtered",
    "processed",
    "rewritten",
    "safe_search",
    "whitelisted",
];

#[derive(Debug)]
enum Criterion {
    Term {
        value: Vec<u8>,
        ascii: Vec<u8>,
        strict: bool,
    },
    Reason(Vec<String>),
    Status(String),
}

/// The query of `GET /control/querylog`.
#[derive(Debug)]
pub struct SearchParams {
    older_than: Time,
    criteria: Vec<Criterion>,
    offset: usize,
    limit: usize,
    /// 0 means no limit.
    max_file_scan: usize,
}

impl Default for SearchParams {
    fn default() -> Self {
        Self {
            older_than: Time::default(),
            criteria: Vec::new(),
            offset: 0,
            limit: DEFAULT_LIMIT as usize,
            max_file_scan: DEFAULT_MAX_FILE_SCAN,
        }
    }
}

fn int_param(q: &Values, name: &str) -> Option<i64> {
    let value = q.has(name).then(|| q.get(name))?;
    let n = parse_uint(value, 10, 64).ok()?;

    (n <= i32::MAX as u64).then_some(n as i64)
}

impl SearchParams {
    /// `parseSearchParams`.  The error is the text of the Go error.
    pub fn parse(query: &[u8]) -> Result<Self, String> {
        let (q, _) = Values::parse(query);
        let mut p = Self::default();

        let older = q.get("older_than");
        if !older.is_empty() {
            p.older_than = Time::parse_rfc3339(older).map_err(|e| {
                e.to_string().replace(
                    "as \"2006-01-02T15:04:05Z07:00\"",
                    "as \"2006-01-02T15:04:05.999999999Z07:00\"",
                )
            })?;
        }

        let mut limit = int_param(&q, "limit");
        let mut offset = int_param(&q, "offset");
        if offset.unwrap_or(0) > i64::from(i32::MAX) - limit.unwrap_or(DEFAULT_LIMIT) {
            (limit, offset) = (None, None);
        }
        if limit.is_some() || offset.is_some() {
            p.max_file_scan = 0;
        }
        p.limit = limit.unwrap_or(DEFAULT_LIMIT) as usize;
        p.offset = offset.unwrap_or(0) as usize;

        for name in ["search", "reason", "response_status"] {
            let mut value = q.get(name);
            if value.is_empty() {
                continue;
            }
            let strict = value.len() >= 2 && value.starts_with(b"\"") && value.ends_with(b"\"");
            if strict {
                value = &value[1..value.len() - 1];
            }
            p.criteria.push(match name {
                "search" => {
                    let lowered = to_lower_bytes(value);
                    let (ascii, err) = agh_base::idna::to_ascii(&lowered);
                    let ascii = if err.is_none() && *ascii == *lowered {
                        Vec::new()
                    } else {
                        ascii.into_owned()
                    };

                    Criterion::Term {
                        value: value.to_vec(),
                        ascii,
                        strict,
                    }
                }
                "reason" => Criterion::Reason(reasons(&q)?),
                _ => {
                    let Some(status) = STATUSES.iter().find(|s| s.as_bytes() == value) else {
                        return Err(format!("invalid value {}", String::from_utf8_lossy(value)));
                    };

                    Criterion::Status((*status).to_owned())
                }
            });
        }

        Ok(p)
    }

    fn matches(&self, e: &LogEntry, client: Option<&Client>) -> bool {
        let older = &self.older_than;
        if !older.is_zero() && (e.time.unix, e.time.nanos) >= (older.unix, older.nanos) {
            return false;
        }

        self.criteria.iter().all(|c| match c {
            Criterion::Term {
                value,
                ascii,
                strict,
            } => term(
                value,
                ascii,
                *strict,
                e.client_id.as_bytes(),
                client.map_or(&[][..], |c| c.name.as_bytes()),
                e.qhost.as_bytes(),
                ip_text(e.ip).as_bytes(),
            ),
            Criterion::Reason(values) => {
                let name = reason_name(e.result.reason);
                values.iter().any(|v| v == name)
            }
            Criterion::Status(s) => status(s, e.result.reason, e.result.is_filtered),
        })
    }

    /// The check of the raw line, before it is decoded.
    fn quick_match(&self, line: &[u8], cache: &mut ClientCache, log: &QueryLog) -> bool {
        self.criteria.iter().all(|c| match c {
            Criterion::Term {
                value,
                ascii,
                strict,
            } => {
                let host = file::json_value(line, "\"QH\":\"");
                let ip = file::json_value(line, "\"IP\":\"");
                let id = file::json_value(line, "\"CID\":\"");
                let client = cache.find(
                    log,
                    &String::from_utf8_lossy(id),
                    &String::from_utf8_lossy(ip),
                );
                let name = client.as_deref().map_or(&[][..], |c| c.name.as_bytes());

                term(value, ascii, *strict, id, name, host, ip)
            }
            Criterion::Status(_) => true,
            Criterion::Reason(values) => {
                let code = file::json_number(line, "\"Reason\":");
                if code.is_empty() {
                    return values.iter().any(|v| v == REASON_NAMES[0]);
                }

                REASON_NAMES
                    .iter()
                    .enumerate()
                    .skip(1)
                    .find(|(i, _)| i.to_string().as_bytes() == code)
                    .is_some_and(|(_, name)| values.iter().any(|v| v == name))
            }
        })
    }
}

/// `parseReason`: every value must be a name of a reason.
fn reasons(q: &Values) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    let mut errors = Vec::new();
    for v in q.all("reason") {
        match REASON_NAMES.iter().find(|n| n.as_bytes() == v.as_bytes()) {
            Some(n) => values.push((*n).to_owned()),
            None => errors.push(format!("reason: bad enum value: {}", quote(v.as_bytes()))),
        }
    }
    if errors.is_empty() {
        Ok(values)
    } else {
        Err(errors.join("\n"))
    }
}

fn term(
    value: &[u8],
    ascii: &[u8],
    strict: bool,
    client_id: &[u8],
    name: &[u8],
    host: &[u8],
    ip: &[u8],
) -> bool {
    if strict {
        equal_fold(host, value)
            || (!ascii.is_empty() && equal_fold(host, ascii))
            || equal_fold(client_id, value)
            || equal_fold(ip, value)
            || equal_fold(name, value)
    } else {
        contains_fold(client_id, value)
            || contains_fold(host, value)
            || (!ascii.is_empty() && contains_fold(host, ascii))
            || contains_fold(ip, value)
            || contains_fold(name, value)
    }
}

/// The deprecated `response_status` of the old frontend.
fn status(value: &str, reason: u8, is_filtered: bool) -> bool {
    let rewrite = matches!(reason, 9..=11);
    match value {
        "all" => true,
        "filtered" => is_filtered || reason == 1 || rewrite,
        "blocked" => is_filtered && matches!(reason, 3 | 8),
        "blocked_parental" => is_filtered && reason == 5,
        "blocked_safebrowsing" => is_filtered && reason == 4,
        "blocked_services" => is_filtered && reason == 8,
        "safe_search" => is_filtered && reason == 7,
        "whitelisted" => reason == 1,
        "rewritten" => rewrite,
        "processed" => !matches!(reason, 1 | 3 | 8),
        _ => false,
    }
}

/// The clients found during one request.
#[derive(Default)]
struct ClientCache(HashMap<(String, String), Option<Arc<Client>>>);

impl ClientCache {
    fn find(&mut self, log: &QueryLog, client_id: &str, ip: &str) -> Option<Arc<Client>> {
        let key = (client_id.to_owned(), ip.to_owned());
        if let Some(found) = self.0.get(&key) {
            return found.clone();
        }
        let ids: Vec<&str> = [client_id, ip]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        // Errors are not remembered.
        let found = log.find_client(&ids).ok()?.map(Arc::new);
        self.0.insert(key, found.clone());

        found
    }
}

/// An entry of a search result with the client that it belongs to.
#[derive(Clone, Debug)]
pub struct Found {
    pub entry: Arc<LogEntry>,
    pub client: Option<Arc<Client>>,
}

/// The entries from the newest, and the time to continue from.
#[derive(Debug, Default)]
pub struct SearchResult {
    pub entries: Vec<Found>,
    pub oldest: Time,
}

impl QueryLog {
    /// `search`.  It fails where Go panics on a broken line.
    pub fn search(&self, params: &SearchParams) -> Result<SearchResult, DecodePanic> {
        if params.limit == 0 {
            return Ok(SearchResult::default());
        }
        let (settings, buffer) = self.snapshot();
        let mut cache = ClientCache::default();
        let mut entries = Vec::new();
        if settings.mem_size != 0 {
            for entry in buffer.into_iter().rev() {
                let client = cache.find(self, &entry.client_id, &ip_text(entry.ip));
                if params.matches(&entry, client.as_deref()) {
                    entries.push(Found { entry, client });
                }
            }
        }

        let (from_files, mut oldest) = self.search_files(&settings, params, &mut cache)?;
        entries.extend(from_files);
        let total = params.offset + params.limit;
        entries.truncate(total);

        // Stable, newest first.
        entries.sort_by(|a, b| {
            (b.entry.time.unix, b.entry.time.nanos).cmp(&(a.entry.time.unix, a.entry.time.nanos))
        });
        if params.offset > 0 {
            if entries.len() <= params.offset {
                return Ok(SearchResult::default());
            }
            entries.drain(..params.offset);
        }
        if let Some(last) = entries.last() {
            oldest = last.entry.time;
        }

        Ok(SearchResult { entries, oldest })
    }

    fn search_files(
        &self,
        settings: &Settings,
        params: &SearchParams,
        cache: &mut ClientCache,
    ) -> Result<(Vec<Found>, Time), DecodePanic> {
        let none = (Vec::new(), Time::default());
        let Ok(mut reader) = Reader::open(&[self.rotated_path(), self.path()]) else {
            return Ok(none);
        };
        if params.older_than.is_zero() {
            if reader.seek_start().is_err() {
                return Ok(none);
            }
        } else if reader.seek_ts(params.older_than.unix_nanos()).is_err()
            // The record found by its time is not older than it.
            || reader.read_next().is_none()
        {
            return Ok(none);
        }

        let total_limit = params.offset + params.limit;
        let mut entries = Vec::new();
        let mut oldest = 0;
        let mut total = 0;
        while params.max_file_scan == 0 || total < params.max_file_scan {
            let Some(line) = reader.read_next() else {
                oldest = 0;
                break;
            };
            let (found, ts) = self.read_entry(&line, settings, params, cache)?;
            oldest = ts;
            total += 1;
            if let Some(found) = found {
                entries.push(found);
                if entries.len() == total_limit {
                    break;
                }
            }
        }

        let oldest = if oldest == 0 {
            Time::default()
        } else {
            let mut t = Time::from_unix_nanos(oldest);
            t.offset = Location::local().offset(t.unix);
            t
        };

        Ok((entries, oldest))
    }

    /// `readNextEntry`.
    fn read_entry(
        &self,
        line: &[u8],
        settings: &Settings,
        params: &SearchParams,
        cache: &mut ClientCache,
    ) -> Result<(Option<Found>, i64), DecodePanic> {
        if !params.quick_match(line, cache, self) {
            return Ok((None, file::timestamp_of(line)));
        }
        let entry = LogEntry::decode(line)?;
        if settings.ignored.has(&entry.qhost) {
            return Ok((None, 0));
        }
        let client = cache.find(self, &entry.client_id, &ip_text(entry.ip));
        if client.as_ref().is_some_and(|c| c.ignore_query_log) {
            return Ok((None, 0));
        }
        let ts = entry.time.unix_nanos();
        if !params.matches(&entry, client.as_deref()) {
            return Ok((None, ts));
        }

        Ok((
            Some(Found {
                entry: Arc::new(entry),
                client,
            }),
            ts,
        ))
    }
}
