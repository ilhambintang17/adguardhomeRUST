//! DNS query log behavior from `internal/querylog`.

use std::collections::VecDeque;
use std::net::IpAddr;

/// Query log settings used by the in-memory query history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryLogConfig {
    /// Whether new records are accepted.
    pub enabled: bool,
    /// Whether the caller has configured persistent file output.
    pub file_enabled: bool,
    /// Maximum number of recent records retained in memory.
    pub mem_size: usize,
}

/// A query record in the in-memory search index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// Timestamp in Unix nanoseconds.
    pub time: i64,
    /// Queried host name.
    pub host: String,
    /// Client IP text.
    pub client_ip: String,
    /// Client ID from DoH/DoT, if any.
    pub client_id: String,
    /// Filtering reason name.
    pub reason: String,
}

/// Search parameters for query log memory records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchParams {
    /// Case insensitive substring in host, client ID, or client IP.
    pub term: Option<String>,
    /// Exact filtering reason to include.
    pub reason: Option<String>,
    /// Include only records older than this Unix nanosecond timestamp.
    pub older_than: Option<i64>,
    /// Number of matching records to skip.
    pub offset: usize,
    /// Maximum number of records to return.  Zero returns no entries.
    pub limit: usize,
}

impl Default for SearchParams {
    fn default() -> Self {
        Self {
            term: None,
            reason: None,
            older_than: None,
            offset: 0,
            limit: 500,
        }
    }
}

/// A search page and its oldest returned timestamp.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResult {
    /// Matching records, newest first.
    pub entries: Vec<LogEntry>,
    /// Timestamp of the last returned record.
    pub oldest: Option<i64>,
}

/// The bounded in-memory part of a query log.
///
/// File rotation and JSON record decoding are separate parts of the query log
/// service and are not represented by this memory-only type.
#[derive(Debug)]
pub struct QueryLog {
    config: QueryLogConfig,
    entries: VecDeque<LogEntry>,
}

impl QueryLog {
    /// Creates a memory buffer with the requested capacity.
    pub fn new(config: QueryLogConfig) -> Self {
        Self {
            config,
            entries: VecDeque::with_capacity(config.mem_size.max(1)),
        }
    }

    /// Adds one record when logging is enabled, keeping the newest `mem_size`
    /// records.  A zero-sized buffer follows Go's query log and keeps one item.
    pub fn add(
        &mut self,
        host: impl Into<String>,
        client_ip: impl Into<String>,
        client_id: impl Into<String>,
        reason: impl Into<String>,
        time: i64,
    ) {
        if !self.config.enabled {
            return;
        }

        let capacity = self.config.mem_size.max(1);
        if self.entries.len() == capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(LogEntry {
            time,
            host: host.into(),
            client_ip: client_ip.into(),
            client_id: client_id.into(),
            reason: reason.into(),
        });
    }

    /// Returns whether the host/client pair is eligible for logging.
    pub fn should_log(
        &self,
        host: &str,
        ids: &[String],
        ignored_hosts: &[String],
        ignored_client_ids: &[String],
    ) -> bool {
        !ignored_client_ids
            .iter()
            .any(|id| ids.iter().any(|value| value == id))
            && !ignored_hosts.iter().any(|rule| host_matches(rule, host))
    }

    /// Searches the records currently retained in memory, newest first.
    pub fn search(&self, params: &SearchParams) -> SearchResult {
        if params.limit == 0 {
            return SearchResult::default();
        }

        let matching: Vec<_> = self
            .entries
            .iter()
            .rev()
            .filter(|entry| params.older_than.is_none_or(|time| entry.time < time))
            .filter(|entry| {
                params
                    .reason
                    .as_ref()
                    .is_none_or(|reason| &entry.reason == reason)
            })
            .filter(|entry| {
                params.term.as_ref().is_none_or(|term| {
                    contains_fold(&entry.host, term)
                        || contains_fold(&entry.client_ip, term)
                        || contains_fold(&entry.client_id, term)
                })
            })
            .skip(params.offset)
            .take(params.limit)
            .cloned()
            .collect();
        let oldest = matching.last().map(|entry| entry.time);

        SearchResult {
            entries: matching,
            oldest,
        }
    }

    /// Removes all in-memory records.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Masks IPv4 addresses to `/16` and IPv6 addresses to `/48`.
pub fn anonymize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let mut octets = ip.octets();
            octets[2..].fill(0);
            IpAddr::V4(octets.into())
        }
        IpAddr::V6(ip) => {
            if let Some(ip4) = ip.to_ipv4_mapped() {
                let mut octets = ip4.octets();
                octets[2..].fill(0);
                return IpAddr::V4(octets.into());
            }

            let mut octets = ip.octets();
            octets[6..].fill(0);
            IpAddr::V6(octets.into())
        }
    }
}

fn contains_fold(text: &str, term: &str) -> bool {
    text.to_ascii_lowercase()
        .contains(&term.to_ascii_lowercase())
}

fn host_matches(rule: &str, host: &str) -> bool {
    let rule = rule.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if let Some(domain) = rule.strip_prefix("||") {
        let domain = domain.trim_end_matches('^');
        return host == domain || host.ends_with(&format!(".{domain}"));
    }
    if let Some(domain) = rule.strip_prefix("*.") {
        return host.ends_with(&format!(".{domain}"));
    }
    if rule == "|.^" {
        return host == ".";
    }

    host == rule
}
