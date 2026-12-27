//! DNS query log behavior from `internal/querylog`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use agh_json::Value;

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
    /// Resolved client display name, if available.
    pub client_name: String,
    /// Filtering reason name.
    pub reason: String,
    /// Filtering result flag used by the Go response-status criteria.
    pub is_filtered: bool,
}

impl LogEntry {
    /// Decodes the subset of a Go query log JSON line used by search.
    ///
    /// Legacy `Result.IPList` records are accepted; `Result.Reason` remains
    /// the source of the historical `RewriteEtcHosts` reason.
    pub fn from_go_json(line: &str) -> Result<Self, QueryLogError> {
        let mut value = Value::Null;
        agh_json::unmarshal(line.as_bytes(), &mut value)
            .map_err(|err| QueryLogError::Json(err.to_string()))?;
        let record = object(&value)
            .ok_or_else(|| QueryLogError::Invalid("record must be an object".to_owned()))?;
        let time_text = string_member(record, "T")
            .ok_or_else(|| QueryLogError::Invalid("record timestamp is missing".to_owned()))?;
        let time = agh_json::Time::parse_rfc3339(time_text.as_bytes())
            .map_err(|err| QueryLogError::Invalid(err.to_string()))?
            .unix_nanos();
        let host = string_member(record, "QH").unwrap_or_default().to_owned();
        let client_ip = string_member(record, "IP").unwrap_or_default().to_owned();
        let client_id = string_member(record, "CID").unwrap_or_default().to_owned();
        let result = record.get("Result").and_then(object);
        let reason_code = result
            .and_then(|result| result.get("Reason"))
            .and_then(number_value)
            .unwrap_or(0.0);
        let is_filtered = result
            .and_then(|result| result.get("IsFiltered"))
            .is_some_and(|value| matches!(value, Value::Bool(true)));
        let reason = reason_from_code(reason_code).to_owned();

        Ok(Self {
            time,
            host,
            client_ip,
            client_id,
            client_name: String::new(),
            reason,
            is_filtered,
        })
    }

    fn go_json_line(&self) -> Result<Vec<u8>, QueryLogError> {
        let mut result = BTreeMap::new();
        let reason_code = reason_to_code(&self.reason);
        if reason_code != 0 {
            result.insert("Reason".to_owned(), Value::Number(reason_code as f64));
        }
        if self.is_filtered {
            result.insert("IsFiltered".to_owned(), Value::Bool(true));
        }
        let mut value = BTreeMap::new();
        value.insert(
            "T".to_owned(),
            Value::String(agh_json::Time::from_unix_nanos(self.time).to_rfc3339_nano()),
        );
        value.insert("QH".to_owned(), Value::String(self.host.clone()));
        value.insert("IP".to_owned(), Value::String(self.client_ip.clone()));
        if !self.client_id.is_empty() {
            value.insert("CID".to_owned(), Value::String(self.client_id.clone()));
        }
        value.insert("Result".to_owned(), Value::Object(result));

        agh_json::marshal(&Value::Object(value)).map_err(|err| QueryLogError::Json(err.to_string()))
    }
}

/// Errors while reading or writing Go-compatible query log files.
#[derive(Debug)]
pub enum QueryLogError {
    /// File system operation failed.
    Io(std::io::Error),
    /// JSON decoding or encoding failed.
    Json(String),
    /// The record or query value is not valid.
    Invalid(String),
}

impl fmt::Display for QueryLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Json(err) => write!(f, "json: {err}"),
            Self::Invalid(err) => f.write_str(err),
        }
    }
}

impl std::error::Error for QueryLogError {}

impl From<std::io::Error> for QueryLogError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Resolved client fields used while searching query history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientInfo {
    /// Display name exposed by the query log API.
    pub name: String,
    /// Whether this client's historical file entries must be hidden.
    pub ignore_query_log: bool,
}

/// Adapter for resolving saved query records to the current client registry.
pub trait ClientLookup {
    /// Looks up a client by its saved ID and IP address.
    fn find_client(&self, client_id: &str, client_ip: &str) -> Option<ClientInfo>;
}

fn enrich_entry(
    mut entry: LogEntry,
    lookup: Option<&dyn ClientLookup>,
    skip_ignored: bool,
) -> Option<LogEntry> {
    if let Some(client) =
        lookup.and_then(|lookup| lookup.find_client(&entry.client_id, &entry.client_ip))
    {
        if skip_ignored && client.ignore_query_log {
            return None;
        }
        entry.client_name = client.name;
    }

    Some(entry)
}

/// Search parameters for query log memory records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchParams {
    /// Case insensitive substring in host, client ID, or client IP.
    pub term: Option<String>,
    /// Exact filtering reason to include.
    pub reason: Option<String>,
    /// Additional accepted reasons.  Go querylog accepts repeated `reason` keys.
    pub reasons: Vec<String>,
    /// Exact search when the HTTP `search` value is wrapped in double quotes.
    pub strict: bool,
    /// Legacy filtering status criterion, when present.
    pub response_status: Option<String>,
    /// Include only records older than this Unix nanosecond timestamp.
    pub older_than: Option<i64>,
    /// Number of matching records to skip.
    pub offset: usize,
    /// Maximum number of records to return.  Zero returns no entries.
    pub limit: usize,
    /// Maximum number of file records to inspect; zero means no cap.
    pub max_file_scan_entries: usize,
}

impl Default for SearchParams {
    fn default() -> Self {
        Self {
            term: None,
            reason: None,
            reasons: Vec::new(),
            strict: false,
            response_status: None,
            older_than: None,
            offset: 0,
            limit: 500,
            max_file_scan_entries: 50_000,
        }
    }
}

impl SearchParams {
    /// Parses query parameters used by the Go `/control/querylog` handler.
    pub fn parse_query(query: &str) -> Result<Self, QueryLogError> {
        let mut pairs = Vec::new();
        for item in query
            .trim_start_matches('?')
            .split('&')
            .filter(|item| !item.is_empty())
        {
            let (key, value) = item.split_once('=').unwrap_or((item, ""));
            pairs.push((query_unescape(key)?, query_unescape(value)?));
        }
        let first = |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
        };
        let mut params = Self::default();
        if let Some(value) = first("search").filter(|value| !value.is_empty()) {
            if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                params.strict = true;
                params.term = Some(value[1..value.len() - 1].to_owned());
            } else {
                params.term = Some(value.to_owned());
            }
        }
        if let Some(value) = first("older_than").filter(|value| !value.is_empty()) {
            params.older_than = Some(
                agh_json::Time::parse_rfc3339(value.as_bytes())
                    .map_err(|err| QueryLogError::Invalid(err.to_string()))?
                    .unix_nanos(),
            );
        }

        if first("reason").is_some_and(|value| !value.is_empty()) {
            for (_, value) in pairs.iter().filter(|(key, _)| key == "reason") {
                if !is_reason_name(value) {
                    return Err(QueryLogError::Invalid(format!(
                        "reason: bad enum value: {value:?}"
                    )));
                }
                params.reasons.push(value.to_owned());
            }
        }
        if let Some(value) = first("response_status").filter(|value| !value.is_empty()) {
            if !is_response_status(value) {
                return Err(QueryLogError::Invalid(format!("invalid value {value}")));
            }
            params.response_status = Some(value.to_owned());
        }

        let (limit, limit_valid) = parse_query_integer(first("limit"), 500);
        let (offset, offset_valid) = parse_query_integer(first("offset"), 0);
        if offset > i32::MAX as usize - limit {
            params.max_file_scan_entries = 50_000;
            return Ok(params);
        }
        params.limit = limit;
        params.offset = offset;
        if limit_valid || offset_valid {
            params.max_file_scan_entries = 0;
        }

        Ok(params)
    }

    fn matches(&self, entry: &LogEntry) -> bool {
        if self.older_than.is_some_and(|time| entry.time >= time) {
            return false;
        }
        if let Some(reason) = &self.reason
            && &entry.reason != reason
        {
            return false;
        }
        if !self.reasons.is_empty() && !self.reasons.iter().any(|reason| reason == &entry.reason) {
            return false;
        }
        if let Some(term) = &self.term {
            let matched = [
                entry.host.as_str(),
                entry.client_ip.as_str(),
                entry.client_id.as_str(),
                entry.client_name.as_str(),
            ]
            .into_iter()
            .any(|value| {
                if self.strict {
                    value.eq_ignore_ascii_case(term)
                } else {
                    contains_fold(value, term)
                }
            });
            if !matched {
                return false;
            }
        }
        self.response_status
            .as_ref()
            .is_none_or(|status| status_matches(status, &entry.reason, entry.is_filtered))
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
        self.add_entry(LogEntry {
            time,
            host: host.into(),
            client_ip: client_ip.into(),
            client_id: client_id.into(),
            client_name: String::new(),
            reason: reason.into(),
            is_filtered: false,
        });
    }

    /// Adds a complete query record, preserving filtering and resolved-client fields.
    pub fn add_entry(&mut self, entry: LogEntry) {
        if !self.config.enabled {
            return;
        }

        let capacity = self.config.mem_size.max(1);
        if self.entries.len() == capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Adds a record and synchronously flushes the memory batch when file
    /// logging is enabled and the configured buffer size has been reached.
    pub fn add_and_flush(
        &mut self,
        files: &FileQueryLog,
        host: impl Into<String>,
        client_ip: impl Into<String>,
        client_id: impl Into<String>,
        reason: impl Into<String>,
        time: i64,
    ) -> Result<(), QueryLogError> {
        self.add(host, client_ip, client_id, reason, time);
        if self.config.enabled
            && self.config.file_enabled
            && self.entries.len() >= self.config.mem_size.max(1)
        {
            self.flush_to_file(files)?;
        }
        Ok(())
    }

    /// Writes the current memory batch and clears it after a successful write.
    pub fn flush_to_file(&mut self, files: &FileQueryLog) -> Result<(), QueryLogError> {
        if !self.config.file_enabled || self.entries.is_empty() {
            return Ok(());
        }
        let entries: Vec<_> = self.entries.iter().cloned().collect();
        files.append_all(&entries)?;
        self.entries.clear();
        Ok(())
    }

    /// Searches both the memory batch and the active/rotated files.
    pub fn search_with_files(
        &self,
        files: &FileQueryLog,
        params: &SearchParams,
    ) -> Result<SearchResult, QueryLogError> {
        let entries: Vec<_> = self.entries.iter().cloned().collect();
        files.search(&entries, params)
    }

    /// Searches memory and files with current client names and ignore settings.
    pub fn search_with_files_and_client_lookup(
        &self,
        files: &FileQueryLog,
        params: &SearchParams,
        lookup: &dyn ClientLookup,
    ) -> Result<SearchResult, QueryLogError> {
        let entries: Vec<_> = self.entries.iter().cloned().collect();
        files.search_with_client_lookup(&entries, params, lookup)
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
        self.search_with_lookup(params, None)
    }

    /// Searches memory records after resolving client display names.
    pub fn search_with_client_lookup(
        &self,
        params: &SearchParams,
        lookup: &dyn ClientLookup,
    ) -> SearchResult {
        self.search_with_lookup(params, Some(lookup))
    }

    fn search_with_lookup(
        &self,
        params: &SearchParams,
        lookup: Option<&dyn ClientLookup>,
    ) -> SearchResult {
        if params.limit == 0 {
            return SearchResult::default();
        }

        let matching: Vec<_> = self
            .entries
            .iter()
            .rev()
            .filter_map(|entry| enrich_entry(entry.clone(), lookup, false))
            .filter(|entry| params.matches(entry))
            .skip(params.offset)
            .take(params.limit)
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

/// Go-compatible query log file storage and search over the active and
/// previous rotation files.
#[derive(Clone, Debug)]
pub struct FileQueryLog {
    path: PathBuf,
}

impl FileQueryLog {
    /// Creates a file store for `querylog.json` without creating it yet.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }

    /// Appends one record in the JSON line format written by Go.
    pub fn append(&self, entry: &LogEntry) -> Result<(), QueryLogError> {
        self.append_all(std::slice::from_ref(entry))
    }

    /// Appends a batch of records in chronological order.
    pub fn append_all(&self, entries: &[LogEntry]) -> Result<(), QueryLogError> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut bytes = Vec::new();
        for entry in entries {
            bytes.extend(entry.go_json_line()?);
            bytes.push(b'\n');
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&bytes)?;
        Ok(())
    }

    /// Rotates the active file when its oldest record is at least the
    /// requested interval old.  Times and intervals use Unix nanoseconds.
    pub fn rotate_if_due(&self, now: i64, interval: i64) -> Result<bool, QueryLogError> {
        const HOUR_NANOS: i64 = 60 * 60 * 1_000_000_000;
        const YEAR_NANOS: i64 = 365 * 24 * HOUR_NANOS;
        if interval < HOUR_NANOS {
            return Err(QueryLogError::Invalid("less than an hour".to_owned()));
        }
        if interval > YEAR_NANOS {
            return Err(QueryLogError::Invalid("more than a year".to_owned()));
        }
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(QueryLogError::Io(err)),
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(false);
        }
        let first = LogEntry::from_go_json(line.trim_end_matches(['\r', '\n']))?;
        if first.time.saturating_add(interval) > now {
            return Ok(false);
        }

        fs::rename(&self.path, self.rotated_path())?;
        Ok(true)
    }

    /// Searches the memory records and up to `params.max_file_scan_entries`
    /// file records, newest first.  A zero scan limit means no cap.
    pub fn search(
        &self,
        memory: &[LogEntry],
        params: &SearchParams,
    ) -> Result<SearchResult, QueryLogError> {
        self.search_with_lookup(memory, params, None)
    }

    /// Searches records while resolving client names through an application adapter.
    pub fn search_with_client_lookup(
        &self,
        memory: &[LogEntry],
        params: &SearchParams,
        lookup: &dyn ClientLookup,
    ) -> Result<SearchResult, QueryLogError> {
        self.search_with_lookup(memory, params, Some(lookup))
    }

    fn search_with_lookup(
        &self,
        memory: &[LogEntry],
        params: &SearchParams,
        lookup: Option<&dyn ClientLookup>,
    ) -> Result<SearchResult, QueryLogError> {
        if params.limit == 0 {
            return Ok(SearchResult::default());
        }

        let entries: Vec<_> = memory
            .iter()
            .filter_map(|entry| enrich_entry(entry.clone(), lookup, false))
            .filter(|entry| params.matches(entry))
            .collect();
        let total_limit = params.offset.saturating_add(params.limit);
        let mut file_entries = Vec::new();
        let mut scanned = 0_usize;
        let mut oldest_scanned = None;
        let rotated = self.rotated_path();
        let oldest_file_entry = match first_entry_time(&rotated)? {
            Some(time) => Some(time),
            None => first_entry_time(&self.path)?,
        };
        if params
            .older_than
            .is_some_and(|threshold| oldest_file_entry.is_some_and(|oldest| threshold <= oldest))
        {
            let mut entries = entries;
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.time));
            let entries: Vec<_> = entries
                .into_iter()
                .skip(params.offset)
                .take(params.limit)
                .collect();
            let oldest = entries.last().map(|entry| entry.time);
            return Ok(SearchResult { entries, oldest });
        }
        'files: for path in [&self.path, &rotated] {
            let mut reader = match ReverseLineReader::open(path) {
                Ok(reader) => reader,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(QueryLogError::Io(err)),
            };
            loop {
                if params.max_file_scan_entries > 0 && scanned >= params.max_file_scan_entries {
                    break 'files;
                }
                let Some(line) = reader.next_line()? else {
                    break;
                };
                let entry = match LogEntry::from_go_json(&line) {
                    Ok(entry) => entry,
                    Err(_) => {
                        scanned = scanned.saturating_add(1);
                        continue;
                    }
                };
                let Some(entry) = enrich_entry(entry, lookup, true) else {
                    scanned = scanned.saturating_add(1);
                    continue;
                };
                if params.older_than.is_some_and(|time| entry.time >= time) {
                    continue;
                }
                scanned = scanned.saturating_add(1);
                oldest_scanned = Some(entry.time);
                if params.matches(&entry) {
                    file_entries.push(entry);
                    if file_entries.len() >= total_limit {
                        break 'files;
                    }
                }
            }
        }

        let mut entries = entries;
        entries.extend(file_entries);
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.time));
        let entries: Vec<_> = entries
            .into_iter()
            .skip(params.offset)
            .take(params.limit)
            .collect();
        let oldest = entries.last().map(|entry| entry.time).or(oldest_scanned);

        Ok(SearchResult { entries, oldest })
    }

    /// Removes both active and previous rotation files.
    pub fn clear(&self) -> Result<(), QueryLogError> {
        let rotated = self.rotated_path();
        for path in [&self.path, &rotated] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(QueryLogError::Io(err)),
            }
        }
        Ok(())
    }

    fn rotated_path(&self) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".1");
        PathBuf::from(path)
    }
}

fn first_entry_time(path: &Path) -> Result<Option<i64>, QueryLogError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(QueryLogError::Io(err)),
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    LogEntry::from_go_json(line.trim_end_matches(['\r', '\n'])).map(|entry| Some(entry.time))
}

/// Reads line-oriented log files from their end while keeping only a small
/// chunk and the current record in memory.
struct ReverseLineReader {
    file: File,
    position: u64,
    buffer: Vec<u8>,
    skip_trailing_empty: bool,
}

impl ReverseLineReader {
    fn open(path: &Path) -> Result<Self, std::io::Error> {
        let file = File::open(path)?;
        let position = file.metadata()?.len();
        Ok(Self {
            file,
            position,
            buffer: Vec::new(),
            skip_trailing_empty: true,
        })
    }

    fn next_line(&mut self) -> Result<Option<String>, QueryLogError> {
        const CHUNK_SIZE: u64 = 64 * 1024;
        const MAX_LINE_SIZE: usize = 16 * 1024;

        loop {
            if let Some(newline) = self.buffer.iter().rposition(|byte| *byte == b'\n') {
                let line = self.buffer.split_off(newline + 1);
                self.buffer.truncate(newline);
                if line.is_empty() && self.skip_trailing_empty {
                    self.skip_trailing_empty = false;
                    continue;
                }
                self.skip_trailing_empty = false;
                if line.len() > MAX_LINE_SIZE {
                    return Err(QueryLogError::Invalid(
                        "query log entry is too large".to_owned(),
                    ));
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }

            if self.position == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                if self.buffer.len() > MAX_LINE_SIZE {
                    return Err(QueryLogError::Invalid(
                        "query log entry is too large".to_owned(),
                    ));
                }
                self.skip_trailing_empty = false;
                let line = std::mem::take(&mut self.buffer);
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }

            if self.buffer.len() > MAX_LINE_SIZE {
                return Err(QueryLogError::Invalid(
                    "query log entry is too large".to_owned(),
                ));
            }

            let length = self.position.min(CHUNK_SIZE);
            self.position -= length;
            self.file.seek(SeekFrom::Start(self.position))?;
            let mut chunk = vec![0; length as usize];
            self.file.read_exact(&mut chunk)?;
            chunk.extend_from_slice(&self.buffer);
            self.buffer = chunk;
        }
    }
}

fn object(value: &Value) -> Option<&BTreeMap<String, Value>> {
    match value {
        Value::Object(value) => Some(value),
        _ => None,
    }
}

fn string_member<'a>(object: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    match object.get(name) {
        Some(Value::String(value)) => Some(value),
        _ => None,
    }
}

fn number_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(value) => Some(*value),
        _ => None,
    }
}

fn reason_from_code(code: f64) -> &'static str {
    const REASONS: [&str; 12] = [
        "NotFilteredNotFound",
        "NotFilteredWhiteList",
        "NotFilteredError",
        "FilteredBlackList",
        "FilteredSafeBrowsing",
        "FilteredParental",
        "FilteredInvalid",
        "FilteredSafeSearch",
        "FilteredBlockedService",
        "Rewrite",
        "RewriteEtcHosts",
        "RewriteRule",
    ];
    if code.is_finite() && code >= 0.0 && code.fract() == 0.0 {
        REASONS.get(code as usize).copied().unwrap_or_default()
    } else {
        ""
    }
}

fn reason_to_code(reason: &str) -> usize {
    const REASONS: [&str; 12] = [
        "NotFilteredNotFound",
        "NotFilteredWhiteList",
        "NotFilteredError",
        "FilteredBlackList",
        "FilteredSafeBrowsing",
        "FilteredParental",
        "FilteredInvalid",
        "FilteredSafeSearch",
        "FilteredBlockedService",
        "Rewrite",
        "RewriteEtcHosts",
        "RewriteRule",
    ];
    REASONS.iter().position(|name| *name == reason).unwrap_or(0)
}

fn is_reason_name(reason: &str) -> bool {
    matches!(
        reason,
        "NotFilteredNotFound"
            | "NotFilteredWhiteList"
            | "NotFilteredError"
            | "FilteredBlackList"
            | "FilteredSafeBrowsing"
            | "FilteredParental"
            | "FilteredInvalid"
            | "FilteredSafeSearch"
            | "FilteredBlockedService"
            | "Rewrite"
            | "RewriteEtcHosts"
            | "RewriteRule"
    )
}

fn is_response_status(status: &str) -> bool {
    matches!(
        status,
        "all"
            | "blocked"
            | "blocked_parental"
            | "blocked_safebrowsing"
            | "blocked_services"
            | "filtered"
            | "processed"
            | "rewritten"
            | "safe_search"
            | "whitelisted"
    )
}

fn status_matches(status: &str, reason: &str, is_filtered: bool) -> bool {
    let rewritten = matches!(reason, "Rewrite" | "RewriteEtcHosts" | "RewriteRule");
    match status {
        "all" => true,
        "blocked" => {
            is_filtered && matches!(reason, "FilteredBlackList" | "FilteredBlockedService")
        }
        "blocked_parental" => is_filtered && reason == "FilteredParental",
        "blocked_safebrowsing" => is_filtered && reason == "FilteredSafeBrowsing",
        "blocked_services" => is_filtered && reason == "FilteredBlockedService",
        "filtered" => is_filtered || reason == "NotFilteredWhiteList" || rewritten,
        "processed" => !matches!(
            reason,
            "FilteredBlackList" | "FilteredBlockedService" | "NotFilteredWhiteList"
        ),
        "rewritten" => rewritten,
        "safe_search" => is_filtered && reason == "FilteredSafeSearch",
        "whitelisted" => reason == "NotFilteredWhiteList",
        _ => false,
    }
}

fn parse_query_integer(value: Option<&String>, default: usize) -> (usize, bool) {
    let Some(value) = value else {
        return (default, false);
    };
    match value.parse::<u64>() {
        Ok(value) if value <= i32::MAX as u64 => (value as usize, true),
        _ => (default, false),
    }
}

fn query_unescape(value: &str) -> Result<String, QueryLogError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let Some(high) = bytes.get(index + 1).and_then(|byte| hex_value(*byte)) else {
                    return Err(QueryLogError::Invalid("invalid URL escape".to_owned()));
                };
                let Some(low) = bytes.get(index + 2).and_then(|byte| hex_value(*byte)) else {
                    return Err(QueryLogError::Invalid("invalid URL escape".to_owned()));
                };
                decoded.push(high * 16 + low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded)
        .map_err(|_| QueryLogError::Invalid("query parameter is not valid UTF-8".to_owned()))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
