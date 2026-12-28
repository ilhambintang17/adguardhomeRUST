//! The DNS query log, `internal/querylog`.
//!
//! Recording never touches the disk: [`QueryLog::add`] says when the caller
//! should call [`QueryLog::flush`] away from the query path.

mod entry;
mod file;
mod http;
mod search;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agh_dnsmsg::Msg;
use agh_json::Time;
use agh_json::location::Location;
pub use agh_net::ignore::IgnoreEngine;
use parking_lot::Mutex;

pub use entry::{
    DecodePanic, DnsRewriteResult, FilterResult, LogEntry, REASON_NAMES, ResultRule, RewriteValue,
    reason_name,
};
pub use http::Response;
pub use search::{Found, SearchParams, SearchResult};

/// The name of the log file.
pub const FILE_NAME: &str = "querylog.json";

const HOUR: Duration = Duration::from_secs(60 * 60);
const YEAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// `validateIvl`.
pub fn validate_interval(interval: Duration) -> Result<(), &'static str> {
    if interval < HOUR {
        Err("less than an hour")
    } else if interval > YEAR {
        Err("more than a year")
    } else {
        Ok(())
    }
}

/// `whois.Info`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Whois {
    pub city: String,
    pub country: String,
    pub orgname: String,
}

/// `querylog.Client`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Client {
    pub whois: Option<Whois>,
    pub name: String,
    pub disallowed_rule: String,
    pub disallowed: bool,
    pub ignore_query_log: bool,
}

impl agh_json::Encode for Client {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), agh_json::Error> {
        let mut o = agh_json::encode::Object::new(out);
        if let Some(w) = &self.whois {
            let members: Vec<(&str, &String)> = [
                ("city", &w.city),
                ("country", &w.country),
                ("orgname", &w.orgname),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .collect();
            // The names are already in order.
            o.member("whois", &members.into_iter().collect::<BTreeMap<_, _>>())?;
        }
        o.member("name", &self.name)?;
        o.member("disallowed_rule", &self.disallowed_rule)?;
        o.member("disallowed", &self.disallowed)?;
        o.end();

        Ok(())
    }
}

/// Finds a client by its ClientID and address.
pub type FindClient = dyn Fn(&[&str]) -> Result<Option<Client>, String> + Send + Sync;

/// `querylog.Config`.
pub struct Config {
    pub base_dir: PathBuf,
    pub rotation_interval: Duration,
    pub mem_size: usize,
    pub enabled: bool,
    pub file_enabled: bool,
    pub anonymize_client_ip: bool,
    pub ignored: IgnoreEngine,
    /// Whether the initial Go ignored-list value was nil rather than empty.
    pub ignored_nil: bool,
    pub find_client: Option<Box<FindClient>>,
}

/// The part of the configuration that can change.
#[derive(Clone)]
pub struct Settings {
    pub rotation_interval: Duration,
    pub mem_size: usize,
    pub enabled: bool,
    pub file_enabled: bool,
    pub anonymize_client_ip: bool,
    pub ignored: Arc<IgnoreEngine>,
    /// The list was `null` in the request that set it, and is shown so.
    pub ignored_nil: bool,
}

struct State {
    settings: Settings,
    buffer: VecDeque<Arc<LogEntry>>,
    flush_pending: bool,
}

/// `querylog.AddParams`.
pub struct AddParams<'a> {
    pub question: &'a Msg,
    /// The address and source prefix of EDNS Client Subnet.
    pub req_ecs: Option<(IpAddr, u8)>,
    pub answer: Option<&'a Msg>,
    pub orig_answer: Option<&'a Msg>,
    pub result: FilterResult,
    pub client_id: &'a str,
    pub client_ip: IpAddr,
    /// `""`, `doh`, `doq`, `dot`, or `dnscrypt`.
    pub client_proto: &'static str,
    pub upstream: &'a str,
    pub elapsed: Duration,
    pub cached: bool,
    pub authenticated_data: bool,
}

/// Why the log could not be written.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(agh_json::Error),
    Interval(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Json(e) => e.fmt(f),
            Self::Interval(e) => write!(f, "unsupported interval: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `queryLog`.
pub struct QueryLog {
    path: PathBuf,
    state: Mutex<State>,
    /// Held while the files change.
    files: Mutex<()>,
    find_client: Option<Box<FindClient>>,
}

impl QueryLog {
    /// `New`.
    pub fn new(config: Config) -> Result<Self, Error> {
        validate_interval(config.rotation_interval).map_err(Error::Interval)?;

        Ok(Self {
            path: config.base_dir.join(FILE_NAME),
            state: Mutex::new(State {
                settings: Settings {
                    rotation_interval: config.rotation_interval,
                    mem_size: config.mem_size,
                    enabled: config.enabled,
                    file_enabled: config.file_enabled,
                    anonymize_client_ip: config.anonymize_client_ip,
                    ignored: Arc::new(config.ignored),
                    ignored_nil: config.ignored_nil,
                },
                buffer: VecDeque::new(),
                flush_pending: false,
            }),
            files: Mutex::new(()),
            find_client: config.find_client,
        })
    }

    /// The current log file.
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// The previous log file.
    pub fn rotated_path(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(".1");

        name.into()
    }

    /// The configuration, as `WriteDiskConfig` reads it.
    pub fn settings(&self) -> Settings {
        self.state.lock().settings.clone()
    }

    fn snapshot(&self) -> (Settings, Vec<Arc<LogEntry>>) {
        let state = self.state.lock();

        (
            state.settings.clone(),
            state.buffer.iter().cloned().collect(),
        )
    }

    fn find_client(&self, ids: &[&str]) -> Result<Option<Client>, String> {
        self.find_client.as_ref().map_or(Ok(None), |f| f(ids))
    }

    fn apply_config(
        &self,
        (ignored, ignored_nil): (IgnoreEngine, bool),
        rotation_interval: Duration,
        enabled: bool,
        anonymize_client_ip: bool,
    ) {
        let mut state = self.state.lock();
        state.settings.ignored = Arc::new(ignored);
        state.settings.ignored_nil = ignored_nil;
        state.settings.rotation_interval = rotation_interval;
        state.settings.enabled = enabled;
        state.settings.anonymize_client_ip = anonymize_client_ip;
    }

    /// `ShouldLog`.
    pub fn should_log(&self, host: &[u8], ids: &[&str]) -> bool {
        if self
            .find_client(ids)
            .ok()
            .flatten()
            .is_some_and(|c| c.ignore_query_log)
        {
            return false;
        }
        let ignored = Arc::clone(&self.state.lock().settings.ignored);

        !ignored.has(&String::from_utf8_lossy(host))
    }

    /// `Add`.  Returns true when the caller must call [`QueryLog::flush`].
    /// The error is why Go logs it and drops the record.
    pub fn add(&self, params: AddParams<'_>) -> Result<bool, &'static str> {
        if !self.state.lock().settings.enabled {
            return Ok(false);
        }
        let entry = Arc::new(new_entry(params)?);

        let mut state = self.state.lock();
        let size = state.settings.mem_size.max(1);
        while state.buffer.len() >= size {
            state.buffer.pop_front();
        }
        state.buffer.push_back(entry);
        let flush =
            !state.flush_pending && state.settings.file_enabled && state.buffer.len() >= size;
        state.flush_pending |= flush;

        Ok(flush)
    }

    /// `flushLogBuffer`: appends the buffer to the file and empties it.
    pub fn flush(&self) -> Result<(), Error> {
        let _files = self.files.lock();
        let entries = {
            let mut state = self.state.lock();
            state.flush_pending = false;
            std::mem::take(&mut state.buffer)
        };
        if entries.is_empty() {
            return Ok(());
        }
        let mut data = Vec::new();
        for entry in &entries {
            data.extend(entry.to_line().map_err(Error::Json)?);
        }
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)?
            .write_all(&data)?;

        Ok(())
    }

    /// `Shutdown`.
    pub fn shutdown(&self) -> Result<(), Error> {
        if self.state.lock().settings.file_enabled {
            self.flush()?;
        }

        Ok(())
    }

    /// `clear`: drops the buffer and removes both files.
    pub fn clear(&self) {
        let _files = self.files.lock();
        {
            let mut state = self.state.lock();
            state.buffer.clear();
            state.flush_pending = false;
        }
        // Go only logs a failure.
        _ = fs::remove_file(self.rotated_path());
        _ = fs::remove_file(&self.path);
    }

    /// Renames the current file, `rotate`.
    pub fn rotate(&self) -> Result<(), Error> {
        let _files = self.files.lock();
        match fs::rename(&self.path, self.rotated_path()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// `checkAndRotate`, which Go runs at the start and then every hour.
    pub fn check_and_rotate(&self, now: SystemTime) -> Result<(), Error> {
        let interval = self.state.lock().settings.rotation_interval;
        let oldest = match first_time(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Time::default(),
            // Go logs it and does not rotate.
            Err(e) => return Err(e.into()),
        };
        let now = Time::new(now, &Location::utc());
        let due = i128::from(oldest.unix) * 1_000_000_000
            + i128::from(oldest.nanos)
            + interval.as_nanos() as i128;
        if due > i128::from(now.unix) * 1_000_000_000 + i128::from(now.nanos) {
            return Ok(());
        }

        self.rotate()
    }
}

/// `readFileFirstTimeValue`.
fn first_time(path: &Path) -> io::Result<Time> {
    let mut buf = [0; 512];
    let n = fs::File::open(path)?.read(&mut buf)?;
    let value = file::json_value(&buf[..n], "\"T\":\"");

    Time::parse_rfc3339(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// `newLogEntry` with the checks of `AddParams.validate`.
fn new_entry(p: AddParams<'_>) -> Result<LogEntry, &'static str> {
    let [question] = p.question.question.as_slice() else {
        return Err("more than one question");
    };
    let name = question.name.as_slice();
    if name.is_empty() {
        return Err("no host in question");
    }
    // `aghnet.NormalizeDomain`; lowering also replaces bytes that are not
    // UTF-8, one by one.
    let name = if name == b"." {
        name
    } else {
        name.strip_suffix(b".").unwrap_or(name)
    };
    let qhost = String::from_utf8_lossy(&agh_base::lower::to_lower_bytes(name)).into_owned();
    let (qtype, qclass) = http::question_texts(question.qtype, question.qclass);
    // A message that cannot be packed is left out.
    let pack = |m: Option<&Msg>| m.and_then(|m| m.pack().ok()).unwrap_or_default();

    Ok(LogEntry {
        time: Time::new(SystemTime::now(), &Location::local()),
        qhost,
        qtype,
        qclass,
        req_ecs: p
            .req_ecs
            .map(|(ip, bits)| format!("{}/{bits}", ip.to_canonical()))
            .unwrap_or_default(),
        client_id: p.client_id.to_owned(),
        client_proto: p.client_proto.to_owned(),
        upstream: p.upstream.to_owned(),
        answer: pack(p.answer),
        orig_answer: pack(p.orig_answer),
        ip: Some(p.client_ip.to_canonical()),
        result: p.result,
        elapsed: i64::try_from(p.elapsed.as_nanos()).unwrap_or(i64::MAX),
        cached: p.cached,
        authenticated_data: p.authenticated_data,
    })
}

/// `AnonymizeIP`: the last 2 bytes of IPv4 and the last 10 of IPv6 are zero.
pub fn anonymize_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            IpAddr::V4(Ipv4Addr::new(a, b, 0, 0))
        }
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80))),
    }
}
