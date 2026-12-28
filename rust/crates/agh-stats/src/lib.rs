//! DNS statistics, `internal/stats`, kept in Go's `stats.db`.
//!
//! [`Stats::update`] only changes memory.  The caller runs [`Stats::tick`]
//! away from the query path to write finished hours.

mod http;
mod unit;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_base::netip::Addr;
use agh_bbolt::{Db, Tx, UnitDb};
pub use agh_net::ignore::IgnoreEngine;
use parking_lot::Mutex;

use unit::Unit;

pub use http::Response;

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

fn hours(d: Duration) -> u32 {
    (d.as_secs() / 3600) as u32
}

/// `newUnitID`: the hours since the Unix epoch.
pub fn hour_id() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| (d.as_secs() / 3600) as u32)
}

/// `stats.Result`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultCode {
    NotFiltered = 1,
    Filtered = 2,
    SafeBrowsing = 3,
    SafeSearch = 4,
    Parental = 5,
}

/// The part of `proxy.UpstreamStatistics` that is counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamStat {
    pub address: String,
    pub duration: Duration,
    pub cached: bool,
    /// The lookup returned an error.
    pub failed: bool,
}

/// `stats.Entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub client: String,
    pub domain: Vec<u8>,
    pub upstream_stats: Vec<UpstreamStat>,
    pub result: ResultCode,
    pub processing_time: Duration,
}

/// The response of `GET /control/stats`, `StatsResp`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatsResp {
    pub time_units: &'static str,
    pub top_queried_domains: Vec<(Vec<u8>, u64)>,
    pub top_clients: Vec<(Vec<u8>, u64)>,
    pub top_blocked_domains: Vec<(Vec<u8>, u64)>,
    pub top_upstreams_responses: Vec<(Vec<u8>, u64)>,
    pub top_upstreams_avg_time: Vec<(Vec<u8>, f64)>,
    pub dns_queries: Vec<u64>,
    pub blocked_filtering: Vec<u64>,
    pub replaced_safebrowsing: Vec<u64>,
    pub replaced_parental: Vec<u64>,
    pub num_dns_queries: u64,
    pub num_blocked_filtering: u64,
    pub num_replaced_safebrowsing: u64,
    pub num_replaced_safesearch: u64,
    pub num_replaced_parental: u64,
    pub avg_processing_time: f64,
}

/// Gives the number of the current hour.
pub type UnitIdGen = dyn Fn() -> u32 + Send + Sync;
/// Reports whether a client with these IDs is counted.
pub type ShouldCountClient = dyn Fn(&[&str]) -> bool + Send + Sync;

/// `stats.Config`.
pub struct Config {
    pub filename: PathBuf,
    pub limit: Duration,
    pub enabled: bool,
    pub ignored: IgnoreEngine,
    /// Whether the initial Go ignored-list value was nil rather than empty.
    pub ignored_nil: bool,
    pub should_count_client: Box<ShouldCountClient>,
    /// [`hour_id`] when there is none.
    pub unit_id: Option<Box<UnitIdGen>>,
}

/// The part of the configuration that can change.
#[derive(Clone)]
pub struct Settings {
    pub limit: Duration,
    pub enabled: bool,
    pub ignored: Arc<IgnoreEngine>,
    /// The list was `null` in the request that set it, and is shown so.
    pub ignored_nil: bool,
}

/// Why the statistics could not be kept.
#[derive(Debug)]
pub enum Error {
    Interval(&'static str),
    Open(agh_bbolt::Error),
    Database(agh_bbolt::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interval(e) => write!(f, "unsupported interval: {e}"),
            Self::Open(e) => write!(f, "opening database: {e}"),
            Self::Database(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<agh_bbolt::Error> for Error {
    fn from(e: agh_bbolt::Error) -> Self {
        Self::Database(e)
    }
}

struct State {
    settings: Settings,
    current: Unit,
}

/// `StatsCtx`.
pub struct Stats {
    filename: PathBuf,
    /// Locked before `state`, so that readers see a unit either in the file or
    /// in memory.  `update` never waits for it.
    db: Mutex<Option<Db>>,
    state: Mutex<State>,
    should_count_client: Box<ShouldCountClient>,
    unit_id: Box<UnitIdGen>,
}

fn open(path: &Path) -> Result<Db, Error> {
    Db::open(path, 0o600, None).map_err(Error::Open)
}

fn bucket_name(id: u32) -> [u8; 8] {
    u64::from(id).to_be_bytes()
}

/// `loadUnitFromDB`; a unit that cannot be read is like no unit.
fn load(tx: &Tx<'_>, id: u32) -> Option<UnitDb> {
    let raw = tx.get(&bucket_name(id), &[0]).ok().flatten()?;

    UnitDb::decode(&raw).ok()
}

fn store(tx: &mut Tx<'_>, id: u32, unit: &UnitDb) -> Result<(), agh_bbolt::Error> {
    let name = bucket_name(id);
    tx.create_bucket_if_not_exists(&name)?;

    tx.put(&name, &[0], &unit.encode())
}

/// `deleteOldUnits`: the buckets before the first one to keep.
fn delete_old(tx: &mut Tx<'_>, first: u32) -> Result<usize, agh_bbolt::Error> {
    let mut deleted = 0;
    for name in tx.buckets()? {
        let id = name
            .first_chunk::<8>()
            .map(|b| u64::from_be_bytes(*b) as u32);
        if id.is_some_and(|id| id >= first) {
            break;
        }
        // Go logs a failure and goes on.
        deleted += usize::from(tx.delete_bucket(&name).is_ok());
    }

    Ok(deleted)
}

impl Stats {
    /// `New`: opens the file, drops old hours and loads the current one.
    pub fn new(config: Config) -> Result<Self, Error> {
        validate_interval(config.limit).map_err(Error::Interval)?;
        let unit_id = config.unit_id.unwrap_or_else(|| Box::new(hour_id));
        let mut db = open(&config.filename)?;
        let id = unit_id();
        let mut current = Unit::new(id);
        {
            let mut tx = db.begin()?;
            let first = id.wrapping_sub(hours(config.limit)).wrapping_sub(1);
            // Go goes on without the deletion after a failure.
            let deleted = delete_old(&mut tx, first).unwrap_or(0);
            if let Some(stored) = load(&tx, id) {
                current.deserialize(&stored);
            }
            if deleted > 0 {
                _ = tx.commit();
            }
        }

        Ok(Self {
            filename: config.filename,
            db: Mutex::new(Some(db)),
            state: Mutex::new(State {
                settings: Settings {
                    limit: config.limit,
                    enabled: config.enabled,
                    ignored: Arc::new(config.ignored),
                    ignored_nil: config.ignored_nil,
                },
                current,
            }),
            should_count_client: config.should_count_client,
            unit_id,
        })
    }

    /// The configuration, as `WriteDiskConfig` reads it.
    pub fn settings(&self) -> Settings {
        self.state.lock().settings.clone()
    }

    fn apply_config(
        &self,
        (ignored, ignored_nil): (IgnoreEngine, bool),
        limit: Duration,
        enabled: bool,
    ) {
        let mut state = self.state.lock();
        state.settings = Settings {
            limit,
            enabled,
            ignored: Arc::new(ignored),
            ignored_nil,
        };
    }

    /// `Update`.  An entry without a domain or a client is dropped.
    pub fn update(&self, entry: &Entry) {
        let mut state = self.state.lock();
        let s = &state.settings;
        if !s.enabled || s.limit.is_zero() || entry.domain.is_empty() || entry.client.is_empty() {
            return;
        }
        state.current.add(entry);
    }

    /// `ShouldCount`.
    pub fn should_count(&self, host: &[u8], ids: &[&str]) -> bool {
        if !(self.should_count_client)(ids) {
            return false;
        }
        let ignored = Arc::clone(&self.state.lock().settings.ignored);

        !ignored.has(&String::from_utf8_lossy(host))
    }

    /// One step of `periodicFlush`: at a new hour it writes the old unit and
    /// removes the one that is too old.  Returns how long to wait.
    pub fn tick(&self) -> Result<Duration, Error> {
        let id = (self.unit_id)();
        let mut db_guard = self.db.lock();
        let Some(db) = db_guard.as_mut() else {
            return Ok(Duration::from_secs(1));
        };
        let (mut tx, old, limit) = {
            let mut state = self.state.lock();
            let limit = hours(state.settings.limit);
            if limit == 0 || state.current.id == id {
                return Ok(Duration::from_secs(1));
            }
            let (tx, old) = begin_then_rotate(&mut state, id, || {
                db.begin().map_err(Error::Database)
            })?;
            (tx, old, limit)
        };
        store(&mut tx, old.id, &old.serialize())?;
        match tx.delete_bucket(&bucket_name(id.wrapping_sub(limit))) {
            Ok(()) | Err(agh_bbolt::Error::BucketNotFound) => tx.commit()?,
            Err(e) => return Err(e.into()),
        }

        Ok(Duration::ZERO)
    }

    /// `Close`: writes the current unit and closes the file.
    pub fn close(&self) -> Result<(), Error> {
        let mut slot = self.db.lock();
        let Some(mut db) = slot.take() else {
            return Ok(());
        };
        let (id, unit) = {
            let state = self.state.lock();
            (state.current.id, state.current.serialize())
        };
        let mut tx = db.begin()?;
        store(&mut tx, id, &unit)?;
        tx.commit()?;

        Ok(())
    }

    /// `clear`: a new empty file and unit.
    pub fn clear(&self) -> Result<(), Error> {
        let mut slot = self.db.lock();
        *slot = None;
        // Go logs these failures and goes on.
        _ = fs::remove_file(&self.filename);
        *slot = open(&self.filename).ok();
        let current = Unit::new((self.unit_id)());
        self.state.lock().current = current;

        Ok(())
    }

    /// `loadUnits`: one unit for every hour of the period, the current last.
    fn load_units(&self, limit: u32) -> Option<(Vec<UnitDb>, u32)> {
        let mut db = self.db.lock();
        let tx = db.as_mut()?.begin().ok()?;
        let (id, current) = {
            let state = self.state.lock();
            (state.current.id, state.current.serialize())
        };
        let mut units = Vec::with_capacity(limit as usize);
        let mut at = id.wrapping_sub(limit).wrapping_add(1);
        while at != id {
            units.push(load(&tx, at).unwrap_or_default());
            at = at.wrapping_add(1);
        }
        units.push(current);

        Some((units, id))
    }

    /// `getData` for a period of `limit` hours; `None` after [`Stats::close`].
    pub fn data(&self, limit: u32) -> Option<StatsResp> {
        if limit == 0 {
            return Some(StatsResp {
                time_units: "days",
                ..StatsResp::default()
            });
        }
        let (units, current) = self.load_units(limit)?;
        let ignored = Arc::clone(&self.state.lock().settings.ignored);

        Some(unit::data_from_units(&units, current, &ignored, |client| {
            (self.should_count_client)(&[client])
        }))
    }

    /// `TopClientsIP`.
    pub fn top_clients_ip(&self, max: usize) -> Vec<Addr> {
        let settings = self.settings();
        let limit = hours(settings.limit);
        if !settings.enabled || limit == 0 {
            return Vec::new();
        }
        let Some((units, _)) = self.load_units(limit) else {
            return Vec::new();
        };

        unit::top_clients(&units, max)
            .iter()
            .filter_map(Addr::try_parse)
            .collect()
    }
}

/// Coordinates beginning the database transaction and moving the current unit.
/// The closure is a test seam because `agh-bbolt::Db::begin` currently cannot
/// fail.
fn begin_then_rotate<T>(
    state: &mut State,
    id: u32,
    begin: impl FnOnce() -> Result<T, Error>,
) -> Result<(T, Unit), Error> {
    let tx = begin()?;
    let old = std::mem::replace(&mut state.current, Unit::new(id));

    Ok((tx, old))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_failure_keeps_current_unit() {
        let mut current = Unit::new(500_000);
        current.add(&Entry {
            client: "192.0.2.1".to_owned(),
            domain: b"example.org".to_vec(),
            upstream_stats: Vec::new(),
            result: ResultCode::NotFiltered,
            processing_time: Duration::from_micros(17),
        });
        let before = current.serialize();
        let mut state = State {
            settings: Settings {
                limit: HOUR,
                enabled: true,
                ignored: Arc::new(IgnoreEngine::new(Vec::new(), false).unwrap()),
                ignored_nil: false,
            },
            current,
        };

        let got = begin_then_rotate(&mut state, 500_001, || -> Result<(), Error> {
            Err(Error::Interval("injected transaction begin failure"))
        });

        assert!(got.is_err());
        assert_eq!(state.current.id, 500_000);
        assert_eq!(state.current.serialize(), before);
    }
}
