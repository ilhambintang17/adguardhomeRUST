//! DNS statistics behavior from internal/stats.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;

use agh_bbolt::{CountPair, Db, UnitDb};

/// Why a DNS request was processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum ResultCode {
    /// The request was not filtered.
    NotFiltered = 1,
    /// The request was blocked by a filtering rule.
    Filtered = 2,
    /// The request was blocked by Safe Browsing.
    SafeBrowsing = 3,
    /// The request was rewritten by Safe Search.
    SafeSearch = 4,
    /// The request was blocked by parental control.
    Parental = 5,
}

/// Statistics configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsConfig {
    /// Whether counting is enabled.
    pub enabled: bool,
    /// Number of hourly units retained.
    pub limit_hours: u32,
    /// Domain rules excluded from top lists and counting.
    pub ignored_domains: Vec<String>,
    /// Client IDs excluded from counting.
    pub ignored_client_ids: Vec<String>,
}

/// One request to add to statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsEntry {
    /// Absolute hour ID since the Unix epoch.
    pub unit_id: u32,
    /// Queried domain.
    pub domain: String,
    /// Primary client identifier.
    pub client: String,
    /// Filtering outcome.
    pub result: ResultCode,
    /// Full request processing time in microseconds.
    pub processing_time_micros: u64,
    /// Address, duration in microseconds, cached, and failed for each upstream.
    pub upstreams: Vec<(String, u64, bool, bool)>,
}

/// Aggregated statistics response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatsResponse {
    /// Hours or days.
    pub time_units: String,
    /// Total requests.
    pub num_dns_queries: u64,
    /// Total filtering blocks.
    pub num_blocked_filtering: u64,
    /// Safe Browsing replacements.
    pub num_replaced_safebrowsing: u64,
    /// Safe Search replacements.
    pub num_replaced_safesearch: u64,
    /// Parental replacements.
    pub num_replaced_parental: u64,
    /// Mean request processing time in seconds.
    pub avg_processing_time: f64,
    /// Top queried domains.
    pub top_queried_domains: Vec<(String, u64)>,
    /// Top clients.
    pub top_clients: Vec<(String, u64)>,
    /// Top blocked domains.
    pub top_blocked_domains: Vec<(String, u64)>,
    /// Upstream response counts.
    pub top_upstreams_responses: Vec<(String, u64)>,
    /// Mean upstream processing times in seconds.
    pub top_upstreams_avg_time: Vec<(String, f64)>,
    /// Query count time series.
    pub dns_queries: Vec<u64>,
    /// Block count time series.
    pub blocked_filtering: Vec<u64>,
    /// Safe Browsing time series.
    pub replaced_safebrowsing: Vec<u64>,
    /// Parental time series.
    pub replaced_parental: Vec<u64>,
}

#[derive(Clone, Debug, Default)]
struct Unit {
    results: [u64; 6],
    domains: BTreeMap<String, u64>,
    blocked: BTreeMap<String, u64>,
    clients: BTreeMap<String, u64>,
    upstreams: BTreeMap<String, u64>,
    upstream_time: BTreeMap<String, u64>,
    total: u64,
    time_sum: u64,
}

impl Unit {
    fn add(&mut self, entry: &StatsEntry) {
        let result = entry.result as usize;
        self.results[result] = self.results[result].wrapping_add(1);
        let domain_counts = if entry.result == ResultCode::NotFiltered {
            &mut self.domains
        } else {
            &mut self.blocked
        };
        add_count(domain_counts, &entry.domain, 1);
        add_count(&mut self.clients, &entry.client, 1);
        self.total = self.total.wrapping_add(1);
        self.time_sum = self.time_sum.wrapping_add(entry.processing_time_micros);
        for (address, duration, cached, failed) in &entry.upstreams {
            if !cached && !failed {
                add_count(&mut self.upstreams, address, 1);
                add_count(&mut self.upstream_time, address, *duration);
            }
        }
    }

    fn to_db(&self) -> UnitDb {
        UnitDb {
            n_result: self.results.to_vec(),
            domains: to_pairs(&self.domains),
            blocked_domains: to_pairs(&self.blocked),
            clients: to_pairs(&self.clients),
            upstreams_responses: to_pairs(&self.upstreams),
            upstreams_time_sum: to_pairs(&self.upstream_time),
            n_total: self.total,
            time_avg: if self.total == 0 {
                0
            } else {
                (self.time_sum / self.total).min(u64::from(u32::MAX)) as u32
            },
        }
    }

    fn from_db(data: UnitDb) -> Self {
        let mut results = [0; 6];
        for (target, source) in results.iter_mut().zip(data.n_result) {
            *target = source;
        }
        Self {
            results,
            domains: from_pairs(data.domains),
            blocked: from_pairs(data.blocked_domains),
            clients: from_pairs(data.clients),
            upstreams: from_pairs(data.upstreams_responses),
            upstream_time: from_pairs(data.upstreams_time_sum),
            total: data.n_total,
            time_sum: u64::from(data.time_avg).wrapping_mul(data.n_total),
        }
    }
}

/// Error while opening or updating persisted statistics.
#[derive(Debug)]
pub enum Error {
    /// Error from the bbolt-compatible database.
    Database(agh_bbolt::Error),
    /// Invalid gob data in a persisted unit.
    Gob(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(err) => err.fmt(f),
            Self::Gob(err) => write!(f, "gob: {err}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<agh_bbolt::Error> for Error {
    fn from(err: agh_bbolt::Error) -> Self {
        Self::Database(err)
    }
}

/// In-memory hourly statistics.
#[derive(Debug)]
pub struct Stats {
    config: StatsConfig,
    current_id: u32,
    units: BTreeMap<u32, Unit>,
    db: Option<Db>,
}

impl Stats {
    /// Creates empty statistics at the requested hour.
    pub fn new(config: StatsConfig, initial_id: u32) -> Self {
        let mut units = BTreeMap::new();
        units.insert(initial_id, Unit::default());
        Self {
            config,
            current_id: initial_id,
            units,
            db: None,
        }
    }

    /// Opens an existing Go-compatible stats.db, or creates a new database.
    pub fn open(
        path: impl AsRef<Path>,
        config: StatsConfig,
        initial_id: u32,
    ) -> Result<Self, Error> {
        let mut db = Db::open(path, 0o600, None)?;
        let mut units = BTreeMap::new();
        {
            let tx = db.begin()?;
            for bucket in tx.buckets()? {
                if bucket.len() != 8 {
                    continue;
                }
                let id64 = u64::from_be_bytes(
                    bucket
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Gob("unit bucket name must be 8 bytes".to_owned()))?,
                );
                let Ok(id) = u32::try_from(id64) else {
                    continue;
                };
                if let Some(raw) = tx.get(&bucket, &[0])? {
                    let data = UnitDb::decode(&raw).map_err(|err| Error::Gob(err.to_string()))?;
                    units.insert(id, Unit::from_db(data));
                }
            }
        }
        units.entry(initial_id).or_default();

        Ok(Self {
            config,
            current_id: initial_id,
            units,
            db: Some(db),
        })
    }

    /// Adds a query to its hourly unit unless counting is disabled.
    pub fn update(&mut self, entry: StatsEntry) {
        if !self.config.enabled
            || self.config.limit_hours == 0
            || entry.domain.is_empty()
            || entry.client.is_empty()
        {
            return;
        }
        self.current_id = self.current_id.max(entry.unit_id);
        self.units.entry(entry.unit_id).or_default().add(&entry);
        let first = self
            .current_id
            .wrapping_sub(self.config.limit_hours.saturating_sub(1));
        self.units
            .retain(|id, _| id.wrapping_sub(first) < self.config.limit_hours);
    }

    /// Reports whether the host and client should be counted.
    pub fn should_count(&self, host: &str, ids: &[String]) -> bool {
        self.config.enabled
            && !self
                .config
                .ignored_client_ids
                .iter()
                .any(|ignored| ids.iter().any(|id| id == ignored))
            && !self
                .config
                .ignored_domains
                .iter()
                .any(|rule| host_matches(rule, host))
    }

    /// Returns recent statistics; a recent interval can narrow the configured period.
    pub fn snapshot(&self, recent_hours: Option<u32>) -> StatsResponse {
        if !self.config.enabled || self.config.limit_hours == 0 {
            return empty_response("days", 0);
        }
        let limit =
            recent_hours.map_or(self.config.limit_hours, |n| n.min(self.config.limit_hours));
        if limit == 0 {
            return empty_response("days", 0);
        }
        let first = self.current_id.wrapping_sub(limit).wrapping_add(1);
        let units: Vec<_> = (0..limit)
            .map(|offset| {
                self.units
                    .get(&first.wrapping_add(offset))
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        collect_stats(&units, self.current_id, limit, &self.config.ignored_domains)
    }

    /// Writes all loaded units in Go's bbolt bucket and gob layout.
    pub fn flush(&mut self) -> Result<(), Error> {
        let Some(db) = &mut self.db else {
            return Ok(());
        };
        let mut tx = db.begin()?;
        for (id, unit) in &self.units {
            let bucket = u64::from(*id).to_be_bytes();
            tx.create_bucket_if_not_exists(&bucket)?;
            tx.put(&bucket, &[0], &unit.to_db().encode())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Clears current counters and deletes persisted hourly buckets.
    pub fn reset(&mut self) -> Result<(), Error> {
        self.units.clear();
        self.units.insert(self.current_id, Unit::default());
        let Some(db) = &mut self.db else {
            return Ok(());
        };
        let mut tx = db.begin()?;
        for bucket in tx.buckets()? {
            tx.delete_bucket(&bucket)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Flushes and closes the bbolt file, if this instance has one.
    pub fn close(&mut self) -> Result<(), Error> {
        self.flush()?;
        self.db = None;
        Ok(())
    }
}

fn collect_stats(units: &[Unit], current_id: u32, limit: u32, ignored: &[String]) -> StatsResponse {
    let days = limit / 24;
    let daily = days > 7;
    let size = if daily { days as usize } else { limit as usize };
    let mut out = empty_response(if daily { "days" } else { "hours" }, size);
    let mut domains = HashMap::new();
    let mut blocked = HashMap::new();
    let mut clients = HashMap::new();
    let mut upstreams = HashMap::new();
    let mut upstream_time = HashMap::new();
    let mut time_sum = 0_u64;
    let mut time_units = 0_u64;

    for unit in units {
        out.num_dns_queries = out.num_dns_queries.wrapping_add(unit.total);
        out.num_blocked_filtering = out.num_blocked_filtering.wrapping_add(unit.results[2]);
        out.num_replaced_safebrowsing = out.num_replaced_safebrowsing.wrapping_add(unit.results[3]);
        out.num_replaced_safesearch = out.num_replaced_safesearch.wrapping_add(unit.results[4]);
        out.num_replaced_parental = out.num_replaced_parental.wrapping_add(unit.results[5]);
        let unit_avg = if unit.total == 0 {
            0
        } else {
            unit.time_sum / unit.total
        };
        if unit_avg != 0 {
            time_sum = time_sum.wrapping_add(unit_avg);
            time_units = time_units.wrapping_add(1);
        }
        collect_map(&mut domains, &unit.domains, ignored);
        collect_map(&mut blocked, &unit.blocked, ignored);
        collect_map(&mut clients, &unit.clients, &[]);
        collect_map(&mut upstreams, &unit.upstreams, &[]);
        collect_map(&mut upstream_time, &unit.upstream_time, &[]);
    }
    if time_units != 0 {
        out.avg_processing_time = (time_sum / time_units) as f64 / 1_000_000.0;
    }
    out.top_queried_domains = top(&domains, 100);
    out.top_blocked_domains = top(&blocked, 100);
    out.top_clients = top(&clients, 100);
    out.top_upstreams_responses = top(&upstreams, 100);
    out.top_upstreams_avg_time = upstreams
        .iter()
        .filter_map(|(name, count)| {
            let sum = upstream_time.get(name).copied().unwrap_or_default();
            (*count > 0 && sum > 0)
                .then(|| (name.clone(), sum as f64 / *count as f64 / 1_000_000.0))
        })
        .collect();
    out.top_upstreams_avg_time
        .sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.top_upstreams_avg_time.truncate(100);

    if daily {
        let rest = (days.saturating_sub(1) * 24) as usize;
        let current_hour = current_id % 24;
        let current_day = (if current_hour == 0 { 24 } else { current_hour }) as usize;
        let n = rest.saturating_add(current_day).min(units.len());
        let start = units.len().saturating_sub(n);
        for (index, unit) in units[start..].iter().enumerate() {
            let day = index / 24;
            if day < size {
                out.dns_queries[day] = out.dns_queries[day].wrapping_add(unit.total);
                out.blocked_filtering[day] =
                    out.blocked_filtering[day].wrapping_add(unit.results[2]);
                out.replaced_safebrowsing[day] =
                    out.replaced_safebrowsing[day].wrapping_add(unit.results[3]);
                out.replaced_parental[day] =
                    out.replaced_parental[day].wrapping_add(unit.results[5]);
            }
        }
    } else {
        for (index, unit) in units.iter().enumerate() {
            out.dns_queries[index] = unit.total;
            out.blocked_filtering[index] = unit.results[2];
            out.replaced_safebrowsing[index] = unit.results[3];
            out.replaced_parental[index] = unit.results[5];
        }
    }
    out
}

fn empty_response(units: &str, size: usize) -> StatsResponse {
    StatsResponse {
        time_units: units.to_owned(),
        dns_queries: vec![0; size],
        blocked_filtering: vec![0; size],
        replaced_safebrowsing: vec![0; size],
        replaced_parental: vec![0; size],
        ..StatsResponse::default()
    }
}

fn add_count(values: &mut BTreeMap<String, u64>, name: &str, count: u64) {
    let value = values.entry(name.to_owned()).or_default();
    *value = value.wrapping_add(count);
}

fn collect_map(
    target: &mut HashMap<String, u64>,
    source: &BTreeMap<String, u64>,
    ignored: &[String],
) {
    for (name, count) in source {
        if !ignored.iter().any(|rule| host_matches(rule, name)) {
            let value = target.entry(name.clone()).or_default();
            *value = value.wrapping_add(*count);
        }
    }
}

fn top(values: &HashMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut result: Vec<_> = values
        .iter()
        .map(|(name, count)| (name.clone(), *count))
        .collect();
    result.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    result.truncate(limit);
    result
}

fn to_pairs(values: &BTreeMap<String, u64>) -> Vec<CountPair> {
    let mut pairs: Vec<_> = values
        .iter()
        .map(|(name, count)| CountPair {
            name: name.as_bytes().to_vec(),
            count: *count,
        })
        .collect();
    pairs.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    pairs.truncate(100);
    pairs
}

fn from_pairs(pairs: Vec<CountPair>) -> BTreeMap<String, u64> {
    pairs
        .into_iter()
        .filter_map(|pair| {
            String::from_utf8(pair.name)
                .ok()
                .map(|name| (name, pair.count))
        })
        .collect()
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
    host == rule
}
