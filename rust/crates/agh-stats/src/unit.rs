//! `unit` and the calculations over stored units.

use std::collections::{BTreeMap, HashMap};

use agh_bbolt::{CountPair, UnitDb};
use agh_net::ignore::IgnoreEngine;

use crate::{Entry, ResultCode, StatsResp};

/// The largest number of domains, clients and upstreams of a unit and of a
/// response.
const MAX_TOP: usize = 100;
const RESULTS: usize = 6;
const FILTERED: usize = ResultCode::Filtered as usize;
const SAFE_BROWSING: usize = ResultCode::SafeBrowsing as usize;
const SAFE_SEARCH: usize = ResultCode::SafeSearch as usize;
const PARENTAL: usize = ResultCode::Parental as usize;

type Counts = BTreeMap<Vec<u8>, u64>;

/// The statistics of the current hour.
#[derive(Clone, Debug, Default)]
pub(crate) struct Unit {
    pub(crate) id: u32,
    results: [u64; RESULTS],
    domains: Counts,
    blocked: Counts,
    clients: Counts,
    upstreams: Counts,
    upstream_time: Counts,
    total: u64,
    time_sum: u64,
}

fn count(map: &mut Counts, name: &[u8], n: u64) {
    match map.get_mut(name) {
        Some(v) => *v = v.wrapping_add(n),
        None => {
            map.insert(name.to_vec(), n);
        }
    }
}

/// `convertMapToSlice`.  Go orders equal counts at random; here by name.
fn top<'a>(map: impl IntoIterator<Item = (&'a Vec<u8>, &'a u64)>, max: usize) -> Vec<CountPair> {
    let mut pairs: Vec<(&Vec<u8>, u64)> = map.into_iter().map(|(n, &c)| (n, c)).collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    pairs.truncate(max);

    pairs
        .into_iter()
        .map(|(name, count)| CountPair {
            name: name.clone(),
            count,
        })
        .collect()
}

fn to_map(pairs: &[CountPair]) -> Counts {
    pairs.iter().map(|p| (p.name.clone(), p.count)).collect()
}

impl Unit {
    pub(crate) fn new(id: u32) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    pub(crate) fn add(&mut self, e: &Entry) {
        let result = e.result as usize;
        self.results[result] = self.results[result].wrapping_add(1);
        let domains = if e.result == ResultCode::NotFiltered {
            &mut self.domains
        } else {
            &mut self.blocked
        };
        count(domains, &e.domain, 1);
        count(&mut self.clients, e.client.as_bytes(), 1);
        self.time_sum = self
            .time_sum
            .wrapping_add(e.processing_time.as_micros() as u64);
        self.total = self.total.wrapping_add(1);
        for u in e.upstream_stats.iter().filter(|u| !u.cached && !u.failed) {
            count(&mut self.upstreams, u.address.as_bytes(), 1);
            count(
                &mut self.upstream_time,
                u.address.as_bytes(),
                u.duration.as_micros() as u64,
            );
        }
    }

    pub(crate) fn serialize(&self) -> UnitDb {
        UnitDb {
            n_result: self.results.to_vec(),
            domains: top(&self.domains, MAX_TOP),
            blocked_domains: top(&self.blocked, MAX_TOP),
            clients: top(&self.clients, MAX_TOP),
            upstreams_responses: top(&self.upstreams, MAX_TOP),
            upstreams_time_sum: top(&self.upstream_time, MAX_TOP),
            n_total: self.total,
            // Go cuts the mean to 32 bits.
            time_avg: self.time_sum.checked_div(self.total).unwrap_or(0) as u32,
        }
    }

    pub(crate) fn deserialize(&mut self, db: &UnitDb) {
        self.total = db.n_total;
        self.results = std::array::from_fn(|i| db.n_result.get(i).copied().unwrap_or(0));
        self.domains = to_map(&db.domains);
        self.blocked = to_map(&db.blocked_domains);
        self.clients = to_map(&db.clients);
        self.upstreams = to_map(&db.upstreams_responses);
        self.upstream_time = to_map(&db.upstreams_time_sum);
        self.time_sum = u64::from(db.time_avg).wrapping_mul(db.n_total);
    }
}

/// Go panics on a stored unit with fewer results; here they are zero.
fn result(u: &UnitDb, i: usize) -> u64 {
    u.n_result.get(i).copied().unwrap_or(0)
}

fn sum<'a>(
    units: &'a [UnitDb],
    pairs: impl Fn(&'a UnitDb) -> &'a [CountPair],
    keep: impl Fn(&[u8]) -> bool,
) -> HashMap<Vec<u8>, u64> {
    let mut map = HashMap::new();
    for p in units.iter().flat_map(pairs).filter(|p| keep(&p.name)) {
        let v: &mut u64 = map.entry(p.name.clone()).or_default();
        *v = v.wrapping_add(p.count);
    }

    map
}

fn named(pairs: Vec<CountPair>) -> Vec<(Vec<u8>, u64)> {
    pairs.into_iter().map(|p| (p.name, p.count)).collect()
}

/// `countHours`: the hours of the last days.
fn count_hours(current: u32, days: usize) -> usize {
    let today = match current % 24 {
        0 => 24,
        h => h as usize,
    };

    (days - 1) * 24 + today
}

/// `microsecondsToSeconds`.
fn seconds(micros: f64) -> f64 {
    micros * 1e-6
}

/// The sum of the clients of all units, `TopClientsIP`.
pub(crate) fn top_clients(units: &[UnitDb], max: usize) -> Vec<Vec<u8>> {
    let clients = sum(units, |u| &u.clients, |_| true);

    top(&clients, max).into_iter().map(|p| p.name).collect()
}

/// `dataFromUnits`; there is one unit for every hour of the period.
pub(crate) fn data_from_units(
    units: &[UnitDb],
    current: u32,
    ignored: &IgnoreEngine,
    count_client: impl Fn(&str) -> bool,
) -> StatsResp {
    let counted = |name: &[u8]| !ignored.has(&String::from_utf8_lossy(name));
    let domains = sum(units, |u| &u.domains, counted);
    let blocked = sum(units, |u| &u.blocked_domains, counted);
    let clients = sum(
        units,
        |u| &u.clients,
        |name| name.is_empty() || count_client(&String::from_utf8_lossy(name)),
    );
    let responses = sum(units, |u| &u.upstreams_responses, |_| true);
    let mut times: HashMap<&[u8], f64> = HashMap::new();
    for p in units.iter().flat_map(|u| &u.upstreams_time_sum) {
        *times.entry(&p.name).or_default() += p.count as f64;
    }
    let mut averages: Vec<(Vec<u8>, f64)> = responses
        .iter()
        .filter_map(|(name, &n)| {
            let total = times.get(name.as_slice()).copied().unwrap_or(0.0);

            (total != 0.0).then(|| (name.clone(), seconds(total / n as f64)))
        })
        .collect();
    averages.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut resp = StatsResp {
        top_queried_domains: named(top(&domains, MAX_TOP)),
        top_clients: named(top(&clients, MAX_TOP)),
        top_blocked_domains: named(top(&blocked, MAX_TOP)),
        top_upstreams_responses: named(top(&responses, MAX_TOP)),
        top_upstreams_avg_time: averages,
        ..StatsResp::default()
    };

    let days = units.len() / 24;
    let daily = days > 7;
    let (size, skip, per) = if daily {
        let hours = count_hours(current, days).min(units.len());
        (days, units.len() - hours, 24)
    } else {
        (units.len(), 0, 1)
    };
    resp.time_units = if daily { "days" } else { "hours" };
    resp.dns_queries = vec![0; size];
    resp.blocked_filtering = vec![0; size];
    resp.replaced_safebrowsing = vec![0; size];
    resp.replaced_parental = vec![0; size];
    for (i, u) in units[skip..].iter().enumerate() {
        let at = i / per;
        resp.dns_queries[at] = resp.dns_queries[at].wrapping_add(u.n_total);
        resp.blocked_filtering[at] = resp.blocked_filtering[at].wrapping_add(result(u, FILTERED));
        resp.replaced_safebrowsing[at] =
            resp.replaced_safebrowsing[at].wrapping_add(result(u, SAFE_BROWSING));
        resp.replaced_parental[at] = resp.replaced_parental[at].wrapping_add(result(u, PARENTAL));
    }

    let mut time_sum = 0u32;
    let mut times_count = 0u32;
    for u in units {
        resp.num_dns_queries = resp.num_dns_queries.wrapping_add(u.n_total);
        time_sum = time_sum.wrapping_add(u.time_avg);
        times_count += u32::from(u.time_avg != 0);
        resp.num_blocked_filtering = resp.num_blocked_filtering.wrapping_add(result(u, FILTERED));
        resp.num_replaced_safebrowsing = resp
            .num_replaced_safebrowsing
            .wrapping_add(result(u, SAFE_BROWSING));
        resp.num_replaced_safesearch = resp
            .num_replaced_safesearch
            .wrapping_add(result(u, SAFE_SEARCH));
        resp.num_replaced_parental = resp.num_replaced_parental.wrapping_add(result(u, PARENTAL));
    }
    if let Some(mean) = time_sum.checked_div(times_count) {
        resp.avg_processing_time = seconds(f64::from(mean));
    }

    resp
}
