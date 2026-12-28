//! Behavior through the public API.  The comparison with Go is in `oracle.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use agh_stats::{Config, Entry, IgnoreEngine, ResultCode, Stats, UpstreamStat};

const GO_DB: &[u8] = include_bytes!("../../../oracle/stats/testdata/go-stats.db");
const RUST_DB: &[u8] = include_bytes!("../../../oracle/stats/testdata/rust-stats.db");
const ID: u32 = 500_000;

fn temp_db() -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "stats-core-{}-{}.db",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);

    path
}

/// Statistics whose current hour is `id`.
fn open(path: &Path, limit: u64, id: &Arc<AtomicU32>) -> Stats {
    let id = Arc::clone(id);

    Stats::new(Config {
        filename: path.to_path_buf(),
        limit: Duration::from_secs(limit * 3600),
        enabled: true,
        ignored: IgnoreEngine::new(Vec::new(), false).unwrap(),
        ignored_nil: true,
        should_count_client: Box::new(|_| true),
        unit_id: Some(Box::new(move || id.load(Ordering::Relaxed))),
    })
    .unwrap()
}

fn hour(id: u32) -> Arc<AtomicU32> {
    Arc::new(AtomicU32::new(id))
}

fn entry(client: &str, domain: &str, result: ResultCode, micros: u64) -> Entry {
    Entry {
        client: client.to_owned(),
        domain: domain.into(),
        upstream_stats: vec![UpstreamStat {
            address: "127.0.0.1:53".to_owned(),
            duration: Duration::from_micros(micros),
            cached: false,
            failed: false,
        }],
        result,
        processing_time: Duration::from_micros(micros),
    }
}

fn read_fixture(db: &[u8], domain: &str, client: &str, average: f64) {
    let path = temp_db();
    std::fs::write(&path, db).unwrap();
    let stats = open(&path, 24, &hour(ID));
    let data = stats.data(24).unwrap();

    assert_eq!(data.num_dns_queries, 1);
    assert_eq!(data.num_blocked_filtering, 1);
    assert_eq!(data.top_blocked_domains, [(domain.into(), 1)]);
    assert_eq!(data.top_clients, [(client.into(), 1)]);
    assert_eq!(data.avg_processing_time, average * 1e-6);
    stats.close().unwrap();
}

#[test]
fn reads_the_database_fixtures() {
    read_fixture(GO_DB, "go-written.example", "192.0.2.77", 12_000.0);
    read_fixture(RUST_DB, "rust-written.example", "192.0.2.88", 16_000.0);
}

#[test]
fn tick_writes_the_past_hour_and_drops_the_oldest() {
    let path = temp_db();
    let id = hour(ID);
    let stats = open(&path, 2, &id);
    stats.update(&entry(
        "192.0.2.1",
        "first.example",
        ResultCode::NotFiltered,
        5,
    ));

    assert_eq!(stats.tick().unwrap(), Duration::from_secs(1));
    id.store(ID + 1, Ordering::Relaxed);
    assert_eq!(stats.tick().unwrap(), Duration::ZERO);
    assert_eq!(stats.data(2).unwrap().dns_queries, [1, 0]);

    id.store(ID + 2, Ordering::Relaxed);
    stats.tick().unwrap();
    assert_eq!(stats.data(2).unwrap().num_dns_queries, 0);
    stats.close().unwrap();

    // The first hour is gone from the file.
    let stats = open(&path, 24, &id);
    assert_eq!(stats.data(24).unwrap().num_dns_queries, 0);
    stats.close().unwrap();
}

#[test]
fn close_keeps_the_current_hour_and_clear_drops_it() {
    let path = temp_db();
    let id = hour(ID);
    let stats = open(&path, 24, &id);
    stats.update(&entry("192.0.2.1", "a.example", ResultCode::Filtered, 7));
    stats.close().unwrap();
    assert!(stats.data(24).is_none());
    assert_eq!(stats.handle_stats(b"").status, 500);

    let stats = open(&path, 24, &id);
    assert_eq!(stats.data(24).unwrap().num_blocked_filtering, 1);
    assert_eq!(stats.top_clients_ip(10).len(), 1);
    stats.clear().unwrap();
    assert_eq!(stats.data(24).unwrap().num_dns_queries, 0);
    stats.close().unwrap();
}

#[test]
fn many_counts_survive_the_file() {
    let path = temp_db();
    let id = hour(ID);
    let stats = open(&path, 24, &id);
    let e = entry("192.0.2.1", "a.example", ResultCode::NotFiltered, 1);
    for _ in 0..1000 {
        stats.update(&e);
    }
    stats.close().unwrap();
    let stats = open(&path, 24, &id);

    assert_eq!(stats.data(24).unwrap().num_dns_queries, 1000);
    stats.close().unwrap();
}

#[test]
fn updates_are_safe_while_the_file_is_read_and_written() {
    let path = temp_db();
    let id = hour(ID);
    let stats = open(&path, 24, &id);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let e = entry("192.0.2.1", "a.example", ResultCode::NotFiltered, 1);
                for _ in 0..500 {
                    stats.update(&e);
                }
            });
        }
        s.spawn(|| {
            for hour in 1..5 {
                id.store(ID + hour, Ordering::Relaxed);
                stats.tick().unwrap();
                stats.data(24).unwrap();
            }
        });
    });

    assert_eq!(stats.data(24).unwrap().num_dns_queries, 2000);
    stats.close().unwrap();
}
