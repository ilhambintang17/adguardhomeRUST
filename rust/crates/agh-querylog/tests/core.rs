//! Behavior through the public API.  The byte-for-byte comparison with Go is in
//! `oracle.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use agh_dnsmsg::{Msg, Question};
use agh_json::Time;
use agh_querylog::{
    AddParams, Client, Config, FilterResult, IgnoreEngine, LogEntry, QueryLog, SearchParams,
    anonymize_ip,
};

const DAY: Duration = Duration::from_secs(24 * 3600);
const SECOND: i64 = 1_000_000_000;

fn dir() -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "querylog-core-{}-{}",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    dir
}

fn log(mem_size: usize, file_enabled: bool, ignored: &[&str]) -> QueryLog {
    let ignored: Vec<String> = ignored.iter().map(|&s| s.to_owned()).collect();
    let enabled = !ignored.is_empty();

    QueryLog::new(Config {
        base_dir: dir(),
        rotation_interval: DAY,
        mem_size,
        enabled: true,
        file_enabled,
        anonymize_client_ip: false,
        ignored_nil: ignored.is_empty(),
        ignored: IgnoreEngine::new(ignored, enabled).unwrap(),
        find_client: Some(Box::new(|ids| {
            Ok(ids.iter().find_map(|&id| match id {
                "device-main" => Some(Client {
                    name: "client-device-main".to_owned(),
                    ..Client::default()
                }),
                "private-id" => Some(Client {
                    name: "private device".to_owned(),
                    ignore_query_log: true,
                    ..Client::default()
                }),
                _ => None,
            }))
        })),
    })
    .unwrap()
}

fn add(log: &QueryLog, host: &str, client_id: &str, reason: u8, is_filtered: bool) -> bool {
    let question = Msg {
        question: vec![Question {
            name: format!("{host}.").into_bytes(),
            qtype: 1,
            qclass: 1,
        }],
        ..Msg::default()
    };

    log.add(AddParams {
        question: &question,
        req_ecs: None,
        answer: None,
        orig_answer: None,
        result: FilterResult {
            reason,
            is_filtered,
            ..FilterResult::default()
        },
        client_id,
        client_ip: "192.0.2.1".parse().unwrap(),
        client_proto: "",
        upstream: "",
        elapsed: Duration::from_millis(1),
        cached: false,
        authenticated_data: false,
    })
    .unwrap()
}

fn entry(seconds: i64, host: &str) -> LogEntry {
    LogEntry {
        time: Time::from_unix_nanos(seconds * SECOND),
        qhost: host.to_owned(),
        qtype: "A".to_owned(),
        qclass: "IN".to_owned(),
        ip: Some("192.0.2.1".parse().unwrap()),
        ..LogEntry::default()
    }
}

fn write(path: &PathBuf, entries: &[LogEntry]) {
    let data: Vec<u8> = entries.iter().flat_map(|e| e.to_line().unwrap()).collect();
    std::fs::write(path, data).unwrap();
}

fn hosts(log: &QueryLog, query: &str) -> Vec<String> {
    let params = SearchParams::parse(query.as_bytes()).unwrap();

    log.search(&params)
        .unwrap()
        .entries
        .iter()
        .map(|f| f.entry.qhost.clone())
        .collect()
}

#[test]
fn anonymizes_addresses() {
    for (ip, want) in [
        ("192.0.2.123", "192.0.0.0"),
        ("2001:db8:abcd:1234::1", "2001:db8:abcd::"),
        ("::ffff:192.0.2.123", "192.0.0.0"),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(anonymize_ip(ip), want.parse::<IpAddr>().unwrap());
    }
}

#[test]
fn memory_keeps_the_newest_entries() {
    let log = log(2, false, &[]);
    add(&log, "first.example", "", 0, false);
    add(&log, "second.example", "", 3, true);
    add(&log, "third.example", "", 3, true);

    assert_eq!(hosts(&log, ""), ["third.example", "second.example"]);
    assert_eq!(
        hosts(&log, "reason=FilteredBlackList&search=SECOND"),
        ["second.example"]
    );
}

#[test]
fn add_asks_for_one_flush_and_search_reads_the_file() {
    let log = log(2, true, &[]);
    assert!(!add(&log, "first.example", "", 0, false));
    assert!(add(&log, "second.example", "", 0, false));
    // The flush is already asked for.
    assert!(!add(&log, "third.example", "", 0, false));
    log.flush().unwrap();

    assert_eq!(hosts(&log, ""), ["third.example", "second.example"]);
    log.clear();
    assert!(hosts(&log, "").is_empty());
}

#[test]
fn ignored_hosts_and_clients_are_not_logged() {
    let log = log(4, false, &["||example.test^"]);

    assert!(!log.should_log(b"child.example.test", &[]));
    assert!(!log.should_log(b"public.example", &["private-id"]));
    assert!(log.should_log(b"public.example", &["other"]));
}

#[test]
fn statuses_and_client_names_apply_to_the_files() {
    let log = log(0, true, &[]);
    let entries: Vec<LogEntry> = [
        ("blocked-no-flag.example", 3, false, ""),
        ("filtered-not-found.example", 0, true, ""),
        ("allowlisted.example", 1, false, ""),
        ("blocked.example", 3, true, ""),
        ("service.example", 8, true, ""),
        ("payload.example", 0, false, "device-main"),
        ("private.example", 0, false, "private-id"),
    ]
    .iter()
    .zip(1..)
    .map(|(&(host, reason, is_filtered, client_id), i)| {
        let mut e = entry(i, host);
        e.result.reason = reason;
        e.result.is_filtered = is_filtered;
        e.client_id = client_id.to_owned();

        e
    })
    .collect();
    write(&log.path(), &entries);

    assert_eq!(
        hosts(&log, "response_status=blocked"),
        ["service.example", "blocked.example"]
    );
    assert_eq!(
        hosts(&log, "response_status=filtered"),
        [
            "service.example",
            "blocked.example",
            "allowlisted.example",
            "filtered-not-found.example"
        ]
    );
    assert_eq!(
        hosts(&log, "search=client-device-main"),
        ["payload.example"]
    );
    assert!(hosts(&log, "search=private").is_empty());
}

/// Go finds the record with that time and reads the one before it.  A time
/// between two records of one file finds nothing.
#[test]
fn older_than_follows_the_go_file_seek() {
    let log = log(0, true, &[]);
    write(&log.rotated_path(), &[entry(1, "one"), entry(2, "two")]);
    write(&log.path(), &[entry(3, "three"), entry(4, "four")]);
    let older = |time: &str| hosts(&log, &format!("older_than=1970-01-01T00:00:0{time}Z"));

    assert_eq!(older("2"), ["one"]);
    assert_eq!(older("4"), ["three", "two", "one"]);
    assert_eq!(older("2.5"), ["two", "one"]);
    assert!(older("1.5").is_empty());
    assert!(older("3.5").is_empty());
}

#[test]
fn bad_parameters_and_pagination() {
    for bad in [
        "reason=invalid",
        "response_status=invalid",
        "older_than=not-a-time",
    ] {
        assert!(SearchParams::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    let log = log(0, true, &[]);
    let entries: Vec<LogEntry> = (1..=501).map(|i| entry(i, &format!("h{i}"))).collect();
    write(&log.path(), &entries);

    assert_eq!(hosts(&log, "").len(), 500);
    assert_eq!(hosts(&log, "limit=100&offset=-1").len(), 100);
    assert_eq!(hosts(&log, "limit=-1000&offset=-1").len(), 500);
    assert_eq!(hosts(&log, "limit=2147483646&offset=2147483646").len(), 500);
    assert_eq!(hosts(&log, "limit=2&offset=1"), ["h500", "h499"]);
}

#[test]
fn scans_at_most_50000_records_without_pagination() {
    let log = log(0, true, &[]);
    let mut entries = vec![entry(1, "oldest-marker")];
    entries.extend((2..=50_101).map(|i| entry(i, "filler")));
    write(&log.path(), &entries);

    assert!(hosts(&log, "search=oldest-marker").is_empty());
    assert_eq!(
        hosts(&log, "search=oldest-marker&limit=10"),
        ["oldest-marker"]
    );
}

#[test]
fn rotates_when_the_first_record_is_older_than_the_interval() {
    let log = log(4, true, &[]);
    let now = SystemTime::now();
    add(&log, "old.example", "", 0, false);
    log.flush().unwrap();

    log.check_and_rotate(now).unwrap();
    assert!(!log.rotated_path().exists());
    log.check_and_rotate(now + 2 * DAY).unwrap();
    assert!(log.rotated_path().exists());

    add(&log, "new.example", "", 0, false);
    log.flush().unwrap();
    assert_eq!(hosts(&log, ""), ["new.example", "old.example"]);
}
