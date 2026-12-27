use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_querylog::{
    ClientInfo, ClientLookup, FileQueryLog, LogEntry, QueryLog, QueryLogConfig, SearchParams,
    anonymize_ip,
};

fn test_ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{error}"))
}

struct TestClients;

impl ClientLookup for TestClients {
    fn find_client(&self, client_id: &str, _: &str) -> Option<ClientInfo> {
        match client_id {
            "device-main" => Some(ClientInfo {
                name: "client-device-main".to_owned(),
                ignore_query_log: false,
            }),
            "private-id" => Some(ClientInfo {
                name: "private device".to_owned(),
                ignore_query_log: true,
            }),
            _ => None,
        }
    }
}

#[test]
fn anonymizes_ipv4_ipv6_and_v4_mapped_addresses() {
    assert_eq!(
        anonymize_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 123))),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0))
    );
    assert_eq!(
        anonymize_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1,
        ))),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0, 0, 0, 0, 0))
    );
    assert_eq!(
        anonymize_ip(IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 123,
        ]))),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0))
    );
}

#[test]
fn memory_only_query_log_keeps_newest_entries_and_searches_reason() {
    let mut log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: false,
        mem_size: 2,
    });
    log.add("first.example", "192.0.2.1", "", "NotFilteredNotFound", 1);
    log.add("second.example", "192.0.2.2", "", "FilteredBlackList", 2);
    log.add("third.example", "192.0.2.3", "", "FilteredBlackList", 3);

    let result = log.search(&SearchParams {
        reason: Some("FilteredBlackList".to_owned()),
        limit: 10,
        ..SearchParams::default()
    });

    assert_eq!(result.entries.len(), 2);
    assert_eq!(result.entries[0].host, "third.example");
    assert_eq!(result.entries[1].host, "second.example");
}

#[test]
fn term_search_matches_client_id_and_older_than_is_exclusive() {
    let mut log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: false,
        mem_size: 4,
    });
    log.add(
        "alpha.example",
        "192.0.2.1",
        "device-a",
        "NotFilteredNotFound",
        10,
    );
    log.add(
        "beta.example",
        "192.0.2.2",
        "device-b",
        "NotFilteredNotFound",
        20,
    );

    let result = log.search(&SearchParams {
        term: Some("DEVICE-A".to_owned()),
        older_than: Some(11),
        limit: 10,
        ..SearchParams::default()
    });

    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.entries[0].host, "alpha.example");
    assert_eq!(result.oldest, Some(10));
}

#[test]
fn ignored_hosts_and_client_ids_suppress_logging() {
    let log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: false,
        mem_size: 4,
    });
    let ids = vec!["private-client".to_owned()];

    assert!(!log.should_log(
        "child.example.test",
        &[],
        &["||example.test^".to_owned()],
        &[]
    ));
    assert!(!log.should_log("public.example", &ids, &[], &["private-client".to_owned()]));
    assert!(log.should_log("public.example", &[], &[], &[]));
}

#[test]
fn default_search_limit_matches_go_default() {
    let mut log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: false,
        mem_size: 501,
    });
    for time in 0..501 {
        log.add(
            format!("host-{time}.example"),
            "192.0.2.1",
            "",
            "NotFilteredNotFound",
            time,
        );
    }

    let result = log.search(&SearchParams::default());
    assert_eq!(result.entries.len(), 500);
    assert_eq!(result.entries[0].time, 500);
    assert_eq!(result.oldest, Some(1));
}

#[test]
fn decodes_legacy_go_query_log_reason_and_timestamp() {
    let entry = test_ok(LogEntry::from_go_json(
        r#"{"IP":"192.0.2.1","T":"2099-01-01T00:00:00Z","QH":"legacy.example","QT":"A","QC":"IN","Result":{"IPList":["127.0.0.1","127.0.0.2","::1"],"Reason":10},"Elapsed":1000}"#,
    ));

    assert_eq!(entry.host, "legacy.example");
    assert_eq!(entry.client_ip, "192.0.2.1");
    assert_eq!(entry.reason, "RewriteEtcHosts");
    assert_eq!(entry.time, 4_070_908_800_000_000_000);
}

#[test]
fn preserves_go_is_filtered_flag_across_file_round_trip() {
    let entry = test_ok(LogEntry::from_go_json(
        r#"{"IP":"192.0.2.1","T":"2099-01-01T00:00:00Z","QH":"filtered.example","Result":{"Reason":3,"IsFiltered":true}}"#,
    ));
    assert!(entry.is_filtered);

    let path = std::env::temp_dir().join(format!(
        "agh-querylog-filter-flag-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let files = FileQueryLog::new(&path);
    test_ok(files.append(&entry));
    let reread = test_ok(files.search(&[], &SearchParams::default()));
    assert_eq!(reread.entries, [entry]);
    test_ok(files.clear());
}

#[test]
fn parses_http_search_criteria_and_go_parameter_fallbacks() {
    let params = test_ok(SearchParams::parse_query(
        "search=%22blocked.example%22&reason=FilteredBlackList&reason=RewriteEtcHosts&limit=10&offset=2",
    ));
    assert!(params.strict);
    assert_eq!(params.term.as_deref(), Some("blocked.example"));
    assert_eq!(params.reasons, ["FilteredBlackList", "RewriteEtcHosts"]);
    assert_eq!(params.limit, 10);
    assert_eq!(params.offset, 2);
    assert_eq!(params.max_file_scan_entries, 0);

    let fallback = test_ok(SearchParams::parse_query("limit=-1&offset=2"));
    assert_eq!(fallback.limit, 500);
    assert_eq!(fallback.offset, 2);
    assert_eq!(fallback.max_file_scan_entries, 0);
    assert!(SearchParams::parse_query("reason=invalid-reason").is_err());
    assert!(SearchParams::parse_query("response_status=invalid-status").is_err());
    assert!(SearchParams::parse_query("older_than=not-a-time").is_err());
}

#[test]
fn pagination_edge_cases_match_go_fallbacks() {
    // Keep these cases aligned with internal/querylog/http_internal_test.go's
    // TestQuerylog_ParseSearchParams_pagination table.
    let cases = [
        ("negative_offset", "limit=100&offset=-1", 100, 0, 0),
        ("both_negative", "limit=-1000&offset=-1", 500, 0, 50_000),
        (
            "max_int_overflow",
            "limit=2147483648&offset=2147483648",
            500,
            0,
            50_000,
        ),
        (
            "limit_offset_sum_overflow",
            "limit=2147483646&offset=2147483646",
            500,
            0,
            50_000,
        ),
    ];

    for (name, query, want_limit, want_offset, want_file_scan_limit) in cases {
        let params = test_ok(SearchParams::parse_query(query));
        assert_eq!(params.limit, want_limit, "{name}: limit");
        assert_eq!(params.offset, want_offset, "{name}: offset");
        assert_eq!(
            params.max_file_scan_entries, want_file_scan_limit,
            "{name}: file scan limit"
        );
    }
}

#[test]
fn legacy_response_status_criterion_filters_by_go_reason_groups() {
    let mut log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: false,
        mem_size: 3,
    });
    for (time, host, client_ip, reason, is_filtered) in [
        (1, "blocked.example", "192.0.2.1", "FilteredBlackList", true),
        (2, "parental.example", "192.0.2.2", "FilteredParental", true),
        (3, "rewrite.example", "192.0.2.3", "RewriteRule", false),
    ] {
        log.add_entry(LogEntry {
            time,
            host: host.to_owned(),
            client_ip: client_ip.to_owned(),
            client_id: String::new(),
            client_name: String::new(),
            reason: reason.to_owned(),
            is_filtered,
        });
    }

    let status = test_ok(SearchParams::parse_query(
        "response_status=blocked&limit=10",
    ));
    let result = log.search(&status);
    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.entries[0].host, "blocked.example");
}

#[test]
fn response_status_and_client_name_use_resolved_go_entry_fields() {
    let path = std::env::temp_dir().join(format!(
        "agh-querylog-status-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let files = FileQueryLog::new(&path);
    let entries = [
        (
            "blocked-no-flag.example",
            "FilteredBlackList",
            false,
            "no-flag",
        ),
        (
            "filtered-not-found.example",
            "NotFilteredNotFound",
            true,
            "filtered",
        ),
        (
            "allowlisted.example",
            "NotFilteredWhiteList",
            false,
            "allow",
        ),
        ("blocked.example", "FilteredBlackList", true, "blocked"),
        ("service.example", "FilteredBlockedService", true, "service"),
        (
            "payload.example",
            "NotFilteredNotFound",
            false,
            "device-main",
        ),
        (
            "private.example",
            "NotFilteredNotFound",
            false,
            "private-id",
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (host, reason, is_filtered, client_id))| LogEntry {
        time: index as i64 + 1,
        host: host.to_owned(),
        client_ip: format!("192.0.2.{}", index + 1),
        client_id: client_id.to_owned(),
        client_name: String::new(),
        reason: reason.to_owned(),
        is_filtered,
    })
    .collect::<Vec<_>>();
    test_ok(files.append_all(&entries));

    let blocked = test_ok(files.search(
        &[],
        &test_ok(SearchParams::parse_query(
            "response_status=blocked&limit=10",
        )),
    ));
    assert_eq!(
        blocked
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<Vec<_>>(),
        ["service.example", "blocked.example"]
    );

    let filtered = test_ok(files.search(
        &[],
        &test_ok(SearchParams::parse_query(
            "response_status=filtered&limit=10",
        )),
    ));
    assert_eq!(
        filtered
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<Vec<_>>(),
        [
            "service.example",
            "blocked.example",
            "allowlisted.example",
            "filtered-not-found.example"
        ]
    );

    let by_client_name = test_ok(files.search_with_client_lookup(
        &[],
        &test_ok(SearchParams::parse_query(
            "search=client-device-main&limit=10",
        )),
        &TestClients,
    ));
    assert_eq!(
        by_client_name
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<Vec<_>>(),
        ["payload.example"]
    );
    let hidden_client = test_ok(files.search_with_client_lookup(
        &[],
        &test_ok(SearchParams::parse_query("search=private&limit=10")),
        &TestClients,
    ));
    assert!(hidden_client.entries.is_empty());
    test_ok(files.clear());
}

#[test]
fn older_than_exact_and_between_rows_returns_older_rows() {
    let path = std::env::temp_dir().join(format!(
        "agh-querylog-older-than-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let active = FileQueryLog::new(&path);
    let rotated_path = std::path::PathBuf::from(format!("{}.1", path.display()));
    let _ = std::fs::remove_file(&rotated_path);
    let rotated = FileQueryLog::new(&rotated_path);
    let make_entry = |time, host: &str| LogEntry {
        time,
        host: host.to_owned(),
        client_ip: "192.0.2.1".to_owned(),
        client_id: String::new(),
        client_name: String::new(),
        reason: "NotFilteredNotFound".to_owned(),
        is_filtered: false,
    };
    test_ok(rotated.append_all(&[
        make_entry(1_000_000_000, "rotated-one.example"),
        make_entry(2_000_000_000, "rotated-two.example"),
    ]));
    test_ok(active.append_all(&[
        make_entry(3_000_000_000, "active-three.example"),
        make_entry(4_000_000_000, "active-four.example"),
    ]));

    let result = test_ok(active.search(
        &[],
        &SearchParams {
            older_than: Some(2_000_000_000),
            limit: 10,
            ..SearchParams::default()
        },
    ));
    assert_eq!(
        result
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<Vec<_>>(),
        ["rotated-one.example"]
    );
    let between_rows = test_ok(active.search(
        &[],
        &SearchParams {
            older_than: Some(2_500_000_000),
            limit: 10,
            ..SearchParams::default()
        },
    ));
    assert_eq!(
        between_rows
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<Vec<_>>(),
        ["rotated-two.example", "rotated-one.example"]
    );
    test_ok(active.clear());
    test_ok(rotated.clear());
}

#[test]
fn file_query_log_rotates_and_searches_active_before_previous_file() {
    let path = std::env::temp_dir().join(format!(
        "agh-querylog-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let files = FileQueryLog::new(&path);
    test_ok(files.append_all(&[
        LogEntry {
            time: 0,
            host: "old.example".to_owned(),
            client_ip: "192.0.2.1".to_owned(),
            client_id: String::new(),
            client_name: String::new(),
            reason: "NotFilteredNotFound".to_owned(),
            is_filtered: false,
        },
        LogEntry {
            time: 20_000_000_000,
            host: "latest-before-rotate.example".to_owned(),
            client_ip: "192.0.2.2".to_owned(),
            client_id: String::new(),
            client_name: String::new(),
            reason: "NotFilteredNotFound".to_owned(),
            is_filtered: false,
        },
    ]));
    assert!(test_ok(
        files.rotate_if_due(10_800_000_000_000, 3_600_000_000_000)
    ));
    test_ok(files.append_all(&[LogEntry {
        time: 10_801_000_000_000,
        host: "new.example".to_owned(),
        client_ip: "192.0.2.3".to_owned(),
        client_id: String::new(),
        client_name: String::new(),
        reason: "NotFilteredNotFound".to_owned(),
        is_filtered: false,
    }]));

    let result = test_ok(files.search(
        &[],
        &SearchParams {
            limit: 10,
            ..SearchParams::default()
        },
    ));
    let hosts: Vec<_> = result
        .entries
        .iter()
        .map(|entry| entry.host.as_str())
        .collect();
    assert_eq!(
        hosts,
        ["new.example", "latest-before-rotate.example", "old.example"]
    );

    test_ok(files.clear());
}

#[test]
fn querylog_batch_flush_and_search_include_file_records() {
    let path = std::env::temp_dir().join(format!(
        "agh-querylog-batch-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let files = FileQueryLog::new(&path);
    let mut log = QueryLog::new(QueryLogConfig {
        enabled: true,
        file_enabled: true,
        mem_size: 2,
    });
    test_ok(log.add_and_flush(
        &files,
        "first.example",
        "192.0.2.1",
        "",
        "NotFilteredNotFound",
        1,
    ));
    assert_eq!(log.search(&SearchParams::default()).entries.len(), 1);
    test_ok(log.add_and_flush(
        &files,
        "second.example",
        "192.0.2.2",
        "",
        "NotFilteredNotFound",
        2,
    ));
    assert!(log.search(&SearchParams::default()).entries.is_empty());

    let result = test_ok(log.search_with_files(&files, &SearchParams::default()));
    assert_eq!(result.entries.len(), 2);
    assert_eq!(result.entries[0].host, "second.example");
    assert_eq!(result.entries[1].host, "first.example");
    test_ok(files.clear());
}

#[test]
fn default_file_scan_cap_counts_nonmatching_records() {
    const FILLERS: usize = 50_100;
    let path = std::env::temp_dir().join(format!(
        "agh-querylog-scan-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let files = FileQueryLog::new(&path);
    let mut entries = Vec::with_capacity(FILLERS + 1);
    entries.push(LogEntry {
        time: 0,
        host: "oldest-marker.example".to_owned(),
        client_ip: "192.0.2.1".to_owned(),
        client_id: String::new(),
        client_name: String::new(),
        reason: "NotFilteredNotFound".to_owned(),
        is_filtered: false,
    });
    entries.extend((0..FILLERS).map(|index| LogEntry {
        time: (index as i64 + 1) * 1_000_000_000,
        host: format!("filler-{index:05}.example"),
        client_ip: "192.0.2.1".to_owned(),
        client_id: String::new(),
        client_name: String::new(),
        reason: "NotFilteredNotFound".to_owned(),
        is_filtered: false,
    }));
    test_ok(files.append_all(&entries));

    let default_params = test_ok(SearchParams::parse_query("search=oldest-marker"));
    assert!(
        test_ok(files.search(&[], &default_params))
            .entries
            .is_empty()
    );
    let recent_params = test_ok(SearchParams::parse_query("search=filler-50099"));
    let recent = test_ok(files.search(&[], &recent_params));
    assert_eq!(recent.entries[0].host, "filler-50099.example");
    let uncapped_params = test_ok(SearchParams::parse_query("search=oldest-marker&limit=10"));
    let uncapped = test_ok(files.search(&[], &uncapped_params));
    assert_eq!(uncapped.entries[0].host, "oldest-marker.example");

    test_ok(files.clear());
}
