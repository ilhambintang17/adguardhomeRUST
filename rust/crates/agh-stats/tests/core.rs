use agh_stats::{ResultCode, Stats, StatsConfig, StatsEntry, StatsResponse};

#[test]
fn counts_queries_by_result_domain_client_and_upstream() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    );
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "ads.example".to_owned(),
        client: "192.0.2.10".to_owned(),
        result: ResultCode::Filtered,
        processing_time_micros: 7_000,
        upstreams: vec![("127.0.0.1:53".to_owned(), 5_000, false, false)],
    });

    let result = stats.snapshot(None);

    assert_eq!(result.num_dns_queries, 1);
    assert_eq!(result.num_blocked_filtering, 1);
    assert_eq!(result.top_blocked_domains, [("ads.example".to_owned(), 1)]);
    assert_eq!(result.top_clients, [("192.0.2.10".to_owned(), 1)]);
    assert_eq!(
        result.top_upstreams_responses,
        [("127.0.0.1:53".to_owned(), 1)]
    );
}

#[test]
fn ignored_inputs_and_recent_window_match_the_go_contract() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: vec!["ignored.example".to_owned()],
            ignored_client_ids: vec!["no-stats".to_owned()],
        },
        500_000,
    );
    assert!(!stats.should_count("ignored.example", &[]));
    assert!(!stats.should_count("ok.example", &["no-stats".to_owned()]));
    assert!(stats.should_count("ok.example", &[]));

    stats.update(StatsEntry {
        unit_id: 499_999,
        domain: "older.example".to_owned(),
        client: "192.0.2.10".to_owned(),
        result: ResultCode::NotFiltered,
        processing_time_micros: 2_000,
        upstreams: Vec::new(),
    });
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "recent.example".to_owned(),
        client: "192.0.2.11".to_owned(),
        result: ResultCode::NotFiltered,
        processing_time_micros: 3_000,
        upstreams: Vec::new(),
    });

    let recent = stats.snapshot(Some(1));
    assert_eq!(recent.num_dns_queries, 1);
    assert_eq!(
        recent.top_queried_domains,
        [("recent.example".to_owned(), 1)]
    );
    assert_eq!(recent.dns_queries, [1]);
}

#[test]
fn large_deterministic_update_count_is_exact() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    );
    for _ in 0..12_000 {
        stats.update(StatsEntry {
            unit_id: 500_000,
            domain: "bulk.example".to_owned(),
            client: "192.0.2.12".to_owned(),
            result: ResultCode::NotFiltered,
            processing_time_micros: 100,
            upstreams: Vec::new(),
        });
    }
    assert_eq!(stats.snapshot(None).num_dns_queries, 12_000);
}

#[test]
fn daily_rollup_includes_all_24_hours_when_current_hour_is_midnight() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 192,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        499_992,
    );
    for unit_id in [499_801, 499_992] {
        stats.update(StatsEntry {
            unit_id,
            domain: "boundary.example".to_owned(),
            client: "192.0.2.44".to_owned(),
            result: ResultCode::NotFiltered,
            processing_time_micros: 1,
            upstreams: Vec::new(),
        });
    }

    let result = stats.snapshot(None);
    assert_eq!(result.time_units, "days");
    assert_eq!(result.num_dns_queries, 2);
    assert_eq!(result.dns_queries.first(), Some(&1));
    assert_eq!(result.dns_queries.last(), Some(&1));
    assert_eq!(result.dns_queries.iter().sum::<u64>(), 2);
}

#[test]
fn average_processing_time_skips_units_whose_integer_mean_is_zero() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    );
    for (unit_id, duration) in [(499_999, 0), (500_000, 10)] {
        stats.update(StatsEntry {
            unit_id,
            domain: "latency.example".to_owned(),
            client: "192.0.2.45".to_owned(),
            result: ResultCode::NotFiltered,
            processing_time_micros: duration,
            upstreams: Vec::new(),
        });
    }

    assert_eq!(stats.snapshot(None).avg_processing_time, 10.0 * 1e-6);
}

#[test]
fn invalid_empty_domain_or_client_entries_are_ignored() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    );
    for (domain, client) in [("", "192.0.2.46"), ("valid.example", "")] {
        stats.update(StatsEntry {
            unit_id: 500_000,
            domain: domain.to_owned(),
            client: client.to_owned(),
            result: ResultCode::NotFiltered,
            processing_time_micros: 5,
            upstreams: Vec::new(),
        });
    }

    assert_eq!(stats.snapshot(None).num_dns_queries, 0);
}

#[test]
fn monthly_oracle_case_matches_go_aggregate_and_recent_window() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 720,
            ignored_domains: vec!["ignored.example".to_owned()],
            ignored_client_ids: vec!["no-stats".to_owned()],
        },
        499_281,
    );
    stats.update(StatsEntry {
        unit_id: 499_281,
        domain: "ads.month.example".to_owned(),
        client: "192.0.2.10".to_owned(),
        result: ResultCode::Filtered,
        processing_time_micros: 7_000,
        upstreams: vec![("127.0.0.1:53".to_owned(), 5_000, false, false)],
    });
    stats.update(StatsEntry {
        unit_id: 499_952,
        domain: "mid.month.example".to_owned(),
        client: "192.0.2.13".to_owned(),
        result: ResultCode::NotFiltered,
        processing_time_micros: 3_000,
        upstreams: Vec::new(),
    });
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "ok.month.example".to_owned(),
        client: "192.0.2.11".to_owned(),
        result: ResultCode::NotFiltered,
        processing_time_micros: 11_000,
        upstreams: vec![
            ("127.0.0.1:53".to_owned(), 9_000, true, false),
            ("127.0.0.2:53".to_owned(), 13_000, false, true),
        ],
    });

    let monthly = stats.snapshot(None);
    assert_eq!(monthly.num_dns_queries, 3);
    assert_eq!(monthly.num_blocked_filtering, 1);
    assert_eq!(monthly.avg_processing_time, 0.006999999999999999);
    assert_eq!(monthly.time_units, "days");
    assert_eq!(monthly.dns_queries.len(), 30);
    assert_eq!(monthly.dns_queries[27], 1);
    assert_eq!(monthly.dns_queries[29], 1);
    assert_eq!(monthly.dns_queries.iter().sum::<u64>(), 2);
    assert_eq!(
        monthly.top_blocked_domains,
        [("ads.month.example".to_owned(), 1)]
    );
    assert_eq!(
        monthly.top_upstreams_responses,
        [("127.0.0.1:53".to_owned(), 1)]
    );
    assert_eq!(
        monthly.top_upstreams_avg_time,
        [("127.0.0.1:53".to_owned(), 0.005)]
    );

    let recent = stats.snapshot(Some(24));
    assert_eq!(recent.num_dns_queries, 1);
    assert_eq!(recent.avg_processing_time, 0.011);
    assert_eq!(
        recent.top_queried_domains,
        [("ok.month.example".to_owned(), 1)]
    );
    assert_eq!(recent.dns_queries.len(), 24);
    assert_eq!(recent.dns_queries[23], 1);
    assert!(recent.top_upstreams_responses.is_empty());
}

#[test]
fn reset_matches_checked_in_go_golden_response() {
    let mut stats = Stats::new(
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    );
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "reset.example".to_owned(),
        client: "192.0.2.12".to_owned(),
        result: ResultCode::Filtered,
        processing_time_micros: 1_000,
        upstreams: Vec::new(),
    });
    let before_reset = stats.snapshot(None);
    assert_eq!(before_reset.num_dns_queries, 1);
    assert_eq!(before_reset.num_blocked_filtering, 1);

    stats.reset().unwrap_or_else(|error| panic!("{error}"));

    // This complete expected response is the `stats_reset` golden.jsonl row 2,
    // steps[3].ok response, after its update/reset sequence.
    let expected = StatsResponse {
        time_units: "hours".to_owned(),
        num_dns_queries: 0,
        num_blocked_filtering: 0,
        num_replaced_safebrowsing: 0,
        num_replaced_safesearch: 0,
        num_replaced_parental: 0,
        avg_processing_time: 0.0,
        top_queried_domains: Vec::new(),
        top_clients: Vec::new(),
        top_blocked_domains: Vec::new(),
        top_upstreams_responses: Vec::new(),
        top_upstreams_avg_time: Vec::new(),
        dns_queries: vec![0; 24],
        blocked_filtering: vec![0; 24],
        replaced_safebrowsing: vec![0; 24],
        replaced_parental: vec![0; 24],
    };
    assert_eq!(stats.snapshot(Some(24)), expected);
}

#[test]
fn writes_and_reopens_go_gob_units_in_bbolt() {
    let path = std::env::temp_dir().join(format!(
        "agh-stats-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    let _ = std::fs::remove_file(&path);
    let config = StatsConfig {
        enabled: true,
        limit_hours: 24,
        ignored_domains: Vec::new(),
        ignored_client_ids: Vec::new(),
    };
    let mut stats =
        Stats::open(&path, config.clone(), 500_000).unwrap_or_else(|error| panic!("{error}"));
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "persisted.example".to_owned(),
        client: "192.0.2.20".to_owned(),
        result: ResultCode::Filtered,
        processing_time_micros: 7_000,
        upstreams: vec![("127.0.0.1:53".to_owned(), 5_000, false, false)],
    });
    stats.close().unwrap_or_else(|error| panic!("{error}"));
    drop(stats);

    let mut reopened =
        Stats::open(&path, config, 500_000).unwrap_or_else(|error| panic!("{error}"));
    let result = reopened.snapshot(None);
    assert_eq!(result.num_dns_queries, 1);
    assert_eq!(result.num_blocked_filtering, 1);
    assert_eq!(
        result.top_blocked_domains,
        [("persisted.example".to_owned(), 1)]
    );
    reopened.close().unwrap_or_else(|error| panic!("{error}"));
    drop(reopened);
    let _ = std::fs::remove_file(path);
}

#[test]
fn reads_stats_db_fixture_written_by_go() {
    const GO_STATS_DB: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../oracle/stats/testdata/go-stats.db"
    ));
    let path = std::env::temp_dir().join(format!(
        "agh-stats-go-fixture-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    std::fs::write(&path, GO_STATS_DB).unwrap_or_else(|error| panic!("{error}"));
    let config = StatsConfig {
        enabled: true,
        limit_hours: 24,
        ignored_domains: Vec::new(),
        ignored_client_ids: Vec::new(),
    };
    let mut stats = Stats::open(&path, config, 500_000).unwrap_or_else(|error| panic!("{error}"));
    let result = stats.snapshot(None);
    assert_eq!(result.num_dns_queries, 1);
    assert_eq!(result.num_blocked_filtering, 1);
    assert_eq!(
        result.top_blocked_domains,
        [("go-written.example".to_owned(), 1)]
    );
    assert_eq!(result.top_clients, [("192.0.2.77".to_owned(), 1)]);
    assert_eq!(result.avg_processing_time, 12_000.0 * 1e-6);

    stats.close().unwrap_or_else(|error| panic!("{error}"));
    drop(stats);
    let _ = std::fs::remove_file(path);
}

#[test]
fn reads_checked_in_stats_db_fixture_written_by_rust() {
    const RUST_STATS_DB: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../oracle/stats/testdata/rust-stats.db"
    ));
    let path = std::env::temp_dir().join(format!(
        "agh-stats-rust-fixture-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    std::fs::write(&path, RUST_STATS_DB).unwrap_or_else(|error| panic!("{error}"));
    let config = StatsConfig {
        enabled: true,
        limit_hours: 24,
        ignored_domains: Vec::new(),
        ignored_client_ids: Vec::new(),
    };
    let mut stats = Stats::open(&path, config, 500_000).unwrap_or_else(|error| panic!("{error}"));
    let result = stats.snapshot(None);
    assert_eq!(result.num_dns_queries, 1);
    assert_eq!(result.num_blocked_filtering, 1);
    assert_eq!(
        result.top_blocked_domains,
        [("rust-written.example".to_owned(), 1)]
    );
    assert_eq!(result.top_clients, [("192.0.2.88".to_owned(), 1)]);
    assert_eq!(result.avg_processing_time, 16_000.0 * 1e-6);

    stats.close().unwrap_or_else(|error| panic!("{error}"));
    drop(stats);
    let _ = std::fs::remove_file(path);
}
