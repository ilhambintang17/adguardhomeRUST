use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_querylog::{QueryLog, QueryLogConfig, SearchParams, anonymize_ip};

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
