#![expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]

use agh_urlfilter::{DnsEngine, DnsRequest, RuleList};

fn engine(lists: &[(u64, &str)]) -> DnsEngine {
    DnsEngine::new(
        lists
            .iter()
            .map(|(id, text)| RuleList::new(*id, text.as_bytes().to_vec())),
    )
    .unwrap()
}

#[test]
fn hostname_rules_and_hosts_families() {
    let e = engine(&[(
        1,
        "||example.org^\n||example2.org/*\n||example3.org|\n\
         0.0.0.0 v4.com\n127.0.0.1 v4.com\n:: v6.com\n\
         127.0.0.1 v4and6.com\n127.0.0.2 v4and6.com\n::1 v4and6.com\n::2 v4and6.com",
    )]);
    assert_eq!(e.rules_count(), 10);
    for host in [b"example.org".as_slice(), b"example2.org", b"example3.org"] {
        let result = e.match_request(&DnsRequest::new(host));
        assert!(result.matched());
        assert!(result.network_rule.is_some());
    }

    for (host, v4, v6) in [
        (b"v4.com".as_slice(), 2, 0),
        (b"v6.com".as_slice(), 0, 1),
        (b"v4and6.com".as_slice(), 2, 2),
        (b"example.net".as_slice(), 0, 0),
    ] {
        let result = e.match_request(&DnsRequest::new(host));
        assert_eq!(result.matched(), v4 + v6 != 0);
        assert_eq!(result.host_rules_v4.len(), v4);
        assert_eq!(result.host_rules_v6.len(), v6);
    }
}

#[test]
fn network_allow_overrides_hosts() {
    let e = engine(&[(1, "@@||example.org^\n127.0.0.1 example.org")]);
    let result = e.match_request(&DnsRequest::new(b"example.org"));
    assert!(result.matched());
    assert!(result.network_rule.unwrap().is_allow());
    assert!(result.host_rules_v4.is_empty());
    assert!(result.host_rules_v6.is_empty());
}

#[test]
fn shortcut_collisions_change_rewrite_order() {
    let first = "||ads.com^$dnsrewrite=192.0.2.1";
    let second = "||ads.com^$dnsrewrite=192.0.2.2";
    let e = engine(&[(1, &format!("{first}\n{second}"))]);
    let result = e.match_request(&DnsRequest::new(b"ads.com"));
    assert!(!result.matched());
    let rewrites: Vec<_> = result
        .dns_rewrites()
        .iter()
        .map(|rule| rule.text())
        .collect();
    assert_eq!(rewrites, [first.as_bytes(), second.as_bytes()]);

    let e = engine(&[(1, &format!("||ads.cxx^\n{first}\n{second}"))]);
    let result = e.match_request(&DnsRequest::new(b"ads.com"));
    let rewrites: Vec<_> = result
        .dns_rewrites()
        .iter()
        .map(|rule| rule.text())
        .collect();
    assert_eq!(rewrites, [second.as_bytes(), first.as_bytes()]);
}
