//! Ported from `internal/filtering/rewrite/*_test.go`, and the check of the
//! blocked-service catalogue against its generator.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

use agh_base::netip::Addr;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_MX};
use agh_filtering::rewrite::{DefaultStorage, Item};
use agh_urlfilter::{DnsRequest, DnsRewrite, RewriteValue};

fn storage(items: &[(&str, &str)]) -> DefaultStorage {
    let items = items.iter().map(|&(d, a)| Item::new(d, a)).collect();

    DefaultStorage::new(items, 1).unwrap()
}

fn matched(s: &DefaultStorage, host: &str, qtype: u16) -> Vec<DnsRewrite> {
    let request = DnsRequest {
        hostname: host.as_bytes(),
        rr_type: qtype,
        ..DnsRequest::default()
    };

    s.match_request(&request)
}

fn address(rr_type: u16, addr: &str) -> DnsRewrite {
    DnsRewrite {
        rr_type,
        value: RewriteValue::Address(Addr::try_parse(addr.as_bytes()).unwrap()),
        ..DnsRewrite::default()
    }
}

fn a(addr: &str) -> DnsRewrite {
    address(TYPE_A, addr)
}

fn aaaa(addr: &str) -> DnsRewrite {
    address(TYPE_AAAA, addr)
}

#[test]
fn add_list_and_remove() {
    let s = storage(&[]);
    assert!(s.list().is_empty());
    let item = Item::new("example.com", "answer.com");
    s.add(item.clone()).unwrap();
    assert_eq!(s.list(), std::slice::from_ref(&item));
    s.remove(&item).unwrap();
    assert!(s.list().is_empty());
}

#[test]
fn item_equality_matches_go() {
    let item = Item::new("example.org", "1.1.1.1");
    assert_eq!(item, Item::new("example.org", "1.1.1.1"));
    assert_ne!(item, Item::new("other", "other"));
}

#[test]
fn match_request() {
    let s = storage(&[
        ("somecname", "somehost.com"),
        ("somehost.com", "0.0.0.0"),
        ("host.com", "1.2.3.4"),
        ("host.com", "1.2.3.5"),
        ("host.com", "1:2:3::4"),
        ("www.host.com", "host.com"),
        ("*.host.com", "1.2.3.5"),
        ("a.host.com", "1.2.3.4"),
        ("*.host2.com", "host.com"),
        ("b.host.com", "somecname"),
        ("b.host3.com", "a.host3.com"),
        ("a.host3.com", "x.host.com"),
        ("*.hostboth.com", "1.2.3.6"),
        ("*.hostboth.com", "1234::5678"),
        ("BIGHOST.COM", "1.2.3.7"),
        ("*.issue4016.com", "sub.issue4016.com"),
    ]);
    let both = vec![a("1.2.3.4"), a("1.2.3.5")];
    let cname = DnsRewrite {
        new_cname: "sub.issue4016.com".into(),
        ..DnsRewrite::default()
    };

    for (name, host, qtype, want) in [
        ("not_found", "hoost.com", TYPE_A, vec![]),
        ("qtype", "www.host.com", TYPE_MX, vec![]),
        ("rewritten_a", "www.host.com", TYPE_A, both.clone()),
        (
            "rewritten_aaaa",
            "www.host.com",
            TYPE_AAAA,
            vec![aaaa("1:2:3::4")],
        ),
        ("wildcard", "abc.host.com", TYPE_A, vec![a("1.2.3.5")]),
        ("wildcard_cname", "www.host2.com", TYPE_A, both),
        ("two_cnames", "b.host.com", TYPE_A, vec![a("0.0.0.0")]),
        (
            "two_cnames_wildcard",
            "b.host3.com",
            TYPE_A,
            vec![a("1.2.3.5")],
        ),
        (
            "issue3343",
            "www.hostboth.com",
            TYPE_AAAA,
            vec![aaaa("1234::5678")],
        ),
        ("issue3351", "bighost.com", TYPE_A, vec![a("1.2.3.7")]),
        ("issue4008", "somehost.com", TYPE_HTTPS, vec![]),
        ("issue4016", "www.issue4016.com", TYPE_A, vec![cname]),
        ("issue4016_self", "sub.issue4016.com", TYPE_A, vec![]),
    ] {
        assert_eq!(matched(&s, host, qtype), want, "{name}");
    }
}

#[test]
fn levels_and_exceptions() {
    let s = storage(&[
        ("host.com", "1.1.1.1"),
        ("*.host.com", "2.2.2.2"),
        ("*.sub.host.com", "3.3.3.3"),
    ]);
    assert_eq!(matched(&s, "host.com", TYPE_A), [a("1.1.1.1")]);
    assert_eq!(matched(&s, "sub.host.com", TYPE_A), [a("2.2.2.2")]);

    let s = storage(&[
        ("*.host.com", "2.2.2.2"),
        ("sub.host.com", "sub.host.com"),
        ("*.sub.host.com", "*.sub.host.com"),
    ]);
    assert_eq!(matched(&s, "my.host.com", TYPE_A), [a("2.2.2.2")]);
    assert_eq!(matched(&s, "sub.host.com", TYPE_A), []);

    let s = storage(&[
        ("host.com", "1.2.3.4"),
        ("host.com", "AAAA"),
        ("host2.com", "::1"),
        ("host2.com", "A"),
        ("host3.com", "A"),
    ]);
    for (host, qtype, want) in [
        ("host.com", TYPE_A, vec![a("1.2.3.4")]),
        ("host.com", TYPE_AAAA, vec![]),
        ("host2.com", TYPE_A, vec![]),
        ("host2.com", TYPE_AAAA, vec![aaaa("::1")]),
        ("host3.com", TYPE_A, vec![]),
        ("host3.com", TYPE_AAAA, vec![]),
    ] {
        assert_eq!(matched(&s, host, qtype), want, "{host} {qtype}");
    }
}

#[test]
fn catalogue_is_generated_from_go() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let out = Command::new("go")
        .current_dir(root)
        .args(["run", "./rust/oracle/filtering/gencatalogue"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        include_str!("../src/catalogue.rs"),
        "run the generator again"
    );
}
