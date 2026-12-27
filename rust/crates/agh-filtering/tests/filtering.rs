//! Ported from the tests of `internal/filtering` and
//! `internal/filtering/safesearch`: the checks of hosts.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use agh_base::netip::Addr;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_PTR, TYPE_TXT};
use agh_filtering::hashprefix::{Config as HashConfig, HashPrefixChecker};
use agh_filtering::safesearch::{DefaultSafeSearch, SafeSearch, SafeSearchConfig};
use agh_filtering::{
    Config, DnsFilter, FilterResult, FilterYaml, LegacyRewrite, Reason, Settings, list_id,
    service_entry,
};
use agh_urlfilter::RewriteValue;
use common::{StubClient, StubUpstream, TempDir};

const SB_BLOCKED: &str = "wmconvirus.narod.ru";
const PC_BLOCKED: &str = "pornhub.com";

struct Env {
    filter: DnsFilter,
    _dir: TempDir,
}

/// `newForTest`: `rules` are the custom rules and `allow` an allow list.
fn env(configure: impl FnOnce(&mut Config), rules: &str, allow: &str) -> Env {
    let dir = TempDir::new();
    let mut conf = Config::new(dir.path(), Arc::new(StubClient::default()));
    conf.filtering_enabled = true;
    conf.protection_enabled = true;
    conf.rewrites_enabled = true;
    conf.user_rules = rules.split('\n').map(str::to_owned).collect();
    if !allow.is_empty() {
        std::fs::create_dir_all(dir.path().join("filters")).unwrap();
        let file = dir.path().join("filters/7.txt");
        std::fs::write(&file, allow).unwrap();
        conf.whitelist_filters = vec![FilterYaml::new(file.display().to_string(), "", 7, true)];
    }
    configure(&mut conf);

    let filter = DnsFilter::new(conf).unwrap();
    filter.enable_filters(false);

    Env { filter, _dir: dir }
}

fn settings() -> Settings {
    Settings {
        protection_enabled: true,
        filtering_enabled: true,
        ..Settings::default()
    }
}

fn addr(s: &str) -> Addr {
    Addr::try_parse(s.as_bytes()).unwrap()
}

fn addrs(list: &[&str]) -> Vec<Addr> {
    list.iter().map(|s| addr(s)).collect()
}

async fn check(env: &Env, host: &str, qtype: u16, setts: &Settings) -> FilterResult {
    env.filter.check_host(host, qtype, setts).await.unwrap()
}

fn rewrites(entries: &[(&str, &str, bool)]) -> Env {
    env(
        |conf| {
            conf.rewrites = entries
                .iter()
                .map(|&(d, a, on)| LegacyRewrite::new(d, a, on))
                .collect();
        },
        "",
        "",
    )
}

#[tokio::test]
async fn rewrites_table() {
    let env = rewrites(&[
        ("somecname", "somehost.com", true),
        ("somehost.com", "0.0.0.0", true),
        ("host.com", "1.2.3.4", true),
        ("host.com", "1.2.3.5", true),
        ("host.com", "1:2:3::4", true),
        ("www.host.com", "host.com", true),
        ("*.host.com", "1.2.3.5", true),
        ("a.host.com", "1.2.3.4", true),
        ("*.host2.com", "host.com", true),
        ("b.host.com", "somecname", true),
        ("b.host3.com", "a.host3.com", true),
        ("a.host3.com", "x.host.com", true),
        ("*.hostboth.com", "1.2.3.6", true),
        ("*.hostboth.com", "1234::5678", true),
        ("BIGHOST.COM", "1.2.3.7", true),
        ("*.issue4016.com", "sub.issue4016.com", true),
        ("*.sub.issue6226.com", "1.2.3.5", true),
        ("*.issue6226.com", "1.2.3.4", true),
        ("disabled.rewrite.test", "1.2.3.4", false),
    ]);

    use Reason::{NotFilteredNotFound as NotFound, Rewritten};
    let v4 = &["1.2.3.4", "1.2.3.5"][..];
    for (name, host, cname, ips, reason, qtype) in [
        ("not_found", "hoost.com", "", &[][..], NotFound, TYPE_A),
        (
            "rewritten_a",
            "www.host.com",
            "host.com",
            v4,
            Rewritten,
            TYPE_A,
        ),
        (
            "rewritten_aaaa",
            "www.host.com",
            "host.com",
            &["1:2:3::4"],
            Rewritten,
            TYPE_AAAA,
        ),
        (
            "wildcard_match",
            "abc.host.com",
            "",
            &["1.2.3.5"],
            Rewritten,
            TYPE_A,
        ),
        (
            "wildcard_override",
            "a.host.com",
            "",
            &["1.2.3.4"],
            Rewritten,
            TYPE_A,
        ),
        (
            "wildcard_cname",
            "www.host2.com",
            "host.com",
            v4,
            Rewritten,
            TYPE_A,
        ),
        (
            "two_cnames",
            "b.host.com",
            "somehost.com",
            &["0.0.0.0"],
            Rewritten,
            TYPE_A,
        ),
        (
            "two_cnames_wildcard",
            "b.host3.com",
            "x.host.com",
            &["1.2.3.5"],
            Rewritten,
            TYPE_A,
        ),
        (
            "issue3343",
            "www.hostboth.com",
            "",
            &["1234::5678"],
            Rewritten,
            TYPE_AAAA,
        ),
        (
            "issue3351",
            "bighost.com",
            "",
            &["1.2.3.7"],
            Rewritten,
            TYPE_A,
        ),
        ("issue4008", "somehost.com", "", &[], Rewritten, TYPE_HTTPS),
        (
            "issue4016",
            "www.issue4016.com",
            "sub.issue4016.com",
            &[],
            Rewritten,
            TYPE_A,
        ),
        (
            "issue4016_self",
            "sub.issue4016.com",
            "",
            &[],
            NotFound,
            TYPE_A,
        ),
        (
            "issue6226",
            "www.issue6226.com",
            "",
            &["1.2.3.4"],
            Rewritten,
            TYPE_A,
        ),
        (
            "issue6226_sub",
            "www.sub.issue6226.com",
            "",
            &["1.2.3.5"],
            Rewritten,
            TYPE_A,
        ),
        (
            "disabled",
            "disabled.rewrite.test",
            "",
            &[],
            NotFound,
            TYPE_A,
        ),
    ] {
        let r = check(&env, host, qtype, &settings()).await;
        assert_eq!(r.reason, reason, "{name}");
        if !cname.is_empty() {
            assert_eq!(r.canon_name, cname, "{name}");
        }
        assert_eq!(r.ip_list, addrs(ips), "{name}");
    }
}

#[tokio::test]
async fn rewrite_levels() {
    let env = rewrites(&[
        ("host.com", "1.1.1.1", true),
        ("*.host.com", "2.2.2.2", true),
        ("*.sub.host.com", "3.3.3.3", true),
    ]);
    for (host, want) in [
        ("host.com", "1.1.1.1"),
        ("sub.host.com", "2.2.2.2"),
        ("my.sub.host.com", "3.3.3.3"),
    ] {
        let r = check(&env, host, TYPE_A, &settings()).await;
        assert_eq!(r.reason, Reason::Rewritten, "{host}");
        assert_eq!(r.ip_list, addrs(&[want]), "{host}");
    }
}

#[tokio::test]
async fn rewrite_exceptions() {
    let env = rewrites(&[
        ("*.host.com", "2.2.2.2", true),
        ("sub.host.com", "sub.host.com", true),
        ("*.sub.host.com", "*.sub.host.com", true),
        ("host3.com", "A", true),
    ]);
    let r = check(&env, "my.host.com", TYPE_A, &settings()).await;
    assert_eq!(r.ip_list, addrs(&["2.2.2.2"]));
    for host in ["sub.host.com", "my.sub.host.com"] {
        let r = check(&env, host, TYPE_A, &settings()).await;
        assert_eq!(r.reason, Reason::NotFilteredNotFound, "{host}");
    }
    let r = check(&env, "host3.com", TYPE_AAAA, &settings()).await;
    assert_eq!((r.reason, r.ip_list), (Reason::Rewritten, Vec::new()));
}

#[tokio::test]
async fn rewrite_trailing_dot() {
    let env = rewrites(&[
        ("example.test.", "192.0.2.1", true),
        ("*.example.test.", "192.0.2.1", true),
    ]);
    for host in ["example.test", "sub.example.test"] {
        let want = FilterResult {
            reason: Reason::Rewritten,
            ip_list: addrs(&["192.0.2.1"]),
            ..FilterResult::default()
        };
        assert_eq!(check(&env, host, TYPE_A, &settings()).await, want);
    }
}

#[test]
fn dns_rewrite_rules() {
    let text = "\
|a-record^$dnsrewrite=127.0.0.1
|aaaa-record^$dnsrewrite=::1
|txt-record^$dnsrewrite=NOERROR;TXT;hello-world
|refused^$dnsrewrite=REFUSED
|mapped^$dnsrewrite=NOERROR;AAAA;::ffff:127.0.0.1
|a-records^$dnsrewrite=127.0.0.1
|a-records^$dnsrewrite=127.0.0.2
|aaaa-records^$dnsrewrite=::1
|aaaa-records^$dnsrewrite=::2
|disable-one^$dnsrewrite=127.0.0.1
|disable-one^$dnsrewrite=127.0.0.2
@@||disable-one^$dnsrewrite=127.0.0.1
|cname^$dnsrewrite=new-cname
|disable-cname^$dnsrewrite=127.0.0.1
|disable-cname^$dnsrewrite=new-cname
@@||disable-cname^$dnsrewrite=new-cname
|disable-cname-many^$dnsrewrite=127.0.0.1
|disable-cname-many^$dnsrewrite=new-cname-1
|disable-cname-many^$dnsrewrite=new-cname-2
@@||disable-cname-many^$dnsrewrite=new-cname-1
|disable-all^$dnsrewrite=127.0.0.1
|disable-all^$dnsrewrite=127.0.0.2
@@||disable-all^$dnsrewrite
|1.2.3.4.in-addr.arpa^$dnsrewrite=NOERROR;PTR;new-ptr
|1.2.3.5.in-addr.arpa^$dnsrewrite=NOERROR;PTR;new-ptr-with-dot.";
    let env = env(|_| {}, text, "");
    let setts = Settings {
        filtering_enabled: true,
        ..Settings::default()
    };
    let get = |host: &str, qtype| env.filter.check_host_rules(host, qtype, &setts);
    let ip = |s| RewriteValue::Address(addr(s));
    let text = |s: &str| RewriteValue::Text(s.into());

    for (host, qtype, want) in [
        ("a-record", TYPE_A, vec![ip("127.0.0.1")]),
        ("aaaa-record", TYPE_AAAA, vec![ip("::1")]),
        ("txt-record", TYPE_TXT, vec![text("hello-world")]),
        ("a-records", TYPE_A, vec![ip("127.0.0.1"), ip("127.0.0.2")]),
        ("aaaa-records", TYPE_AAAA, vec![ip("::1"), ip("::2")]),
        ("disable-one", TYPE_A, vec![ip("127.0.0.2")]),
        ("disable-cname", TYPE_A, vec![ip("127.0.0.1")]),
        ("mapped", TYPE_AAAA, vec![ip("::ffff:127.0.0.1")]),
        ("1.2.3.4.in-addr.arpa", TYPE_PTR, vec![text("new-ptr.")]),
        (
            "1.2.3.5.in-addr.arpa",
            TYPE_PTR,
            vec![text("new-ptr-with-dot.")],
        ),
    ] {
        let rewrite = get(host, qtype).dns_rewrite_result.unwrap();
        assert_eq!(rewrite.rcode, 0, "{host}");
        assert_eq!(rewrite.response[&qtype], want, "{host}");
    }

    let refused = get("refused", TYPE_A).dns_rewrite_result.unwrap();
    assert_eq!(refused.rcode, agh_dnsmsg::RCODE_REFUSED);
    assert_eq!(get("cname", TYPE_A).canon_name, "new-cname");
    let many = get("disable-cname-many", TYPE_A);
    assert_eq!(many.canon_name, "new-cname-2");
    assert_eq!(many.dns_rewrite_result, None);
    let all = get("disable-all", TYPE_A);
    assert!(all.canon_name.is_empty() && all.rules.is_empty());
}

#[tokio::test]
async fn hosts_files() {
    let data = "1.2.3.4 v4.host.example\n::1 v6.host.example\n\
        ::ffff:1.2.3.4 mapped.host.example\n4.3.2.1 v4.host.with-dup\n4.3.2.1 v4.host.with-dup\n";
    let storage = agh_base::hostsfile::DefaultStorage::from_readers([data.as_bytes()]).unwrap();
    let env = env(|conf| conf.etc_hosts = Some(Arc::new(storage)), "", "");
    let setts = Settings {
        filtering_enabled: true,
        ..Settings::default()
    };
    let ip = |s| vec![RewriteValue::Address(addr(s))];
    let name = |s: &str| vec![RewriteValue::Text(s.into())];
    let ptr_mapped = "4.0.3.0.2.0.1.0.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";

    for (host, qtype, rule, want) in [
        (
            "v4.host.example",
            TYPE_A,
            "1.2.3.4 v4.host.example",
            ip("1.2.3.4"),
        ),
        (
            "v6.host.example",
            TYPE_AAAA,
            "::1 v6.host.example",
            ip("::1"),
        ),
        (
            "mapped.host.example",
            TYPE_AAAA,
            "::ffff:1.2.3.4 mapped.host.example",
            ip("::ffff:1.2.3.4"),
        ),
        (
            "4.3.2.1.in-addr.arpa",
            TYPE_PTR,
            "1.2.3.4 v4.host.example",
            name("v4.host.example"),
        ),
        (
            ptr_mapped,
            TYPE_PTR,
            "::ffff:1.2.3.4 mapped.host.example",
            name("mapped.host.example"),
        ),
        (
            "v4.host.example",
            TYPE_AAAA,
            "1.2.3.4 v4.host.example",
            Vec::new(),
        ),
        ("v6.host.example", TYPE_A, "::1 v6.host.example", Vec::new()),
        (
            "v4.host.with-dup",
            TYPE_A,
            "4.3.2.1 v4.host.with-dup",
            ip("4.3.2.1"),
        ),
    ] {
        let r = check(&env, host, qtype, &setts).await;
        assert_eq!(r.rules.len(), 1, "{host}");
        assert_eq!(r.rules[0].text, rule, "{host}");
        assert_eq!(r.rules[0].filter_list_id, list_id::ETC_HOSTS, "{host}");
        assert_eq!(
            r.dns_rewrite_result.unwrap().response[&qtype],
            want,
            "{host}"
        );
    }

    for (host, qtype) in [
        ("non.existent.example", TYPE_A),
        ("non.existent.example", TYPE_AAAA),
        ("4.3.2.2.in-addr.arpa", TYPE_PTR),
        ("4.3.2.1.ip6.arpa", TYPE_PTR),
        ("v4.host.example", TYPE_CNAME),
    ] {
        let r = check(&env, host, qtype, &setts).await;
        assert!(
            r.rules.is_empty() && r.dns_rewrite_result.is_none(),
            "{host}"
        );
    }
}

#[tokio::test]
async fn host_rules() {
    let text = "  216.239.38.120  google.com www.google.com   # enforce google's safesearch\n\
        ::1  ipv6.com\n0.0.0.0 block.com\n0.0.0.1 host2\n0.0.0.2 host2\n::1 host2\n";
    let env = env(|_| {}, text, "");
    let setts = settings();

    for (host, qtype, want) in [
        ("google.com", TYPE_A, "216.239.38.120"),
        ("www.google.com", TYPE_A, "216.239.38.120"),
        ("block.com", TYPE_A, "0.0.0.0"),
        ("ipv6.com", TYPE_AAAA, "::1"),
    ] {
        let r = check(&env, host, qtype, &setts).await;
        assert!(r.is_filtered, "{host}");
        assert_eq!(r.rules[0].ip, addr(want), "{host}");
    }
    for host in ["subdomain.google.com", "example.org"] {
        assert!(!check(&env, host, TYPE_A, &setts).await.is_filtered);
    }
    for (host, qtype, rule) in [
        ("block.com", TYPE_AAAA, "0.0.0.0 block.com"),
        ("ipv6.com", TYPE_A, "::1  ipv6.com"),
    ] {
        let r = check(&env, host, qtype, &setts).await;
        assert!(r.is_filtered);
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].text, rule);
        assert!(!r.rules[0].ip.is_valid());
    }

    let r = check(&env, "host2", TYPE_A, &setts).await;
    let got: Vec<Addr> = r.rules.iter().map(|r| r.ip.clone()).collect();
    assert_eq!(got, addrs(&["0.0.0.1", "0.0.0.2"]));
    let r = check(&env, "host2", TYPE_AAAA, &setts).await;
    let got: Vec<Addr> = r.rules.iter().map(|r| r.ip.clone()).collect();
    assert_eq!(got, addrs(&["::1"]));
}

fn checker(host: &str, suffix: &str) -> (Arc<HashPrefixChecker>, Arc<StubUpstream>) {
    let upstream = StubUpstream::new([host]);
    let checker = HashPrefixChecker::new(HashConfig {
        upstream: upstream.clone(),
        txt_suffix: suffix.into(),
        cache_time: Duration::from_secs(600),
        cache_size: 100_000,
    });

    (Arc::new(checker), upstream)
}

#[tokio::test]
async fn safe_browsing_and_parental() {
    let (sb, sb_upstream) = checker(SB_BLOCKED, "sb.dns.adguard.com.");
    let (pc, _) = checker(PC_BLOCKED, "pc.dns.adguard.com.");
    let env = env(
        |conf| {
            conf.safe_browsing_enabled = true;
            conf.parental_enabled = true;
            conf.safe_browsing_checker = Some(sb);
            conf.parental_checker = Some(pc);
        },
        "",
        "",
    );
    let mut setts = settings();
    setts.safe_browsing_enabled = true;
    setts.parental_enabled = true;

    for host in [SB_BLOCKED, "test.wmconvirus.narod.ru", SB_BLOCKED] {
        let r = check(&env, host, TYPE_A, &setts).await;
        assert_eq!(r.reason, Reason::FilteredSafeBrowsing, "{host}");
        assert_eq!(r.rules[0].text, "adguard-malware-shavar");
        assert_eq!(r.rules[0].filter_list_id, list_id::SAFE_BROWSING);
    }
    for host in [PC_BLOCKED, "www.pornhub.com"] {
        let r = check(&env, host, TYPE_A, &setts).await;
        assert_eq!(r.reason, Reason::FilteredParental, "{host}");
        assert_eq!(r.rules[0].text, "parental CATEGORY_BLACKLISTED");
        assert_eq!(r.rules[0].filter_list_id, list_id::PARENTAL_CONTROL);
    }
    for host in ["yandex.ru", "www.yandex.ru", "api.jquery.com"] {
        assert!(!check(&env, host, TYPE_A, &setts).await.is_filtered);
    }

    // The error of the checker stops the check.
    *sb_upstream.error.lock().unwrap() = Some("timeout".into());
    let err = env
        .filter
        .check_host("new.example", TYPE_A, &setts)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "safe browsing: getting hashes: timeout");
}

#[tokio::test]
async fn matching() {
    const BLOCKING: &str = "||example.org^";
    const ALLOWLIST: &str = "||example.org^\n@@||test.example.org";
    const IMPORTANT: &str = "@@||example.org^\n||test.example.org^$important";
    const REGEX: &str = "/example\\.org/\n@@||test.example.org^";
    const MASK: &str = "test*.example.org^\nexam*.com";
    const DNSTYPE: &str = "||example.org^$dnstype=AAAA\n@@||test.example.org^";

    use Reason::NotFilteredNotFound as Not;
    use Reason::{FilteredBlockList as Block, NotFilteredAllowList as Allow};
    for (rules, hosts) in [
        (
            "||doubleclick.net^",
            &[
                ("www.doubleclick.net", Block),
                ("nodoubleclick.net", Not),
                ("doubleclick.net.ru", Not),
                (SB_BLOCKED, Not),
            ][..],
        ),
        (
            BLOCKING,
            &[
                ("example.org", Block),
                ("test.example.org", Block),
                ("test.test.example.org", Block),
                ("testexample.org", Not),
                ("onemoreexample.org", Not),
            ],
        ),
        (
            ALLOWLIST,
            &[
                ("example.org", Block),
                ("test.example.org", Allow),
                ("test.test.example.org", Allow),
                ("testexample.org", Not),
                ("onemoreexample.org", Not),
            ],
        ),
        (
            IMPORTANT,
            &[
                ("example.org", Allow),
                ("test.example.org", Block),
                ("test.test.example.org", Block),
                ("testexample.org", Not),
                ("onemoreexample.org", Not),
            ],
        ),
        (
            REGEX,
            &[
                ("example.org", Block),
                ("test.example.org", Allow),
                ("test.test.example.org", Allow),
                ("testexample.org", Block),
                ("onemoreexample.org", Block),
            ],
        ),
        (
            MASK,
            &[
                ("test.example.org", Block),
                ("test2.example.org", Block),
                ("example.com", Block),
                ("exampleeee.com", Block),
                ("onemoreexamsite.com", Block),
                ("example.org", Not),
                ("testexample.org", Not),
                ("example.co.uk", Not),
            ],
        ),
        (
            DNSTYPE,
            &[
                ("onemoreexample.org", Not),
                ("example.org", Not),
                ("test.example.org", Allow),
            ],
        ),
    ] {
        let env = env(|_| {}, rules, "");
        for &(host, reason) in hosts {
            let r = check(&env, host, TYPE_A, &settings()).await;
            assert_eq!(r.reason, reason, "{rules:?} {host}");
            assert_eq!(r.is_filtered, reason == Block, "{rules:?} {host}");
        }
    }

    let env = env(|_| {}, DNSTYPE, "");
    let r = check(&env, "example.org", TYPE_AAAA, &settings()).await;
    assert_eq!(r.reason, Block);
    let r = check(&env, "test.example.org", TYPE_AAAA, &settings()).await;
    assert_eq!(r.reason, Allow);
}

#[tokio::test]
async fn allow_lists() {
    let env = env(|_| {}, "||host1^\n||host2^", "||host1^\n||host3^\n");

    let r = check(&env, "host1", TYPE_A, &settings()).await;
    assert!(!r.is_filtered);
    assert_eq!(r.reason, Reason::NotFilteredAllowList);
    assert_eq!(r.rules.len(), 1);
    assert_eq!(
        (r.rules[0].text.as_str(), r.rules[0].filter_list_id),
        ("||host1^", 7)
    );

    let r = check(&env, "host2", TYPE_A, &settings()).await;
    assert!(r.is_filtered);
    assert_eq!(r.reason, Reason::FilteredBlockList);
    assert_eq!(r.rules[0].text, "||host2^");
}

#[tokio::test]
async fn client_settings() {
    let (sb, _) = checker(SB_BLOCKED, "sb.dns.adguard.com.");
    let (pc, _) = checker(PC_BLOCKED, "pc.dns.adguard.com.");
    let env = env(
        |conf| {
            conf.parental_enabled = true;
            conf.safe_browsing_checker = Some(sb);
            conf.parental_checker = Some(pc);
        },
        "||example.org^",
        "",
    );
    let mut setts = settings();
    setts.parental_enabled = true;
    let cases = [
        ("example.org", true, Reason::FilteredBlockList),
        (PC_BLOCKED, true, Reason::FilteredParental),
        (SB_BLOCKED, false, Reason::FilteredSafeBrowsing),
        ("facebook.com", false, Reason::FilteredBlockedService),
    ];
    for (host, before, reason) in cases {
        let r = check(&env, host, TYPE_A, &setts).await;
        assert_eq!(r.is_filtered, before, "{host}");
        assert!(!before || r.reason == reason, "{host}");
    }

    setts.filtering_enabled = false;
    setts.parental_enabled = false;
    setts.safe_browsing_enabled = true;
    setts
        .services_rules
        .push(service_entry("facebook").unwrap());
    for (host, before, reason) in cases {
        let r = check(&env, host, TYPE_A, &setts).await;
        assert_eq!(r.is_filtered, !before, "{host}");
        assert!(before || r.reason == reason, "{host}");
    }
}

const ALL_PROVIDERS: SafeSearchConfig = SafeSearchConfig {
    enabled: true,
    bing: true,
    duckduckgo: true,
    ecosia: true,
    google: true,
    pixabay: true,
    yandex: true,
    youtube: true,
};

fn safe_search(conf: &SafeSearchConfig) -> DefaultSafeSearch {
    DefaultSafeSearch::new(conf, 5000, Duration::from_secs(1800)).unwrap()
}

#[test]
fn safe_search_yandex() {
    let ss = safe_search(&ALL_PROVIDERS);
    for qtype in [TYPE_A, TYPE_AAAA, TYPE_HTTPS] {
        for host in [
            "yandex.ru",
            "yandex.com",
            "yandex.by",
            "yandex.kz",
            "www.yandex.com",
        ] {
            // The second time from the cache.
            for _ in 0..2 {
                let r = ss.check_host(host, qtype).unwrap();
                assert!(r.is_filtered, "{host}");
                assert_eq!(r.reason, Reason::FilteredSafeSearch);
                if qtype == TYPE_A {
                    assert_eq!(r.rules.len(), 1);
                    assert_eq!(r.rules[0].ip, addr("213.180.193.56"));
                    assert_eq!(r.rules[0].filter_list_id, list_id::SAFE_SEARCH);
                } else {
                    assert!(r.rules.is_empty(), "{host}");
                }
            }
        }
    }
}

#[test]
fn safe_search_cnames() {
    let ss = safe_search(&ALL_PROVIDERS);
    for host in [
        "www.google.com",
        "www.google.im",
        "www.google.co.in",
        "www.google.iq",
        "www.google.is",
        "www.google.it",
        "www.google.je",
    ] {
        let r = ss.check_host(host, TYPE_A).unwrap();
        assert!(r.is_filtered, "{host}");
        assert_eq!(r.canon_name, "forcesafesearch.google.com", "{host}");
        assert!(r.rules.is_empty());
    }

    let r = ss.check_host("www.duckduckgo.com", TYPE_AAAA).unwrap();
    assert!(r.is_filtered);
    assert_eq!(r.canon_name, "safe.duckduckgo.com");
    assert!(r.rules.is_empty());
}

#[test]
fn safe_search_disabled_and_update() {
    let ss = safe_search(&SafeSearchConfig::default());
    let r = ss.check_host("yandex.ru", TYPE_A).unwrap();
    assert!(!r.is_filtered && r.rules.is_empty());

    let ss = safe_search(&ALL_PROVIDERS);
    assert!(ss.check_host("www.yandex.com", TYPE_A).unwrap().is_filtered);
    for conf in [
        SafeSearchConfig {
            enabled: true,
            ..SafeSearchConfig::default()
        },
        SafeSearchConfig {
            google: true,
            ..SafeSearchConfig::default()
        },
    ] {
        ss.update(&conf).unwrap();
        assert!(!ss.check_host("www.yandex.com", TYPE_A).unwrap().is_filtered);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_safe_browsing() {
    let (sb, _) = checker(SB_BLOCKED, "sb.dns.adguard.com.");
    let env = Arc::new(env(|conf| conf.safe_browsing_checker = Some(sb), "", ""));
    let tasks: Vec<_> = (0..100)
        .map(|_| {
            let env = Arc::clone(&env);
            tokio::spawn(async move {
                let mut setts = settings();
                setts.safe_browsing_enabled = true;
                for (host, want) in [
                    (SB_BLOCKED, true),
                    ("test.wmconvirus.narod.ru", true),
                    ("yandex.ru", false),
                    (PC_BLOCKED, false),
                ] {
                    let r = check(&env, host, TYPE_A, &setts).await;
                    assert_eq!(r.is_filtered, want, "{host}");
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}
