mod common;

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agh_base::netip::Addr;
use agh_filtering::hashprefix::{Config as HashConfig, HashPrefixChecker};
use agh_filtering::safesearch::{DefaultSafeSearch, SafeSearchConfig};
use agh_filtering::{
    BlockedServices, Config, DnsFilter, FilterResult, FilterYaml, LegacyRewrite, Reason,
    all_services, apply_service_list,
};
use agh_json::Value;
use agh_urlfilter::RewriteValue;
use common::{StubClient, StubUpstream, TempDir};

#[test]
fn fixed_filtering_cases_match_go_goldens() -> Result<(), Box<dyn StdError>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let cases = fs::read_to_string(root.join("rust/oracle/filtering/cases.jsonl"))?;
    let goldens = fs::read_to_string(root.join("rust/oracle/filtering/golden.jsonl"))?;
    let mut go = GoOracle::start()?;
    let cases: Vec<_> = cases.lines().collect();
    let goldens: Vec<_> = goldens.lines().collect();
    assert_eq!(cases.len(), goldens.len());

    for (case_line, golden_line) in cases.into_iter().zip(goldens) {
        let case = parse(case_line)?;
        let expected = parse(golden_line)?;
        let case_id = string(required(&case, "case_id")?);
        let input = required(&case, "filter_check")?;
        let result = run_filter_check(input)?;
        let got = filter_output(&result);

        assert_eq!(got, expected, "filtering oracle case {case_id}");
        let request = object([
            ("op", Value::String("filter_check".into())),
            ("filter_check", input.clone()),
        ]);
        let response = go.request(&request)?;
        assert_eq!(
            &got,
            required(&response, "ok")?,
            "live Go filtering oracle case {case_id}"
        );
    }

    Ok(())
}

#[test]
fn fixed_regressions_match_live_go() -> Result<(), Box<dyn StdError>> {
    let mut go = GoOracle::start()?;
    for input in [
        r#"{"filtering_enabled":true,"protection_enabled":false,"rewrites_enabled":true,"rewrites":[{"domain":"rewrite.example.test","answer":"192.0.2.44","enabled":true}],"user_rules":["||rewrite.example.test^$dnsrewrite=NOERROR;A;192.0.2.22"],"host":"rewrite.example.test","qtype":28}"#,
        r#"{"filtering_enabled":true,"protection_enabled":true,"rewrites_enabled":true,"rewrites":[{"domain":"*.example.test","answer":"192.0.2.10","enabled":true},{"domain":"foo.example.test","answer":"192.0.2.20","enabled":true}],"host":"foo.example.test","qtype":1}"#,
        r#"{"filtering_enabled":true,"protection_enabled":true,"rewrites_enabled":true,"rewrites":[{"domain":"alias.example.test","answer":"target.example.test","enabled":true},{"domain":"target.example.test","answer":"192.0.2.9","enabled":true}],"host":"alias.example.test","qtype":1}"#,
        r#"{"filtering_enabled":true,"protection_enabled":true,"rewrites_enabled":true,"rewrites":[{"domain":"foo.example.test.","answer":"192.0.2.21","enabled":true}],"host":"foo.example.test","qtype":1}"#,
        r#"{"filtering_enabled":false,"protection_enabled":true,"safe_search_enabled":true,"safesearch":{"enabled":true,"yandex":true},"host":"yandex.ru","qtype":1}"#,
        r#"{"filtering_enabled":false,"protection_enabled":true,"safe_browsing_enabled":true,"sb_blocked":["MALWARE.TEST."],"host":"sub.malware.test","qtype":1}"#,
        r#"{"filtering_enabled":false,"protection_enabled":true,"safe_browsing_enabled":true,"sb_blocked":["com"],"host":"www.example.com","qtype":1}"#,
        r#"{"filtering_enabled":false,"protection_enabled":true,"safe_browsing_enabled":true,"sb_blocked":["xyz"],"host":"www.example.xyz","qtype":1}"#,
        r#"{"filtering_enabled":false,"protection_enabled":true,"safe_browsing_enabled":true,"sb_blocked":["e.com"],"host":"a.b.c.d.e.com","qtype":1}"#,
        r#"{"filtering_enabled":true,"protection_enabled":true,"etc_hosts":"192.0.2.55 primary.test alias.test\n","host":"alias.test","qtype":1}"#,
    ] {
        let input = parse(input)?;
        let got = filter_output(&run_filter_check(&input)?);
        let request = object([
            ("op", Value::String("filter_check".into())),
            ("filter_check", input),
        ]);
        let response = go.request(&request)?;

        assert_eq!(&got, required(&response, "ok")?);
    }

    Ok(())
}

#[test]
fn partial_day_blocked_service_schedule_matches_live_go() -> Result<(), Box<dyn StdError>> {
    const DAY_MINUTES: i64 = 24 * 60;
    const MINUTE_MILLIS: u64 = 60_000;
    const DAY_MILLIS: u64 = 86_400_000;
    const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let weekday = ((now / 86_400 + 4) % 7) as usize;
    let minute = (now % 86_400 / 60) as i64;
    let start_minute = minute - 120;
    let end_minute = minute + 120;
    let day_range = |start: u64, end: u64| {
        object([
            ("start", Value::Number(start as f64)),
            ("end", Value::Number(end as f64)),
        ])
    };

    let mut schedule = BTreeMap::new();
    schedule.insert("time_zone".to_owned(), Value::String("UTC".into()));
    if start_minute < 0 {
        schedule.insert(
            DAYS[(weekday + 6) % DAYS.len()].to_owned(),
            day_range(
                (DAY_MINUTES + start_minute) as u64 * MINUTE_MILLIS,
                DAY_MILLIS,
            ),
        );
        schedule.insert(
            DAYS[weekday].to_owned(),
            day_range(0, end_minute as u64 * MINUTE_MILLIS),
        );
    } else if end_minute >= DAY_MINUTES {
        schedule.insert(
            DAYS[weekday].to_owned(),
            day_range(start_minute as u64 * MINUTE_MILLIS, DAY_MILLIS),
        );
        schedule.insert(
            DAYS[(weekday + 1) % DAYS.len()].to_owned(),
            day_range(0, (end_minute - DAY_MINUTES) as u64 * MINUTE_MILLIS),
        );
    } else {
        schedule.insert(
            DAYS[weekday].to_owned(),
            day_range(
                start_minute as u64 * MINUTE_MILLIS,
                end_minute as u64 * MINUTE_MILLIS,
            ),
        );
    }

    let input = object([
        ("filtering_enabled", Value::Bool(true)),
        ("protection_enabled", Value::Bool(true)),
        (
            "blocked_services",
            Value::Array(vec![Value::String("youtube".into())]),
        ),
        ("service_schedule", Value::Object(schedule)),
        ("host", Value::String("youtube.com".into())),
        ("qtype", Value::Number(1.0)),
    ]);
    let got = filter_output(&run_filter_check(&input)?);
    let mut go = GoOracle::start()?;
    let response = go.request(&object([
        ("op", Value::String("filter_check".into())),
        ("filter_check", input),
    ]))?;
    let expected = required(&response, "ok")?;

    assert_eq!(&got, expected, "partial-day blocked-service schedule");
    assert_eq!(
        field(&got, "matched"),
        Some(&Value::Bool(false)),
        "service is paused now"
    );

    Ok(())
}

#[test]
fn differential_filtering_fuzz() -> Result<(), Box<dyn StdError>> {
    let Ok(seconds) = std::env::var("AGH_FUZZ_SECS") else {
        return Ok(());
    };
    let seconds = seconds.parse::<u64>()?;
    if seconds == 0 {
        return Ok(());
    }

    let seed = std::env::var("AGH_FUZZ_SEED")
        .ok()
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64);
    let seed = seed.max(1);
    let mut random = FuzzRandom(seed);
    let mut go = GoOracle::start()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut iteration = 0u64;
    let mut reasons = BTreeMap::new();
    while Instant::now() < deadline {
        let input = fuzz_input(&mut random, iteration);
        let result = run_filter_check(&input)?;
        let got = filter_output(&result);
        let request = object([
            ("op", Value::String("filter_check".into())),
            ("filter_check", input.clone()),
        ]);
        let response = go.request(&request)?;
        assert_eq!(
            &got,
            required(&response, "ok")?,
            "filtering differential mismatch; seed={seed}, iteration={iteration}, input={input:?}"
        );
        iteration += 1;
        *reasons.entry(result.reason.api_name()).or_insert(0u64) += 1;
    }
    eprintln!("filtering differential fuzz: {iteration} cases, seed={seed}, {reasons:?}");

    Ok(())
}

fn filter_output(result: &FilterResult) -> Value {
    object([
        ("matched", Value::Bool(result.reason.matched())),
        ("reason", Value::String(result.reason.api_name().into())),
        ("result", result_value(result)),
    ])
}

struct FuzzRandom(u64);

impl FuzzRandom {
    fn next_u64(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn choose(&mut self, count: usize) -> usize {
        (self.next_u64() as usize) % count
    }

    fn flag(&mut self) -> bool {
        self.next_u64() & 1 != 0
    }
}

const HOSTS: &[&str] = &[
    "",
    ".",
    "blocked.example",
    "BLOCKED.Example",
    "allowed.example",
    "ads.example.test",
    "deep.ads.example.test",
    "rewrite.example.test",
    "alias.example.test",
    "target.example.test",
    "a.b.example.test",
    "example.test",
    "tagged.example.test",
    "client.example.test",
    "user-rule.test",
    "host2",
    "etc-host.test",
    "alias-host.test",
    "55.2.0.192.in-addr.arpa",
    "1.2.0.192.in-addr.arpa",
    "www.google.com",
    "www.google.co.in",
    "google.com",
    "yandex.ru",
    "xn--d1acpjx3f.xn--p1ai",
    "www.duckduckgo.com",
    "duckduckgo.com",
    "www.bing.com",
    "pixabay.com",
    "www.ecosia.org",
    "m.youtube.com",
    "www.youtube.com",
    "youtubei.googleapis.com",
    "youtube.com",
    "sub.youtube.com",
    "www.example.com",
    "a.b.c.d.e.com",
    "example.co.uk",
    "co.uk",
    "user.github.io",
    "com",
    "not-present.test",
];

const RULES: &[&str] = &[
    "||blocked.example^",
    "||ads.example.test^",
    "||ads.example.test^$important",
    "@@||ads.example.test^",
    "@@||ads.example.test^$important",
    "||example.test^$denyallow=alias.example.test",
    "||rewrite.example.test^$dnsrewrite=NOERROR;A;192.0.2.22",
    "||rewrite.example.test^$dnsrewrite=NOERROR;A;192.0.2.23",
    "||rewrite.example.test^$dnsrewrite=NOERROR;AAAA;2001:db8::1",
    "@@||rewrite.example.test^$dnsrewrite",
    "@@||rewrite.example.test^$dnsrewrite=NOERROR;A;192.0.2.22",
    "||rewrite.example.test^$dnsrewrite=NOERROR;MX;10 mail.example.test",
    "||rewrite.example.test^$dnsrewrite=NOERROR;TXT;hello",
    "||rewrite.example.test^$dnsrewrite=NOERROR;SRV;10 60 8080 srv.example.test",
    "||rewrite.example.test^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3",
    "||rewrite.example.test^$dnsrewrite=NOERROR;SVCB;1 svc.example.test",
    "|55.2.0.192.in-addr.arpa^$dnsrewrite=NOERROR;PTR;ptr.example.test",
    "||rewrite.example.test^$dnsrewrite=REFUSED",
    "||rewrite.example.test^$dnsrewrite=NXDOMAIN;;",
    "||rewrite.example.test^$dnsrewrite=NOERROR;;",
    "||alias.example.test^$dnsrewrite=target.example.test",
    "||alias.example.test^$dnsrewrite=alias.example.test",
    "||tagged.example.test^$ctag=user_child",
    "||client.example.test^$client=192.0.2.7",
    "||client.example.test^$client=~192.0.2.7",
    "||client.example.test^$dnstype=AAAA",
    "0.0.0.0 host2",
    "0.0.0.1 host2",
    "::1 host2",
    "192.0.2.3 blocked.example host2",
    "0.0.0.0 allowed.example",
    "/ex[a]mple\\.test$/",
    "||user-rule.test^",
    "blocked.example",
    "||youtube.com^",
    "@@||youtube.com^",
    "# comment",
    "",
];

const DOMAINS: &[&str] = &[
    "rewrite.example.test",
    "Rewrite.Example.TEST",
    "*.example.test",
    "*.b.example.test",
    "alias.example.test",
    "target.example.test",
    "*.local.test",
    "www.example.com",
    "example.test.",
];

const ANSWERS: &[&str] = &[
    "192.0.2.44",
    "192.0.2.45",
    "2001:db8::44",
    "::ffff:192.0.2.1",
    "alias.example.test",
    "target.example.test",
    "Target.Example.test",
    "rewrite.example.test",
    "a.b.example.test",
    "A",
    "AAAA",
    "*.example.test",
    "www.example.com",
];

/// A host that a rule of some blocked service matches.
fn service_host(random: &mut FuzzRandom) -> (String, String) {
    let services = all_services();
    let service = &services[random.choose(services.len())];
    let rule = service.rules[random.choose(service.rules.len())];
    let mut host: String = rule
        .trim_start_matches("@@")
        .trim_start_matches('|')
        .split(['^', '$', '/'])
        .next()
        .unwrap_or_default()
        .replace('*', "x");
    if random.flag() {
        host = format!("sub.{host}");
    }

    (service.id.to_owned(), host)
}

fn pick(random: &mut FuzzRandom, from: &[&str]) -> Value {
    Value::String(from[random.choose(from.len())].into())
}

fn fuzz_input(random: &mut FuzzRandom, iteration: u64) -> Value {
    let mut host = HOSTS[random.choose(HOSTS.len())].to_owned();
    let mut services = Vec::new();
    for _ in 0..random.choose(6).saturating_sub(3) {
        let (id, service) = service_host(random);
        services.push(Value::String(id));
        if random.choose(3) == 0 {
            host = service;
        }
    }

    let list = |random: &mut FuzzRandom, base: u64, count: usize| {
        let lists = (0..random.choose(count)).map(|index| {
            let id = iteration * 16 + base + index as u64;
            let mut data = String::new();
            for _ in 0..random.choose(5) {
                data.push_str(RULES[random.choose(RULES.len())]);
                data.push('\n');
            }
            object([
                ("id", Value::Number(id as f64)),
                ("data", Value::String(data)),
            ])
        });
        Value::Array(lists.collect())
    };
    let block = list(random, 1, 4);
    let allow = list(random, 8, 3);
    let user_rules = (0..random.choose(3)).map(|_| pick(random, RULES)).collect();
    let rewrites = (0..random.choose(5))
        .map(|_| {
            object([
                ("domain", pick(random, DOMAINS)),
                ("answer", pick(random, ANSWERS)),
                ("enabled", Value::Bool(random.choose(4) != 0)),
            ])
        })
        .collect();

    let hashed = |random: &mut FuzzRandom| {
        let mut hosts = Vec::new();
        if random.flag() {
            let mut start = host.as_str();
            for _ in 0..random.choose(3) {
                if let Some((_, rest)) = start.split_once('.') {
                    start = rest;
                }
            }
            hosts.push(Value::String(start.into()));
        }
        Value::Array(hosts)
    };
    let sb = hashed(random);
    let parental = hashed(random);
    let safe_search = Value::Object(
        [
            "enabled",
            "bing",
            "duckduckgo",
            "ecosia",
            "google",
            "pixabay",
            "yandex",
            "youtube",
        ]
        .into_iter()
        .map(|name| (name.to_owned(), Value::Bool(random.choose(3) != 0)))
        .collect(),
    );
    let etc_hosts = if random.flag() {
        "192.0.2.55 etc-host.test alias-host.test\n\
         192.0.2.1 blocked.example\n2001:db8::2 etc-host.test\n"
    } else {
        ""
    };
    let often = |random: &mut FuzzRandom| Value::Bool(random.choose(5) != 0);

    object([
        ("block_filters", block),
        ("allow_filters", allow),
        ("user_rules", Value::Array(user_rules)),
        ("rewrites", Value::Array(rewrites)),
        ("rewrites_enabled", often(random)),
        ("filtering_enabled", often(random)),
        ("protection_enabled", often(random)),
        ("blocked_services", Value::Array(services)),
        ("apply_service_list", Value::Bool(random.flag())),
        ("safesearch", safe_search),
        ("sb_blocked", sb),
        ("parental_blocked", parental),
        ("safe_browsing_enabled", Value::Bool(random.flag())),
        ("parental_enabled", Value::Bool(random.flag())),
        ("etc_hosts", Value::String(etc_hosts.into())),
        (
            "client_ip",
            pick(random, &["", "192.0.2.7", "192.0.2.8", "2001:db8::7"]),
        ),
        ("host", Value::String(host.clone())),
        (
            "qtype",
            Value::Number([1, 28, 5, 12, 15, 16, 33, 64, 65, 2][random.choose(10)] as f64),
        ),
    ])
}

fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().map(|item| string(item).into()).collect(),
        _ => Vec::new(),
    }
}

/// Builds the same filter as `buildDNSFilter` of the Go oracle does.
fn run_filter_check(input: &Value) -> Result<FilterResult, Box<dyn StdError>> {
    let dir = TempDir::new();
    let filters_dir = dir.path().join("filters");
    fs::create_dir_all(&filters_dir)?;

    let mut conf = Config::new(dir.path(), Arc::new(StubClient::default()));
    conf.filtering_enabled = bool_value(field(input, "filtering_enabled"));
    conf.protection_enabled = bool_value(field(input, "protection_enabled"));
    conf.filters = lists(field(input, "block_filters"), &filters_dir)?;
    conf.whitelist_filters = lists(field(input, "allow_filters"), &filters_dir)?;
    conf.user_rules = strings(field(input, "user_rules"));
    conf.safe_fs_patterns = vec![format!("{}/*", filters_dir.display())];
    conf.max_http_size = 1024 * 1024;
    conf.rewrites_enabled = bool_value(field(input, "rewrites_enabled"));
    if let Some(Value::Array(items)) = field(input, "rewrites") {
        for item in items {
            conf.rewrites.push(LegacyRewrite::new(
                string(required(item, "domain")?),
                string(required(item, "answer")?),
                bool_value(field(item, "enabled")),
            ));
        }
    }

    let ss = field(input, "safesearch");
    let flag = |name: &str| bool_value(ss.and_then(|value| field(value, name)));
    conf.safe_search_conf = SafeSearchConfig {
        enabled: flag("enabled"),
        bing: flag("bing"),
        duckduckgo: flag("duckduckgo"),
        ecosia: flag("ecosia"),
        google: flag("google"),
        pixabay: flag("pixabay"),
        yandex: flag("yandex"),
        youtube: flag("youtube"),
    };
    conf.safe_search = Some(Arc::new(DefaultSafeSearch::new(
        &conf.safe_search_conf,
        4096,
        Duration::from_secs(60),
    )?));

    let checker = |hosts: Vec<String>, suffix: &str| {
        Arc::new(HashPrefixChecker::new(HashConfig {
            upstream: StubUpstream::new(hosts),
            txt_suffix: suffix.into(),
            cache_time: Duration::from_secs(60),
            cache_size: 4096,
        }))
    };
    conf.safe_browsing_checker = Some(checker(
        strings(field(input, "sb_blocked")),
        "sb.dns.adguard.com.",
    ));
    conf.parental_checker = Some(checker(
        strings(field(input, "parental_blocked")),
        "pc.dns.adguard.com.",
    ));
    conf.safe_browsing_enabled = bool_value(field(input, "safe_browsing_enabled"));
    conf.parental_enabled = bool_value(field(input, "parental_enabled"));

    let services = strings(field(input, "blocked_services"));
    let mut blocked = BlockedServices {
        ids: services.clone(),
        ..BlockedServices::default()
    };
    blocked.schedule =
        weekly(field(input, "service_schedule")).unwrap_or_else(agh_json::schedule::Weekly::empty);
    conf.blocked_services = Some(blocked);

    if let Some(Value::String(text)) = field(input, "etc_hosts")
        && !text.is_empty()
    {
        let storage = agh_base::hostsfile::DefaultStorage::from_readers([text.as_bytes()])?;
        conf.etc_hosts = Some(Arc::new(storage));
    }

    let protection = conf.protection_enabled;
    let filtering = conf.filtering_enabled;
    let filter = DnsFilter::new(conf)?;
    filter.enable_filters(false);
    filter.set_enabled(filtering);

    let mut settings = filter.settings();
    settings.protection_enabled = protection;
    let client_ip = field(input, "client_ip")
        .and_then(|v| Addr::try_parse(string(v).as_bytes()))
        .unwrap_or_default();
    let client_id = field(input, "client_id").map(string).unwrap_or_default();
    filter.apply_additional_filtering(&client_ip, client_id, &mut settings);
    if !services.is_empty() && bool_value(field(input, "apply_service_list")) {
        apply_service_list(&mut settings, &services);
    }

    let qtype = match field(input, "qtype").map(number) {
        Some(0) | None => 1,
        Some(n) => n as u16,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    Ok(runtime.block_on(filter.check_host(string(required(input, "host")?), qtype, &settings))?)
}

fn lists(
    value: Option<&Value>,
    dir: &std::path::Path,
) -> Result<Vec<FilterYaml>, Box<dyn StdError>> {
    let Some(Value::Array(items)) = value else {
        return Ok(Vec::new());
    };

    items
        .iter()
        .map(|item| {
            let id = number(required(item, "id")?);
            let path = dir.join(format!("{id}.txt"));
            fs::write(&path, string(required(item, "data")?))?;

            Ok(FilterYaml::new(path.display().to_string(), "", id, true))
        })
        .collect()
}

fn weekly(value: Option<&Value>) -> Option<agh_json::schedule::Weekly> {
    let value = value?;
    let bytes = agh_json::marshal(value).ok()?;
    let mut schedule = agh_json::schedule::Weekly::default();
    agh_json::unmarshal(&bytes, &mut schedule).ok()?;
    Some(schedule)
}

fn text_value(b: &[u8]) -> Value {
    Value::String(String::from_utf8_lossy(b).into_owned())
}

fn rewrite_value(value: &RewriteValue) -> Value {
    let int = |n: u16| Value::Number(f64::from(n));
    match value {
        RewriteValue::None => Value::Null,
        RewriteValue::Address(addr) => Value::String(addr.to_string()),
        RewriteValue::Text(text) => text_value(text),
        RewriteValue::Mx {
            exchange,
            preference,
        } => object([
            ("Exchange", text_value(exchange)),
            ("Preference", int(*preference)),
        ]),
        RewriteValue::Srv {
            target,
            priority,
            weight,
            port,
        } => object([
            ("Target", text_value(target)),
            ("Priority", int(*priority)),
            ("Weight", int(*weight)),
            ("Port", int(*port)),
        ]),
        RewriteValue::Svcb {
            params,
            target,
            priority,
        } => object([
            (
                "Params",
                params.as_ref().map_or(Value::Null, |params| {
                    Value::Object(
                        params
                            .iter()
                            .map(|(k, v)| (String::from_utf8_lossy(k).into_owned(), text_value(v)))
                            .collect(),
                    )
                }),
            ),
            ("Target", text_value(target)),
            ("Priority", int(*priority)),
        ]),
    }
}

fn result_value(result: &FilterResult) -> Value {
    let mut fields = BTreeMap::new();
    if result.is_filtered {
        fields.insert("IsFiltered".into(), Value::Bool(true));
    }
    if result.reason != Reason::NotFilteredNotFound {
        fields.insert(
            "Reason".into(),
            Value::Number(f64::from(result.reason as u8)),
        );
    }
    if !result.rules.is_empty() {
        let rules = result.rules.iter().map(|rule| {
            let mut fields = BTreeMap::new();
            if rule.filter_list_id != 0 {
                fields.insert(
                    "FilterListID".into(),
                    Value::Number(rule.filter_list_id as f64),
                );
            }
            if !rule.text.is_empty() {
                fields.insert("Text".into(), Value::String(rule.text.clone()));
            }
            if rule.ip.is_valid() {
                fields.insert("IP".into(), Value::String(rule.ip.to_string()));
            }
            Value::Object(fields)
        });
        fields.insert("Rules".into(), Value::Array(rules.collect()));
    }
    if !result.canon_name.is_empty() {
        fields.insert("CanonName".into(), Value::String(result.canon_name.clone()));
    }
    if !result.ip_list.is_empty() {
        let ips = result
            .ip_list
            .iter()
            .map(|ip| Value::String(ip.to_string()));
        fields.insert("IPList".into(), Value::Array(ips.collect()));
    }
    if let Some(rewrite) = &result.dns_rewrite_result {
        let mut rewrite_fields = BTreeMap::new();
        if !rewrite.response.is_empty() {
            let response = rewrite.response.iter().map(|(rr_type, values)| {
                let value = if values.is_empty() {
                    Value::Null
                } else {
                    Value::Array(values.iter().map(rewrite_value).collect())
                };
                (rr_type.to_string(), value)
            });
            rewrite_fields.insert("Response".into(), Value::Object(response.collect()));
        }
        if rewrite.rcode != 0 {
            rewrite_fields.insert("RCode".into(), Value::Number(f64::from(rewrite.rcode)));
        }
        fields.insert("DNSRewriteResult".into(), Value::Object(rewrite_fields));
    }
    if !result.service_name.is_empty() {
        fields.insert(
            "ServiceName".into(),
            Value::String(result.service_name.clone()),
        );
    }
    Value::Object(fields)
}

fn parse(text: &str) -> Result<Value, Box<dyn StdError>> {
    let mut value = Value::Null;
    agh_json::unmarshal(text.as_bytes(), &mut value)?;
    Ok(value)
}

fn required<'a>(value: &'a Value, name: &str) -> Result<&'a Value, io::Error> {
    field(value, name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing field {name}")))
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    match value {
        Value::Object(fields) => fields.get(name),
        _ => None,
    }
}

fn string(value: &Value) -> &str {
    match value {
        Value::String(text) => text,
        _ => "",
    }
}

fn number(value: &Value) -> u64 {
    match value {
        Value::Number(number) => *number as u64,
        _ => 0,
    }
}

fn bool_value(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Bool(true)))
}

struct GoOracle {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl GoOracle {
    fn start() -> Result<Self, Box<dyn StdError>> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let temp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&temp)?;
        let mut child = Command::new("go")
            .current_dir(root)
            .args(["run", "./rust/oracle/runtime"])
            .env("TMPDIR", temp)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Go oracle stdin is unavailable")
        })?;
        let output = child.stdout.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Go oracle stdout is unavailable")
        })?;

        Ok(Self {
            child,
            input: Some(input),
            output: BufReader::new(output),
        })
    }

    fn request(&mut self, value: &Value) -> Result<Value, Box<dyn StdError>> {
        let bytes = agh_json::marshal(value)?;
        let input = self.input.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Go oracle stdin is closed")
        })?;
        input.write_all(&bytes)?;
        input.write_all(b"\n")?;

        let mut line = Vec::new();
        if self.output.read_until(b'\n', &mut line)? == 0 {
            return Err(
                io::Error::new(io::ErrorKind::UnexpectedEof, "Go oracle closed stdout").into(),
            );
        }
        let response = parse(std::str::from_utf8(&line)?)?;
        if let Some(Value::String(error)) = field(&response, "err")
            && !error.is_empty()
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, error.clone()).into());
        }

        Ok(response)
    }
}

impl Drop for GoOracle {
    fn drop(&mut self) {
        self.input = None;
        let _ = self.child.wait();
    }
}
