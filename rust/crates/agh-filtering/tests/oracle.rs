use std::collections::{BTreeMap, HashSet};
use std::error::Error as StdError;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agh_filtering::{
    BlockedService, Checker, FilterEngine, FilterList, HostsEntry, LegacyRewrite, Reason, Result,
    Result as FilterResult, RulesSafeSearch, SafeSearchConfig, Settings,
};
use agh_json::Value;

struct ListChecker(HashSet<String>);

impl Checker for ListChecker {
    fn check(&self, host: &str) -> std::result::Result<bool, String> {
        let candidates = hashprefix_candidates(host);
        Ok(self.0.iter().any(|blocked| {
            let blocked = blocked.trim_end_matches('.').to_ascii_lowercase();
            candidates.iter().any(|candidate| candidate == &blocked)
        }))
    }
}

fn hashprefix_candidates(host: &str) -> Vec<String> {
    const ICANN_TLDS: &[&str] = &[
        "app", "au", "ca", "com", "de", "dev", "edu", "gov", "in", "io", "jp", "net", "org", "ru",
        "uk", "us", "xyz",
    ];
    const ICANN_SECOND_LEVEL: &[&str] = &[
        "ac.uk", "co.in", "co.jp", "co.uk", "com.au", "net.au", "org.au", "org.uk",
    ];

    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels = host.split('.').collect::<Vec<_>>();
    let last = labels.last().copied().unwrap_or_default();
    let last_two = labels
        .get(labels.len().saturating_sub(2)..)
        .map(|parts| parts.join("."))
        .unwrap_or_default();
    let public_suffix = if ICANN_SECOND_LEVEL.contains(&last_two.as_str()) {
        last_two
    } else if ICANN_TLDS.contains(&last) {
        last.to_owned()
    } else {
        String::new()
    };

    let mut candidates = Vec::new();
    let labels = &labels[labels.len().saturating_sub(4)..];
    for start in 0..labels.len() {
        let candidate = labels[start..].join(".");
        if candidate == public_suffix {
            break;
        }
        candidates.push(candidate);
    }

    candidates
}

#[test]
fn fixed_filtering_cases_match_go_goldens() -> std::result::Result<(), Box<dyn StdError>> {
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
fn fixed_regressions_match_live_go() -> std::result::Result<(), Box<dyn StdError>> {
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
fn partial_day_blocked_service_schedule_matches_live_go()
-> std::result::Result<(), Box<dyn StdError>> {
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
fn differential_filtering_fuzz() -> std::result::Result<(), Box<dyn StdError>> {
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
    }
    eprintln!("filtering differential fuzz: {iteration} cases, seed={seed}");

    Ok(())
}

fn filter_output(result: &Result) -> Value {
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

fn fuzz_input(random: &mut FuzzRandom, iteration: u64) -> Value {
    const HOSTS: &[&str] = &[
        "blocked.example",
        "allowed.example",
        "ads.example.test",
        "rewrite.example.test",
        "tagged.example.test",
        "user-rule.test",
        "host2",
        "etc-host.test",
        "alias-host.test",
        "www.google.com",
        "www.google.co.in",
        "yandex.ru",
        "www.duckduckgo.com",
        "youtube.com",
        "sub.youtube.com",
        "not-present.test",
    ];
    const BLOCK_RULES: &[&str] = &[
        "||blocked.example^\n",
        "||ads.example.test^\n",
        "||rewrite.example.test^$dnsrewrite=NOERROR;A;192.0.2.22\n",
        "||tagged.example.test^$ctag=trusted\n",
        "0.0.0.0 host2\n0.0.0.1 host2\n::1 host2\n",
        "||user-rule.test^\n",
    ];
    const ALLOW_RULES: &[&str] = &[
        "@@||allowed.example^\n",
        "@@||blocked.example^\n",
        "@@||rewrite.example.test^\n",
    ];

    let host = HOSTS[random.choose(HOSTS.len())];
    let mut block_filters = Vec::new();
    for index in 0..random.choose(4) {
        let id = iteration.wrapping_mul(8).wrapping_add(index as u64 + 1);
        let data = BLOCK_RULES[random.choose(BLOCK_RULES.len())];
        block_filters.push(object([
            ("id", Value::Number(id as f64)),
            ("data", Value::String(data.into())),
        ]));
    }

    let mut allow_filters = Vec::new();
    for index in 0..random.choose(3) {
        let id = iteration.wrapping_mul(8).wrapping_add(index as u64 + 5);
        let data = ALLOW_RULES[random.choose(ALLOW_RULES.len())];
        allow_filters.push(object([
            ("id", Value::Number(id as f64)),
            ("data", Value::String(data.into())),
        ]));
    }

    let user_rules = if random.flag() {
        vec![Value::String(
            BLOCK_RULES[random.choose(BLOCK_RULES.len())].trim().into(),
        )]
    } else {
        Vec::new()
    };
    let rewrites = match random.choose(4) {
        0 => Vec::new(),
        1 => vec![object([
            (
                "domain",
                Value::String(["rewrite.example.test", "*.local.test"][random.choose(2)].into()),
            ),
            (
                "answer",
                Value::String(
                    ["192.0.2.44", "2001:db8::44", "alias.example.test"][random.choose(3)].into(),
                ),
            ),
            ("enabled", Value::Bool(random.flag())),
        ])],
        2 => vec![
            object([
                ("domain", Value::String("*.example.test".into())),
                ("answer", Value::String("192.0.2.10".into())),
                ("enabled", Value::Bool(true)),
            ]),
            object([
                ("domain", Value::String("rewrite.example.test".into())),
                ("answer", Value::String("192.0.2.20".into())),
                ("enabled", Value::Bool(true)),
            ]),
        ],
        _ => vec![
            object([
                ("domain", Value::String("rewrite.example.test".into())),
                ("answer", Value::String("alias.example.test".into())),
                ("enabled", Value::Bool(true)),
            ]),
            object([
                ("domain", Value::String("alias.example.test".into())),
                ("answer", Value::String("192.0.2.21".into())),
                ("enabled", Value::Bool(true)),
            ]),
        ],
    };
    let blocked_services = if random.flag() {
        vec![Value::String("youtube".into())]
    } else {
        Vec::new()
    };
    let safe_browsing = if random.flag() {
        vec![Value::String(host.into())]
    } else {
        Vec::new()
    };
    let parental = if random.flag() {
        vec![Value::String(host.into())]
    } else {
        Vec::new()
    };
    let safe_search = object([
        ("enabled", Value::Bool(random.flag())),
        ("bing", Value::Bool(random.flag())),
        ("duckduckgo", Value::Bool(random.flag())),
        ("ecosia", Value::Bool(random.flag())),
        ("google", Value::Bool(random.flag())),
        ("pixabay", Value::Bool(random.flag())),
        ("yandex", Value::Bool(random.flag())),
        ("youtube", Value::Bool(random.flag())),
    ]);
    let etc_hosts = if random.flag() {
        "192.0.2.55 etc-host.test alias-host.test\n".into()
    } else {
        String::new()
    };

    object([
        ("block_filters", Value::Array(block_filters)),
        ("allow_filters", Value::Array(allow_filters)),
        ("user_rules", Value::Array(user_rules)),
        ("rewrites", Value::Array(rewrites)),
        ("rewrites_enabled", Value::Bool(random.flag())),
        ("filtering_enabled", Value::Bool(random.flag())),
        ("protection_enabled", Value::Bool(random.flag())),
        ("blocked_services", Value::Array(blocked_services)),
        ("apply_service_list", Value::Bool(random.flag())),
        ("safesearch", safe_search),
        ("sb_blocked", Value::Array(safe_browsing)),
        ("parental_blocked", Value::Array(parental)),
        ("safe_browsing_enabled", Value::Bool(random.flag())),
        ("parental_enabled", Value::Bool(random.flag())),
        ("etc_hosts", Value::String(etc_hosts)),
        (
            "host",
            Value::String(HOSTS[random.choose(HOSTS.len())].into()),
        ),
        (
            "qtype",
            Value::Number([1, 28, 5, 12, 65][random.choose(5)] as f64),
        ),
    ])
}

fn run_filter_check(input: &Value) -> std::result::Result<FilterResult, Box<dyn StdError>> {
    let allow = lists(field(input, "allow_filters"))?;
    let mut block = lists(field(input, "block_filters"))?;
    if let Some(Value::Array(rules)) = field(input, "user_rules") {
        let text = rules.iter().map(string).collect::<Vec<_>>().join("\n");
        if !text.is_empty() {
            block.insert(
                0,
                FilterList {
                    id: 0,
                    text: text.into_bytes(),
                },
            );
        }
    }

    let rewrites = if bool_value(field(input, "rewrites_enabled")) {
        match field(input, "rewrites") {
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    Ok(LegacyRewrite {
                        domain: string(required(item, "domain")?).into(),
                        answer: string(required(item, "answer")?).into(),
                        enabled: bool_value(field(item, "enabled")),
                    })
                })
                .collect::<std::result::Result<Vec<_>, Box<dyn StdError>>>()?,
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let hosts = match field(input, "etc_hosts") {
        Some(Value::String(text)) => text
            .lines()
            .flat_map(|line| {
                let mut words = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                let Some(ip) = words.next() else {
                    return Vec::new();
                };
                words
                    .map(|host| HostsEntry {
                        ip: ip.into(),
                        host: host.into(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect(),
        _ => Vec::new(),
    };

    let blocked_services = match field(input, "blocked_services") {
        Some(Value::Array(items)) => items
            .iter()
            .filter(|item| string(item) == "youtube")
            .map(|_| BlockedService {
                name: "youtube".into(),
                rules: b"||youtube.com^\n".to_vec(),
                schedule: weekly(field(input, "service_schedule")),
            })
            .collect(),
        _ => Vec::new(),
    };

    let safe_browsing = checker(field(input, "sb_blocked"));
    let parental = checker(field(input, "parental_blocked"));
    let safe_search = field(input, "safesearch");
    let safe_search_config = SafeSearchConfig {
        enabled: bool_value(safe_search.and_then(|value| field(value, "enabled"))),
        bing: bool_value(safe_search.and_then(|value| field(value, "bing"))),
        duckduckgo: bool_value(safe_search.and_then(|value| field(value, "duckduckgo"))),
        ecosia: bool_value(safe_search.and_then(|value| field(value, "ecosia"))),
        google: bool_value(safe_search.and_then(|value| field(value, "google"))),
        pixabay: bool_value(safe_search.and_then(|value| field(value, "pixabay"))),
        yandex: bool_value(safe_search.and_then(|value| field(value, "yandex"))),
        youtube: bool_value(safe_search.and_then(|value| field(value, "youtube"))),
    };
    let use_safe_search = safe_search_config.enabled;
    let safe_search_engine = RulesSafeSearch::new(safe_search_config)?;

    let engine = FilterEngine::with_rewrites(allow, block, rewrites)?
        .with_hosts(hosts)
        .with_blocked_services(blocked_services)?
        .with_checkers(safe_browsing, parental)
        .with_safe_search(use_safe_search.then(|| std::sync::Arc::new(safe_search_engine) as _));
    let settings = Settings {
        filtering_enabled: bool_value(field(input, "filtering_enabled")),
        protection_enabled: bool_value(field(input, "protection_enabled")),
        safe_browsing_enabled: bool_value(field(input, "safe_browsing_enabled")),
        parental_enabled: bool_value(field(input, "parental_enabled")),
        safe_search_enabled: use_safe_search,
        ..Settings::default()
    };
    engine
        .check_host(
            string(required(input, "host")?),
            number(required(input, "qtype")?) as u16,
            &settings,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()).into())
}

fn lists(value: Option<&Value>) -> std::result::Result<Vec<FilterList>, Box<dyn StdError>> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                Ok(FilterList {
                    id: number(required(item, "id")?) as i64 as u64,
                    text: string(required(item, "data")?).as_bytes().to_vec(),
                })
            })
            .collect(),
        _ => Ok(Vec::new()),
    }
}

fn checker(value: Option<&Value>) -> Option<std::sync::Arc<dyn Checker>> {
    let hosts = match value {
        Some(Value::Array(items)) => items.iter().map(|item| string(item).into()).collect(),
        _ => HashSet::new(),
    };
    (!hosts.is_empty()).then(|| std::sync::Arc::new(ListChecker(hosts)) as _)
}

fn weekly(value: Option<&Value>) -> Option<agh_json::schedule::Weekly> {
    let value = value?;
    let bytes = agh_json::marshal(value).ok()?;
    let mut schedule = agh_json::schedule::Weekly::default();
    agh_json::unmarshal(&bytes, &mut schedule).ok()?;
    Some(schedule)
}

fn result_value(result: &Result) -> Value {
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
        fields.insert(
            "Rules".into(),
            Value::Array(
                result
                    .rules
                    .iter()
                    .map(|rule| {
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
                        if let Some(ip) = &rule.ip {
                            fields.insert("IP".into(), Value::String(ip.clone()));
                        }
                        Value::Object(fields)
                    })
                    .collect(),
            ),
        );
    }
    if let Some(name) = &result.canon_name {
        fields.insert("CanonName".into(), Value::String(name.clone()));
    }
    if !result.ip_list.is_empty() {
        fields.insert(
            "IPList".into(),
            Value::Array(result.ip_list.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(rewrite) = &result.dns_rewrite {
        let mut rewrite_fields = BTreeMap::new();
        if !rewrite.response.is_empty() {
            rewrite_fields.insert(
                "Response".into(),
                Value::Object(
                    rewrite
                        .response
                        .iter()
                        .map(|(rr_type, values)| {
                            let value = values.as_ref().map_or(Value::Null, |values| {
                                Value::Array(values.iter().cloned().map(Value::String).collect())
                            });
                            (rr_type.to_string(), value)
                        })
                        .collect(),
                ),
            );
        }
        if rewrite.rcode != 0 {
            rewrite_fields.insert("RCode".into(), Value::Number(f64::from(rewrite.rcode)));
        }
        fields.insert("DNSRewriteResult".into(), Value::Object(rewrite_fields));
    }
    if let Some(name) = &result.service_name {
        fields.insert("ServiceName".into(), Value::String(name.clone()));
    }
    Value::Object(fields)
}

fn parse(text: &str) -> std::result::Result<Value, Box<dyn StdError>> {
    let mut value = Value::Null;
    agh_json::unmarshal(text.as_bytes(), &mut value)?;
    Ok(value)
}

fn required<'a>(value: &'a Value, name: &str) -> std::result::Result<&'a Value, io::Error> {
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
    fn start() -> std::result::Result<Self, Box<dyn StdError>> {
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

    fn request(&mut self, value: &Value) -> std::result::Result<Value, Box<dyn StdError>> {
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
