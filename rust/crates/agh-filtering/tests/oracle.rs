use std::collections::{BTreeMap, HashSet};
use std::error::Error as StdError;
use std::fs;
use std::io;
use std::path::PathBuf;

use agh_filtering::{
    BlockedService, Checker, FilterEngine, FilterList, HostsEntry, LegacyRewrite, Reason, Result,
    Result as FilterResult, SafeSearch, SafeSearchResult, Settings,
};
use agh_json::Value;

struct ListChecker(HashSet<String>);

impl Checker for ListChecker {
    fn check(&self, host: &str) -> std::result::Result<bool, String> {
        Ok(self.0.contains(host))
    }
}

struct GoogleSafeSearch;

impl SafeSearch for GoogleSafeSearch {
    fn check(
        &self,
        host: &str,
        rr_type: u16,
    ) -> std::result::Result<Option<SafeSearchResult>, String> {
        Ok(
            (host == "www.google.com" && rr_type == 1).then(|| SafeSearchResult {
                canon_name: Some("forcesafesearch.google.com".into()),
                ip_list: Vec::new(),
                rules: Vec::new(),
            }),
        )
    }
}

#[test]
fn fixed_filtering_cases_match_go_goldens() -> std::result::Result<(), Box<dyn StdError>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let cases = fs::read_to_string(root.join("rust/oracle/filtering/cases.jsonl"))?;
    let goldens = fs::read_to_string(root.join("rust/oracle/filtering/golden.jsonl"))?;
    let cases: Vec<_> = cases.lines().collect();
    let goldens: Vec<_> = goldens.lines().collect();
    assert_eq!(cases.len(), goldens.len());

    for (case_line, golden_line) in cases.into_iter().zip(goldens) {
        let case = parse(case_line)?;
        let expected = parse(golden_line)?;
        let case_id = string(required(&case, "case_id")?);
        let input = required(&case, "filter_check")?;
        let result = run_filter_check(input)?;
        let got = object([
            ("matched", Value::Bool(result.reason.matched())),
            ("reason", Value::String(result.reason.api_name().into())),
            ("result", result_value(&result)),
        ]);

        assert_eq!(got, expected, "filtering oracle case {case_id}");
    }

    Ok(())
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
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let ip = words.next()?;
                words
                    .map(|host| HostsEntry {
                        ip: ip.into(),
                        host: host.into(),
                    })
                    .next()
            })
            .collect(),
        _ => Vec::new(),
    };

    let blocked_services = if bool_value(field(input, "apply_service_list")) {
        match field(input, "blocked_services") {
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
        }
    } else {
        Vec::new()
    };

    let safe_browsing = checker(field(input, "sb_blocked"));
    let parental = checker(field(input, "parental_blocked"));
    let safe_search = field(input, "safesearch");
    let use_google = bool_value(safe_search.and_then(|value| field(value, "enabled")))
        && bool_value(safe_search.and_then(|value| field(value, "google")));

    let engine = FilterEngine::with_rewrites(allow, block, rewrites)?
        .with_hosts(hosts)
        .with_blocked_services(blocked_services)?
        .with_checkers(safe_browsing, parental)
        .with_safe_search(use_google.then(|| std::sync::Arc::new(GoogleSafeSearch) as _));
    let settings = Settings {
        filtering_enabled: bool_value(field(input, "filtering_enabled")),
        protection_enabled: bool_value(field(input, "protection_enabled")),
        safe_browsing_enabled: bool_value(field(input, "safe_browsing_enabled")),
        parental_enabled: bool_value(field(input, "parental_enabled")),
        safe_search_enabled: use_google,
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
                            (
                                rr_type.to_string(),
                                Value::Array(values.iter().cloned().map(Value::String).collect()),
                            )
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
