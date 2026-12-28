//! The differential test of the operations on lists and settings against
//! `rust/oracle/filtering/ops`, which runs the HTTP handlers of Go.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agh_filtering::safesearch::{DefaultSafeSearch, SafeSearchConfig};
use agh_filtering::{BlockedServices, Config, DnsFilter, LegacyRewrite, ListError};
use agh_json::Value;
use common::{StubClient, TempDir};

fn parse(text: &str) -> Value {
    let mut value = Value::Null;
    agh_json::unmarshal(text.as_bytes(), &mut value).unwrap();

    value
}

fn string(value: &str) -> Value {
    Value::String(value.into())
}

fn number(n: impl Into<f64>) -> Value {
    Value::Number(n.into())
}

fn object(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn json(value: &Value) -> String {
    String::from_utf8(agh_json::marshal(value).unwrap()).unwrap()
}

fn get<'a>(value: &'a Value, name: &str) -> &'a Value {
    match value {
        Value::Object(fields) => fields.get(name).unwrap_or(&Value::Null),
        _ => &Value::Null,
    }
}

fn text(value: &Value) -> &str {
    match value {
        Value::String(s) => s,
        _ => "",
    }
}

fn items(value: &Value) -> &[Value] {
    match value {
        Value::Array(a) => a,
        _ => &[],
    }
}

struct Go {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Go {
    fn start(dir: &TempDir) -> (Self, String) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let mut child = Command::new("go")
            .current_dir(root)
            .args(["run", "./rust/oracle/filtering/ops"])
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut go = Self {
            child,
            input,
            output,
        };
        let base = text(&go.read()).to_owned();

        (go, base)
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        assert!(self.output.read_line(&mut line).unwrap() > 0, "oracle died");

        parse(&line)
    }

    fn send(&mut self, value: &Value) -> Value {
        let mut line = json(value);
        line.push('\n');
        self.input
            .as_mut()
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();

        self.read()
    }
}

impl Drop for Go {
    fn drop(&mut self) {
        self.input = None;
        let _ = self.child.wait();
    }
}

/// A request of the API: the method, the path, and the body.
#[derive(Debug, PartialEq)]
struct Request {
    method: &'static str,
    path: String,
    body: Value,
}

struct Rust {
    filter: DnsFilter,
    client: Arc<StubClient>,
    runtime: tokio::runtime::Runtime,
}

fn failure(err: ListError) -> (u16, String) {
    let status = match err {
        ListError::BadRequest(_) => 400,
        ListError::Unprocessable(_) => 422,
        ListError::Internal(_) => 500,
    };

    (status, format!("{err}\n"))
}

fn done(res: Result<(), ListError>, ok: &str) -> (u16, String) {
    match res {
        Ok(()) => (200, ok.into()),
        Err(err) => failure(err),
    }
}

fn entry(value: &Value) -> (&str, &str, Option<bool>) {
    let enabled = match get(value, "enabled") {
        Value::Bool(b) => Some(*b),
        _ => None,
    };

    (
        text(get(value, "domain")),
        text(get(value, "answer")),
        enabled,
    )
}

fn list_json(flt: &agh_filtering::FilterYaml) -> Value {
    object(vec![
        ("url", string(&flt.url)),
        ("name", string(&flt.name)),
        ("enabled", Value::Bool(flt.enabled)),
        ("rules_count", number(flt.rules_count as u32)),
        ("id", number(flt.id as f64)),
    ])
}

impl Rust {
    fn new(dir: &TempDir) -> Self {
        let client = Arc::new(StubClient::default());
        let mut conf = Config::new(dir.path().join("rdata"), client.clone());
        conf.safe_fs_patterns = vec![format!("{}/local/*", dir.path().display())];
        conf.max_http_size = 4096;
        conf.filtering_enabled = true;
        conf.protection_enabled = true;
        conf.safe_search = Some(Arc::new(
            DefaultSafeSearch::new(&SafeSearchConfig::default(), 4096, Duration::from_secs(60))
                .unwrap(),
        ));
        conf.blocked_services = Some(BlockedServices {
            schedule: agh_json::schedule::Weekly::empty(),
            ..BlockedServices::default()
        });
        let filter = DnsFilter::new(conf).unwrap();
        filter.enable_filters(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        Self {
            filter,
            client,
            runtime,
        }
    }

    fn call(&self, request: &Request) -> (u16, String) {
        let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
        let body = &request.body;
        let flag = |name: &str| get(body, name) == &Value::Bool(true);
        let str_of = |name: &str| text(get(body, name));
        let f = &self.filter;
        match path {
            "/control/filtering/add_url" => {
                let res = self.runtime.block_on(f.add_url(
                    str_of("url"),
                    str_of("name"),
                    flag("whitelist"),
                ));
                match res {
                    Ok(n) => (200, format!("OK {n} rules\n")),
                    Err(err) => failure(err),
                }
            }
            "/control/filtering/remove_url" => {
                let n = self
                    .runtime
                    .block_on(f.remove_url(str_of("url"), flag("whitelist")));
                (200, format!("OK {n} rules\n"))
            }
            "/control/filtering/set_url" => {
                let data = get(body, "data");
                let res = self.runtime.block_on(f.set_url(
                    str_of("url"),
                    text(get(data, "url")),
                    text(get(data, "name")),
                    get(data, "enabled") == &Value::Bool(true),
                    flag("whitelist"),
                ));
                done(res, "")
            }
            "/control/filtering/set_rules" => {
                let rules = items(get(body, "rules"))
                    .iter()
                    .map(|r| text(r).to_owned())
                    .collect();
                f.set_user_rules(rules);
                (200, String::new())
            }
            "/control/filtering/refresh" => {
                match self.runtime.block_on(f.refresh(flag("whitelist"))) {
                    Ok(n) => (200, json(&object(vec![("updated", number(n as u32))]))),
                    Err(err) => failure(err),
                }
            }
            "/control/filtering/config" => {
                let Value::Number(interval) = get(body, "interval") else {
                    unreachable!()
                };
                done(
                    f.set_filtering_config(flag("enabled"), *interval as u32),
                    "",
                )
            }
            "/control/filtering/status" => {
                let status = f.status();
                let lists = |flts: &[agh_filtering::FilterYaml]| {
                    if flts.is_empty() {
                        Value::Null
                    } else {
                        Value::Array(flts.iter().map(list_json).collect())
                    }
                };
                let rules = status.user_rules.iter().map(|r| string(r)).collect();
                (
                    200,
                    json(&object(vec![
                        ("filters", lists(&status.filters)),
                        ("whitelist_filters", lists(&status.whitelist_filters)),
                        ("user_rules", Value::Array(rules)),
                        ("interval", number(status.interval_hours)),
                        ("enabled", Value::Bool(status.enabled)),
                    ])),
                )
            }
            "/control/filtering/check_host" => {
                let mut name = "";
                let mut qtype = 1;
                let mut client = "";
                for pair in query.split('&') {
                    match pair.split_once('=') {
                        Some(("name", v)) => name = v,
                        Some(("qtype", "AAAA")) => qtype = 28,
                        Some(("qtype", "HTTPS")) => qtype = 65,
                        Some(("client", v)) => client = v,
                        _ => {}
                    }
                }
                match self.runtime.block_on(f.check_host_as(name, qtype, client)) {
                    Ok(r) => (200, check_json(&r)),
                    Err(err) => failure(err),
                }
            }
            "/control/rewrite/list" => {
                let list = f.rewrites().into_iter().map(|r| {
                    object(vec![
                        ("domain", string(&r.domain)),
                        ("answer", string(&r.answer)),
                        ("enabled", Value::Bool(r.enabled)),
                    ])
                });
                (200, json(&Value::Array(list.collect())))
            }
            "/control/rewrite/add" => {
                let (domain, answer, enabled) = entry(body);
                let rewrite = LegacyRewrite::new(domain, answer, enabled.unwrap_or(true));
                done(f.add_rewrite(rewrite), "")
            }
            "/control/rewrite/delete" => {
                let (domain, answer, _) = entry(body);
                f.delete_rewrite(domain, answer);
                (200, String::new())
            }
            "/control/rewrite/update" => {
                let (old_domain, old_answer, _) = entry(get(body, "target"));
                let (domain, answer, enabled) = entry(get(body, "update"));
                done(
                    f.update_rewrite((old_domain, old_answer), domain, answer, enabled),
                    "",
                )
            }
            "/control/rewrite/settings" => (
                200,
                json(&object(vec![(
                    "enabled",
                    Value::Bool(f.rewrites_enabled()),
                )])),
            ),
            "/control/rewrite/settings/update" => {
                f.set_rewrites_enabled(flag("enabled"));
                (200, String::new())
            }
            "/control/blocked_services/update" => {
                let ids = items(get(body, "ids"))
                    .iter()
                    .map(|r| text(r).to_owned())
                    .collect();
                let services = BlockedServices {
                    schedule: agh_json::schedule::Weekly::empty(),
                    ids,
                };
                done(f.set_blocked_services(services), "")
            }
            "/control/safesearch/settings" => {
                let conf = SafeSearchConfig {
                    enabled: flag("enabled"),
                    bing: flag("bing"),
                    duckduckgo: flag("duckduckgo"),
                    ecosia: flag("ecosia"),
                    google: flag("google"),
                    pixabay: flag("pixabay"),
                    yandex: flag("yandex"),
                    youtube: flag("youtube"),
                };
                done(f.set_safe_search_config(conf), "OK\n")
            }
            other => panic!("unknown path {other}"),
        }
    }
}

fn check_json(r: &agh_filtering::FilterResult) -> String {
    let rules = r.rules.iter().map(|rule| {
        object(vec![
            ("text", string(&rule.text)),
            ("filter_list_id", number(rule.filter_list_id as f64)),
        ])
    });
    let ips = if r.ip_list.is_empty() {
        Value::Null
    } else {
        Value::Array(r.ip_list.iter().map(|ip| string(&ip.to_string())).collect())
    };

    json(&object(vec![
        ("reason", string(r.reason.api_name())),
        ("rules", Value::Array(rules.collect())),
        ("service_name", string(&r.service_name)),
        ("cname", string(&r.canon_name)),
        ("ip_addrs", ips),
    ]))
}

/// Replaces the list IDs, which start at the current time, with the URL of the
/// list, and drops the update times.
fn normalize(body: &str, ids: &HashMap<u64, String>) -> String {
    if !body.starts_with(['{', '[']) {
        return body.to_owned();
    }

    fn walk(value: &mut Value, ids: &HashMap<u64, String>) {
        match value {
            Value::Array(a) => a.iter_mut().for_each(|v| walk(v, ids)),
            Value::Object(fields) => {
                fields.remove("last_updated");
                for name in ["id", "filter_list_id"] {
                    if let Some(Value::Number(n)) = fields.get(name)
                        && let Some(url) = ids.get(&(*n as u64))
                    {
                        let url = url.clone();
                        fields.insert(name.into(), Value::String(url));
                    }
                }
                fields.values_mut().for_each(|v| walk(v, ids));
            }
            _ => {}
        }
    }

    let mut value = parse(body);
    walk(&mut value, ids);

    json(&value)
}

/// The IDs of the lists in a status.
fn ids(status: &str) -> HashMap<u64, String> {
    let status = parse(status);
    let mut ids = HashMap::new();
    for key in ["filters", "whitelist_filters"] {
        for flt in items(get(&status, key)) {
            if let Value::Number(id) = get(flt, "id") {
                ids.insert(*id as u64, format!("{key} {}", text(get(flt, "url"))));
            }
        }
    }

    ids
}

struct Both {
    go: Go,
    rust: Rust,
    base: String,
    history: Vec<String>,
    dir: TempDir,
}

impl Both {
    fn new() -> Self {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.path().join("local")).unwrap();
        let (go, base) = Go::start(&dir);
        let rust = Rust::new(&dir);

        Self {
            go,
            rust,
            base,
            history: Vec::new(),
            dir,
        }
    }

    fn serve(&mut self, path: &str, status: u16, content: &str) {
        self.history
            .push(format!("serve {path} {status} {content:?}"));
        self.go.send(&object(vec![
            ("serve", string(path)),
            ("status", number(status)),
            ("content", string(content)),
        ]));
        self.rust
            .client
            .set(&format!("{}{path}", self.base), status, content);
    }

    fn go_call(&mut self, method: &str, path: &str, body: &str) -> (u16, String) {
        let resp = self.go.send(&object(vec![
            ("method", string(method)),
            ("path", string(path)),
            ("body", string(body)),
        ]));
        let Value::Number(status) = get(&resp, "status") else {
            panic!("no status")
        };

        (*status as u16, text(get(&resp, "body")).to_owned())
    }

    fn call(&mut self, request: &Request) -> (u16, String) {
        let body = if request.body == Value::Null {
            String::new()
        } else {
            json(&request.body)
        };
        self.history
            .push(format!("{} {} {body}", request.method, request.path));

        let want = self.go_call(request.method, &request.path, &body);
        let got = self.rust.call(request);
        if request.method != "GET" {
            // As the oracle does: there is no updates loop here.
            self.rust.filter.enable_filters(false);
        }

        let go_ids = ids(&self.go_call("GET", "/control/filtering/status", "").1);
        let rust_status = self.rust.call(&Request {
            method: "GET",
            path: "/control/filtering/status".into(),
            body: Value::Null,
        });
        let rust_ids = ids(&rust_status.1);
        let want_norm = (want.0, normalize(&want.1, &go_ids));
        let got_norm = (got.0, normalize(&got.1, &rust_ids));
        assert!(
            got_norm == want_norm,
            "mismatch\nrust: {got_norm:?}\ngo:   {want_norm:?}\nhistory:\n{}",
            self.history.join("\n"),
        );

        got
    }

    /// Compares the status and the checks of some hosts.
    fn compare_state(&mut self) {
        for path in ["/control/filtering/status", "/control/rewrite/list"] {
            self.call(&Request {
                method: "GET",
                path: path.into(),
                body: Value::Null,
            });
        }
    }

    fn check(&mut self, host: &str, qtype: &str, client: &str) {
        self.call(&Request {
            method: "GET",
            path: format!(
                "/control/filtering/check_host?name={host}&qtype={qtype}&client={client}"
            ),
            body: Value::Null,
        });
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;

        (self.0 % n as u64) as usize
    }

    fn flag(&mut self) -> bool {
        self.below(2) == 0
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

const OPERATIONS_PER_SEQUENCE: usize = 80;

#[derive(Debug, PartialEq)]
enum FuzzAction {
    Serve {
        path: &'static str,
        status: u16,
        content: &'static str,
    },
    Write {
        name: &'static str,
        content: &'static str,
    },
    Call(Request),
    CompareState,
}

#[derive(Debug, PartialEq)]
struct FuzzOperation {
    action: FuzzAction,
    host: &'static str,
    qtype: &'static str,
    client: &'static str,
}

#[derive(Debug, PartialEq)]
struct FuzzSequence {
    initial_contents: Vec<&'static str>,
    operations: Vec<FuzzOperation>,
}

// Generate all random inputs for one operation without touching either server.
// Replay advancement and the live differential both use this exact generator.
fn generate_operation(random: &mut Random, base: &str, dir: &Path) -> FuzzOperation {
    let action = match random.below(20) {
        0 | 1 => {
            let path = random.pick(PATHS);
            let status = [200, 200, 200, 404, 500][random.below(5)];
            let content = random.pick(CONTENTS);
            FuzzAction::Serve {
                path,
                status,
                content,
            }
        }
        2 => {
            let name = random.pick(LOCAL_FILES);
            let content = random.pick(CONTENTS);
            FuzzAction::Write { name, content }
        }
        3..=5 => {
            let body = object(vec![
                ("url", string(&url_for(base, dir, random))),
                ("name", string(random.pick(FILTER_NAMES))),
                ("whitelist", Value::Bool(random.below(4) == 0)),
            ]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/add_url".into(),
                body,
            })
        }
        6 => {
            let body = object(vec![
                ("url", string(&url_for(base, dir, random))),
                ("whitelist", Value::Bool(random.below(4) == 0)),
            ]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/remove_url".into(),
                body,
            })
        }
        7 | 8 => {
            let old = url_for(base, dir, random);
            let new = if random.flag() {
                old.clone()
            } else {
                url_for(base, dir, random)
            };
            let data = object(vec![
                ("url", string(&new)),
                ("name", string(random.pick(SET_URL_NAMES))),
                ("enabled", Value::Bool(random.below(3) != 0)),
            ]);
            let body = object(vec![
                ("url", string(&old)),
                ("data", data),
                ("whitelist", Value::Bool(random.below(4) == 0)),
            ]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/set_url".into(),
                body,
            })
        }
        9 => {
            let body = object(vec![("whitelist", Value::Bool(random.below(4) == 0))]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/refresh".into(),
                body,
            })
        }
        10 => {
            let rules = (0..random.below(3))
                .map(|_| string(random.pick(USER_RULES)))
                .collect();
            let body = object(vec![("rules", Value::Array(rules))]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/set_rules".into(),
                body,
            })
        }
        11 => {
            let body = object(vec![
                ("enabled", Value::Bool(random.below(4) != 0)),
                ("interval", number([0, 1, 24, 8760, 8761][random.below(5)])),
            ]);
            FuzzAction::Call(Request {
                method: "POST",
                path: "/control/filtering/config".into(),
                body,
            })
        }
        12 | 13 => FuzzAction::Call(Request {
            method: "POST",
            path: "/control/rewrite/add".into(),
            body: object(rewrite_entry(random)),
        }),
        14 => FuzzAction::Call(Request {
            method: "POST",
            path: "/control/rewrite/delete".into(),
            body: object(rewrite_entry(random)),
        }),
        15 => {
            let target = object(rewrite_entry(random));
            let update = object(rewrite_entry(random));
            let body = object(vec![("target", target), ("update", update)]);
            FuzzAction::Call(Request {
                method: "PUT",
                path: "/control/rewrite/update".into(),
                body,
            })
        }
        16 => {
            let body = object(vec![("enabled", Value::Bool(random.below(4) != 0))]);
            FuzzAction::Call(Request {
                method: "PUT",
                path: "/control/rewrite/settings/update".into(),
                body,
            })
        }
        17 => {
            let ids = (0..random.below(3))
                .map(|_| string(random.pick(BLOCKED_SERVICE_IDS)))
                .collect();
            let body = object(vec![("ids", Value::Array(ids))]);
            FuzzAction::Call(Request {
                method: "PUT",
                path: "/control/blocked_services/update".into(),
                body,
            })
        }
        18 => {
            let body = SAFE_SEARCH_FIELDS
                .iter()
                .copied()
                .map(|k| (k, Value::Bool(random.below(3) != 0)))
                .collect();
            FuzzAction::Call(Request {
                method: "PUT",
                path: "/control/safesearch/settings".into(),
                body: object(body),
            })
        }
        _ => FuzzAction::CompareState,
    };

    let host = random.pick(HOSTS);
    let qtype = random.pick(Q_TYPES);
    let client = random.pick(CLIENTS);
    FuzzOperation {
        action,
        host,
        qtype,
        client,
    }
}

// Generate the complete deterministic input for one sequence without touching
// either server. Both live fuzzing and exact replay use this function.
fn generate_sequence(random: &mut Random, base: &str, dir: &Path) -> FuzzSequence {
    let initial_contents = PATHS.iter().map(|_| random.pick(CONTENTS)).collect();
    let operations = (0..OPERATIONS_PER_SEQUENCE)
        .map(|_| generate_operation(random, base, dir))
        .collect();
    FuzzSequence {
        initial_contents,
        operations,
    }
}

// Advance using the exact same pure sequence generator as live fuzzing.
fn skip_sequence_draws(random: &mut Random) {
    let _ = generate_sequence(
        random,
        "http://127.0.0.1:12345",
        Path::new("/tmp/ops-replay"),
    );
}

fn parse_sequence(value: &str) -> Result<u64, std::num::ParseIntError> {
    value.parse()
}

/// `AGH_FUZZ_SEQUENCE` is an optional zero-based index (`0` selects the first
/// sequence). Values must be UTF-8 u64 integers; values outside that range fail
/// before either server is started. With the variable absent, fuzzing remains
/// time-based and runs every generated sequence as before.
fn exact_sequence_from_env() -> Option<u64> {
    let value = std::env::var_os("AGH_FUZZ_SEQUENCE")?;
    let value = value
        .into_string()
        .expect("AGH_FUZZ_SEQUENCE must be valid UTF-8");
    Some(parse_sequence(&value).expect("AGH_FUZZ_SEQUENCE must be a zero-based u64 index"))
}

const PATHS: &[&str] = &["/a", "/b", "/c", "/d"];

const CONTENTS: &[&str] = &[
    "",
    "# only a comment\n",
    "||a.example^\n",
    "||a.example^\n||b.example^\n",
    "! Title: Named\n||b.example^\n0.0.0.0 c.example\n",
    "! Title: Other\n@@||a.example^\n",
    "<!DOCTYPE html>\n<html></html>",
    "||c.example^\n\u{1}binary",
    "||d.example^$dnsrewrite=NOERROR;A;192.0.2.1\n",
    "  ||a.example^  \r\n\r\n! comment\r\n",
];

const HOSTS: &[&str] = &[
    "a.example",
    "b.example",
    "c.example",
    "d.example",
    "r.example",
    "www.google.com",
    "youtube.com",
    "yandex.ru",
];

const DOMAINS: &[&str] = &["r.example", "R.Example", "*.example", "a.example"];

const ANSWERS: &[&str] = &[
    "192.0.2.9",
    "2001:db8::9",
    "a.example",
    "A",
    "AAAA",
    "",
    "bad answer",
];

const LOCAL_FILES: &[&str] = &["one.txt", "two.txt", "outside.txt"];
const INVALID_URLS: &[&str] = &["", "ftp://x/y", "notaurl", "http://[::1", "//x", "a b"];
const FILTER_NAMES: &[&str] = &["", "", "mine"];
const SET_URL_NAMES: &[&str] = &["", "n"];
const USER_RULES: &[&str] = &[
    "||a.example^",
    "@@||b.example^",
    "||r.example^",
    "||a.example^$client=192.0.2.7",
];
const BLOCKED_SERVICE_IDS: &[&str] = &["youtube", "facebook", "nope", "x y"];
const SAFE_SEARCH_FIELDS: &[&str] = &[
    "enabled",
    "bing",
    "duckduckgo",
    "ecosia",
    "google",
    "pixabay",
    "yandex",
    "youtube",
];
const Q_TYPES: &[&str] = &["A", "AAAA", "HTTPS"];
const CLIENTS: &[&str] = &["", "", "192.0.2.7", "kid"];

fn url_for(base: &str, dir: &Path, random: &mut Random) -> String {
    let local = dir.join("local");
    let local = local.display();
    match random.below(12) {
        0 => format!("{local}/one.txt"),
        1 => format!("{local}/two.txt"),
        2 => format!("{local}/missing.txt"),
        3 => format!("{}/outside.txt", dir.display()),
        4 => random
            // "http://" passes validation in both, and the error then is the client's.
            .pick(INVALID_URLS)
            .into(),
        _ => format!("{base}{}", random.pick(PATHS)),
    }
}

fn rewrite_entry(random: &mut Random) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        ("domain", string(random.pick(DOMAINS))),
        ("answer", string(random.pick(ANSWERS))),
    ];
    if random.flag() {
        fields.push(("enabled", Value::Bool(random.flag())));
    }

    fields
}

fn apply_operation(both: &mut Both, generated: FuzzOperation) {
    match generated.action {
        FuzzAction::Serve {
            path,
            status,
            content,
        } => both.serve(path, status, content),
        FuzzAction::Write { name, content } => {
            let dir = match name {
                "outside.txt" => both.dir.path().to_owned(),
                _ => both.dir.path().join("local"),
            };
            both.history.push(format!("write {name} {content:?}"));
            std::fs::write(dir.join(name), content).unwrap();
        }
        FuzzAction::Call(request) => {
            both.call(&request);
        }
        FuzzAction::CompareState => both.compare_state(),
    }

    both.check(generated.host, generated.qtype, generated.client);
}

#[test]
fn differential_operations() {
    let seconds: u64 = std::env::var("AGH_FUZZ_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let seed: u64 = std::env::var("AGH_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        })
        .max(1);
    let mut random = Random(seed);
    let exact_sequence = exact_sequence_from_env();
    if let Some(target) = exact_sequence {
        for _ in 0..target {
            skip_sequence_draws(&mut random);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut sequences = 0u32;
    let mut operations = 0u32;
    let mut statuses = BTreeMap::new();
    let mut sequence_index = exact_sequence.unwrap_or(0);
    loop {
        if exact_sequence.is_none() && Instant::now() >= deadline {
            break;
        }

        eprintln!("sequence {sequence_index} of seed {seed}");
        let mut both = Both::new();
        let sequence = generate_sequence(&mut random, &both.base, both.dir.path());
        for (path, content) in PATHS.iter().zip(sequence.initial_contents) {
            both.serve(path, 200, content);
        }
        for generated in sequence.operations {
            apply_operation(&mut both, generated);
            operations += 1;
        }
        both.compare_state();
        for line in &both.history {
            if let Some(path) = line.strip_prefix("POST ") {
                let path = path.split(' ').next().unwrap_or_default().to_owned();
                *statuses.entry(path).or_insert(0u32) += 1;
            }
        }
        sequences += 1;
        sequence_index = sequence_index.saturating_add(1);
        if exact_sequence.is_some() {
            break;
        }
    }
    eprintln!("operations fuzz: {sequences} sequences, {operations} operations, {statuses:?}");
}

#[test]
fn replay_sequence_185_input_is_stable() {
    const SEED: u64 = 2026122803;
    const BASE: &str = "http://127.0.0.1:12345";
    let dir = Path::new("/tmp/ops-replay");

    let mut replay = Random(SEED);
    for _ in 0..185 {
        skip_sequence_draws(&mut replay);
    }
    let replayed = generate_sequence(&mut replay, BASE, dir);

    let mut sequential = Random(SEED);
    for _ in 0..185 {
        let _ = generate_sequence(&mut sequential, BASE, dir);
    }
    let expected = generate_sequence(&mut sequential, BASE, dir);

    assert_eq!(replay.0, sequential.0);
    assert_eq!(replayed, expected);
}

#[test]
fn replay_sequence_env_uses_zero_based_u64_indices() {
    assert_eq!(parse_sequence("0").unwrap(), 0);
    assert_eq!(parse_sequence("185").unwrap(), 185);
    assert_eq!(parse_sequence("18446744073709551615").unwrap(), u64::MAX);
    assert!(parse_sequence("18446744073709551616").is_err());
    assert!(parse_sequence("not-a-number").is_err());
}
