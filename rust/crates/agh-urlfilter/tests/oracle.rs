//! Differential tests against the pinned Go urlfilter library.
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use agh_base::bytestring::lossy;
use agh_base::netip::Addr;
use agh_json::{Base64, Encode, Value, marshal, unmarshal};
use agh_urlfilter::{
    DnsEngine, DnsRequest, DnsRewrite, HostRule, MatchedNetworkRule, NetworkRule, RewriteValue,
    RuleList, compile_regexp,
};

#[derive(Clone, Debug)]
struct Query {
    host: Vec<u8>,
    ip: String,
    country: String,
    asn: u32,
    rrtype: u16,
    tags: Vec<String>,
    clients: Vec<String>,
    answer: bool,
}

impl Query {
    fn new(host: impl Into<Vec<u8>>) -> Self {
        Self {
            host: host.into(),
            ip: String::new(),
            country: String::new(),
            asn: 0,
            rrtype: 0,
            tags: Vec::new(),
            clients: Vec::new(),
            answer: false,
        }
    }

    fn json(&self) -> Value {
        obj([
            ("host", bytes(&self.host)),
            ("ip", string(&self.ip)),
            ("country", string(&self.country)),
            ("asn", num(self.asn)),
            ("rrtype", num(self.rrtype)),
            ("tags", arr(self.tags.iter().map(string))),
            ("clients", arr(self.clients.iter().map(string))),
            ("answer", yes(self.answer)),
        ])
    }

    fn with<T>(&self, f: impl FnOnce(&DnsRequest<'_>) -> T) -> T {
        let tags: Vec<_> = self.tags.iter().map(|s| s.as_bytes()).collect();
        let clients: Vec<_> = self.clients.iter().map(|s| s.as_bytes()).collect();
        let r = DnsRequest {
            hostname: &self.host,
            client_ip: Addr::from_text(&self.ip).unwrap(),
            client_tags: &tags,
            client_identifiers: &clients,
            response_country: &self.country,
            response_asn: self.asn,
            rr_type: self.rrtype,
            answer: self.answer,
        };
        f(&r)
    }
}

#[derive(Debug)]
enum Input {
    Match {
        lists: Vec<(u32, Vec<u8>)>,
        queries: Vec<Query>,
    },
    Rule {
        text: Vec<u8>,
        queries: Vec<Query>,
    },
    Regexp {
        text: Vec<u8>,
        target: Vec<u8>,
    },
}

impl Input {
    fn rule(text: impl Into<Vec<u8>>, hosts: &[&str]) -> Self {
        Self::Rule {
            text: text.into(),
            queries: hosts.iter().map(|host| Query::new(*host)).collect(),
        }
    }

    fn regexp(text: impl Into<Vec<u8>>, target: impl Into<Vec<u8>>) -> Self {
        Self::Regexp {
            text: text.into(),
            target: target.into(),
        }
    }

    fn json(&self) -> Value {
        match self {
            Self::Match { lists, queries } => obj([
                ("op", string("match")),
                (
                    "lists",
                    arr(lists
                        .iter()
                        .map(|(id, text)| obj([("id", num(*id)), ("text", bytes(text))]))),
                ),
                ("queries", arr(queries.iter().map(Query::json))),
            ]),
            Self::Rule { text, queries } => obj([
                ("op", string("rule")),
                ("text", bytes(text)),
                ("queries", arr(queries.iter().map(Query::json))),
            ]),
            Self::Regexp { text, target } => obj([
                ("op", string("regexp")),
                ("text", bytes(text)),
                ("target", bytes(target)),
            ]),
        }
    }

    fn rust_result(&self) -> Value {
        let result = match self {
            Self::Match { lists, queries } => DnsEngine::new(
                lists
                    .iter()
                    .map(|(id, text)| RuleList::new(u64::from(*id), text.clone())),
            )
            .map(|engine| {
                let count = Value::Number(engine.rules_count() as f64);
                let matches = queries.iter().map(|query| {
                    query.with(|request| {
                        let m = engine.match_request(request);
                        obj([
                            ("matched", yes(m.matched())),
                            ("basic", m.network_rule.map_or(Value::Null, matched_rule)),
                            ("v4", arr(m.host_rules_v4.iter().map(host_rule))),
                            ("v6", arr(m.host_rules_v6.iter().map(host_rule))),
                            (
                                "network",
                                arr(m.network_rules.iter().copied().map(matched_rule)),
                            ),
                            (
                                "rewrite",
                                arr(m.dns_rewrites().into_iter().map(matched_rule)),
                            ),
                        ])
                    })
                });
                obj([("count", count), ("matches", arr(matches))])
            }),
            Self::Rule { text, queries } => NetworkRule::parse(text, 0).map(|rule| {
                obj([
                    (
                        "rule",
                        rule_json(rule.text(), rule.list_id(), rule.is_allow(), rule.rewrite()),
                    ),
                    ("host", yes(rule.is_host_level())),
                    ("shortcut", string(lossy(rule.shortcut()))),
                    (
                        "matches",
                        arr(queries.iter().map(|q| q.with(|r| yes(rule.matches(r))))),
                    ),
                ])
            }),
            Self::Regexp { text, target } => {
                let re = compile_regexp(text, true);
                Ok(obj([
                    ("valid", yes(re.is_some())),
                    ("match", yes(re.is_some_and(|r| r.is_match(&lossy(target))))),
                ]))
            }
        };
        match result {
            Ok(value) => obj([("ok", value)]),
            Err(error) => obj([("err", string(error))]),
        }
    }
}

fn rule_json(text: &[u8], list_id: u64, allow: bool, rewrite: Option<&DnsRewrite>) -> Value {
    let mut fields = vec![
        ("text", bytes(text)),
        ("list", Value::Number(list_id as f64)),
    ];
    if allow {
        fields.push(("allow", yes(true)));
    }
    if let Some(rewrite) = rewrite {
        fields.push(("rewrite", rewrite_json(rewrite)));
    }
    obj(fields)
}

fn matched_rule(rule: MatchedNetworkRule<'_>) -> Value {
    rule_json(rule.text(), rule.list_id(), rule.is_allow(), rule.rewrite())
}

fn host_rule(rule: &HostRule<'_>) -> Value {
    obj([
        ("text", bytes(rule.text)),
        ("list", Value::Number(rule.list_id as f64)),
        ("ip", string(rule.ip.to_string())),
    ])
}

fn rewrite_json(rewrite: &DnsRewrite) -> Value {
    let value = match &rewrite.value {
        RewriteValue::None => Value::Null,
        RewriteValue::Address(addr) => string(addr.to_string()),
        RewriteValue::Text(text) => string(text.to_str_lossy()),
        RewriteValue::Mx {
            exchange,
            preference,
        } => obj([
            ("Exchange", string(exchange.to_str_lossy())),
            ("Preference", num(*preference)),
        ]),
        RewriteValue::Srv {
            target,
            priority,
            weight,
            port,
        } => obj([
            ("Target", string(target.to_str_lossy())),
            ("Priority", num(*priority)),
            ("Weight", num(*weight)),
            ("Port", num(*port)),
        ]),
        RewriteValue::Svcb {
            params,
            target,
            priority,
        } => {
            let params = params.as_ref().map_or(Value::Null, |params| {
                Value::Object(
                    params
                        .iter()
                        .map(|(key, val)| {
                            (key.to_str_lossy().into_owned(), string(val.to_str_lossy()))
                        })
                        .collect(),
                )
            });
            obj([
                ("Params", params),
                ("Target", string(target.to_str_lossy())),
                ("Priority", num(*priority)),
            ])
        }
    };
    obj([
        ("Value", value),
        ("NewCNAME", string(rewrite.new_cname.to_str_lossy())),
        ("RCode", num(rewrite.rcode)),
        ("RRType", num(rewrite.rr_type)),
    ])
}

fn obj(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn arr(values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(values.into_iter().collect())
}

fn yes(value: bool) -> Value {
    Value::Bool(value)
}

fn num(value: impl Into<f64>) -> Value {
    Value::Number(value.into())
}

fn string(text: impl AsRef<str>) -> Value {
    Value::String(text.as_ref().to_owned())
}

fn bytes(text: &[u8]) -> Value {
    let mut data = Vec::new();
    Base64(text.to_vec()).encode(&mut data).unwrap();
    decode(&data)
}

fn decode(bytes: &[u8]) -> Value {
    let mut value = Value::default();
    unmarshal(bytes, &mut value).unwrap();
    value
}

struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn start() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap();
        let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("oracle-urlfilter-{}", std::process::id()));
        let status = Command::new("go")
            .current_dir(root)
            .args(["build", "-o"])
            .arg(&exe)
            .arg("./rust/oracle/urlfilter")
            .status()
            .expect("Go is needed for the oracle");
        assert!(status.success(), "Go oracle build failed");
        let child = Command::new(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        std::fs::remove_file(&exe).unwrap();
        let mut child = child.unwrap();

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn run(&mut self, inputs: &[Input]) -> usize {
        let mut in_bytes = Vec::new();
        for input in inputs {
            in_bytes.extend(marshal(&input.json()).unwrap());
            in_bytes.push(b'\n');
        }
        let stdin = self.stdin.as_mut().unwrap();
        let stdout = &mut self.stdout;
        std::thread::scope(|scope| {
            scope.spawn(move || stdin.write_all(&in_bytes).unwrap());
            let mut line = Vec::new();
            let mut different = 0;
            for input in inputs {
                line.clear();
                assert_ne!(stdout.read_until(b'\n', &mut line).unwrap(), 0, "{input:?}");
                let go = decode(&line);
                let rust = input.rust_result();
                if rust != go {
                    if different < 15 {
                        eprintln!(
                            "input {}",
                            String::from_utf8_lossy(&marshal(&input.json()).unwrap())
                        );
                        print_difference("result", &go, &rust);
                    }
                    different += 1;
                }
            }

            different
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.wait();
    }
}

fn fixed() -> Vec<Input> {
    let hosts = [
        "example.org",
        "EXAMPLE.org",
        "sub.example.org",
        "example",
        "example.net",
        "example.org.au",
        ".example.org",
        "example.org:53",
        "example.org%3A53",
        "a..example.org",
        "example.org/",
        "example.org\n",
        "127.0.0.1",
        "foo.example.co.uk",
        "foo.example.nom.br",
        "foo.example.blogspot.com",
        "foo.example.kawasaki.jp",
        "example.com.br",
        "K.example.org",
        "example.com",
        "sub.example.com",
        "example.co.uk",
        "sub.example.co.uk",
        "example.blogspot.com",
        "example.kawasaki.jp",
        "city.kawasaki.jp",
        "example.city.kawasaki.jp",
        "example.ck",
        "www.ck",
        "example.local",
        "example.com.",
        ".example.com",
        "EXAMPLE.com",
        "1:2:3:4:5:6:7:1.2.3.4",
        "a\nb",
        "\na",
        "aaaaaa.aaaaaa",
        "example",
        "example.org",
    ];
    let mut cases: Vec<_> = [
        "||example.org^",
        "||example.org/*",
        "||example.org|",
        "||example.org$match-case",
        "||EXAMPLE.org^",
        "|example.org|",
        "example?org",
        "example.org",
        "||a^",
        "example*org^",
        "http://example.org",
        "://example.org",
        "/example\\.org$/",
        "/(?:example|other)\\.org/",
        "/examp[l]e.*/",
        "||example.org^$denyallow=example.net",
        "*$denyallow=example.*",
        "*$denyallow=example.*|~example.org",
        "$denyallow=",
        "||example.org^$domain=~source.org",
        "||example.org^$domain=source.org",
        "$domain=x",
        "||example.org^$dnstype=A|AAAA|~TXT",
        "$dnstype=|A",
        "$dnstype=TYPE666",
        "$dnstype=none",
        "||example.org^$dnstype=RRSIG",
        "$ctag=russia|~guest|",
        "$ctag=UPPER",
        "$client=~",
        "$client=",
        "$client=foo||bar",
        "$client=~'Mary\\'s\\, phone'|127.0.0.0/24",
        "||example.org^$respgeo=AS123|US|~GB",
        "$respgeo=--|AS--",
        "$respgeo=ASnot-a-number",
        "||example.org^$unknown=first\\$part",
        "||example.org^$badfilter,important",
        "",
        "@@",
        "@@*",
        "/",
        "||",
        "^",
        "a",
        "é",
        "éé",
        "a^",
        "a|^",
        "||^",
        "||example.org^$dnsrewrite=192.0.2.1",
        "||example.org^$dnsrewrite=::1",
        "||example.org^$dnsrewrite=NOERROR",
        "||example.org^$dnsrewrite=ServFail",
        "||example.org^$dnsrewrite=NOERROR;MX;10 mx.example.org",
        "||example.org^$dnsrewrite=NOERROR;SRV;10 20 443 service.example.org",
        "||example.org^$dnsrewrite=NOERROR;SVCB;1 target.example.org alpn=h2 port=443 alpn=h3",
        "||example.org^$dnsrewrite=NOERROR;HTTPS;1 .",
        "||example.org^$dnsrewrite=NOERROR;PTR;ptr.example.org.",
        "||example.org^$dnsrewrite=NOERROR;CNAME;cname.example.org",
        "||example.org^$dnsrewrite=NOERROR;TXT;escaped\\,comma;also-semi",
        "||example.org^$dnsrewrite=NOERROR;A;::1",
        "||example.org^$dnsrewrite=NOERROR;AAAA;127.0.0.1",
        "||example.org^$dnsrewrite=NOERROR;SRV;10 20 -443 service.example.org",
        "||example.org^$dnsrewrite=NOERROR;MX;4 x.y.",
        "||example.org^$dnsrewrite=NOERROR;TYPE65536;.",
        "||example.org^$dnsrewrite=NOERROR;TXT",
        "||example.org^$dnsrewrite=BADCOOKIE;..;ignored",
        "||example.org^$dnsrewrite=NOERROR;HTTPS;3 . a=b=c",
        "||example.org^$dnsrewrite=NOERROR;A;::ffff:127.0.0.1",
        "||example.org^$dnsrewrite=NOERROR;AAAA;::ffff:127.0.0.1",
        "||example.org^$dnsrewrite=NOERROR;SRV;10 20 80 target extra",
        "||example.org^$dnsrewrite=NOERROR;HTTPS;1 . a=b a=c",
        "||example.org^$dnsrewrite=NOERROR;SVCB;1 . key=",
        "||example.org^$dnsrewrite=NOERROR;SVCB;1 . =val",
        "||example.org^$dnsrewrite=NOERROR;SVCB;1 . ",
        "||example.org^$dnsrewrite=NOERROR;PTR;.",
        "||example.org^$dnsrewrite=NOERROR;TXT;a;b",
        "||example.org^$dnsrewrite=::ffff:127.0.0.1",
        "*$denyallow=.*",
        "||*example.org^",
        "|||example.org",
        "|||",
        "||a||",
        "a||b",
        "|http://example.org",
        "///*",
        "a/*",
        "||/*",
        "/example.org/.",
        "/.*/",
        "**$client=127.0.0.1",
        "|*$client=127.0.0.1",
        "||*$client=127.0.0.1",
        "|*a$client=127.0.0.1",
        "||k^",
        "||example.org^$client='a\\\\,b'",
        "||example.org^$script,~image",
    ]
    .into_iter()
    .map(|rule| Input::rule(rule, &hosts))
    .collect();

    for name in [
        "third-party",
        "~first-party",
        "~third-party",
        "first-party",
        "match-case",
        "~match-case",
        "important",
        "badfilter",
        "elemhide",
        "generichide",
        "genericblock",
        "jsinject",
        "urlblock",
        "content",
        "stealth",
        "popup",
        "empty",
        "mp4",
        "script",
        "~script",
        "stylesheet",
        "~stylesheet",
        "subdocument",
        "~subdocument",
        "object",
        "~object",
        "image",
        "~image",
        "xmlhttprequest",
        "~xmlhttprequest",
        "media",
        "~media",
        "font",
        "~font",
        "websocket",
        "~websocket",
        "ping",
        "~ping",
        "other",
        "~other",
        "extension",
        "~extension",
        "document",
    ] {
        for prefix in ["", "@@"] {
            cases.push(Input::rule(
                format!("{prefix}||example.org^${name}"),
                &hosts,
            ));
        }
    }

    for list in [
        "||example.org^\n@@||example.org^$important\n127.0.0.1 example.org other.org",
        "/example\\.org/\n/example\\.org/\n||example.org^\n@@||example.org^$dnstype=AAAA",
        " 127.0.0.1 example.org # comment\r\n ::ffff:192.0.2.1 example.org  x y\n! note\nexample.net\n##example.net",
        "||ads.com^$dnsrewrite=192.0.2.1\n||ads.com^$dnsrewrite=192.0.2.2",
        "||ads.cxx^\n||ads.com^$dnsrewrite=192.0.2.1\n||ads.com^$dnsrewrite=192.0.2.2",
        "||example.org^\n||example.org^$badfilter\n||example.org^$dnstype=A,badfilter",
        "||example.org^$dnsrewrite=NOERROR;MX;10 mx.example.org\n@@||example.org^$dnsrewrite=NOERROR;MX;10 mx.example.org",
        "@@||example.org^$dnsrewrite=127.0.0.1\n||example.org^$dnsrewrite=127.0.0.2\n||example.org^$dnsrewrite=127.0.0.1",
        "||example.org^$important,dnsrewrite=127.0.0.1\n@@||example.org^$dnsrewrite\n||example.org^$dnsrewrite=127.0.0.2",
        "||example.org^$dnstype=A\n||example.org^$ctag=browser|~none\n||example.org^$client=127.0.0.0/24|example-client\n||example.org^$respgeo=us|AS123",
        " ||a^ \n||b^\n||foo.bar^\n\t\u{a0} ||example.org^ \u{a0}\r\n",
        "||example.org^$respgeo=--\n||example.org^$respgeo=AS--\n||example.org^$respgeo=~US",
        "127.0.0.1 example.com # comment ##phishing\n0.0.0.0 sub.example.com  ## phishing\n127.0.0.1\texample.org\t##phishing\n||example.org^$dnsrewrite=NOERROR;TXT;#foo##bar\n||example.org^$dnsrewrite=NOERROR;TXT; $$\n||example.org^$dnsrewrite=NOERROR;TXT;$$\n||example.org^ ##bar\n||example.org^##bar\n||example.org^$$bar\nfoo#bar$$baz",
        "127.0.0.1 # comment\n127.0.0.1 example.org#comment\nexample.org#comment\n::ffff:192.0.2.1 example.org\nfe80::1%eth0 example.org\n127.0.0.1 example.org example.org\nexample.com\nEXAMPLE.COM",
        "||example.org^\n||example.org^\n||a^\n||a^\n||example.org^$script\n||example.org^$~script\n||example.org^$script,~image\n||example.org^$~extension",
        "||aaaaaa^$dnsrewrite=NOERROR;MX;10 mx.example.org\n@@||aaaaaa^$dnsrewrite=NOERROR;MX;10 mx.example.org",
        "||example.org^\n||example.org^$badfilter\n||example.org^$dnstype=A,badfilter\n@@||example.org^$dnsrewrite=127.0.0.1",
        "*$denyallow=example.*",
        "||example.org^$client=127.0.0.1|127.0.0.0/24|::1|fe80::/10|0.0.0.0|::",
    ] {
        let mut queries: Vec<_> = hosts.iter().map(|h| Query::new(*h)).collect();
        queries.extend([
            Query::new("ads.com"),
            Query::new("A"),
            Query::new("ads.com.ads.com"),
            Query::new(""),
        ]);
        for rrtype in [1, 28, 16, 255] {
            queries.push(Query {
                host: b"example.org".to_vec(),
                ip: "127.0.0.17".into(),
                country: "Us".into(),
                asn: 123,
                rrtype,
                tags: vec!["browser".into()],
                clients: vec!["example-client".into()],
                answer: rrtype != 255,
            });
        }
        cases.push(Input::Match {
            lists: vec![
                (8, list.as_bytes().to_vec()),
                (12, b"||example2.org^".to_vec()),
            ],
            queries,
        });
    }
    cases.push(Input::Match {
        lists: vec![(8, Vec::new()), (8, Vec::new())],
        queries: Vec::new(),
    });

    for text in [
        r"(?i)\w",
        r"(?i)[\w]",
        r"(?i)[[:word:]]",
        r"(?i)\W",
        r"(?i)\bK\b",
        r"\1",
        r"\12",
        r"\1234",
        r"\Q[\E",
        r"[\Qx\E]",
        r"(?P<0>a)",
        r"(?<x>a)(?<x>b)",
        r"\p{Letter}",
        r"\p{Any}",
        r"\p{ASCII}",
        r"\p{^Greek}",
        r"\p{^Grek}",
        r"(?i)\p{ASCII}",
        r"[\p{^Greek}]",
        r"\x{D800}",
        r"\p{White_Space}",
        r"\w",
        r"\s",
        r"\S",
        r"\d",
        r"\D",
        r"(?i)k",
        r"(?i)s",
        r"[a[b]",
        r"[a&&b]",
        r"[a~~b]",
        r"[a--b]",
        r"[\w-.]",
        r"a{,5}",
        r"x{",
        r"\141",
        r"\0",
        r"\<a",
        r"a**",
        r"a{1001}",
        r"(?x)",
        r"\u0041",
        r"\Aabc\z",
        r"(?im-s:.*?)",
        r"(?i-m)abc",
        r"(? )^..$",
        r"(?)^..$",
        r"(?i-i)A",
        r"(?i-i:A)",
        r"^x$",
        r"(?m)^x$",
        r"x{3,2}",
        r"(x{40}){40}",
        r"(?!)",
        r"\P{Any}",
        r"[\p{ASCII}-a]",
        r"\[a-zA-Z]",
        r"([[ :w]rd:]]+)",
        r"([[:w]rd:]]+)",
        r"(?i)[^a-z]",
        r"\s+",
        r"[\s-\d]",
        r"[a-\d]",
        r"a-",
        r"\e",
        r"(?i)[[:lower:]]",
        r"(?i)[[:upper:]]",
        r"(?i)[[:alpha:]]",
        r"(?i)[[:^lower:]]",
        r"(?i)[[:^upper:]]",
        r"(?i)[[:^word:]]",
        r"(?i)[[:^ascii:]]",
        r"(?i)[^A-Z]",
        r"(?i)\P{ASCII}",
        r"(?i)[^\p{ASCII}]",
        r"(?i)\p{Ll}",
        r"(?i)\P{Ll}",
        r"(?i)\p{Lu}",
        r"(?i)\P{Lu}",
        r"(?i)\p{Greek}",
        r"(?i)\P{Greek}",
        r"(?i)[^\w]",
        r"[!-[:digit:]]",
        r"[!-[:digit:]]]",
        r"[[:alpha:-z]",
        r"[[:alpha:]",
        r"[[a]",
        r"[]]",
        r"[^]]",
        r"[-]",
        r"[a--]",
        r"[a-b-c]",
        r"(?<foo>bar)",
        r"(?i-m-s)a",
        r"(?i--m)a",
        r"(?-i)A",
        r"(?i)(?-i)A",
        r"(?i)a(?-i)B|c",
        r"(?U)a*",
        r"(?U)a*?",
        r"a(?i)*",
        r"a*\Q\E*",
        r"a\Q\E*",
        r"^*",
        r"\A*",
        r"\b*",
        r"\Qfoo",
        r"\Qab\E*",
        r"[\Q-\E]",
        r"\777",
        r"\400",
        r"\077",
        r"\08",
        r"\x{0000000000000041}",
        r"[^\x{d800}]",
        r"\ ",
        r"a{002}",
        r"a{00,2}",
        r"a{1,02}",
        r"(a{40}){0}",
        r"((a{40}){0}){40}",
        r"((a{40})*){40}",
        r"(a{40}|b{40}){25}",
        r"(a{40}|b{40}){26}",
        r"(a{3}){333}",
        r"(a{3}){334}",
        r"(a{2}){500}",
        r"((a{40}){1}){40}",
        r"(a{2}b{2}){300}",
        r"(?i)a|b",
        r"(?i)a(?-i)B|C",
        r"a(?i)b|c",
        r"((?i)a|b)|c",
        r"a*(?i)*",
        r"(?i)a(?-i){2}b",
    ] {
        for target in [
            "a", "A", "[", "ᾠ", "α", "S4", "K", "ſ", "7", "９", "\n", "x\n", "abc", "x{", "a{,5}",
            "&", "~", "\t", "\x0b", "-", "\0", "�",
            "!", ":", "]", "!]", "bar", "aaa", "abb", "foo", " ", "aa", "ǿ", "Ā", "C", "Α", "b", "B", "c", "AAb", "aaB",
        ] {
            cases.push(Input::regexp(text, target));
        }
    }
    cases.push(Input::regexp(r"(a{40}|b{40}){25}", "a".repeat(40)));
    cases.push(Input::regexp(r"(a{3}){333}", "a".repeat(999)));
    cases.push(Input::regexp(r"(a{2}){500}", "a".repeat(1000)));
    cases.push(Input::regexp(r"^..$", vec![0xe2, 0x82]));
    cases.push(Input::rule(b"@@/\xfe[a-b]./".to_vec(), &hosts));
    cases.push(Input::Rule {
        text: b"||\xfe^".to_vec(),
        queries: vec![Query::new(b"\xfe".to_vec()), Query::new("\u{fffd}")],
    });
    cases.push(Input::Rule {
        text: b"||a\xfe^".to_vec(),
        queries: vec![Query::new(b"a\xff".to_vec()), Query::new("a\u{fffd}")],
    });
    cases.push(Input::Match {
        lists: vec![(1, b"||a\xfe^".to_vec()), (2, b"@@/\xfe[a-b]./".to_vec())],
        queries: vec![Query::new(b"\xfeab".to_vec()), Query::new(b"\xffab".to_vec())],
    });
    cases
}

fn print_difference(path: &str, go: &Value, rust: &Value) {
    match (go, rust) {
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (a, b)) in a.iter().zip(b).enumerate() {
                if a != b {
                    print_difference(&format!("{path}[{i}]"), a, b);
                }
            }
        }
        (Value::Object(a), Value::Object(b)) if a.keys().eq(b.keys()) => {
            for (key, a) in a {
                let b = &b[key];
                if a != b {
                    print_difference(&format!("{path}.{key}"), a, b);
                }
            }
        }
        _ => eprintln!("{path}: Go {go:?}, Rust {rust:?}"),
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<'a, T>(&mut self, array: &'a [T]) -> &'a T {
        &array[self.next() as usize % array.len()]
    }

    fn coin(&mut self) -> bool {
        self.next() & 1 == 0
    }

    fn mutate(&mut self, bytes: &mut Vec<u8>, alphabet: &[u8]) {
        let i = self.next() as usize % (bytes.len() + 1);
        match self.next() % 4 {
            0 if i < bytes.len() => {
                bytes.remove(i);
            }
            1 if i < bytes.len() => {
                bytes[i] = *self.pick(alphabet);
            }
            2 => bytes.insert(i, *self.pick(alphabet)),
            _ => {}
        }
    }

    fn dns_rule(&mut self) -> Vec<u8> {
        if self.next() % 5 == 0 {
            return (*self.pick(&[
                b"127.0.0.1 example.org sub.example.org # comment ##ad".as_slice(),
                b"0.0.0.0 example.org\t##ad",
                b"::1 example.org#nospace",
                b":: example.org  # ##phishing",
                b"192.0.2.1 localhost a.test # tail",
                b"example.org##.ad",
                b"! comment line",
                b"# hosts comment line",
                b"||example.org^$dnsrewrite=NOERROR;TXT;#foo##bar",
                b"||example.org^$dnsrewrite=NOERROR;TXT;$$",
            ]))
            .to_vec();
        }
        let mut rule = Vec::new();
        if self.coin() {
            rule.extend(b"@@");
        }
        rule.extend_from_slice(self.pick(&[
            b"||example.org^".as_slice(),
            b"||example.org/*",
            b"|example.org|",
            b"||a^",
            b"*",
            b"|https://example.org|",
            b"||exam*org^",
            b"/example\\.org/",
            b"/example.*/",
            b"/example.*/i",
            b"/(?i)EXAMPLE/",
            b"test",
            b"::1 example.org",
            b"a||bc",
            b"/[a-b]./",
            b"x--y",
            b"example.org",
            b"||example.*^",
            b"||aaaaa.org^",
            b"||example.org.org^",
            b"||sub.example.co.uk^",
        ]));
        let opts = [
            b"dnstype=A|AAAA".as_slice(),
            b"dnstype=A|~MX",
            b"dnstype=~A|HTTPS",
            b"important",
            b"badfilter",
            b"mp4",
            b"empty",
            b"ctag=test|~none",
            b"ctag=~device_pc|test",
            b"client=127.0.0.1|test",
            b"client=192.0.2.0/24|~127.0.0.1|'Test'",
            b"respgeo=AS100|~US",
            b"respgeo=AS0|US|uk",
            b"denyallow=example.*|test.com",
            b"denyallow=example.*|sub.example.*",
            b"domain=~bad.example",
            b"respgeo=--|AS--",
            b"dnsrewrite=NOERROR;TXT;test",
            b"dnsrewrite=127.0.0.1",
            b"dnsrewrite=::1",
            b"dnsrewrite=NXDOMAIN",
            b"dnsrewrite=REFUSED",
            b"dnsrewrite=NOERROR;MX;10 mail.example.org.",
            b"dnsrewrite=NOERROR;SRV;1 2 443 srv.example.org.",
            b"dnsrewrite=NOERROR;HTTPS;1 . alpn=h2",
            b"dnsrewrite=NOERROR;CNAME;target.example.org.",
            b"dnsrewrite",
            b"dnsrewrite=NOERROR;PTR;example.org.",
            b"match-case",
            b"~match-case",
            b"third-party",
            b"extension",
            b"~extension",
            b"~script",
            b"popup",
            b"document",
        ];
        if self.coin() {
            rule.push(b'$');
            rule.extend_from_slice(self.pick(&opts));
            if self.coin() {
                rule.push(b',');
                rule.extend_from_slice(self.pick(&opts));
            }
        }

        rule
    }

    fn query(&mut self) -> Query {
        let mut q = Query::new(*self.pick(&[
            "example.org",
            "EXAMPLE.org",
            "Sub.Example.ORG",
            "sub.example.org",
            "test",
            "test.com",
            "test.co.uk",
            "example.co.uk",
            "sub.example.co.uk",
            "example.org.org",
            "example.org.uk",
            "example.blogspot.com",
            "sub.example.blogspot.com",
            "aaaaa.org",
            "127.0.0.1",
            "a",
            "A",
            "à.example.org",
            "K",
        ]));
        q.rrtype = *self.pick(&[0, 1, 2, 5, 12, 15, 16, 28, 33, 64, 65, 255]);
        q.ip = (*self.pick(&["", "127.0.0.1", "::1", "192.0.2.7", "10.0.0.1", "fe80::1"])).into();
        q.country = (*self.pick(&["", "us", "US", "uk"])).into();
        q.asn = *self.pick(&[0, 1, 100, u32::MAX]);
        if self.coin() {
            q.tags.push((*self.pick(&["test", "device_pc"])).into());
        }
        if self.coin() {
            q.clients.push((*self.pick(&["test", "Test", "127.0.0.1"])).into());
        }
        if self.next() % 11 == 0 {
            self.mutate(&mut q.host, b"a\xff\xfe.");
        }
        q.answer = self.coin();
        q
    }

    fn input(&mut self, n: usize) -> Input {
        const ALPHABET: &[u8] = b"ab.*+-?_:/^|~=,;$@#[]{}()\\\xff\xfe \t";
        match n % 3 {
            0 => {
                let mut text = self.dns_rule();
                if self.coin() {
                    self.mutate(&mut text, ALPHABET);
                }
                Input::Rule {
                    text,
                    queries: vec![self.query(), self.query()],
                }
            }
            1 => {
                let list_count = 1 + (self.next() as usize % 3);
                let mut lists = Vec::with_capacity(list_count);
                for id in 1..=list_count as u32 {
                    let mut list = Vec::new();
                    for _ in 0..1 + self.next() % 8 {
                        let mut text = self.dns_rule();
                        if self.coin() {
                            self.mutate(&mut text, ALPHABET);
                        }
                        list.extend_from_slice(&text);
                        list.push(b'\n');
                    }
                    lists.push((id, list));
                }
                Input::Match {
                    lists,
                    queries: (0..4).map(|_| self.query()).collect(),
                }
            }
            _ => {
                let mut text = self
                    .pick(&[
                        b"(?i)[a-z]".as_slice(),
                        b"(?-i)a|B",
                        b"(?i)a(?-i)B|C",
                        b"(?im-s:.*?)",
                        b"(?m:a(?i)b|c)",
                        b"^a.*b$",
                        b"[^a-w]+",
                        br"\Q.a\E",
                        br"\Q[a\E.*",
                        br"a*\Q\E*",
                        b"a(?i)*",
                        b"a*(?i)?",
                        br"\p{Letter}",
                        br"\P{Latin}",
                        br"\p{Greek}",
                        b"a{,7}",
                        b"a{8,900}",
                        b"a{1,2}?",
                        b"(.?)",
                        b"^(.+)$",
                        b"([[:word:]]+)",
                        b"[[:^xdigit:]]",
                        b"[!-[:digit:]]",
                        b"(?s)^..$",
                        br"[\w\d\s-.]",
                        b"[az-]",
                        b"[a&&b]",
                        br"\x{D800}",
                        br"\x7f",
                        br"\777",
                        br"\x{10ffff}",
                        br"\p{^Greek}",
                        b"a{002}",
                        b"(?:ab){1,5}",
                        b"(?P<n>a)(?P<n>b)",
                        b"((a{40}){0}){40}",
                        b"((a{2}){3}){4}",
                    ])
                    .to_vec();
                if self.coin() {
                    let second = *self.pick(&[
                        b"a".as_slice(),
                        b"|c",
                        b"*",
                        b"?",
                        b"{1,2}",
                        b"(?i)",
                        b"(?-i)",
                        b")",
                    ]);
                    text.extend_from_slice(second);
                }
                if self.coin() {
                    self.mutate(&mut text, ALPHABET);
                }
                let target = self
                    .pick(&[
                        b"a".as_slice(),
                        b"C",
                        b"c",
                        b"a?b",
                        b"a*a",
                        b"[",
                        b"[a",
                        b"\n",
                        b"\r\n",
                        b"ab",
                        b"AB",
                        b"AA",
                        b"missing",
                        b"abc.example",
                        "ñ".as_bytes(),
                        "K".as_bytes(),
                        "αβ".as_bytes(),
                        "\u{01ff}".as_bytes(),
                        b"\x7f",
                        b"\xff\xfe",
                        b"",
                    ])
                    .to_vec();
                Input::regexp(text, target)
            }
        }
    }
}

#[test]
fn differential_urlfilter() {
    let mut oracle = Oracle::start();
    let fixed = fixed();
    let mut bad = oracle.run(&fixed);
    println!("urlfilter: {} fixed inputs, {bad} differences", fixed.len());
    assert_eq!(bad, 0, "differences in fixed cases");

    let secs: u64 = std::env::var("AGH_FUZZ_SECS").map_or(4, |s| s.parse().unwrap());
    let seed = std::env::var("AGH_FUZZ_SEED").map_or_else(
        |_| {
            if secs > 60 {
                SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs()
            } else {
                1
            }
        },
        |s| s.parse().unwrap(),
    );
    let mut rng = Rng(seed.max(1));
    let start = Instant::now();
    let mut count = 0;
    while start.elapsed() < Duration::from_secs(secs) {
        let batch: Vec<_> = (count..count + 96).map(|n| rng.input(n)).collect();
        bad += oracle.run(&batch);
        count += batch.len();
        if bad != 0 {
            break;
        }
    }
    println!(
        "urlfilter: {count} generated inputs, {bad} differences, seed {seed}, {:?}",
        start.elapsed()
    );
    assert_eq!(bad, 0, "differences in generated cases");
}
