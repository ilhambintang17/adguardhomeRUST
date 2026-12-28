//! Compares the crate with the Go code through `rust/oracle/config`.
//!
//! `AGH_FUZZ_SECS` sets the time of the random comparison, `AGH_FUZZ_SEED` its
//! seed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use agh_config::migrate::Migrator;
use agh_config::{LoadOptions, parse, yaml_round_trip};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

/// A directory that doesn't exist, for the files that old migrations delete.
const NOWHERE: &str = "/nonexistent-agh-config";

type Outcome = Result<String, String>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf()
}

fn oracle_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();

    BINARY.get_or_init(|| {
        let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("oracle-config-{}", std::process::id()));
        let status = Command::new("go")
            .current_dir(root())
            .env("CGO_ENABLED", "0")
            .args(["build", "-tags=osusergo", "-ldflags=-checklinkname=0", "-o"])
            .arg(&exe)
            .arg("./rust/oracle/config")
            .status()
            .expect("go is needed for the oracle");
        assert!(status.success(), "the oracle does not build");

        exe
    })
}

struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn start() -> Self {
        let mut child = Command::new(oracle_binary())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn call(&mut self, op: &Op, body: &[u8]) -> Outcome {
        let (name, target, legacy) = match *op {
            Op::Yaml => ("yaml", 0, false),
            Op::Load { legacy } => ("load", 0, legacy),
            Op::Migrate { target, legacy } => ("migrate", target, legacy),
            Op::MigrateLegacyFiles { target } => ("migrate", target, false),
        };
        let request = json!({
            "op": name,
            "body": STANDARD.encode(body),
            "target": target,
            "data_dir": match op {
                Op::Migrate { .. } => format!("{NOWHERE}/data"),
                Op::MigrateLegacyFiles { .. } => format!("{NOWHERE}/data"),
                _ => NOWHERE.to_owned(),
            },
            "legacy_no_etc_hosts": legacy,
            "legacy_files": matches!(op, Op::MigrateLegacyFiles { .. }),
        });
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{request}").unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        assert!(
            self.stdout.read_line(&mut line).unwrap() > 0,
            "the oracle stopped at {request}"
        );
        let answer: Value = serde_json::from_str(&line).unwrap();
        if let Some(err) = answer.get("err").and_then(Value::as_str) {
            return Err(err.to_owned());
        }

        let ok = &answer["ok"];
        let body = if matches!(op, Op::Migrate { .. } | Op::MigrateLegacyFiles { .. }) {
            &ok["body"]
        } else {
            ok
        };
        // An empty body is null in JSON.
        let bytes = STANDARD.decode(body.as_str().unwrap_or("")).unwrap();

        if matches!(op, Op::MigrateLegacyFiles { .. }) {
            let remaining: Vec<String> =
                serde_json::from_value(ok["remaining_legacy_files"].clone()).unwrap();
            Ok(with_remaining_legacy_files(&bytes, &remaining))
        } else {
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin = None;
        let _ignored = self.child.wait();
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Yaml,
    Load { legacy: bool },
    Migrate { target: u32, legacy: bool },
    MigrateLegacyFiles { target: u32 },
}

fn with_remaining_legacy_files(body: &[u8], names: &[String]) -> String {
    format!(
        "{}\n--remaining_legacy_files:{}",
        String::from_utf8_lossy(body),
        serde_json::to_string(names).unwrap()
    )
}

fn rust_migrate_legacy_files(target: u32, body: &[u8]) -> Outcome {
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "agh-config-legacy-files-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ignored = fs::remove_dir_all(&dir);
    let result = (|| {
        fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        for name in ["dnsfilter.txt", "Corefile"] {
            fs::write(dir.join(name), b"legacy test file\n")
                .map_err(|e| format!("writing {name}: {e}"))?;
        }

        let migrator = Migrator {
            working_dir: dir.clone(),
            data_dir: format!("{NOWHERE}/data"),
            legacy_no_etc_hosts: false,
        };
        let migrated = migrator
            .migrate(body, target)
            .map_err(|e| e.to_string())?;
        let remaining: Vec<String> = ["dnsfilter.txt", "Corefile"]
            .into_iter()
            .filter(|name| dir.join(name).exists())
            .map(str::to_owned)
            .collect();

        Ok(with_remaining_legacy_files(&migrated.body, &remaining))
    })();
    let _ignored = fs::remove_dir_all(dir);

    result
}

fn rust(op: &Op, body: &[u8]) -> Outcome {
    let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();

    match *op {
        Op::Yaml => yaml_round_trip(body).map(text),
        Op::Load { legacy } => {
            let opts = LoadOptions {
                work_dir: NOWHERE.into(),
                legacy_no_etc_hosts: legacy,
            };

            parse(body, &opts)
                .map(|l| text(l.config.to_yaml()))
                .map_err(|e| e.to_string())
        }
        Op::Migrate { target, legacy } => {
            let migrator = Migrator {
                working_dir: NOWHERE.into(),
                data_dir: format!("{NOWHERE}/data"),
                legacy_no_etc_hosts: legacy,
            };

            migrator
                .migrate(body, target)
                .map(|m| text(m.body))
                .map_err(|e| e.to_string())
        }
        Op::MigrateLegacyFiles { target } => rust_migrate_legacy_files(target, body),
    }
}

#[test]
fn legacy_files_removed_by_v1_and_v2() {
    let mut go = Oracle::start();
    let cases: &[(u32, &[u8], &[&str])] = &[
        (1, b"schema_version: 0\n", &["Corefile"]),
        (2, b"schema_version: 1\n", &["dnsfilter.txt"]),
        (2, b"schema_version: 0\n", &[]),
    ];

    for &(target, body, expected_files) in cases {
        let op = Op::MigrateLegacyFiles { target };
        let expected_files_json = serde_json::to_string(expected_files).unwrap();
        let expected_suffix = format!("--remaining_legacy_files:{expected_files_json}");
        let go_result = go.call(&op, body);
        assert!(
            go_result
                .as_ref()
                .is_ok_and(|result| result.ends_with(&expected_suffix)),
            "Go oracle did not preserve expected remaining legacy files for target {target}: {go_result:?}"
        );
        assert_eq!(go_result, rust(&op, body), "target {target}");
    }
}

/// Replaces what is random or depends on the build: generated identifiers,
/// hashes of passwords, the name of the mirror type of the oracle, and the
/// directory of the Go sources.
fn normalize(input: &str, outcome: Outcome) -> Outcome {
    match outcome {
        Ok(out) => Ok(out
            .split_inclusive('\n')
            .map(|line| {
                for key in ["uid: ", "password: "] {
                    if let Some((head, value)) = line.split_once(key) {
                        let value = value.trim_end();
                        let random = match key {
                            "uid: " => value.len() == 36 && value.as_bytes()[14] == b'7',
                            _ => value.starts_with("$2a$10$") && value.len() == 60,
                        };
                        if random && !input.contains(value) {
                            return format!("{head}{key}<random>\n");
                        }
                    }
                }

                line.to_owned()
            })
            .collect()),
        Err(mut err) => {
            err = err.replace("main.loadConfig", "home.configuration");
            while let Some(start) = err.find("registered at /") {
                let from = start + "registered at ".len();
                let Some(len) = err[from..].find("internal/configmgr/") else {
                    break;
                };
                err.replace_range(from..from + len, "");
            }

            Err(err)
        }
    }
}

/// Go writes keys that it can't order, times and NaNs among numbers, in the
/// random order of its map.  Such an output is right only if it is, byte for
/// byte, what Go gives in one of its runs: `run` is one more run.
fn go_gives(want: &Outcome, got: &Outcome, mut run: impl FnMut() -> Outcome) -> bool {
    let unordered = |out: &Outcome| {
        out.as_ref().ok().map(|out| {
            let mut lines: Vec<String> = out.lines().map(str::to_owned).collect();
            lines.sort();

            lines
        })
    };

    unordered(want).is_some()
        && unordered(want) == unordered(got)
        && (0..256).any(|_| run() == *got)
}

#[test]
fn only_an_order_of_go_is_accepted() {
    let ok = |s: &str| Ok::<String, String>(s.to_owned());
    let (ab, ba) = (ok("a\nb\n"), ok("b\na\n"));
    // Go never gives this order.
    assert!(!go_gives(&ab, &ba, || ab.clone()));
    // Go gives it now and then.
    let mut runs = 0;
    assert!(go_gives(&ab, &ba, || {
        runs += 1;
        if runs % 7 == 0 {
            ba.clone()
        } else {
            ab.clone()
        }
    }));
    // Other lines and errors are never a matter of order.
    assert!(!go_gives(&ab, &ok("a\nc\n"), || ok("a\nc\n")));
    let err = Err("x".to_owned());
    assert!(!go_gives(&err, &ab, || ab.clone()));

    // The same with the oracle and a document that Go writes in one order.
    let mut go = Oracle::start();
    let want = go.call(&Op::Yaml, b"a: 1\nb: 2\n");
    let swapped = ok("b: 2\na: 1\n");
    assert!(!go_gives(&want, &swapped, || go.call(&Op::Yaml, b"a: 1\nb: 2\n")));
}

/// Returns a description of the difference, if there is one.
fn differ(go: &mut Oracle, op: &Op, body: &[u8]) -> Option<String> {
    let input = String::from_utf8_lossy(body).into_owned();
    let want = normalize(&input, go.call(op, body));
    let got = catch_unwind(AssertUnwindSafe(|| rust(op, body)))
        .unwrap_or_else(|_| Err("RUST PANIC".to_owned()));
    let got = normalize(&input, got);

    if want == got {
        return None;
    }
    if go_gives(&want, &got, || normalize(&input, go.call(op, body))) {
        return None;
    }
    // The whole input is kept, to make a fixed case of it.
    static SAVED: AtomicUsize = AtomicUsize::new(0);
    let saved = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "difference-{}.yaml",
        SAVED.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&saved, body).unwrap();
    let detail = match (&want, &got) {
        (Ok(want), Ok(got)) => {
            let line = want
                .lines()
                .zip(got.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| want.lines().count().min(got.lines().count()));

            format!(
                "output line {}\n   go: {:?}\n rust: {:?}",
                line + 1,
                want.lines().nth(line),
                got.lines().nth(line)
            )
        }
        _ => format!("   go: {want:.2000?}\n rust: {got:.2000?}"),
    };

    Some(format!("{op:?}\ninput: {saved:?}\n{detail}"))
}

fn report(differences: &[String]) {
    assert!(
        differences.is_empty(),
        "{} differences:\n{}",
        differences.len(),
        differences
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

fn read_dir(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();

    files
}

fn fixtures() -> Vec<(u32, Vec<u8>, Vec<u8>)> {
    let dir = root().join("internal/configmigrate/testdata/TestMigrateConfig_Migrate");

    (1..=35)
        .map(|v| {
            let read = |name: &str| fs::read(dir.join(format!("v{v}/{name}"))).unwrap();

            (v, read("input.yml"), read("output.yml"))
        })
        .collect()
}

/// Every operation on a document: the migrations to each version after its own
/// are compared by the caller.
fn all_ops() -> [Op; 4] {
    [
        Op::Yaml,
        Op::Migrate {
            target: 35,
            legacy: false,
        },
        Op::Migrate {
            target: 35,
            legacy: true,
        },
        Op::Load { legacy: false },
    ]
}

#[test]
fn upstream_fixtures() {
    let mut go = Oracle::start();
    let mut differences = Vec::new();
    for (version, input, output) in fixtures() {
        for body in [&input, &output] {
            for op in all_ops() {
                differences.extend(differ(&mut go, &op, body));
            }
            // Stepwise: every version after the one of the file.
            for target in 0..=36 {
                let op = Op::Migrate {
                    target,
                    legacy: target == version,
                };
                differences.extend(differ(&mut go, &op, body));
            }
        }
    }
    report(&differences);
}

#[test]
fn upstream_migration_cases() {
    let mut go = Oracle::start();
    let mut differences = Vec::new();
    let files = read_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases/upstream"));
    assert!(files.len() >= 75);
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let target = name[..2].parse().unwrap();
        let body = fs::read(&file).unwrap();
        let op = Op::Migrate {
            target,
            legacy: target == 35,
        };
        differences.extend(differ(&mut go, &op, &body));
    }
    report(&differences);
}

#[test]
fn fixed_cases() {
    let mut go = Oracle::start();
    let mut differences = Vec::new();
    for file in read_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases/fixed")) {
        let body = fs::read(&file).unwrap();
        for op in all_ops() {
            differences.extend(differ(&mut go, &op, &body).map(|d| format!("{file:?}: {d}")));
        }
    }
    report(&differences);
}

/// Runs `f` on a thread with the default stack of a spawned one.
fn on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

fn nested(open: &str, inner: &str, close: &str, depth: usize) -> String {
    format!("{}{inner}{}", open.repeat(depth), close.repeat(depth))
}

#[test]
fn deep_documents() {
    on_small_stack(|| {
        // An alias chain nests deeper than the text does.
        let mut chain = format!("a0: &a0 {}\n", nested("[", "1", "]", 100));
        for i in 1..40 {
            let value = nested("[", &format!("*a{}", i - 1), "]", 100);
            chain.push_str(&format!("a{i}: &a{i} {value}\n"));
        }
        let documents = [
            format!("a: {}\n", nested("[", "", "]", 4000)),
            format!("a: {}\n", nested("{a: ", "1", "}", 3000)),
            format!("a: {}\n", nested("[", "", "]", 10_001)),
            format!("a: {}\n", nested("{a: ", "1", "}", 10_001)),
            format!("a: {}\n", nested("- ", "1", "", 10_001)),
            format!("a: &a [{}, *a]\n", nested("[", "", "]", 3000)),
            format!("? {}\n: 1\n2: 3\n", nested("[", "", "]", 3000)),
            chain,
        ];
        let mut go = Oracle::start();
        let mut differences = Vec::new();
        for body in documents {
            for op in all_ops() {
                differences.extend(differ(&mut go, &op, body.as_bytes()));
            }
        }
        report(&differences);
    });
}

/// The deepest text that is accepted, in both styles of nesting.
#[test]
fn deepest_document() {
    on_small_stack(|| {
        let flow = nested("{a: ", "1", "}", 10_000);
        let body = format!("a: {flow}\n");
        let mut go = Oracle::start();
        let differences: Vec<String> = differ(&mut go, &Op::Yaml, body.as_bytes())
            .into_iter()
            .collect();
        report(&differences);
    });
}

#[test]
fn truncated_rune_at_the_end_is_linear() {
    let mut body = b"a: [".to_vec();
    body.extend(b"x, ".repeat(200_000));
    body.extend(b"x]\n# \xc3");
    let mut go = Oracle::start();
    let start = Instant::now();
    let differences: Vec<String> = differ(&mut go, &Op::Yaml, &body).into_iter().collect();
    report(&differences);
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);

        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Values that are put in place of others.
const VALUES: &[&str] = &[
    "",
    "null",
    "~",
    "true",
    "false",
    "yes",
    "off",
    "y",
    "0",
    "1",
    "-1",
    "35",
    "34",
    "36",
    "70000",
    "4294967296",
    "9223372036854775808",
    "18446744073709551616",
    "1.5",
    "1e3",
    ".inf",
    ".nan",
    "0x1f",
    "0o17",
    "010",
    "1_000",
    "+5",
    "'1'",
    "\"x\"",
    "abc",
    "[]",
    "{}",
    "[null]",
    "[1, a]",
    "{a: null}",
    "{1: 2}",
    "2001-12-15",
    "2001-12-14t21:59:43.10-05:00",
    "!!binary /w==",
    "!!str 1",
    "!!int x",
    "!custom v",
    "<<",
    "\"<<\"",
    ".",
    "::",
    "::1",
    "0.0.0.0",
    "1.2.3.4",
    "1.2.3.4:",
    "[::]:80",
    "fe80::1%eth0",
    "10.0.0.0/8",
    "10.0.0.1/33",
    "90d",
    "2160h",
    "1h30m",
    "-1s",
    "1.5h",
    "100d1ns",
    "64MB",
    "1 kb",
    "18446744073709551615",
    "load_balance",
    "parallel",
    "quic://a.example",
    "quic://a.example:1",
    "[/x/]quic://[::1]",
    "quic://user@h/p?q#f",
    "GET /a",
    "/a/{x}",
    "GET /a/{x...}",
    "/{$}",
    "HEAD /a",
    "/b/../c",
    "a b",
    "key: value",
    "#c",
    "- a",
    "|\n    text",
    ">-\n    a\n    b",
    "&a x",
    "*a",
    "' lead'",
    "'trail '",
    "\"\\t\\u00e9\\x01\"",
    "é",
    "😀",
    "\u{85}",
    "\u{2028}",
    "\u{feff}",
    "aaaaaaaa bbbbbbbb cccccccc dddddddd eeeeeeee ffffffff gggggggg hhhhhhhh iiiiiiii jjjj",
    "0001-01-01T00:00:00Z",
    "1:30",
    "0b101",
    "-0",
    "0.0",
    "=",
    "!!float 1",
    "dark",
    "xx",
];

const TOKENS: &[&str] = &[
    "\n",
    " ",
    "  ",
    "- ",
    ": ",
    ":",
    "? ",
    "[",
    "]",
    "{",
    "}",
    ", ",
    "&a ",
    "*a",
    "<<: ",
    "!!",
    "|",
    ">",
    "'",
    "\"",
    "#",
    "\t",
    "---\n",
    "...\n",
    "%YAML 1.2\n",
    "\r\n",
    "\\",
    "@",
    "`",
];

/// Pieces of YAML that are put together at random.
const PIECES: &[&str] = &[
    "a",
    "b",
    " ",
    " ",
    " ",
    "  ",
    "\n",
    "\n",
    "\n",
    "\t",
    "- ",
    "-",
    ": ",
    ":",
    "? ",
    "?",
    "[",
    "]",
    "{",
    "}",
    ",",
    ", ",
    "&",
    "*",
    "!",
    "!!",
    "!<",
    ">",
    "|",
    "+",
    "1",
    "2",
    "0",
    "'",
    "''",
    "\"",
    "\\",
    "#",
    " #",
    "%",
    "%TAG ",
    "%YAML 1.1",
    "---",
    "...",
    "<<",
    "~",
    "\r",
    "\r\n",
    "\u{85}",
    "\u{2028}",
    "\u{2029}",
    "é",
    "\u{feff}",
    "\u{1}",
    "x41",
    "u00e9",
    "tag:yaml.org,2002:",
    "!e!",
    "%41",
    "%C3%A9",
    "@",
    "`",
    "=",
    ".",
    "/",
    ";",
];

/// A short document of random pieces, mostly invalid.
fn soup(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..1 + rng.below(30) {
        out.extend_from_slice(rng.pick(PIECES).as_bytes());
    }
    if rng.below(50) == 0 {
        let at = rng.below(out.len() + 1);
        out.insert(at, rng.below(256) as u8);
    }

    out
}

/// Changes a document, mostly by whole lines so that it stays valid.
fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = rng
        .pick(seeds)
        .split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    for _ in 0..1 + rng.below(4) {
        if lines.is_empty() {
            lines.push(b"a: 1\n".to_vec());
        }
        let at = rng.below(lines.len());
        match rng.below(12) {
            0 => {
                lines.remove(at);
            }
            1 => {
                let line = lines[at].clone();
                lines.insert(at, line);
            }
            2 => {
                let other: Vec<&[u8]> = rng.pick(seeds).split_inclusive(|&b| b == b'\n').collect();
                if !other.is_empty() {
                    let line = rng.pick(&other).to_vec();
                    lines.insert(at, line);
                }
            }
            3 if rng.below(3) == 0 => {
                let token = rng.pick(TOKENS).as_bytes();
                let pos = rng.below(lines[at].len() + 1);
                lines[at].splice(pos..pos, token.iter().copied());
            }
            4 if rng.below(3) == 0 => {
                let pos = rng.below(lines[at].len() + 1);
                if pos < lines[at].len() {
                    lines[at].remove(pos);
                }
            }
            5 => {
                if lines[at].starts_with(b"schema_version") {
                    lines[at] = format!("schema_version: {}\n", rng.below(37)).into_bytes();
                } else {
                    lines.push(format!("schema_version: {}\n", rng.below(37)).into_bytes());
                }
            }
            _ => {
                // Replace the value of a key or of an item.
                let line = String::from_utf8_lossy(&lines[at]).into_owned();
                let cut = line
                    .find(": ")
                    .map(|i| i + 2)
                    .or_else(|| line.find("- ").map(|i| i + 2))
                    .or_else(|| line.find(':').map(|i| i + 1));
                if let Some(cut) = cut {
                    let space = if line[..cut].ends_with(' ') { "" } else { " " };
                    lines[at] =
                        format!("{}{space}{}\n", &line[..cut], rng.pick(VALUES)).into_bytes();
                }
            }
        }
    }

    lines.concat()
}

#[test]
fn random_documents() {
    let secs: u64 = std::env::var("AGH_FUZZ_SECS").map_or(10, |s| s.parse().unwrap());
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

    let mut seeds: Vec<Vec<u8>> = fixtures()
        .into_iter()
        .flat_map(|(_, input, output)| [input, output])
        .collect();
    for dir in ["tests/cases/upstream", "tests/cases/fixed"] {
        for file in read_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)) {
            seeds.push(fs::read(file).unwrap());
        }
    }
    let full = home_config();
    // The whole file is the best seed for loading.
    for _ in 0..40 {
        seeds.push(full.clone());
    }

    let mut go = Oracle::start();
    let mut rng = Rng(seed);
    let mut differences = Vec::new();
    let mut count = 0_u64;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(secs) && differences.len() < 12 {
        let small = rng.below(2) == 0;
        let body = if small {
            soup(&mut rng)
        } else {
            mutate(&mut rng, &seeds)
        };
        let op = match if small { 0 } else { rng.below(4) } {
            0 => Op::Yaml,
            1 => Op::Migrate {
                target: if rng.below(4) == 0 {
                    rng.below(37) as u32
                } else {
                    35
                },
                legacy: rng.below(2) == 0,
            },
            _ => Op::Load {
                legacy: rng.below(8) == 0,
            },
        };
        count += 1;
        differences.extend(differ(&mut go, &op, &body));
    }
    println!(
        "{count} random cases, seed {seed}, {} differences",
        differences.len()
    );
    report(&differences);
}

/// A file written by the Go program, with ports in place of its placeholders.
fn home_config() -> Vec<u8> {
    let path = root().join("rust/oracle/config/testdata/home_config.yaml");

    fs::read_to_string(path)
        .unwrap()
        .replace("{{WEB_PORT}}", "3000")
        .replace("{{DNS_PORT}}", "5353")
        .into_bytes()
}

#[test]
fn real_go_file_round_trips() {
    let file = home_config();
    let opts = LoadOptions {
        work_dir: NOWHERE.into(),
        legacy_no_etc_hosts: false,
    };
    let loaded = parse(&file, &opts).unwrap();
    assert!(loaded.upgraded.is_none());
    assert_eq!(
        String::from_utf8_lossy(&loaded.config.to_yaml()),
        String::from_utf8_lossy(&file)
    );
}
