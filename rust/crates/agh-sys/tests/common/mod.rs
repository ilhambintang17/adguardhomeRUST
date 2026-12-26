//! Compares Rust functions with a Go oracle, see `rust/oracle/sys`.

use std::env;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub type Args = Vec<Vec<u8>>;

/// The result of a function in the form of the oracle.
pub type Outcome = Result<Vec<u8>, Vec<u8>>;

/// A function to compare.
pub struct Op {
    /// The name in the oracle.
    pub name: &'static str,
    /// Calls the Rust port.  The path is that of the oracle.
    pub run: fn(&[Vec<u8>], &Path) -> Outcome,
    /// Makes random arguments, or nothing if there are only fixed cases.
    pub random: fn(&mut Rng) -> Option<Args>,
}

/// A running oracle.
pub struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    /// The built oracle.
    pub exe: PathBuf,
}

impl Oracle {
    /// Builds `rust/oracle/<name>` and starts it.
    /// The program is run by `wrapper`, if it isn't empty.  Returns also the
    /// path of the built oracle, which stays until the oracle is dropped.
    pub fn start(name: &str, wrapper: &[&str]) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);

        // Tests run at the same time and need files of their own.
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap();
        // The space in the path is part of the test: the path goes into the
        // scripts of the services.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("oracle {name} {}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(format!("oracle-{name}"));
        let status = Command::new("go")
            .current_dir(root)
            .env("CGO_ENABLED", "0")
            .args(["build", "-tags=osusergo", "-ldflags=-checklinkname=0", "-o"])
            .arg(&exe)
            .arg(format!("./rust/oracle/{name}"))
            .status()
            .expect("go is needed for the oracle");
        assert!(status.success(), "the oracle does not build");

        let mut command = match wrapper.split_first() {
            Some((first, rest)) => {
                let mut c = Command::new(first);
                c.args(rest).arg(&exe);
                c
            }
            None => Command::new(&exe),
        };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::with_capacity(1 << 20, child.stdout.take().unwrap()),
            child,
            exe,
        }
    }

    /// Returns what Go says about each call.
    pub fn call(&mut self, calls: &[(&str, Args)]) -> Vec<Outcome> {
        let mut input = String::new();
        for (name, args) in calls {
            write!(input, r#"{{"f":"{name}","a":["#).unwrap();
            for (i, a) in args.iter().enumerate() {
                input.push_str(if i > 0 { ",\"" } else { "\"" });
                for b in a {
                    write!(input, "{b:02x}").unwrap();
                }
                input.push('"');
            }
            input.push_str("]}\n");
        }

        let stdin = self.stdin.as_mut().unwrap();
        let stdout = &mut self.stdout;
        std::thread::scope(|s| {
            s.spawn(move || {
                stdin.write_all(input.as_bytes()).unwrap();
                stdin.flush().unwrap();
            });

            let mut line = String::new();
            calls
                .iter()
                .map(|call| {
                    line.clear();
                    let n = stdout.read_line(&mut line).unwrap();
                    assert!(n > 0, "the oracle stopped at or before {call:?}");

                    parse_reply(&line)
                })
                .collect()
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        // The oracle exits at the end of its input.
        self.stdin = None;
        let _ = self.child.wait();
        if let Some(dir) = self.exe.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn parse_reply(line: &str) -> Outcome {
    let hex = |s: &str| -> Vec<u8> {
        let s = s.strip_suffix("\"}").unwrap();

        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };

    let line = line.trim_end();
    match line.strip_prefix(r#"{"ok":""#) {
        Some(s) => Ok(hex(s)),
        None => Err(hex(line.strip_prefix(r#"{"err":""#).unwrap())),
    }
}

/// Runs all operations: fixed cases from the file, then random ones for the
/// time in `AGH_FUZZ_SECS`, by default a few seconds.
pub fn compare(mut go: Oracle, cases: &str, ops: &[Op], batch: usize) {
    let mut total = 0;
    let mut bad = 0;

    let find = |name: &str| {
        ops.iter()
            .find(|op| op.name == name)
            .unwrap_or_else(|| panic!("no operation {name:?}"))
    };
    let fixed: Vec<_> = cases
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut fields = l.split(' ');
            let op = find(fields.next().unwrap());

            (op, fields.map(unescape).collect::<Args>())
        })
        .collect();
    check(&mut go, &fixed, &mut total, &mut bad);
    let fixed = total;

    let secs = env::var("AGH_FUZZ_SECS").map_or(4, |s| s.parse().unwrap());
    // Short runs always use the same inputs.  Long ones look for new inputs,
    // and print the seed.
    let seed = match env::var("AGH_FUZZ_SEED") {
        Ok(s) => s.parse().unwrap(),
        Err(_) if secs > 60 => std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs(),
        Err(_) => 1,
    };
    let mut rng = Rng(seed);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(secs) && bad == 0 {
        let batch: Vec<_> = (0..batch)
            .flat_map(|_| ops)
            .filter_map(|op| Some((op, (op.random)(&mut rng)?)))
            .collect();
        check(&mut go, &batch, &mut total, &mut bad);
    }

    println!(
        "{fixed} fixed and {} random cases, seed {seed}, {bad} differences",
        total - fixed
    );
    assert_eq!(bad, 0);
}

fn check(go: &mut Oracle, batch: &[(&Op, Args)], total: &mut usize, bad: &mut usize) {
    let calls: Vec<_> = batch.iter().map(|(op, a)| (op.name, a.clone())).collect();
    for ((op, args), want) in batch.iter().zip(go.call(&calls)) {
        *total += 1;
        let got = (op.run)(args, &go.exe);
        if got == want {
            continue;
        }

        *bad += 1;
        if *bad <= 20 {
            let show = |o: &Outcome| match o {
                Ok(s) => format!("ok  {}", escape(s)),
                Err(s) => format!("err {}", escape(s)),
            };
            let args: Vec<_> = args.iter().map(|a| escape(a)).collect();
            println!(
                "{} {}\n  go:   {}\n  rust: {}",
                op.name,
                args.join(" "),
                show(&want),
                show(&got)
            );
        }
    }
}

/// Writes bytes for the file with cases: `%XX` for a space, a percent sign, and
/// everything that is not printable ASCII.  An empty argument is empty.
fn escape(s: &[u8]) -> String {
    s.iter()
        .map(|&b| match b {
            b'!'..=b'~' if b != b'%' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn unescape(s: &str) -> Vec<u8> {
    let mut out = vec![];
    let mut rest = s.as_bytes();
    while let [b, tail @ ..] = rest {
        rest = tail;
        if *b == b'%' {
            let (hex, tail) = rest.split_at(2);
            out.push(u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap());
            rest = tail;
        } else {
            out.push(*b);
        }
    }

    out
}

/// A small random generator (SplitMix64).
pub struct Rng(u64);

#[allow(dead_code)]
impl Rng {
    pub fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);

        z ^ (z >> 31)
    }

    /// A number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }

    /// A number of a random magnitude.
    pub fn number(&mut self) -> u64 {
        let shift = self.below(64);

        self.u64() >> shift
    }

    /// Changes one of `seeds` in a few places.  New text comes from `tokens`,
    /// from other seeds, and rarely from random bytes.
    pub fn mutate(&mut self, seeds: &[&str], tokens: &[&str]) -> Vec<u8> {
        let mut s = self.pick(seeds).as_bytes().to_vec();
        if self.chance(8) {
            s.clear();
            for _ in 0..self.below(12) {
                s.extend_from_slice(self.pick(tokens).as_bytes());
            }
        }

        for _ in 0..self.below(5) {
            let at = self.below(s.len() + 1);
            match self.below(8) {
                0 | 1 => {
                    let to = (at + 1 + self.below(3)).min(s.len());
                    s.drain(at..to);
                }
                2..=4 => {
                    let t = self.pick(tokens).as_bytes();
                    s.splice(at..at, t.iter().copied());
                }
                5 => {
                    let to = (at + 1 + self.below(8)).min(s.len());
                    let part = s[at..to].to_vec();
                    let at = self.below(s.len() + 1);
                    s.splice(at..at, part);
                }
                6 => {
                    let other = self.pick(seeds).as_bytes();
                    let from = self.below(other.len() + 1);
                    s.truncate(at);
                    s.extend_from_slice(&other[from..]);
                }
                _ => {
                    let c = if self.chance(4) {
                        vec![self.u64() as u8]
                    } else {
                        self.rune().to_string().into_bytes()
                    };
                    s.splice(at..at, c);
                }
            }
        }

        s
    }

    /// A character, mostly from the parts of Unicode where things happen.
    pub fn rune(&mut self) -> char {
        let limit = [0x80, 0x100, 0x600, 0x3000, 0x1_1000, 0x11_0000][self.below(6)];

        char::from_u32(self.below(limit) as u32).unwrap_or('\u{fffd}')
    }

    /// Text of random characters.
    pub fn text(&mut self) -> Vec<u8> {
        let mut s = vec![];
        for _ in 0..self.below(12) {
            if self.chance(12) {
                s.push(self.u64() as u8);
            } else {
                s.extend_from_slice(self.rune().to_string().as_bytes());
            }
        }

        s
    }
}
