//! Helpers for the tests that use the Go oracle, see `rust/oracle/bbolt`.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agh_bbolt::{Db, UnitDb};

/// The Go error text on failure.
pub type Outcome = Result<Vec<u8>, String>;

/// Cargo sets the directory only for tests outside the library.
fn target_tmp() -> PathBuf {
    option_env!("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

pub struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

pub fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for &b in b {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }

    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

impl Oracle {
    pub fn start() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);

        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap();
        let exe = target_tmp().join(format!("oracle-bbolt-{}-{n}", std::process::id()));
        let status = Command::new("go")
            .current_dir(root)
            .args(["build", "-o"])
            .arg(&exe)
            .arg("./rust/oracle/bbolt")
            .status()
            .expect("go is needed for the oracle");
        assert!(status.success(), "the oracle does not build");

        let mut child = Command::new(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::fs::remove_file(&exe).unwrap();

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::with_capacity(1 << 20, child.stdout.take().unwrap()),
            child,
        }
    }

    /// One call.  The input of one call always fits the pipe or is read at
    /// once by Go, so writing before reading does not block.
    pub fn call(&mut self, name: &str, args: &[&[u8]]) -> Outcome {
        let args: Vec<_> = args.iter().map(|a| format!("\"{}\"", hex(a))).collect();
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, r#"{{"f":"{name}","a":[{}]}}"#, args.join(",")).unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        assert!(
            self.stdout.read_line(&mut line).unwrap() > 0,
            "the oracle stopped at {name}"
        );
        let line = line.trim_end().strip_suffix("\"}").unwrap();
        match line.strip_prefix(r#"{"ok":""#) {
            Some(s) => Ok(unhex(s)),
            None => Err(
                String::from_utf8_lossy(&unhex(line.strip_prefix(r#"{"err":""#).unwrap()))
                    .into_owned(),
            ),
        }
    }

    pub fn dump(&mut self, path: &Path) -> Outcome {
        self.call("dump", &[path.as_os_str().as_encoded_bytes()])
    }

    pub fn apply(&mut self, path: &Path, script: &str) -> Outcome {
        self.call(
            "apply",
            &[path.as_os_str().as_encoded_bytes(), script.as_bytes()],
        )
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.wait();
    }
}

/// A directory that is removed at the end.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        Self::under(&target_tmp(), name)
    }

    /// In the temporary directory of the system, which is usually in memory,
    /// for tests that sync small files many times.
    pub fn fast(name: &str) -> Self {
        Self::under(&std::env::temp_dir(), name)
    }

    fn under(base: &Path, name: &str) -> Self {
        let dir = base.join(format!("agh-bbolt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        Self(dir)
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn open(path: &Path) -> Result<Db, agh_bbolt::Error> {
    Db::open(path, 0o600, Some(Duration::from_secs(1)))
}

pub fn value(n: u64, seed: u64) -> Vec<u8> {
    (0..n)
        .map(|i| (seed.wrapping_add(i.wrapping_mul(7))) as u8)
        .collect()
}

/// The same as `dbApply` of the oracle.
pub fn apply(path: &Path, script: &str) -> String {
    let mut db = open(path).unwrap();
    let mut out = String::new();
    let mut lines = script.lines().filter(|l| !l.is_empty());
    while let Some(line) = lines.next() {
        assert_eq!(line, "begin");
        out.push_str("ok\n");
        let mut tx = db.begin().unwrap();
        let mut commit = false;
        for line in lines.by_ref() {
            let f: Vec<_> = line.split(' ').collect();
            let num = |i: usize| f[i].parse::<u64>().unwrap();
            let res = match f[0] {
                "commit" | "rollback" => {
                    commit = f[0] == "commit";
                    break;
                }
                "mk" => tx.create_bucket_if_not_exists(&unhex(f[1])),
                "rm" => tx.delete_bucket(&unhex(f[1])),
                "put" => tx.put(&unhex(f[1]), &unhex(f[2]), &value(num(3), num(4))),
                "del" => tx.delete(&unhex(f[1]), &unhex(f[2])),
                "get" => tx.get(&unhex(f[1]), &unhex(f[2])).map(|v| {
                    out.push_str(&format!("{} {} ", v.is_some(), hex(&v.unwrap_or_default())));
                }),
                _ => panic!("{line}"),
            };
            match res {
                Ok(()) => out.push_str("ok\n"),
                Err(e) => out.push_str(&format!("{e}\n")),
            }
        }

        if commit {
            tx.commit().unwrap();
        } else {
            drop(tx);
        }
        out.push_str("ok\n");
    }

    out
}

/// The same as `dbDump` of the oracle, without its check.
pub fn dump(path: &Path) -> Result<String, agh_bbolt::Error> {
    let mut db = open(path)?;
    let tx = db.begin()?;
    let mut out = String::new();
    for name in tx.buckets()? {
        out.push_str(&format!("{}\n", hex(&name)));
        for (k, v) in tx.entries(&name)? {
            out.push_str(&format!(" {} {}\n", hex(&k), hex(&v.unwrap_or_default())));
        }
    }

    Ok(out)
}

/// The same as `canon` of the oracle.
pub fn canon(u: &UnitDb) -> String {
    let mut s = String::from("N:");
    for n in &u.n_result {
        s.push_str(&format!("{n},"));
    }
    for pairs in [
        &u.domains,
        &u.blocked_domains,
        &u.clients,
        &u.upstreams_responses,
        &u.upstreams_time_sum,
    ] {
        s.push(';');
        for p in pairs {
            s.push_str(&format!("{}={},", hex(&p.name), p.count));
        }
    }
    s.push_str(&format!(";{};{}", u.n_total, u.time_avg));

    s
}

/// A small random generator (SplitMix64).
pub struct Rng(pub u64);

impl Rng {
    pub fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);

        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn number(&mut self) -> u64 {
        let shift = self.below(64);

        self.u64() >> shift
    }
}

/// The seconds for random inputs and the seed.
pub fn fuzz_budget() -> (Duration, u64) {
    let secs = std::env::var("AGH_FUZZ_SECS").map_or(3, |s| s.parse().unwrap());
    let seed = match std::env::var("AGH_FUZZ_SEED") {
        Ok(s) => s.parse().unwrap(),
        Err(_) if secs > 60 => std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs(),
        Err(_) => 1,
    };

    (Duration::from_secs(secs), seed)
}
