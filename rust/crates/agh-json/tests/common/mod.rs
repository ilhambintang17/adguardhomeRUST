//! Differential tests: the oracle program and the source of random inputs.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// A running program that answers every line with a line.
pub struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    /// Builds and starts `rust/oracle/<name>`.
    pub fn start(name: &str, env: &[(&str, &str)]) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        // Tests run in parallel, and some run themselves again as a child
        // process, so each process and test has its own file.
        let test = std::thread::current().name().unwrap_or("main").to_owned();
        let pid = std::process::id();
        let bin =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("oracle-{name}-{test}-{pid}"));
        let status = Command::new("go")
            .arg("build")
            .arg("-o")
            .arg(&bin)
            .arg(format!("./rust/oracle/{name}"))
            .current_dir(root)
            .status()
            .expect("go must be installed");
        assert!(status.success(), "building the oracle");

        let mut child = Command::new(&bin)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("starting {}: {err}", bin.display()));
        // A running program may be unlinked; this keeps target/tmp small.
        _ = std::fs::remove_file(&bin);

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    /// Returns the answers to the lines.
    pub fn ask(&mut self, lines: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let stdin = self.stdin.as_mut().unwrap();
        let stdout = &mut self.stdout;

        std::thread::scope(|s| {
            s.spawn(move || {
                let mut data = lines.join(&b'\n');
                data.push(b'\n');
                stdin.write_all(&data).unwrap();
                stdin.flush().unwrap();
            });

            lines
                .iter()
                .map(|line| {
                    let mut answer = Vec::new();
                    stdout.read_until(b'\n', &mut answer).unwrap();
                    assert_eq!(
                        answer.pop(),
                        Some(b'\n'),
                        "the oracle stopped at {}",
                        line.escape_ascii()
                    );

                    answer
                })
                .collect()
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin = None;
        _ = self.child.wait();
    }
}

/// Compares the answers of the oracle to those of the port and fails with the
/// first differences.  `show` describes a request.
pub fn compare<R>(
    oracle: &mut Oracle,
    requests: &[R],
    encode: impl Fn(&R) -> Vec<u8>,
    answer: impl Fn(&R) -> Vec<u8>,
    show: impl Fn(&R) -> String,
) {
    let lines: Vec<_> = requests.iter().map(encode).collect();
    let mut diffs = 0;
    for (req, want) in requests.iter().zip(oracle.ask(&lines)) {
        let got = answer(req);
        if got != want {
            diffs += 1;
            if diffs <= 10 {
                println!(
                    "{}\n  go:   {}\n  rust: {}\n",
                    show(req),
                    String::from_utf8_lossy(&want),
                    String::from_utf8_lossy(&got),
                );
            }
        }
    }

    assert_eq!(diffs, 0, "differences in {} requests", requests.len());
}

/// Returns the time for random tests.
pub fn fuzz_time() -> Duration {
    let secs = std::env::var("AGH_FUZZ_SECS").map_or(3, |s| s.parse().unwrap());

    Duration::from_secs(secs)
}

/// Calls `f` with random numbers until the time is over.  The numbers are the
/// same in every run, unless `AGH_FUZZ_SEED` is set.
pub fn fuzz(name: &str, mut f: impl FnMut(&mut Rng) -> usize) {
    let seed = std::env::var("AGH_FUZZ_SEED").map_or(1, |s| s.parse().unwrap());
    let end = Instant::now() + fuzz_time();
    let mut rng = Rng(seed);
    let mut cases = 0;
    loop {
        cases += f(&mut rng);
        if Instant::now() >= end {
            break;
        }
    }
    println!("{name}: {cases} random cases without differences");
}

/// Random numbers of the SplitMix64 generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);

        z ^ z >> 31
    }

    /// Returns a number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Returns true once in `n` calls on average.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}
