//! Tests ported from the Go originals: `internal/aghos`, `internal/arpdb`,
//! `internal/aghrenameio`, `internal/rdns`, and golibs `cache/bytecache`,
//! `ioutil`, `netutil/arp`, and `osutil/executil`.  The watcher of `aghos` has
//! no tests in Go, so the ones here check its documented behavior.

#![expect(
    clippy::unwrap_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agh_base::Error;
use agh_base::netip::Addr;
use agh_base::netutil::Mac;
use agh_os::arpdb::{Arp, ArpDb, Neighbor, SystemArp, TableFuture};
use agh_os::cache::{ByteCache, ByteCacheConfig, Stats};
use agh_os::exec::{
    Command, CommandRunner, FakeCommand, FakeRunner, SystemRunner, exit_code, run_with_peek,
};
use agh_os::fs::{Walk, walk_files};
use agh_os::glob::ERR_BAD_PATTERN;
use agh_os::ioutil::{ERR_TOO_LONG, LimitError, LimitedReader};
use agh_os::log::Logger;
use agh_os::os::parse_ps_output;
use agh_os::rdns::{Config, Exchanger, Rdns};
use agh_os::renameio::PendingFile;
use agh_os::watcher::{FsWatcher as _, OsWatcher};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);

        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("agh-os-go-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        Self(dir)
    }

    fn write(&self, name: &str, data: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();

        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// golibs cache/bytecache.

fn get(c: &ByteCache, key: &[u8]) -> Option<Vec<u8>> {
    c.get(key).map(|v| v.to_vec())
}

fn some(v: &str) -> Option<Vec<u8>> {
    Some(v.into())
}

fn cache(max_size: u64, max_element_size: u64, max_count: u64) -> ByteCache {
    ByteCache::new(&ByteCacheConfig {
        max_size,
        max_element_size,
        max_count,
    })
}

#[test]
fn byte_cache_default() {
    let c = cache(12, 12, 3);
    assert_eq!(get(&c, b"k1"), None);

    c.set(b"k1", b"v1");
    c.set(b"k2", b"v2");
    assert_eq!(get(&c, b"k1"), some("v1"));
    assert_eq!(get(&c, b"k2"), some("v2"));
    assert_eq!(c.stats().count, 2);

    c.set(b"k1", b"v1a");
    assert_eq!(get(&c, b"k1"), some("v1a"));

    c.del(b"k1");
    assert_eq!(get(&c, b"k1"), None);

    c.clear();
    assert_eq!(c.stats(), Stats::default());

    // Count limit: the oldest entry goes.
    c.set(b"k1", b"v1");
    c.set(b"k2", b"v2");
    c.set(b"k3", b"v3");
    c.set(b"k4", b"v4");
    assert_eq!(get(&c, b"k1"), None);
    assert_eq!(c.stats().count, 3);

    // Size limit.
    c.clear();
    c.set(b"k1", b"v1");
    c.set(b"k2", b"1234567");
    assert_eq!(get(&c, b"k1"), None);

    // Element size limit.
    c.clear();
    c.set(b"k1", b"12345678901");
    assert_eq!(get(&c, b"k1"), None);
    c.del(b"k1");
    assert_eq!(c.stats().count, 0);
    assert_eq!(c.stats().size, 0);
}

#[test]
fn byte_cache_parallel() {
    let c = cache(1000, 0, 0);
    std::thread::scope(|s| {
        for g in 0..100 {
            let c = &c;
            s.spawn(move || {
                for i in 0..100 {
                    let key = format!("key-{g}-{i}");
                    let val = [1, 2, 3, (i % 255) as u8];
                    c.set(key.as_bytes(), &val);
                    if let Some(got) = c.get(key.as_bytes()) {
                        assert_eq!(got[3], val[3]);
                    }
                    c.del(key.as_bytes());
                }
            });
        }
    });
}

#[test]
fn byte_cache_set_evict() {
    let c = cache(8, 0, 0);
    c.set(b"k1", b"v1");
    c.set(b"k2", b"v2");
    assert_eq!(c.stats().count, 2);

    c.set(b"1234", b"5678");
    assert_eq!(c.stats().count, 1);
    assert_eq!(get(&c, b"k1"), None);
    assert_eq!(get(&c, b"k2"), None);
}

#[test]
fn byte_cache_replace_at_capacity() {
    let c = cache(0, 0, 2);
    c.set(b"k1", b"v1");
    c.set(b"k2", b"v2");
    assert_eq!(get(&c, b"k2"), some("v2"));

    c.set(b"k2", b"v2a");
    assert_eq!(get(&c, b"k1"), some("v1"));
    assert_eq!(get(&c, b"k2"), some("v2a"));
    assert_eq!(c.stats().count, 2);
}

#[test]
fn byte_cache_replace_exceeds_max_size() {
    let c = cache(10, 0, 0);
    c.set(b"k1", b"123");
    c.set(b"k2", b"456");
    assert_eq!(c.stats().size, 10);

    c.set(b"k2", b"123456");
    assert_eq!(c.stats().size, 8);
    assert_eq!(c.stats().count, 1);
}

#[test]
fn byte_cache_replace_lru_key() {
    let c = cache(0, 0, 2);
    c.set(b"k1", b"v1");
    c.set(b"k2", b"v2");
    c.set(b"k1", b"v1a");

    assert_eq!(get(&c, b"k1"), some("v1a"));
    assert_eq!(get(&c, b"k2"), some("v2"));
}

// internal/aghos, the file walker.

/// The walker of the Go test: "000" stops the walk, other lines are patterns.
fn walk(files: &[(&str, &str)], initial: &str) -> Result<bool, Error> {
    let dir = TempDir::new();
    for (name, data) in files {
        dir.write(name, data);
    }

    walk_files(&dir.0, &[initial], |file| {
        let mut data = String::new();
        file.read_to_string(&mut data).unwrap();
        if data.lines().any(|l| l == "000") {
            return Ok(Walk::Stop);
        }

        let lines = data.lines().filter(|l| !l.is_empty());

        Ok(Walk::Continue(lines.map(Into::into).collect()))
    })
}

#[test]
fn file_walker() {
    let simple: &[_] = &[("simple_0001.txt", "000\n")];
    let chain: &[_] = &[
        ("chain_0001.txt", "chain_0002.txt\n"),
        ("chain_0002.txt", "chain_0003.txt\n"),
        ("chain_0003.txt", "000\n"),
    ];
    let several: &[_] = &[
        ("several_0001.txt", "several_*\n"),
        ("several_0002.txt", "several_0001.txt\n"),
        ("several_0003.txt", "000\n"),
    ];
    let no: &[_] = &[
        ("no_0001.txt", "\n"),
        ("no_0002.txt", "\n"),
        ("no_0003.txt", "\n"),
    ];
    let sub: &[_] = &[
        ("dir/subdir_0002.txt", "000\n"),
        ("subdir_0001.txt", "dir/*"),
    ];

    for (files, initial, want) in [
        (simple, "simple_0001.txt", true),
        (chain, "chain_0001.txt", true),
        (several, "several_0001.txt", true),
        (no, "no_*", false),
        (sub, "subdir_0001.txt", true),
    ] {
        assert_eq!(walk(files, initial).unwrap(), want, "{initial}");
    }
}

#[test]
fn file_walker_errors() {
    let err = walk(&[], "[]").unwrap_err();
    assert!(err.is(ERR_BAD_PATTERN), "{err}");

    let err = walk(&[("bad_filename.txt", "[]")], "bad_filename.txt").unwrap_err();
    assert!(err.is(ERR_BAD_PATTERN), "{err}");

    let dir = TempDir::new();
    dir.write("mockfile.txt", "mockdata");
    let err = walk_files(&dir.0, &["*"], |_| Err(Error::msg("returned error"))).unwrap_err();
    assert!(err.text().ends_with("returned error"), "{err}");
}

// internal/aghos, the output of ps.

#[test]
fn largest_labeled() {
    let cases: &[(&str, &str, i64, usize)] = &[
        (
            "success",
            "\n  123     not-a-command-name\n  321    command-name\n",
            321,
            1,
        ),
        (
            "several",
            "\n1 command-name\n5 /command-name\n2 /some/path/command-name\n\
             4 ./command-name\n3 command-name\n10 .command-name\n",
            5,
            5,
        ),
        (
            "no_any",
            "\n1 not-a-command-name\n2 not-a-command-name\n3 not-a-command-name\n",
            0,
            0,
        ),
        (
            "weird_input",
            "\nabc  command-name\n-1   command-name\n",
            0,
            0,
        ),
    ];
    for &(name, data, pid, count) in cases {
        let got = parse_ps_output(data.as_bytes(), "command-name", &[]).unwrap();
        assert_eq!(got, (pid, count), "{name}");
    }

    let data = b"\n1 command-name\n2 command-name\n3command-name\n";
    assert_eq!(
        parse_ps_output(data, "command-name", &[1, 3]).unwrap(),
        (2, 1)
    );
}

/// The Go test makes the reader fail.  The port takes a slice, so the only
/// failure of the scanner is a line that is too long.
#[test]
fn largest_labeled_scanner_fail() {
    let err = parse_ps_output(&[b'a'; 64 * 1024], "", &[]).unwrap_err();
    assert!(err.is(ERR_TOO_LONG), "{err}");
}

// internal/aghrenameio.

#[test]
fn pending_file() {
    let dir = TempDir::new();
    let path = dir.write("target", "initial data\n");

    let mut f = PendingFile::new(&path, 0o644).unwrap();
    f.write_all(b"new data\n").unwrap();
    f.close_replace().unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"new data\n");
}

#[test]
fn with_deferred_cleanup() {
    for (returned, want_err, want) in [
        (Ok(()), None, "new data\n"),
        (
            Err(Error::msg("test error")),
            Some("test error"),
            "initial data\n",
        ),
    ] {
        let dir = TempDir::new();
        let path = dir.write("target", "initial data\n");

        let mut f = PendingFile::new(&path, 0o644).unwrap();
        f.write_all(b"new data\n").unwrap();
        let res = f.finish(returned);

        assert_eq!(res.err().map(|e| e.to_string()).as_deref(), want_err);
        assert_eq!(fs::read_to_string(&path).unwrap(), want);
    }
}

// internal/rdns.

type Answer = (String, Duration);

/// Answers with the current value of `answer`, or with that for the address.
struct MockExchanger {
    answer: Arc<Mutex<Option<Answer>>>,
    hits: Arc<AtomicUsize>,
}

impl Exchanger for MockExchanger {
    async fn exchange(&self, ip: Addr) -> (String, Duration, Option<Error>) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        let hour = Duration::from_secs(3600);
        let (host, ttl) = self.answer.lock().unwrap().clone().unwrap_or_else(|| {
            let host = if ip.is_unspecified() {
                String::new()
            } else {
                format!("host of {ip}")
            };

            (host, hour)
        });

        (host, ttl, None)
    }
}

fn rdns(cache_size: usize, cache_ttl: Duration, exchanger: MockExchanger) -> Rdns<MockExchanger> {
    Rdns::new(Config {
        logger: Logger::discard(),
        exchanger,
        cache_size: NonZeroUsize::new(cache_size).unwrap(),
        cache_ttl,
    })
}

#[tokio::test]
async fn rdns_process() {
    for (addr, want) in [
        ("1.2.3.4", "host of 1.2.3.4"),
        ("4.3.2.1", "host of 4.3.2.1"),
        ("0.0.0.0", ""),
        ("192.168.0.1", "host of 192.168.0.1"),
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let r = rdns(
            100,
            Duration::from_secs(3600),
            MockExchanger {
                answer: Arc::default(),
                hits: Arc::clone(&hits),
            },
        );
        let ip = Addr::parse(addr).unwrap();

        assert_eq!(
            r.process(ip.clone()).await,
            (want.to_owned(), true),
            "{addr}"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        assert_eq!(r.process(ip).await, (want.to_owned(), false), "{addr}");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn rdns_zero_ttl() {
    let cache_ttl = Duration::from_millis(500);
    let answer = Arc::new(Mutex::new(Some(("first".to_owned(), Duration::ZERO))));
    let r = rdns(
        1,
        cache_ttl,
        MockExchanger {
            answer: Arc::clone(&answer),
            hits: Arc::default(),
        },
    );
    let ip = Addr::parse("1.2.3.4").unwrap();
    assert_eq!(r.process(ip.clone()).await, ("first".to_owned(), true));

    *answer.lock().unwrap() = Some(("second".to_owned(), Duration::from_secs(3600)));
    let start = Instant::now();
    while r.process(ip.clone()).await != ("second".to_owned(), true) {
        assert!(start.elapsed() < 2 * cache_ttl);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let start = Instant::now();
    while start.elapsed() < 2 * cache_ttl {
        assert!(!r.process(ip.clone()).await.1);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// internal/arpdb and golibs netutil/arp.

fn neighbor(name: &str, ip: &str, mac: &str) -> Neighbor {
    Neighbor {
        name: name.to_owned(),
        ip: Addr::parse(ip).unwrap(),
        mac: Mac::parse(mac).unwrap(),
    }
}

struct StaticArp(Vec<Neighbor>);

impl Arp for StaticArp {
    fn table(&self) -> TableFuture<'_> {
        Box::pin(std::future::ready(Ok(self.0.clone())))
    }
}

#[tokio::test]
async fn arp_db() {
    let want = vec![
        neighbor("name-1.example.test", "192.0.2.1", "00:01:02:03:04:05"),
        neighbor("name-2.example.test", "192.0.2.2", "00:01:02:03:04:06"),
    ];
    for table in [want, Vec::new()] {
        let db = ArpDb::new(Logger::discard(), StaticArp(table.clone()));
        db.refresh().await;
        assert_eq!(*db.neighbors(), *table);
    }
}

const ARP_OUTPUT: &str = "
invalid.mac (192.0.2.1) at 12:34:56:78:910 on el0 ifscope [ethernet]
invalid.ip  (192.0.2.256) at ab:cd:ef:ab:cd:12 on ek0 ifscope [ethernet]
invalid.fmt 1 at 12:cd:ef:ab:cd:ef on er0 ifscope [ethernet]
? (192.0.2.0) at ab:cd:ef:ab:cd:ef on en0 ifscope [ethernet]
? (2001:db8::2) at ef:cd:ab:ef:cd:ab on em0 expires in 100 seconds [ethernet]";

const ARP_OUTPUT_OPENWRT: &str = "
IP address HW type Flags HW address Mask Device
192.0.2.256 0x1 0x2 aa:bb:cc:dd:ee:ff * wan
192.0.2.0 0x1 0x2 12:34:56:78:910 * wan
192.0.2.0 0x1 0x2 ab:cd:ef:ab:cd:ef * wan
2001:db8::2 0x1 0x2 ef:cd:ab:ef:cd:ab * wan";

const IP_NEIGH_OUTPUT: &str = "
192.0.2.256 dev enp0s3 lladdr aa:bb:cc:dd:ee:ff DELAY
192.0.2.1 dev enp0s3 lladdr 12:34:56:78:910 DELAY
192.0.2.0 dev enp0s3 lladdr ab:cd:ef:ab:cd:ef DELAY
2001:db8::2 dev enp0s3 lladdr ef:cd:ab:ef:cd:ab router STALE";

const ARP_FILE_DATA: &str = "IP address HW type Flags HW address Mask Device
192.0.2.0 0x1 0x2 ab:cd:ef:ab:cd:ef * wan
2001:db8::2 0x1 0x0 ef:cd:ab:ef:cd:ab * br-lan
0.0.0.0 0x0 0x0 00:00:00:00:00:00 * unspec
192.0.2.256 0x1 0x2 aa:bb:cc:dd:ee:ff * wan
192.0.2.1 0x1 0x2 12:34:56:78:910 * wan
";

fn linux_neighbors() -> Vec<Neighbor> {
    vec![
        neighbor("", "192.0.2.0", "ab:cd:ef:ab:cd:ef"),
        neighbor("", "2001:db8::2", "ef:cd:ab:ef:cd:ab"),
    ]
}

async fn table(runner: FakeRunner, root: &TempDir) -> Result<Vec<Neighbor>, Error> {
    SystemArp::with_root(Logger::discard(), Arc::new(runner), &root.0)
        .table()
        .await
}

fn command(cmd: &str, stdout: &str, code: i32, err: Option<Error>) -> FakeCommand {
    FakeCommand {
        cmd: cmd.to_owned(),
        stdout: stdout.to_owned(),
        code,
        err,
    }
}

#[tokio::test]
async fn system_arp_table() {
    let empty = TempDir::new();
    let run =
        |stdout, code, err| table(FakeRunner::for_all(command("", stdout, code, err)), &empty);

    assert_eq!(run(ARP_OUTPUT, 0, None).await.unwrap(), linux_neighbors());

    let err = run("", 0, Some(Error::msg("general error")))
        .await
        .unwrap_err();
    assert!(
        err.text()
            .contains("running command: running: general error"),
        "{err}",
    );

    let err = run("", 1, None).await.unwrap_err();
    assert!(
        err.text()
            .contains("running command: unexpected exit code 1"),
        "{err}",
    );

    let root = TempDir::new();
    root.write("proc/net/arp", "\n");
    let runner = FakeRunner::for_all(command("", "", 0, None));
    assert_eq!(table(runner, &root).await.unwrap(), []);
}

#[tokio::test]
async fn system_arp_table_linux() {
    let fail = || command("", "", 1, None);
    let only = |cmd: &str, out: &str| FakeRunner::new([command(cmd, out, 0, None)]).or_else(fail());

    let root = TempDir::new();
    root.write("proc/net/arp", ARP_FILE_DATA);
    let got = table(FakeRunner::for_all(fail()), &root).await.unwrap();
    assert_eq!(got, linux_neighbors(), "fsys");

    let openwrt = TempDir::new();
    openwrt.write("etc/openwrt_release", "OpenWrt");
    let got = table(only("arp -a -n", ARP_OUTPUT_OPENWRT), &openwrt).await;
    assert_eq!(got.unwrap(), linux_neighbors(), "arp_openwrt");

    let empty = TempDir::new();
    let got = table(only("arp -a -n", ARP_OUTPUT), &empty).await;
    assert_eq!(got.unwrap(), linux_neighbors(), "arp_linux");

    let got = table(only("ip neigh", IP_NEIGH_OUTPUT), &empty).await;
    assert_eq!(got.unwrap(), linux_neighbors(), "ip_neigh");

    let err = table(FakeRunner::for_all(fail()), &empty)
        .await
        .unwrap_err();
    let want = format!(
        "each table failed: open {}: no such file or directory\n\
         running command: unexpected exit code 1\n\
         running command: unexpected exit code 1",
        empty.0.join("proc/net/arp").display(),
    );
    assert_eq!(err.to_string(), want);
}

// golibs ioutil.

#[test]
fn limited_reader() {
    let read = |input: &str, limit: u64| {
        let mut buf = vec![0; limit as usize + 1];

        LimitedReader::new(input.as_bytes(), limit).read(&mut buf)
    };

    assert_eq!(read("abc", 3).unwrap(), 3);
    // Go returns io.EOF, which is a read of nothing in Rust.
    assert_eq!(read("", 3).unwrap(), 0);
    assert_eq!(read("abc", 2).unwrap(), 2);

    let err = read("abc", 0).unwrap_err().into_inner().unwrap();
    assert_eq!(
        err.downcast_ref::<LimitError>(),
        Some(&LimitError { limit: 0 }),
    );
    assert_eq!(
        LimitError { limit: 42 }.to_string(),
        "cannot read more than 42 bytes",
    );
}

// golibs osutil/executil.  These run the shell, which only sleeps, prints, and
// signals itself.

#[tokio::test]
async fn run_with_peek_output() {
    let runner = SystemRunner;
    run_with_peek(&runner, 8, "sh", &["-c", "exit 0"])
        .await
        .unwrap();

    let script = "printf 'a long error!\\n' 1>&2 && exit 1";
    let err = run_with_peek(&runner, 8, "sh", &["-c", script])
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "running: exit status 1; stderr peek: \"a long e\"; stdout peek: \"\"",
    );
}

#[tokio::test]
async fn exit_code_from_error() {
    let done = SystemRunner
        .run(&Command::new("sh", ["-c", "exit 123"]))
        .await;
    let err = done.result.unwrap_err();

    assert_eq!(err.to_string(), "running: exit status 123");
    assert_eq!(exit_code(&err), Some(123));
}

/// Go cancels a command and gets a non-zero exit code from `Wait`.  In the port,
/// dropping the future is the cancellation, so there is no code to get.  This
/// checks that the process dies, and the code of a killed process.
#[tokio::test]
async fn system_command_cancel() {
    let dir = TempDir::new();
    let pid_file = dir.0.join("pid");
    let script = format!("echo $$ > '{}'; exec sleep 5", pid_file.display());
    let cmd = Command::new("sh", ["-c", script.as_str()]);

    let res = tokio::time::timeout(Duration::from_millis(500), SystemRunner.run(&cmd)).await;
    assert!(res.is_err());

    let pid = fs::read_to_string(pid_file).unwrap();
    let stat = format!("/proc/{}/stat", pid.trim());
    let is_alive = || fs::read_to_string(&stat).is_ok_and(|s| !s.contains(") Z "));
    let start = Instant::now();
    while is_alive() {
        assert!(start.elapsed() < Duration::from_secs(2), "still running");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let done = SystemRunner
        .run(&Command::new("sh", ["-c", "kill -9 $$"]))
        .await;
    assert_eq!(exit_code(&done.result.unwrap_err()), Some(-1));
}

// internal/aghos, the watcher.

/// Returns true if there is an event within `wait`.
async fn has_event(events: &mut tokio::sync::mpsc::Receiver<()>, wait: Duration) -> bool {
    let res = tokio::time::timeout(wait, events.recv()).await;
    let has = matches!(res, Ok(Some(())));
    if has {
        // One write may cause several events.
        tokio::time::sleep(Duration::from_millis(100)).await;
        while events.try_recv().is_ok() {}
    }

    has
}

#[tokio::test]
async fn os_watcher() {
    let long = Duration::from_secs(5);
    let short = Duration::from_millis(300);

    let dir = TempDir::new();
    let tracked = dir.write("tracked", "a");
    let w = OsWatcher::new(Logger::discard()).unwrap();
    let mut events = w.events().unwrap();
    assert!(w.events().is_none());

    w.add(&tracked).unwrap();
    w.add(&tracked).unwrap();

    dir.write("other", "b");
    assert!(!has_event(&mut events, short).await, "other file");

    fs::write(&tracked, "b").unwrap();
    assert!(has_event(&mut events, long).await, "write");

    let new = dir.write("new", "c");
    fs::rename(new, &tracked).unwrap();
    assert!(has_event(&mut events, long).await, "replace");

    fs::remove_file(&tracked).unwrap();
    assert!(has_event(&mut events, long).await, "remove");

    w.remove(&tracked).unwrap();
    w.remove(&tracked).unwrap();
    dir.write("tracked", "d");
    assert!(!has_event(&mut events, short).await, "untracked");

    // A directory can be tracked and untracked too.
    w.add(&dir.0).unwrap();
    w.remove(&dir.0).unwrap();

    let err = w.add(&dir.0.join("none")).unwrap_err();
    let want = format!(
        "os_watcher: checking file \"{0}\": stat {0}: no such file or directory",
        dir.0.join("none").display(),
    );
    assert_eq!(err.to_string(), want);

    w.shutdown();
    let closed = tokio::time::timeout(long, events.recv()).await;
    assert_eq!(closed.unwrap(), None);
}

/// Go compares the names of the events with the strings that were added.
#[tokio::test]
async fn os_watcher_keeps_names_as_given() {
    let dir = TempDir::new();
    let tracked = dir.write("tracked", "a");
    let w = OsWatcher::new(Logger::discard()).unwrap();
    let mut events = w.events().unwrap();

    // The events have the name without the dot, so Go ignores them.
    let dotted = PathBuf::from(format!("{}/./tracked", dir.0.display()));
    w.add(&dotted).unwrap();
    fs::write(&tracked, "b").unwrap();
    assert!(!has_event(&mut events, Duration::from_millis(300)).await);

    w.add(&tracked).unwrap();
    fs::write(&tracked, "c").unwrap();
    assert!(has_event(&mut events, Duration::from_secs(5)).await);
    w.shutdown();
}

struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Reports whether the kernel watches the file or directory for this process.
fn is_watched(path: &std::path::Path) -> bool {
    let ino = format!(" ino:{:x} ", fs::metadata(path).unwrap().ino());

    fs::read_dir("/proc/self/fdinfo").unwrap().any(|fd| {
        fs::read_to_string(fd.unwrap().path()).is_ok_and(|info| {
            info.lines()
                .any(|l| l.starts_with("inotify ") && l.contains(&ino))
        })
    })
}

#[test]
fn os_watcher_concurrent_add_remove() {
    let dir = TempDir::new();
    let first = dir.write("first", "a");
    let second = dir.write("second", "a");
    let w = OsWatcher::new(Logger::discard()).unwrap();

    // Other users of the watcher make the two calls wait at different places.
    let other = TempDir::new();
    let busy = other.write("busy", "a");
    let stop = std::sync::atomic::AtomicBool::new(false);

    std::thread::scope(|all| {
        for _ in 0..4 {
            all.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    w.add(&busy).unwrap();
                    w.remove(&busy).unwrap();
                }
            });
        }
        // The others must stop also when an attempt fails.
        let _stop = StopOnDrop(&stop);

        for i in 0..200 {
            w.add(&first).unwrap();
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    start.wait();
                    w.remove(&first).unwrap();
                });
                s.spawn(|| {
                    start.wait();
                    w.add(&second).unwrap();
                });
            });
            assert!(
                is_watched(&dir.0),
                "the listed file is not watched, attempt {i}",
            );

            w.remove(&second).unwrap();
            assert!(!is_watched(&dir.0), "attempt {i}");
        }
    });
    w.shutdown();
}
