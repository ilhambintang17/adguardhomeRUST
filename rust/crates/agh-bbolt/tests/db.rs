//! Both directions of the file format against `go.etcd.io/bbolt`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests fail by panicking"
)]
#![allow(dead_code)]

mod common;

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agh_bbolt::Error;
use common::{Oracle, Rng, TempDir, hex};

/// A random script of a few transactions on buckets and keys like those of
/// AdGuard Home, with sizes around the limits of pages.
fn script(rng: &mut Rng) -> String {
    let buckets = [1, 6, 40, 900][rng.below(4)];
    let keys = [1, 8, 300, 3000][rng.below(4)];
    let max = [40, 1100, 5000, 40_000][rng.below(4)];
    let mut s = String::new();
    for _ in 0..1 + rng.below(4) {
        s.push_str("begin\n");
        // Many large values would only make the dumps slow.
        let ops = [3, 40, if max < 5000 { 400 } else { 60 }][rng.below(3)];
        for _ in 0..ops {
            let b = hex(&(rng.below(buckets) as u64).to_be_bytes());
            let mut k = (rng.below(keys) as u32).to_be_bytes().to_vec();
            if rng.chance(50) {
                k = vec![7; [0, 1, 1500, 32768, 32769][rng.below(5)]];
            }
            let k = hex(&k);
            let n = rng.below(max);
            let seed = rng.below(256);
            match rng.below(16) {
                0 | 1 => s.push_str(&format!("mk {b}\n")),
                2 => s.push_str(&format!("rm {b}\n")),
                3 | 4 => s.push_str(&format!("del {b} {k}\n")),
                5 => s.push_str(&format!("get {b} {k}\n")),
                _ => s.push_str(&format!("mk {b}\nput {b} {k} {n} {seed}\n")),
            }
        }
        s.push_str(if rng.chance(6) {
            "rollback\n"
        } else {
            "commit\n"
        });
    }

    s
}

/// The same scripts give the same statuses and contents in Go and Rust, on
/// files of their own and on one file that both write in turn.
#[test]
fn scripts_same_as_go() {
    let dir = TempDir::fast("scripts");
    let mut go = Oracle::start();
    let (budget, seed) = common::fuzz_budget();
    let mut rng = Rng(seed);
    let start = Instant::now();
    let (mut rounds, mut ops) = (0, 0);
    while start.elapsed() < budget {
        let (by_go, by_rust, shared) = (dir.file("go"), dir.file("rust"), dir.file("shared"));
        for p in [&by_go, &by_rust, &shared] {
            let _ = std::fs::remove_file(p);
        }
        for turn in 0..2 + rng.below(8) {
            let s = script(&mut rng);
            ops += s.lines().count();
            let want = String::from_utf8(go.apply(&by_go, &s).unwrap()).unwrap();
            let got = common::apply(&by_rust, &s);
            assert!(
                want == got,
                "seed {seed} round {rounds}: statuses\n{s}\ngo:\n{want}\nrust:\n{got}"
            );
            if turn % 2 == 0 {
                assert_eq!(common::apply(&shared, &s), want);
            } else {
                assert_eq!(go.apply(&shared, &s).unwrap(), want.as_bytes());
            }

            let want = String::from_utf8(go.dump(&by_go).unwrap()).unwrap();
            for p in [&by_rust, &shared] {
                let checked = go
                    .dump(p)
                    .unwrap_or_else(|e| panic!("seed {seed} round {rounds}: {e}\n{s}"));
                assert!(
                    want.as_bytes() == checked,
                    "seed {seed} round {rounds}: Go reads\n{s}"
                );
                assert!(
                    want == common::dump(p).unwrap(),
                    "seed {seed} round {rounds}: Rust reads\n{s}"
                );
            }
            assert!(
                want == common::dump(&by_go).unwrap(),
                "seed {seed}: Rust reads Go\n{s}"
            );
        }
        rounds += 1;
    }
    println!("{rounds} files, {ops} script lines, seed {seed}, 0 differences");
}

/// Hourly units as `internal/stats` keeps them: one bucket each, the oldest
/// removed.
#[test]
fn many_units_like_stats() {
    let dir = TempDir::new("units");
    let mut go = Oracle::start();
    let path = dir.file("stats.db");
    let mut s = String::new();
    for id in 0..2500u64 {
        let b = hex(&id.to_be_bytes());
        s.push_str(&format!(
            "begin\nmk {b}\nput {b} 00 {} {}\n",
            100 + id % 3000,
            id % 251
        ));
        if id >= 2100 {
            s.push_str(&format!("rm {}\n", hex(&(id - 2100).to_be_bytes())));
        }
        s.push_str("commit\n");
    }
    common::apply(&path, &s);
    let dump = go.dump(&path).unwrap();
    assert_eq!(dump, common::dump(&path).unwrap().as_bytes());
    assert_eq!(dump.iter().filter(|&&b| b == b'\n').count(), 4200);
    // Pages are used again.
    assert!(std::fs::metadata(&path).unwrap().len() < 16 << 20);
}

/// Buckets in buckets and freelists of more than 0xFFFF pages.
#[test]
fn reads_and_rewrites_go_files() {
    let dir = TempDir::new("foreign");
    let mut go = Oracle::start();

    let path = dir.file("nested");
    go.call("nested", &[path.as_os_str().as_encoded_bytes()])
        .unwrap();
    let want = go.dump(&path).unwrap();
    assert_eq!(common::dump(&path).unwrap().as_bytes(), want);
    let outer = hex(b"outer");
    common::apply(
        &path,
        &format!("begin\nput {outer} {} 10 1\ncommit\n", hex(b"z")),
    );
    go.dump(&path).unwrap();
    assert_eq!(
        common::apply(
            &path,
            &format!(
                "begin\nput {outer} {} 1 1\ndel {outer} {}\ncommit\n",
                hex(b"in0001"),
                hex(b"in0002")
            )
        ),
        "ok\nincompatible value\nincompatible value\nok\n",
    );
    common::apply(&path, &format!("begin\nrm {outer}\ncommit\n"));
    assert_eq!(go.dump(&path).unwrap(), b"");

    let path = dir.file("big");
    let (a, b) = (hex(b"a"), hex(b"b"));
    go.apply(
        &path,
        &format!(
            "begin\nmk {a}\nput {a} {a} {} 1\ncommit\nbegin\nrm {a}\ncommit\n",
            70_000 * 4096
        ),
    )
    .unwrap();
    common::apply(
        &path,
        &format!("begin\nmk {b}\nput {b} {b} 100 1\ncommit\n"),
    );
    go.dump(&path).unwrap();
    common::apply(&path, &format!("begin\nput {b} {a} 9000 1\ncommit\n"));
    go.apply(&path, &format!("begin\nput {b} {a} 100000 2\ncommit\n"))
        .unwrap();
    assert_eq!(
        go.dump(&path).unwrap(),
        common::dump(&path).unwrap().as_bytes()
    );
}

/// A Go database with a custom page size above the common 64 KiB maximum.
#[test]
fn reads_go_database_with_128_kib_pages() {
    let dir = TempDir::new("largepages");
    let mut go = Oracle::start();
    let source = dir.file("source");
    let target = dir.file("go-128k");
    let bucket = hex(b"bucket");
    go.apply(
        &source,
        &format!(
            "begin\nmk {bucket}\nput {bucket} {} 19 7\ncommit\n",
            hex(b"key")
        ),
    )
    .unwrap();
    go.call(
        "repage",
        &[
            source.as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
            b"131072",
        ],
    )
    .unwrap();

    let want = go.dump(&target).unwrap();
    assert_eq!(common::dump(&target).unwrap().as_bytes(), want);
}

/// The fallback page-size scan limit does not restrict a valid first meta page.
#[test]
fn reads_and_writes_go_database_with_17_mib_pages() {
    let dir = TempDir::new("largepages-17m");
    let mut go = Oracle::start();
    let source = dir.file("source");
    let target = dir.file("go-17m");
    let bucket = hex(b"bucket");
    go.apply(
        &source,
        &format!(
            "begin\nmk {bucket}\nput {bucket} {} 19 7\ncommit\n",
            hex(b"key")
        ),
    )
    .unwrap();
    go.call(
        "repage",
        &[
            source.as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
            b"17825792",
        ],
    )
    .unwrap();

    let original = go.dump(&target).unwrap();
    assert_eq!(common::dump(&target).unwrap().as_bytes(), original);
    let mut db = common::open(&target).unwrap();
    let mut tx = db.begin().unwrap();
    assert_eq!(
        tx.get(b"bucket", b"key").unwrap(),
        Some(common::value(19, 7))
    );
    tx.put(b"bucket", b"rust-key", b"rust-value").unwrap();
    tx.commit().unwrap();
    drop(db);

    let want = go.dump(&target).unwrap();
    assert_eq!(common::dump(&target).unwrap().as_bytes(), want);
}

/// A page of the smallest size that can contain a bbolt meta page.
#[test]
fn reads_go_database_with_minimum_meta_page_size() {
    let dir = TempDir::new("largepages-minimum");
    let mut go = Oracle::start();
    let source = dir.file("source");
    let target = dir.file("go-80");
    let bucket = hex(b"bucket");
    go.apply(
        &source,
        &format!(
            "begin\nmk {bucket}\nput {bucket} {} 19 7\ncommit\n",
            hex(b"key")
        ),
    )
    .unwrap();
    go.call(
        "repage",
        &[
            source.as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
            b"80",
        ],
    )
    .unwrap();
    let go_dump = go.dump(&target).unwrap();
    assert_eq!(
        common::dump(&target).unwrap().as_bytes(),
        go_dump,
        "Go and Rust disagree on the minimum meta page size"
    );
}

/// A sparse Go-readable overflow span must not force a whole-span allocation.
#[test]
fn sparse_go_overflow_opens_under_a_bounded_address_space() {
    const CHILD_PATH: &str = "AGH_BBOLT_SPARSE_OVERFLOW_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert!(tx.buckets().unwrap().is_empty());
        return;
    }

    let dir = TempDir::new("sparse-overflow");
    let path = dir.file("go-sparse-overflow.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call("sparse", &[path.as_os_str().as_encoded_bytes(), b"131072"])
            .unwrap(),
        b"empty root\n"
    );
    drop(go);

    // The sparse file is 512 MiB, while only its small root-page prefix carries
    // content.  Under this child-only limit the old full-span read fails fast.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sparse_go_overflow_opens_under_a_bounded_address_space",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded sparse overflow child exited {status}"
    );
}

/// A tiny entry near the end of a sparse overflow span must not allocate the
/// unused gap between its descriptor and its bytes.
#[test]
fn sparse_go_far_offset_entry_opens_under_a_bounded_address_space() {
    const CHILD_PATH: &str = "AGH_BBOLT_SPARSE_FAR_ENTRY_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert_eq!(tx.get(b"b", b"k").unwrap(), Some(b"v".to_vec()));
        return;
    }

    let dir = TempDir::new("sparse-far-entry");
    let path = dir.file("go-sparse-far-entry.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call(
            "sparse",
            &[path.as_os_str().as_encoded_bytes(), b"131072", b"268435456",],
        )
        .unwrap(),
        b"bucket b key k value v\n"
    );
    drop(go);

    // The bucket name and root header are tiny, while its key/value lives at
    // byte 256 MiB of a 512 MiB sparse root span.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sparse_go_far_offset_entry_opens_under_a_bounded_address_space",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded sparse far-entry child exited {status}"
    );
}

/// Go slices each leaf descriptor independently, including overlapping ranges.
#[test]
fn reads_go_leaf_with_overlapping_entry_ranges() {
    let dir = TempDir::new("overlap-ranges");
    let path = dir.file("go-overlap-ranges.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call("overlap", &[path.as_os_str().as_encoded_bytes()])
            .unwrap(),
        b"b k v\nc k w\n"
    );
    drop(go);

    let mut db = common::open(&path).unwrap();
    let tx = db.begin().unwrap();
    assert_eq!(tx.get(b"b", b"k").unwrap(), Some(b"v".to_vec()));
    assert_eq!(tx.get(b"c", b"k").unwrap(), Some(b"w".to_vec()));
}

/// Repeated overlapping values must share page backing instead of copying the
/// same large byte range once per descriptor.
#[test]
fn repeated_large_overlap_opens_under_a_bounded_address_space() {
    const CHILD_PATH: &str = "AGH_BBOLT_REPEATED_OVERLAP_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert_eq!(tx.buckets().unwrap(), vec![b"b".to_vec()]);
        let value = tx.get(b"b", b"k").unwrap().unwrap();
        assert_eq!(value.len(), 1 << 20);
        assert_eq!(value.first().copied(), Some(b'x'));
        assert_eq!(value.last().copied(), Some(b'x'));
        return;
    }

    let dir = TempDir::new("repeated-overlap");
    let path = dir.file("go-repeated-overlap.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call("amplify", &[path.as_os_str().as_encoded_bytes()])
            .unwrap(),
        b"k 1048576 120\n"
    );
    drop(go);

    // 65,535 descriptors reference the same 1 MiB value; Go reads it from the
    // mapped page while a per-descriptor Rust copy exceeds this 256 MiB limit.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "repeated_large_overlap_opens_under_a_bounded_address_space",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded repeated-overlap child exited {status}"
    );
}

/// Reading a small bucket must not materialize an unrelated sparse value.
#[test]
fn sparse_unrelated_large_value_lookup_uses_bounded_memory() {
    const CHILD_PATH: &str = "AGH_BBOLT_SPARSE_UNRELATED_VALUE_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert_eq!(tx.buckets().unwrap(), vec![b"b".to_vec()]);
        assert_eq!(tx.get(b"b", b"k").unwrap(), Some(b"v".to_vec()));
        return;
    }

    let dir = TempDir::new("sparse-unrelated-value");
    let path = dir.file("go-sparse-unrelated-value.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call("sparse_unrelated", &[path.as_os_str().as_encoded_bytes()])
            .unwrap(),
        b"bucket b key k value v\n"
    );
    drop(go);

    // The Go-readable file is sparse; only a 512 MiB unrelated value spans the
    // root leaf. The selected bucket and its value occupy a few bytes.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sparse_unrelated_large_value_lookup_uses_bounded_memory",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded sparse unrelated-value child exited {status}"
    );
}

/// Opening a no-freelist Go database must not materialize unrelated values
/// while rebuilding the free-page set.
#[test]
fn sparse_unrelated_large_value_no_freelist_opens_under_a_bounded_address_space() {
    const CHILD_PATH: &str = "AGH_BBOLT_SPARSE_NOFREELIST_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert_eq!(tx.buckets().unwrap(), vec![b"b".to_vec()]);
        assert_eq!(tx.get(b"b", b"k").unwrap(), Some(b"v".to_vec()));
        return;
    }

    let dir = TempDir::new("sparse-no-freelist-unrelated-value");
    let path = dir.file("go-sparse-no-freelist-unrelated-value.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call(
            "sparse_unrelated_nofreelist",
            &[path.as_os_str().as_encoded_bytes()],
        )
        .unwrap(),
        b"bucket b key k value v\n"
    );
    drop(go);

    // Db::open rebuilds the free-page set for this valid NO_FREELIST file.
    // The unrelated 512 MiB value must not be allocated in the child.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sparse_unrelated_large_value_no_freelist_opens_under_a_bounded_address_space",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded sparse no-freelist child exited {status}"
    );
}

/// Rebuilding the free-page set must read only the header of a large bucket value.
#[test]
fn sparse_bucket_value_no_freelist_opens_under_a_bounded_address_space() {
    const CHILD_PATH: &str = "AGH_BBOLT_SPARSE_BUCKET_NOFREELIST_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut db = common::open(Path::new(&path)).unwrap();
        let tx = db.begin().unwrap();
        assert_eq!(tx.buckets().unwrap(), vec![b"b".to_vec(), b"z".to_vec()]);
        assert_eq!(tx.get(b"b", b"k").unwrap(), Some(b"v".to_vec()));
        return;
    }

    let dir = TempDir::new("sparse-bucket-no-freelist-value");
    let path = dir.file("go-sparse-bucket-no-freelist-value.db");
    let mut go = Oracle::start();
    assert_eq!(
        go.call(
            "sparse_bucket_nofreelist",
            &[path.as_os_str().as_encoded_bytes()],
        )
        .unwrap(),
        b"bucket b key k value v\n"
    );
    drop(go);

    // `z` is a bucket entry whose 512 MiB sparse value starts with a valid
    // non-inline bucket header. The bounded child must only need that header.
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 262144 || exit 97; exec \"$@\"")
        .arg("sh")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sparse_bucket_value_no_freelist_opens_under_a_bounded_address_space",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "bounded sparse bucket-value child exited {status}"
    );
}

#[test]
fn open_errors() {
    let dir = TempDir::new("open");
    let path = dir.file("db");
    let err = |p: &Path| common::open(p).map(drop).unwrap_err().to_string();

    std::fs::write(&path, b"not a database").unwrap();
    assert_eq!(err(&path), "invalid database");
    std::fs::write(&path, vec![1; 20_000]).unwrap();
    assert_eq!(err(&path), "invalid database");

    std::fs::remove_file(&path).unwrap();
    let db = common::open(&path).unwrap();
    assert_eq!(err(&path), "timeout");
    let mut go = Oracle::start();
    assert_eq!(go.dump(&path).unwrap_err(), "timeout");
    drop(db);
    assert_eq!(go.dump(&path).unwrap(), b"");

    let good = std::fs::read(&path).unwrap();
    for (at, want) in [
        (16, "invalid database"),
        (20, "version mismatch"),
        (40, "checksum error"),
    ] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        bad[4096 + at] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        assert_eq!(err(&path), want);
        assert_eq!(go.dump(&path).unwrap_err(), want);
    }
}

/// The lock of a Go process is waited for, and then given up.
#[test]
fn go_holds_the_lock() {
    let dir = TempDir::new("golock");
    let path = dir.file("db");
    let name = path.as_os_str().as_encoded_bytes();
    let mut go = Oracle::start();
    go.call("hold", &[name]).unwrap();
    let start = Instant::now();
    let err = common::open(&path).map(drop).unwrap_err();
    assert_eq!(err.to_string(), "timeout");
    assert!(start.elapsed() >= Duration::from_millis(900));
    go.call("release", &[]).unwrap();
    common::open(&path).unwrap();
}

/// A page that does not carry its own number is not trusted.
#[test]
fn page_with_a_wrong_number_is_an_error() {
    let dir = TempDir::new("wrongid");
    let path = dir.file("db");
    drop(common::open(&path).unwrap());
    let mut data = std::fs::read(&path).unwrap();
    // The root of a new database is page 3.
    data[3 * 4096] = 9;
    std::fs::write(&path, data).unwrap();
    let err = common::dump(&path).unwrap_err();
    assert_eq!(err.to_string(), "corrupt database: wrong page number");
}

/// A torn write of the newest meta page leaves the state before it.
#[test]
fn torn_meta_falls_back() {
    let dir = TempDir::new("torn");
    let mut go = Oracle::start();
    let path = dir.file("db");
    let b = hex(b"b");
    common::apply(
        &path,
        &format!("begin\nmk {b}\nput {b} {b} 2000 1\ncommit\n"),
    );
    let before = common::dump(&path).unwrap();
    common::apply(&path, &format!("begin\nput {b} {b} 3000 2\ncommit\n"));
    // The second commit is transaction 3, in page 1.
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(&[0; 8], 4096 + 16 + 56).unwrap();
    assert_eq!(common::dump(&path).unwrap(), before);
    assert_eq!(go.dump(&path).unwrap(), before.as_bytes());
}

const CRASH_ENV: &str = "AGH_BBOLT_CRASH";
const CRASH_BUCKETS: u64 = 40;

/// The process that the next test kills.  Each transaction writes its number
/// into every bucket, so a torn transaction shows.
#[test]
fn crash_writer() {
    let Some(path) = std::env::var_os(CRASH_ENV) else {
        return;
    };
    let mut db = common::open(Path::new(&path)).unwrap();
    for n in 1u64.. {
        let mut tx = db.begin().unwrap();
        for b in 0..CRASH_BUCKETS {
            let name = b.to_be_bytes();
            if (n + b) % 7 == 0 {
                let _ = tx.delete_bucket(&name);
            }
            tx.create_bucket_if_not_exists(&name).unwrap();
            let mut v = n.to_be_bytes().to_vec();
            v.resize(8 + ((n * 997 + b * 131) % 9000) as usize, b as u8);
            tx.put(&name, b"n", &v).unwrap();
        }
        tx.commit().unwrap();
        println!("committed {n}");
    }
}

#[test]
fn survives_kill_during_write() {
    let dir = TempDir::new("crash");
    let mut go = Oracle::start();
    let path = dir.file("db");
    let mut rng = Rng(5);
    let mut last = 0u64;
    for round in 0..40 {
        // The first run of every file starts from nothing.
        if round % 10 == 0 {
            let _ = std::fs::remove_file(&path);
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_writer", "--nocapture", "--test-threads=1"])
            .env(CRASH_ENV, &path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let reader = std::thread::spawn(move || {
            out.lines()
                .map_while(Result::ok)
                .filter_map(|l| l.split_once("committed ")?.1.parse::<u64>().ok())
                .last()
        });
        std::thread::sleep(Duration::from_millis(5 + rng.below(120) as u64));
        child.kill().unwrap();
        child.wait().unwrap();
        let acked = reader.join().unwrap();

        if !path.exists() || std::fs::metadata(&path).unwrap().len() == 0 {
            continue;
        }
        match go.dump(&path) {
            Ok(want) => assert_eq!(want, common::dump(&path).unwrap().as_bytes()),
            // Go has the same window while it makes a new file.
            Err(e) => panic!("round {round}: {e}"),
        }
        let mut db = common::open(&path).unwrap();
        let tx = db.begin().unwrap();
        let numbers: Vec<_> = tx
            .buckets()
            .unwrap()
            .iter()
            .map(|b| u64::from_be_bytes(tx.get(b, b"n").unwrap().unwrap()[..8].try_into().unwrap()))
            .collect();
        if let Some(&n) = numbers.first() {
            assert_eq!(numbers.len() as u64, CRASH_BUCKETS);
            assert!(numbers.iter().all(|&m| m == n), "torn: {numbers:?}");
            last = last.max(n);
        }
        if let Some(acked) = acked {
            assert!(numbers.first().is_some_and(|&n| n >= acked), "lost {acked}");
        }
    }
    assert!(last > 0, "no transaction was committed");
}

/// Damaged files give errors, never panics or endless loops.
#[test]
fn damaged_files_do_not_panic() {
    let dir = TempDir::fast("damaged");
    let mut go = Oracle::start();
    let path = dir.file("seed");
    let mut s = String::from("begin\n");
    for b in 0..200u64 {
        let b = hex(&b.to_be_bytes());
        s.push_str(&format!("mk {b}\nput {b} 00 {} 3\n", 30 + b.len() * 9));
    }
    let big = hex(b"big");
    s.push_str(&format!("mk {big}\n"));
    for k in 0..900u32 {
        s.push_str(&format!(
            "put {big} {} {} 1\n",
            hex(&k.to_be_bytes()),
            k % 90
        ));
    }
    s.push_str(&format!(
        "put {big} ff 30000 1\ncommit\nbegin\nrm {}\ncommit\n",
        hex(&7u64.to_be_bytes())
    ));
    go.apply(&path, &s).unwrap();
    let nested = dir.file("nested");
    go.call("nested", &[nested.as_os_str().as_encoded_bytes()])
        .unwrap();
    let seeds = [
        std::fs::read(&path).unwrap(),
        std::fs::read(&nested).unwrap(),
    ];

    let (budget, seed) = common::fuzz_budget();
    let mut rng = Rng(seed);
    let start = Instant::now();
    let path = dir.file("bad");
    let (mut cases, mut errors, mut committed) = (0, 0, 0);
    while start.elapsed() < budget {
        let mut data = seeds[rng.below(2)].clone();
        for _ in 0..1 + rng.below(6) {
            damage(&mut rng, &mut data);
        }
        std::fs::write(&path, &data).unwrap();
        match exercise(&path, &mut rng) {
            Ok(()) => committed += 1,
            Err(_) => errors += 1,
        }
        cases += 1;
    }
    println!("{cases} damaged files, seed {seed}: {errors} errors, {committed} without");
}

fn exercise(path: &Path, rng: &mut Rng) -> Result<(), Error> {
    common::dump(path)?;
    let mut db = common::open(path)?;
    for _ in 0..3 {
        let mut tx = db.begin()?;
        for name in tx.buckets()?.iter().take(20) {
            tx.put(
                name,
                &rng.u64().to_be_bytes(),
                &common::value(rng.below(3000) as u64, 1),
            )?;
            tx.delete(name, &[0])?;
            if rng.chance(3) {
                tx.delete_bucket(name)?;
            }
        }
        for k in 0..50u32 {
            tx.delete(b"big", &(k * 17).to_be_bytes())?;
        }
        tx.create_bucket_if_not_exists(b"new")?;
        tx.commit()?;
    }

    Ok(())
}

fn damage(rng: &mut Rng, data: &mut Vec<u8>) {
    let pages = data.len() / 4096;
    // Half of the changes are in the headers of pages, where they matter most.
    let at = if rng.chance(2) {
        rng.below(pages) * 4096 + rng.below(80)
    } else {
        rng.below(data.len())
    };
    match rng.below(7) {
        0 => data[at] ^= 1 << rng.below(8),
        1 => data[at] = rng.u64() as u8,
        2 | 3 => {
            let v = [
                0,
                1,
                2,
                3,
                0xFFFF,
                pages as u64,
                rng.below(pages) as u64,
                u64::MAX,
                rng.number(),
            ];
            let v = v[rng.below(v.len())].to_le_bytes();
            let n = [2, 4, 8][rng.below(3)];
            let end = (at + n).min(data.len());
            data[at..end].copy_from_slice(&v[..end - at]);
        }
        4 => {
            let (from, to) = (rng.below(pages) * 4096, rng.below(pages) * 4096);
            data.copy_within(from..from + 4096, to);
        }
        5 if rng.chance(4) => data.truncate(at.max(8192)),
        // A meta page with a changed field and a right checksum.
        _ => {
            for page in 0..2 {
                let m = page * 4096 + 16;
                let field = [8, 16, 24, 32, 40, 48][rng.below(6)];
                let v = [
                    0,
                    1,
                    2,
                    63,
                    64,
                    pages as u64 - 1,
                    rng.below(pages) as u64,
                    u64::MAX,
                    rng.number(),
                ];
                let v = v[rng.below(v.len())];
                let n = if field == 8 { 4 } else { 8 };
                data[m + field..m + field + n].copy_from_slice(&v.to_le_bytes()[..n]);
                reseal(data, m);
            }
        }
    }
}

/// Sets the checksum of the meta page that begins at `m`.
fn reseal(data: &mut [u8], m: usize) {
    let sum = data[m..m + 56]
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
    data[m + 56..m + 64].copy_from_slice(&sum.to_le_bytes());
}

/// A database that was written without a list of free pages gets one.
#[test]
fn rebuilds_a_missing_freelist() {
    let dir = TempDir::new("nofreelist");
    let mut go = Oracle::start();
    let path = dir.file("db");
    let (a, b) = (hex(b"a"), hex(b"b"));
    common::apply(
        &path,
        &format!(
            "begin\nmk {a}\nput {a} {a} 9000 1\nmk {b}\nput {b} {b} 20000 1\ncommit\nbegin\nrm {b}\ncommit\n"
        ),
    );
    let mut data = std::fs::read(&path).unwrap();
    for m in [16, 4096 + 16] {
        data[m + 32..m + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        reseal(&mut data, m);
    }
    std::fs::write(&path, data).unwrap();
    let before = common::dump(&path).unwrap();
    common::apply(&path, &format!("begin\nput {a} {b} 7000 1\ncommit\n"));
    assert_ne!(common::dump(&path).unwrap(), before);
    // Go checks that every page is used or listed as free.
    assert_eq!(
        go.dump(&path).unwrap(),
        common::dump(&path).unwrap().as_bytes()
    );
}
