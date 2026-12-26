//! Failures of the disk, the order of the syncs, and the shape of the trees,
//! checked by Go.

#![allow(dead_code)]

#[path = "../tests/common/mod.rs"]
pub(crate) mod common;

use std::path::Path;

use crate::Db;
use crate::disk::Op;
use crate::page::{Child, Node};
use common::{Oracle, Rng, TempDir, hex};

/// One transaction that rewrites a few buckets.
fn change(db: &mut Db, n: u64) -> crate::Result<()> {
    let mut tx = db.begin()?;
    for b in 0..6u8 {
        if (n + u64::from(b)).is_multiple_of(5) {
            let _ = tx.delete_bucket(&[b]);
        }
        tx.create_bucket_if_not_exists(&[b])?;
        let size = (n * 997 + u64::from(b) * 2131) % 9000;
        tx.put(&[b], b"n", &common::value(size, n))?;
    }
    tx.commit()
}

fn contents(db: &mut Db) -> Vec<Vec<Option<Vec<u8>>>> {
    let tx = db.begin().unwrap();
    tx.buckets()
        .unwrap()
        .iter()
        .map(|b| tx.entries(b).unwrap().into_iter().map(|e| e.1).collect())
        .collect()
}

#[test]
fn data_is_synced_before_the_meta_page_and_after_it() {
    let dir = TempDir::fast("order");
    let mut db = common::open(&dir.file("db")).unwrap();
    for n in 0..20 {
        db.disk.log.clear();
        change(&mut db, n).unwrap();
        let log = &db.disk.log;
        let [data @ .., Op::Sync, Op::Write(meta), Op::Sync] = log.as_slice() else {
            panic!("{log:?}");
        };
        assert!(*meta < 8192, "{log:?}");
        assert!(!data.is_empty());
        assert!(
            data.iter()
                .all(|op| matches!(op, Op::Write(at) if *at >= 8192)),
            "{log:?}"
        );
    }
}

/// Every write and sync of a commit fails in turn, and then every one of the
/// commit after it.  Go must find the file whole each time, both right away and
/// after more commits.
#[test]
fn failed_writes_and_syncs_leave_a_database() {
    let dir = TempDir::fast("faults");
    let mut go = Oracle::start();
    let seed = dir.file("seed");
    let mut db = common::open(&seed).unwrap();
    for n in 0..4 {
        change(&mut db, n).unwrap();
    }
    drop(db);

    let path = dir.file("db");
    let check = |go: &mut Oracle, path: &Path, what: &str| {
        let copy = path.with_extension("copy");
        std::fs::copy(path, &copy).unwrap();
        go.dump(&copy).unwrap_or_else(|e| panic!("{what}: {e}"));
    };
    let mut cases = 0;
    for first in 0.. {
        let mut done = false;
        for second in 0.. {
            std::fs::copy(&seed, &path).unwrap();
            let mut db = common::open(&path).unwrap();
            db.disk.fail = vec![first];
            if change(&mut db, 4).is_ok() {
                done = true;
                break;
            }
            check(&mut go, &path, &format!("fault {first}"));

            db.disk.fail = vec![db.disk.log.len() + second];
            let ended = change(&mut db, 5).is_ok();
            check(&mut go, &path, &format!("faults {first} {second}"));
            cases += 1;

            db.disk.fail.clear();
            for n in 6..9 {
                change(&mut db, n).unwrap();
                check(
                    &mut go,
                    &path,
                    &format!("{n} after faults {first} {second}"),
                );
            }
            let want = contents(&mut db);
            drop(db);
            assert_eq!(contents(&mut common::open(&path).unwrap()), want);
            if ended {
                break;
            }
        }
        if done {
            break;
        }
    }
    assert!(cases > 20, "{cases}");
}

/// While the meta page of a failed commit is not known to be on disk, nothing
/// else is written.
#[test]
fn an_unsynced_meta_page_is_synced_before_new_data() {
    let dir = TempDir::fast("resync");
    let mut db = common::open(&dir.file("db")).unwrap();
    change(&mut db, 0).unwrap();
    db.disk.log.clear();
    change(&mut db, 1).unwrap();
    let last = db.disk.log.len() - 1;
    db.disk.log.clear();
    db.disk.fail = vec![last];
    assert!(change(&mut db, 2).is_err());

    // As long as the sync fails, only the meta page is written.
    db.disk.log.clear();
    db.disk.fail = vec![1];
    assert!(change(&mut db, 3).is_err());
    assert!(
        matches!(db.disk.log.as_slice(), [Op::Write(at), Op::Sync] if *at < 8192),
        "{:?}",
        db.disk.log
    );
    db.disk.log.clear();
    db.disk.fail.clear();
    change(&mut db, 3).unwrap();
    assert!(
        matches!(db.disk.log.as_slice(), [Op::Write(at), Op::Sync, ..] if *at < 8192),
        "{:?}",
        db.disk.log
    );
}

/// Every branch below the root has two children or more, which Go asserts when
/// it merges pages.
fn check_branches(db: &Db, tree: &Child, root: bool) {
    let read;
    let node = match tree {
        Child::Mem(node) => node,
        Child::Disk(id) => {
            read = db.read_node(*id).unwrap().0;
            &read
        }
    };
    if let Node::Branch(items) = node {
        assert!(root || items.len() >= 2, "a branch with one child");
        for item in items {
            check_branches(db, &item.child, false);
        }
    }
}

#[test]
fn branches_keep_two_children() {
    let dir = TempDir::fast("branches");
    let mut go = Oracle::start();
    let path = dir.file("db");
    let b = hex(b"b");
    // Keys this long make a branch with one element larger than a quarter of a
    // page, and trees of several levels.
    let key = |i: usize| {
        let mut k = vec![b'k'; 1100 + i % 7 * 150];
        k[..4].copy_from_slice(&(i as u32).to_be_bytes());
        hex(&k)
    };
    let mut rng = Rng(7);
    for round in 0..30 {
        let _ = std::fs::remove_file(&path);
        let mut live: Vec<usize> = (0..60).collect();
        let mut script = format!("begin\nmk {b}\n");
        for &i in &live {
            script.push_str(&format!("put {b} {} 10 1\n", key(i)));
        }
        common::apply(&path, &(script + "commit\n"));
        while !live.is_empty() {
            let mut script = String::from("begin\n");
            for _ in 0..1 + rng.below(12) {
                if live.is_empty() {
                    break;
                }
                // Mostly neighbors, to empty one side of the tree.
                let at = if rng.chance(3) {
                    rng.below(live.len())
                } else {
                    0
                };
                script.push_str(&format!("del {b} {}\n", key(live.remove(at))));
            }
            common::apply(&path, &(script + "commit\n"));
            let db = common::open(&path).unwrap();
            let tx_root = db.root_of(b"b").unwrap();
            check_branches(&db, &tx_root, true);
            drop(db);
            go.dump(&path)
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
        }
    }
}
