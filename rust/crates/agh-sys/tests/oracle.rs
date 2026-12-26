//! Compares the crate with the Go original on fixed and random inputs.
//!
//! `AGH_FUZZ_SECS` sets the time for random inputs and `AGH_FUZZ_SEED` the seed.
//! A difference is printed as a line that can be added to `cases/sys.txt`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

mod common;

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agh_base::Error;
use agh_base::bytestring::lossy;
use agh_os::log::{Config, Level, Logger, Output, Timestamps};
use agh_sys::ossvc::{UnitState, parse_systemctl_show, reload_pid};
use agh_sys::permcheck::{self, Paths};
use common::{Args, Op, Oracle, Outcome, Rng};

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);

        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn logger() -> (Logger, Buffer) {
    let buf = Buffer::default();
    let l = Logger::new(Config {
        level: Level::Debug,
        timestamps: Timestamps::None,
        output: Output::Writer(Box::new(buf.clone())),
        ..Config::default()
    })
    .unwrap();

    (l, buf)
}

/// Removes the numbers of the process and the thread from the lines.
fn without_numbers(log: &[u8]) -> Vec<u8> {
    log.split_inclusive(|&b| b == b'\n')
        .flat_map(|line| {
            let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
            let pid = digits(line);
            let rest = line[pid..].strip_prefix(b"#").map(|r| &r[digits(r)..]);

            rest.and_then(|r| r.strip_prefix(b" ")).unwrap_or(line)
        })
        .copied()
        .collect()
}

fn text(data: &[u8]) -> Vec<u8> {
    lossy(data).into_owned().into_bytes()
}

fn path(b: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(b))
}

fn outcome(res: Result<String, Error>) -> Outcome {
    match res {
        Ok(s) => Ok(text(s.as_bytes())),
        Err(err) => Err(text(err.to_string().as_bytes())),
    }
}

/// Removes a tree with directories that can't be read.
fn remove_tree(dir: &Path) {
    let _ = fs::set_permissions(dir, Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            remove_tree(&entry.path());
        }
    }
    let _ = fs::remove_dir_all(dir);
}

fn perm(a: &[Vec<u8>], _: &Path) -> Outcome {
    let base = path(&a[0]);
    // The same modes as the oracle gives to new entries.
    let mkdir = |p: &Path| DirBuilder::new().recursive(true).mode(0o700).create(p);
    mkdir(&base).unwrap();

    let entries: Vec<_> = a[6..].chunks_exact(3).collect();
    let made: Vec<PathBuf> = entries
        .iter()
        .map(|e| {
            let p = base.join(path(&e[1]));
            if e[0] == b"dir" {
                let _ = mkdir(&p);
            } else {
                let _ = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&p);
            }

            p
        })
        .collect();
    for (p, e) in made.iter().zip(&entries).rev() {
        let mode = u32::from_str_radix(std::str::from_utf8(&e[2]).unwrap(), 8).unwrap();
        let _ = fs::set_permissions(p, Permissions::from_mode(mode));
    }

    let full = |i: usize| {
        let p = &a[1 + i];
        if p.starts_with(b"/") {
            path(p)
        } else {
            path(&[&a[0], b"/".as_slice(), p].concat())
        }
    };
    let paths: Vec<_> = (0..5).map(full).collect();
    let paths = Paths {
        work_dir: &paths[0],
        data_dir: &paths[1],
        stats_dir: &paths[2],
        querylog_dir: &paths[3],
        conf_path: &paths[4],
    };

    let (l, buf) = logger();
    permcheck::check(&l, paths);
    let need = permcheck::needs_migration(&l, paths.conf_path);
    permcheck::migrate(&l, paths);
    l.flush();

    let mut res = without_numbers(&buf.0.lock().unwrap());
    writeln!(res, "need={need}").unwrap();
    for p in &made {
        match fs::metadata(p) {
            Ok(m) => writeln!(res, "{} {:o}", p.display(), m.permissions().mode() & 0o777),
            Err(_) => writeln!(res, "{} gone", p.display()),
        }
        .unwrap();
    }
    remove_tree(&base);

    Ok(text(&res))
}

/// The number of a state in the service library.
fn show(a: &[Vec<u8>], _: &Path) -> Outcome {
    outcome(parse_systemctl_show(&a[0]).map(|s| {
        match s {
            UnitState::Running => "1",
            UnitState::Stopped => "2",
            UnitState::RestartOnFail => "3",
        }
        .to_owned()
    }))
}

fn pid_file(a: &[Vec<u8>], _: &Path) -> Outcome {
    let file = path(&a[0]);
    fs::write(&file, &a[1]).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let res = runtime.block_on(reload_pid(
        &Logger::discard(),
        &agh_os::exec::FakeRunner::default(),
        &file,
        file.to_str().unwrap(),
        "AdGuardHome",
    ));
    fs::remove_file(&file).unwrap();

    outcome(res.map(|pid| pid.to_string()))
}

fn version(_: &[Vec<u8>], _: &Path) -> Outcome {
    Ok(agh_sys::updater::VERSION_RESPONSE.as_bytes().to_vec())
}

fn scratch(name: &str) -> Vec<u8> {
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}", std::process::id()))
        .into_os_string()
        .into_encoded_bytes()
}

fn random_perm(rng: &mut Rng) -> Option<Args> {
    // Spellings of the same places, and places that are missing or wrong.
    // Nothing leads out of the tree: the last one can't be changed by anyone.
    const DIRS: &[&str] = &[
        "w",
        "w/data",
        "w//data",
        "w/./data",
        "w/data/",
        "w/x/../data",
        "w/data/..",
        "w/missing",
        "w/file",
        "w/file/sub",
        "w/data/filters",
        "w/q",
        "w/s",
    ];
    const CONFS: &[&str] = &[
        "w/conf.yaml",
        "w/missing.yaml",
        "w/file/conf",
        "w/data",
        "/proc/self/status",
    ];
    const MODES: &[&str] = &[
        "700", "600", "755", "644", "777", "000", "400", "500", "4700",
    ];
    const TREE: &[(&str, &str)] = &[
        ("dir", "w"),
        ("dir", "w/data"),
        ("dir", "w/data/filters"),
        ("dir", "w/q"),
        ("dir", "w/s"),
        ("file", "w/file"),
        ("file", "w/conf.yaml"),
        ("file", "w/data/sessions.db"),
        ("file", "w/data/leases.json"),
        ("file", "w/data/querylog.json"),
        ("file", "w/q/querylog.json.1"),
        ("file", "w/s/stats.db"),
    ];

    let mut a: Args = vec![scratch("perm")];
    for i in 0..5 {
        let p = if i == 4 {
            rng.pick(CONFS)
        } else {
            rng.pick(DIRS)
        };
        a.push(p.into());
    }
    for &(kind, p) in TREE {
        if rng.chance(8) {
            continue;
        }
        // Most modes are usable, so that the walk gets far.
        let mode = if rng.chance(4) {
            rng.pick(MODES)
        } else if kind == "dir" {
            "700"
        } else {
            "600"
        };
        a.extend([kind.into(), p.into(), mode.into()]);
    }

    Some(a)
}

fn random_show(rng: &mut Rng) -> Option<Args> {
    let mut s = rng.mutate(
        &[
            "LoadState=loaded\nActiveState=active\nSubState=running\n",
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
            "LoadState=loaded\r\nActiveState=activating\r\nSubState=auto-restart",
            "Id=x\n\nLoadState=loaded",
        ],
        &[
            "=",
            "\n",
            "\r",
            "LoadState=",
            "ActiveState=",
            "SubState=",
            "active",
            "inactive",
            "not-found",
            "auto-restart",
            " ",
        ],
    );
    if rng.chance(2000) {
        let line = vec![b'='; 65530 + rng.below(12)];
        s.extend_from_slice(&line);
    }

    Some(vec![s])
}

fn random_pid(rng: &mut Rng) -> Option<Args> {
    let s = rng.mutate(
        &[
            "1234\n",
            " 42 \r\n",
            "-1",
            "0",
            "+7\nfoo",
            "9223372036854775807",
        ],
        &[
            "1",
            "0",
            "-",
            "+",
            " ",
            "\t",
            "\n",
            "\u{a0}",
            "\u{2003}",
            "x",
            "_",
            "99999999999",
        ],
    );

    Some(vec![scratch("pid"), s])
}

#[test]
fn same_as_go() {
    let ops = [
        Op {
            name: "perm",
            run: perm,
            random: random_perm,
        },
        Op {
            name: "show",
            run: show,
            random: random_show,
        },
        Op {
            name: "pidfile",
            run: pid_file,
            random: random_pid,
        },
        Op {
            name: "version",
            run: version,
            random: |_| None,
        },
    ];
    common::compare(
        Oracle::start("sys", &[]),
        include_str!("cases/sys.txt"),
        &ops,
        // The operations on files are slow and share their directories.
        1,
    );
}
