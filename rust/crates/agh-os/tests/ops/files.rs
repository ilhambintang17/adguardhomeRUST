//! Files.

use std::fs::{self, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;

use agh_base::Error;
use agh_base::quote::{quote, quote_slice};
use agh_os::fs::{Walk, clean, dir, walk_files};
use agh_os::os::is_openwrt_at;
use agh_os::renameio::{PendingFile, write_file};

use super::{TempDir, int, ok, show_result, text};
use crate::common::{Args, Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "walk",
            run: walk,
            random: random_walk,
        },
        Op {
            name: "path_dir",
            run: path_dir,
            random: random_path,
        },
        Op {
            name: "is_openwrt",
            run: openwrt,
            random: random_openwrt,
        },
        Op {
            name: "maybe_write",
            run: maybe_write,
            random: random_maybe_write,
        },
        Op {
            name: "pending_write",
            run: pending_write,
            random: random_pending_write,
        },
    ]
}

const FILES: &[&str] = &["a", "ab", "b", "d/a", "d/b", "d/e/x", "c[", "é", "d/", "x/"];

const WALK_PATTERNS: &[&str] = &[
    "*", "a", "a*", "d/*", "*/*", "*/[ab]", "d", "d/e/*", "nope", "", "/a", "/*", "../*", "./a",
    "a/", "d//a", "[", "a[", "c\\[", "*/e/*", "d/e/../a", "?", "b", ".", "./*", "*/",
];

fn random_walk(rng: &mut Rng) -> Option<Args> {
    let mut args = vec![random_patterns(rng)];
    for _ in 0..rng.below(7) {
        args.push(rng.pick(FILES).into());
        args.push(match rng.below(12) {
            0 => "stop".into(),
            1 => "fail".into(),
            _ => random_patterns(rng),
        });
    }

    Some(args)
}

fn random_patterns(rng: &mut Rng) -> Vec<u8> {
    let n = 1 + rng.below(3);
    let patterns: Vec<_> = (0..n).map(|_| rng.pick(WALK_PATTERNS)).collect();

    patterns.join("\n").into()
}

/// Walks files whose contents are patterns.  See the oracle.
fn walk(a: &[Vec<u8>]) -> Outcome {
    let dir = TempDir::new();
    dir.write_tree(&a[1..]);

    let mut visited = vec![];
    let initial: Vec<_> = text(&a[0]).split('\n').collect();
    let res = walk_files(&dir.0, &initial, |file| {
        let mut data = String::new();
        file.read_to_string(&mut data).unwrap();
        let res = match &*data {
            "stop" => Ok(Walk::Stop),
            "fail" => Err(Error::msg("failed")),
            data => Ok(Walk::Continue(data.split('\n').map(Into::into).collect())),
        };
        visited.push(data);

        res
    });

    let (is_stopped, err) = match res {
        Ok(is_stopped) => (is_stopped, "<nil>".to_owned()),
        Err(err) => (false, err.to_string()),
    };

    ok(dir.hide(&format!("{} {is_stopped} {err}", quote_slice(&visited))))
}

const PATH_PARTS: &[&str] = &["/", "/", ".", "..", "a", "b c", "é", ""];

fn random_path(rng: &mut Rng) -> Option<Args> {
    let parts: String = (0..rng.below(8)).map(|_| rng.pick(PATH_PARTS)).collect();

    Some(vec![parts.into()])
}

fn path_dir(a: &[Vec<u8>]) -> Outcome {
    ok([clean(&a[0]), dir(&a[0])].join(&b'\n'))
}

const RELEASE_PATHS: &[&str] = &[
    "etc/os-release",
    "etc/lsb-release",
    "etc/openwrt_release",
    "etc/release",
    "etc/release/",
    "etc/other",
    "usr/lib/os-release",
    "etc/release/sub",
];

const RELEASE_TEXTS: &[&str] = &[
    "NAME=\"OpenWrt\"",
    "ID=OPENWRT\n",
    "ID=debian",
    "openwrt",
    "open\nwrt",
    "",
];

fn random_openwrt(rng: &mut Rng) -> Option<Args> {
    let mut args: Args = Vec::new();
    // "etc/release" can't be both a file and a directory.
    let mut is_dir = None;
    for _ in 0..rng.below(5) {
        let path = rng.pick(RELEASE_PATHS);
        if let Some(rest) = path.strip_prefix("etc/release")
            && *is_dir.get_or_insert(!rest.is_empty()) == rest.is_empty()
        {
            continue;
        }

        args.push(path.into());
        args.push(rng.mutate(RELEASE_TEXTS, &["open", "wrt", "OpenWrt", "\n", " "]));
    }

    Some(args)
}

fn openwrt(a: &[Vec<u8>]) -> Outcome {
    let dir = TempDir::new();
    dir.write_tree(a);

    ok(is_openwrt_at(&dir.0).to_string())
}

const TARGET_NAMES: &[&str] = &[
    "new",
    "loose",
    "strict",
    "link",
    "dir",
    "dir/new",
    "none/new",
    "loose/new",
];

fn random_maybe_write(rng: &mut Rng) -> Option<Args> {
    Some(vec![
        rng.pick(TARGET_NAMES).into(),
        rng.pick(&["0", "384", "420", "493", "511"]).into(),
        rng.text(),
    ])
}

fn random_pending_write(rng: &mut Rng) -> Option<Args> {
    Some(vec![
        rng.pick(TARGET_NAMES).into(),
        rng.pick(&["0", "384", "420", "493", "511"]).into(),
        rng.text(),
        rng.pick(&["", "write failed", "oops"]).into(),
    ])
}

/// Shows a mode like Go does.
pub fn show_mode(mode: u32) -> String {
    let kind = match mode & 0o170_000 {
        0o040_000 => 'd',
        0o120_000 => 'L',
        _ => '-',
    };
    let bits = "rwxrwxrwx".chars().enumerate();

    std::iter::once(kind)
        .chain(bits.map(|(i, c)| if mode & (0o400 >> i) != 0 { c } else { '-' }))
        .collect()
}

/// Returns the type, the permissions, and the contents of a file.
fn describe(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let data = fs::read(path).unwrap_or_default();

            format!("{} {}", show_mode(meta.mode()), quote(data))
        }
        Err(_) => "none".to_owned(),
    }
}

/// Makes a directory with files of different types.
fn prepare() -> TempDir {
    let dir = TempDir::new();
    for (name, mode) in [("loose", 0o664), ("strict", 0o400), ("target", 0o640)] {
        let path = dir.0.join(name);
        fs::write(&path, name).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    }

    let sub = dir.0.join("dir");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(sub, Permissions::from_mode(0o700)).unwrap();
    symlink("target", dir.0.join("link")).unwrap();

    dir
}

fn maybe_write(a: &[Vec<u8>]) -> Outcome {
    let dir = prepare();
    let path = dir.0.join(text(&a[0]));
    let res = show_result(write_file(&path, &a[2], int(&a[1]) as u32));

    ok(format!(
        "{} {} {}",
        describe(&path),
        describe(&dir.0.join("target")),
        hide_temp_name(&res, &dir, &path),
    ))
}

fn pending_write(a: &[Vec<u8>]) -> Outcome {
    let dir = prepare();
    let path = dir.0.join(text(&a[0]));
    let mut file = match PendingFile::new(&path, int(&a[1]) as u32) {
        Ok(file) => file,
        Err(err) => return ok(hide_temp_name(err.text(), &dir, &path)),
    };

    file.write_all(&a[2]).unwrap();
    let res = match text(&a[3]) {
        "" => Ok(()),
        msg => Err(Error::msg(msg.to_owned())),
    };
    let res = show_result(file.finish(res));

    ok(format!(
        "{} {} {}",
        describe(&path),
        hide_temp_name(&res, &dir, &path),
        fs::read_dir(&dir.0).unwrap().count(),
    ))
}

/// Removes the names that are different each time.
fn hide_temp_name(msg: &str, dir: &TempDir, path: &Path) -> String {
    let name = path.file_name().unwrap().to_str().unwrap();
    let prefix = format!("/.{name}");

    dir.hide(&match msg.split_once(&prefix) {
        Some((before, after)) => {
            let after = after.trim_start_matches(|c: char| c.is_ascii_digit());

            format!("{before}{prefix}RANDOM{after}")
        }
        None => msg.to_owned(),
    })
}
