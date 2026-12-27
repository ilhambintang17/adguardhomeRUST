//! Loading from a file, with the file that an upgrade writes back.

#![expect(clippy::unwrap_used, reason = "a failed step fails the test")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use agh_config::{LoadOptions, load, parse};

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ignored = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    dir
}

fn options(work_dir: &Path) -> LoadOptions {
    LoadOptions {
        work_dir: work_dir.to_path_buf(),
        legacy_no_etc_hosts: false,
    }
}

#[test]
fn upgrade_is_written_back() {
    let work = dir("load-upgrade");
    let path = work.join("AdGuardHome.yaml");
    fs::write(
        &path,
        "schema_version: 1\nauth_name: admin\nauth_pass: secret-for-a-test\n",
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

    let loaded = load(Path::new("AdGuardHome.yaml"), &options(&work)).unwrap();
    let written = fs::read(&path).unwrap();
    assert_eq!(loaded.upgraded.as_deref(), Some(written.as_slice()));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let hash = loaded.config.users.0[0]
        .as_ref()
        .unwrap()
        .password_hash
        .to_str()
        .expect("generated password hash is UTF-8");
    assert!(hash.starts_with("$2a$10$"), "{hash}");
    assert!(bcrypt::verify("secret-for-a-test", hash).unwrap());

    // The written file is up to date and reads back as the same settings.
    let again = load(&path, &options(&work)).unwrap();
    assert!(again.upgraded.is_none());
    assert_eq!(fs::read(&path).unwrap(), written);
    let mut first = loaded.config;
    first.filters.clone_from(&again.config.filters);
    first
        .whitelist_filters
        .clone_from(&again.config.whitelist_filters);
    assert_eq!(first.to_yaml(), again.config.to_yaml());

    // What is rewritten from the settings is stable.
    let rewritten = again.config.to_yaml();
    let reread = parse(&rewritten, &options(&work)).unwrap();
    assert_eq!(reread.config.to_yaml(), rewritten);
}

#[test]
fn missing_file() {
    let work = dir("load-missing");
    let err = load(Path::new("absent.yaml"), &options(&work)).unwrap_err();
    let want = format!(
        "open {}: no such file or directory",
        work.join("absent.yaml").display()
    );
    assert_eq!(err.to_string(), want);
}

#[test]
fn a_failed_upgrade_leaves_the_file() {
    let work = dir("load-failed");
    let path = work.join("AdGuardHome.yaml");
    let body = "schema_version: 19\nstatistics:\n";
    fs::write(&path, body).unwrap();

    let err = load(&path, &options(&work)).unwrap_err();
    assert_eq!(err.to_string(), "panic: assignment to entry in nil map");
    assert_eq!(fs::read_to_string(&path).unwrap(), body);
}

#[test]
fn a_string_must_be_utf8() {
    let body = b"schema_version: 35\nlanguage: \xff\n";
    let err = parse(body, &options(&dir("load-invalid-utf8"))).unwrap_err();
    assert_eq!(
        err.to_string(),
        "parsing config file for upgrade: yaml: invalid leading UTF-8 octet (value: 255)"
    );
}
