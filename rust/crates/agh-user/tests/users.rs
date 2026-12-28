//! Ports of `internal/aghuser` tests, and comparisons with Go.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_bbolt::Db as Bolt;
use agh_os::log::Logger;
use agh_user::{
    Clock, Db, DefaultDb, DefaultPassword, DefaultSessionStorage, Login, Password, SessionStorage,
    SessionStorageConfig, User, UserId, decode_session, hash_password,
};

mod common;

use common::{Oracle, b64, field, items, text, tmp, unb64};

/// A clock that moves only when told to.
struct FakeClock(AtomicU64);

impl FakeClock {
    fn advance(&self, d: Duration) {
        self.0.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

fn user(login: &str, password: &str) -> User {
    User {
        password: Arc::new(DefaultPassword::new(password)),
        login: Login::from(login),
        id: UserId::new(),
    }
}

fn open(
    path: &std::path::Path,
    clock: &Arc<FakeClock>,
    users: &Arc<DefaultDb>,
) -> DefaultSessionStorage {
    DefaultSessionStorage::new(SessionStorageConfig {
        logger: Logger::discard(),
        clock: clock.clone(),
        user_db: users.clone(),
        db_path: path,
        session_ttl: Duration::from_secs(3600),
    })
    .unwrap()
}

fn go_panic(request: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap();
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let exe = tmp.join(format!("oracle-users-panic-{}", std::process::id()));
    let status = Command::new("go")
        .current_dir(root)
        .args(["build", "-o"])
        .arg(&exe)
        .arg("./rust/oracle/config")
        .env("GOCACHE", tmp.join("go-cache"))
        .status()
        .unwrap();
    assert!(status.success(), "the Go oracle does not build");

    let mut child = Command::new(&exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::fs::remove_file(&exe).unwrap();
    writeln!(child.stdin.as_mut().unwrap(), "{request}").unwrap();
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "the Go oracle did not panic");

    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `TestDB`.
#[test]
fn db() {
    let db = DefaultDb::new();
    let hash = |p: &str| hash_password(p.as_bytes()).unwrap();
    let first = user("user_with_id", &hash("user_with_id_password"));
    let second = user("user_second", &hash("user_second_password"));

    db.create(first.clone()).unwrap();
    db.create(second.clone()).unwrap();
    let dup = db.create(user("user_with_id", "")).unwrap_err();
    assert_eq!(dup.to_string(), "login: duplicated value");
    assert_eq!(
        db.create(User {
            id: first.id,
            ..user("x", "")
        })
        .unwrap_err()
        .to_string(),
        "userid: duplicated value"
    );
    assert_eq!(
        db.create(User {
            id: UserId::default(),
            ..user("x", "")
        })
        .unwrap_err()
        .to_string(),
        "userid: empty value"
    );
    assert_eq!(Login::new("").unwrap_err().to_string(), "empty value");

    let got = db.by_uuid(first.id).unwrap();
    assert_eq!(got.login, first.login);
    assert!(got.password.authenticate(b"user_with_id_password"));
    assert!(!got.password.authenticate(b"wrong_password"));
    let got = db.by_login(&second.login).unwrap();
    assert!(got.password.authenticate(b"user_second_password"));

    let logins: Vec<_> = db.all().iter().map(|u| u.login.to_string()).collect();
    assert_eq!(logins, ["user_second", "user_with_id"]);
    assert_eq!(first.id.0[6] >> 4, 7);
}

#[test]
fn passwords() {
    // Hashes made by `golang.org/x/crypto/bcrypt` and by Apache's htpasswd
    // are checked against Go in `bcrypt_go`; here only the lenient parsing.
    let hash = hash_password(b"").unwrap();
    assert!(hash.starts_with("$2a$10$"));
    assert_eq!(hash.len(), 60);
    let p = DefaultPassword::new(hash.clone());
    assert!(p.authenticate(b""));
    assert!(!p.authenticate(b"a"));
    assert!(DefaultPassword::new(format!("{hash}tail")).authenticate(b""));
    assert!(!DefaultPassword::new(&hash[..59]).authenticate(b""));
    assert!(!DefaultPassword::new("").authenticate(b""));
    assert_eq!(
        hash_password(&[b'a'; 73]).unwrap_err().to_string(),
        "bcrypt: password length exceeds 72 bytes"
    );
}

#[test]
fn bcrypt_nul_minor_and_ignored_tail_match_go() {
    let mut go = Oracle::start("users-bcrypt-edge");
    let generated = go.call(r#"{"op":"bcrypt_hash","body":""}"#).unwrap();
    let original = text(&generated).as_bytes().to_vec();
    assert_eq!(original.len(), 60);

    let mut nul_minor = original.clone();
    nul_minor[2] = 0;
    let mut no_minor_with_tail = original;
    no_minor_with_tail.remove(2);
    no_minor_with_tail.push(b'x');

    for hash in [nul_minor, no_minor_with_tail] {
        let want = go
            .call(&format!(
                r#"{{"op":"bcrypt","body":{},"db_file":{}}}"#,
                b64(&hash),
                b64(b"")
            ))
            .unwrap();
        let got = DefaultPassword::new(hash.clone()).authenticate(b"");
        assert_eq!(want, agh_json::Value::Bool(got), "hash={hash:?}");
    }
}

#[test]
fn bcrypt_salt_linebreaks_match_go() {
    let mut go = Oracle::start("users-bcrypt-salt-linebreaks");
    // Each hash is generated with Go's bcrypt Blowfish setup for the listed
    // decoded salt length, then confirmed by Go's CompareHashAndPassword below.
    // The encoded salt field stays 22 bytes while CR/LF is ignored by Go.
    let cases: &[(usize, usize, &[u8])] = &[
        (
            0,
            16,
            b"$2a$04$KRe9PizSU0HnaFb8fWwRke8VuZJ9W3xLUnnjHFd06JBm14SuXi04W",
        ),
        (
            4,
            13,
            b"$2a$04$KRe9PizSU\r\n\r\n0HnaFb8fOGgJQbyzKQViVnSrd/Z7RVt7z.bXyIYa",
        ),
        (
            8,
            10,
            b"$2a$04$KRe9Piz\r\n\r\n\r\n\r\nSU0Hna.s2diNUY3TLeeC6wZePsaTLjOfA6qxl6",
        ),
        (
            12,
            7,
            b"$2a$04$KRe9P\r\n\r\n\r\n\r\n\r\n\r\nizSUudRKZ1CY3qHAv/OaDn3w8rmj1mlZFaEe",
        ),
        (
            16,
            4,
            b"$2a$04$KRe\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n9PeSNOLsrtS9xHXJwbTV7rv7zg3n.Yajje",
        ),
        (
            20,
            1,
            b"$2a$04$K\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\nO2AIQmRx3OaEO2QEhfik0acE7FiK0nnq",
        ),
    ];

    for &(line_break_bytes, salt_len, hash) in cases {
        let encoded_salt = &hash[7..29];
        assert_eq!(encoded_salt.len(), 22);
        assert_eq!(
            encoded_salt.iter().filter(|&&b| matches!(b, b'\r' | b'\n')).count(),
            line_break_bytes,
            "fixture CR/LF count for {hash:?}",
        );
        assert_eq!(
            (encoded_salt.len() - line_break_bytes) * 6 / 8,
            salt_len,
            "fixture decoded salt length for {hash:?}",
        );

        let want = go
            .call(&format!(
                r#"{{"op":"bcrypt","body":{},"db_file":{}}}"#,
                b64(hash),
                b64(b"")
            ))
            .unwrap();
        assert_eq!(want, agh_json::Value::Bool(true), "Go fixture {hash:?}");
        let got = DefaultPassword::new(hash.to_vec()).authenticate(b"");
        assert!(got, "Rust fixture with {line_break_bytes} CR/LF bytes");
    }
}

#[test]
fn session_debug_redacts_token() {
    let token = [0xa5; 16];
    let session = agh_user::Session {
        expire: UNIX_EPOCH,
        user_login: Login::from("alice"),
        token,
        user_id: UserId::default(),
    };
    let debug = format!("{session:?}");

    assert!(!debug.contains(&format!("{token:?}")));
}

/// `TestDefaultSessionStorage`.
#[test]
fn session_storage() {
    let dir = tmp("sessions");
    let path = dir.join("sessions.db");
    let clock = Arc::new(FakeClock(AtomicU64::new(1_700_000_000)));
    let users = Arc::new(DefaultDb::new());
    let one = user("user_one", "");
    let two = user("user_two", "");
    users.create(one.clone()).unwrap();
    users.create(two.clone()).unwrap();

    let ds = open(&path, &clock, &users);
    let first = ds.new_session(&one).unwrap();
    assert_eq!(
        ds.find_by_token(&first.token).unwrap().unwrap().user_login,
        one.login
    );
    clock.advance(Duration::from_secs(7200));
    let second = ds.new_session(&two).unwrap();
    drop(ds);

    let ds = open(&path, &clock, &users);
    assert_eq!(ds.find_by_token(&first.token).unwrap(), None);
    let got = ds.find_by_token(&second.token).unwrap().unwrap();
    assert_eq!((got.user_login, got.user_id), (two.login.clone(), two.id));
    ds.delete_by_token(&second.token).unwrap();
    assert_eq!(ds.find_by_token(&second.token).unwrap(), None);

    let third = ds.new_session(&one).unwrap();
    clock.advance(Duration::from_secs(7200));
    assert_eq!(ds.find_by_token(&third.token).unwrap(), None);
}

#[test]
fn delete_without_bucket() {
    let dir = tmp("no-bucket");
    let clock = Arc::new(FakeClock(AtomicU64::new(1_700_000_000)));
    let ds = open(
        &dir.join("sessions.db"),
        &clock,
        &Arc::new(DefaultDb::new()),
    );
    let err = ds.delete_by_token(&[1; 16]).unwrap_err();
    assert_eq!(err.to_string(), "no bucket");
}

type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// The records of the bucket after loading, or the error.
fn rust_load(records: &[(Vec<u8>, Vec<u8>)], users: &[&str]) -> Result<Records, String> {
    rust_load_named("load", records, users)
}

fn rust_load_named(
    name: &str,
    records: &[(Vec<u8>, Vec<u8>)],
    users: &[&str],
) -> Result<Records, String> {
    let dir = tmp(name);
    let path = dir.join("sessions.db");
    {
        let mut db = Bolt::open(&path, 0o600, Some(Duration::from_secs(1))).unwrap();
        let mut tx = db.begin().unwrap();
        tx.create_bucket_if_not_exists(b"sessions-2").unwrap();
        for (k, v) in records {
            let _ = tx.put(b"sessions-2", k, v);
        }
        tx.commit().unwrap();
    }
    let udb = Arc::new(DefaultDb::new());
    for u in users {
        let _ = udb.create(user(u, ""));
    }
    let res = DefaultSessionStorage::new(SessionStorageConfig {
        logger: Logger::discard(),
        clock: Arc::new(FakeClock(AtomicU64::new(1_735_732_800))),
        user_db: udb,
        db_path: &path,
        session_ttl: Duration::from_secs(3600),
    });
    if let Err(e) = res {
        return Err(e.to_string());
    }
    drop(res);

    let mut db = Bolt::open(&path, 0o600, Some(Duration::from_secs(1))).unwrap();
    let tx = db.begin().unwrap();

    Ok(tx
        .entries(b"sessions-2")
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

#[test]
fn short_session_key_go_panic_is_rust_safety_exception() {
    let now = 1_735_732_800_u32;
    let key = [1_u8];
    let mut value = now.to_be_bytes().to_vec();
    value.extend((5_u16).to_be_bytes());
    value.extend(b"alice");
    let output = go_panic(&format!(
        r#"{{"op":"sessions","now_unix":{now},"values":["alice"],"raw_records":[{{"key":{},"value":{}}}]}}"#,
        b64(&key),
        b64(&value)
    ));
    let panic = "panic: runtime error: cannot convert slice with length 1 to array or pointer to array with length 16";
    assert!(output.contains(panic), "Go stderr: {output}");
    let got =
        rust_load_named("short-session-key", &[(key.to_vec(), value)], &["alice"]).unwrap_err();

    assert_eq!(
        got,
        "loading sessions: cannot convert slice with length 1 to array or pointer to array with length 16"
    );
}

fn go_load(
    go: &mut Oracle,
    records: &[(Vec<u8>, Vec<u8>)],
    users: &[&str],
) -> Result<Records, String> {
    let records: Vec<_> = records
        .iter()
        .map(|(k, v)| format!(r#"{{"key":{},"value":{}}}"#, b64(k), b64(v)))
        .collect();
    let users: Vec<_> = users.iter().map(|u| format!("\"{u}\"")).collect();
    let res = go.call(&format!(
        r#"{{"op":"sessions","raw_records":[{}],"values":[{}]}}"#,
        records.join(","),
        users.join(",")
    ))?;

    Ok(items(field(&res, "records"))
        .iter()
        .map(|r| (unb64(text(field(r, "key"))), unb64(text(field(r, "value")))))
        .collect())
}

/// A small generator of pseudorandom numbers.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;

        self.0 % n
    }
}

/// A session record that is often almost right.
fn random_record(rng: &mut Rng) -> (Vec<u8>, Vec<u8>) {
    let name: &[u8] = [&b"alice"[..], b"bob", b"carol", b""][rng.below(4) as usize];
    let expire: u32 =
        [0, 1_735_732_799, 1_735_732_800, 1_735_732_801, u32::MAX][rng.below(5) as usize];
    let mut value = expire.to_be_bytes().to_vec();
    value.extend((name.len() as u16).to_be_bytes());
    value.extend(name);
    for _ in 0..rng.below(3) {
        match rng.below(3) {
            0 if !value.is_empty() => {
                value.truncate(rng.below(value.len() as u64) as usize);
            }
            1 if !value.is_empty() => {
                let i = rng.below(value.len() as u64) as usize;
                value[i] ^= 1 << rng.below(8);
            }
            _ => value.push(rng.below(256) as u8),
        }
    }
    // Go panics on a key shorter than 16 bytes with a good value.
    let len = 16 + if rng.below(8) == 0 { rng.below(8) } else { 0 };
    let key = (0..len).map(|_| rng.below(256) as u8).collect();

    (key, value)
}

/// Records of the bucket are loaded and pruned as Go does.  Run longer with
/// `AGH_FUZZ_SECONDS`.
#[test]
fn session_records_go() {
    let mut go = Oracle::start("users-records");
    let seconds = std::env::var("AGH_FUZZ_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok());
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let start = std::time::Instant::now();
    let mut cases = 0_u64;
    loop {
        match seconds {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if cases >= 150 => break,
            _ => {}
        }
        let records: Vec<_> = (0..rng.below(6)).map(|_| random_record(&mut rng)).collect();
        let users = &["alice", "bob", ""][..1 + rng.below(2) as usize];
        assert_eq!(
            rust_load(&records, users),
            go_load(&mut go, &records, users),
            "{records:?} {users:?}"
        );
        cases += 1;
    }
    eprintln!("{cases} cases");
}

/// Each version reads the database that the other one has written.
#[test]
fn cross_read_write() {
    let mut go = Oracle::start("users-cross");
    let dir = tmp("cross");
    let path = dir.join("sessions.db");
    let now = 1_735_732_800;
    let clock = Arc::new(FakeClock(AtomicU64::new(now)));
    let users = Arc::new(DefaultDb::new());
    users.create(user("alice", "")).unwrap();
    let alice = users.by_login(&Login::from("alice")).unwrap();

    // Go writes, Rust reads.
    let res = go
        .call(r#"{"op":"sessions","session_steps":[{"op":"new","login":"alice"}]}"#)
        .unwrap();
    let step = &items(field(&res, "steps"))[0];
    let token = text(field(step, "token"));
    let token: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&token[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let token: [u8; 16] = token.try_into().unwrap();
    std::fs::write(&path, unb64(text(field(&res, "db_file")))).unwrap();

    let ds = open(&path, &clock, &users);
    let got = ds.find_by_token(&token).unwrap().unwrap();
    assert_eq!(got.user_login, alice.login);
    assert_eq!(got.expire, UNIX_EPOCH + Duration::from_secs(now + 3600));

    // Rust writes, Go reads.
    let mine = ds.new_session(&alice).unwrap();
    ds.delete_by_token(&token).unwrap();
    drop(ds);
    let file = std::fs::read(&path).unwrap();
    let hex: String = mine.token.iter().map(|b| format!("{b:02x}")).collect();
    let res = go
        .call(&format!(
            r#"{{"op":"sessions","db_file":{},"values":["alice"],"session_steps":[{{"op":"find","token":"{hex}"}}]}}"#,
            b64(&file)
        ))
        .unwrap();
    let step = &items(field(&res, "steps"))[0];
    assert_eq!(field(step, "found"), &agh_json::Value::Bool(true));
    let records = items(field(&res, "records"));
    assert_eq!(records.len(), 1);
    let value = unb64(text(field(&records[0], "value")));
    assert_eq!(decode_session(&value).unwrap().user_login, alice.login);
}

/// Hashes of Go, whole and damaged, are accepted as by Go.  Run longer with
/// `AGH_FUZZ_SECONDS`.
#[test]
fn bcrypt_go() {
    let mut go = Oracle::start("users-bcrypt");
    let passwords: [&[u8]; 5] = [b"", b"secret", &[0xff, 0, 1], &[b'x'; 72], b"pa\0ss"];
    let mut hashes = Vec::new();
    for p in passwords {
        let res = go
            .call(&format!(r#"{{"op":"bcrypt_hash","body":{}}}"#, b64(p)))
            .unwrap();
        hashes.push(text(&res).as_bytes().to_vec());
    }

    let seconds = std::env::var("AGH_FUZZ_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok());
    let start = std::time::Instant::now();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let (mut cases, mut accepted) = (0_u64, 0_u64);
    loop {
        match seconds {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if cases >= 300 => break,
            _ => {}
        }
        let i = rng.below(5) as usize;
        let mut hash = hashes[i].clone();
        let mut password = passwords[i].to_vec();
        match rng.below(9) {
            0 => {}
            1 => password.push(b'y'),
            2 => hash.extend(b"tail"),
            3 => {
                hash.truncate(rng.below(62) as usize);
            }
            4 => hash[rng.below(7) as usize] = b"$012ab+-\0y"[rng.below(10) as usize],
            5 => {
                // The minor version is optional.
                hash.remove(2);
            }
            6 => hash[4..6]
                .copy_from_slice([b"+4", b"05", b"03", b"32", b"-4"][rng.below(5) as usize]),
            7 => {
                // Go ignores CR/LF in the fixed 22-byte salt field.  Replacing
                // four distinct encoded bytes leaves a valid 18-character salt.
                let mut positions: Vec<_> = (0..22).collect();
                for i in 0..4 {
                    let j = i + rng.below((22 - i) as u64) as usize;
                    positions.swap(i, j);
                    hash[7 + positions[i]] = if rng.below(2) == 0 { b'\r' } else { b'\n' };
                }
            }
            _ => {
                let at = rng.below(hash.len() as u64) as usize;
                hash[at] = b"./AZaz09$=! "[rng.below(12) as usize];
            }
        }
        // A damaged cost can ask for hours of work.
        let cost = hash
            .split(|&b| b == b'$')
            .nth(2)
            .and_then(|c| std::str::from_utf8(c).ok()?.parse::<u32>().ok());
        if cost.is_some_and(|c| (11..=31).contains(&c)) {
            continue;
        }
        let want = go
            .call(&format!(
                r#"{{"op":"bcrypt","body":{},"db_file":{}}}"#,
                b64(&hash),
                b64(&password)
            ))
            .unwrap();
        let got = DefaultPassword::new(hash.clone()).authenticate(&password);
        assert_eq!(
            want,
            agh_json::Value::Bool(got),
            "{:?} {password:?}",
            String::from_utf8_lossy(&hash)
        );
        cases += 1;
        accepted += u64::from(got);
    }
    assert!(accepted > 0);
    // And Go accepts a hash made here.
    let mine = hash_password(b"secret").unwrap();
    let res = go
        .call(&format!(
            r#"{{"op":"bcrypt","body":{},"db_file":{}}}"#,
            b64(mine.as_bytes()),
            b64(b"secret")
        ))
        .unwrap();
    assert_eq!(res, agh_json::Value::Bool(true));
    eprintln!("{cases} cases, {accepted} accepted");
}
