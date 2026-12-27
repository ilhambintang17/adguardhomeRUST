//! The certificate validation against the Go oracle.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agh_json::Value;
use agh_net::tls::DefaultManager;
use agh_net::tls::{CertPool, ExtendedTlsConfig, TlsConfigStatus, load_tls_config, pem, verify};
use agh_os::log::Logger;
use agh_os::watcher::EmptyWatcher;
use agh_os::watcher::FsWatcher;
use common::{Oracle, b64, field, items, text, unb64};

#[derive(Debug, Clone)]
struct Case {
    name: String,
    cert: Vec<u8>,
    key: Vec<u8>,
    root: Vec<u8>,
    server_name: String,
}

fn corpus(go: &mut Oracle) -> Vec<Case> {
    let res = go.call(r#"{"op":"tls_corpus"}"#).unwrap();
    let bytes = |v: &agh_json::Value| match v {
        agh_json::Value::Null => Vec::new(),
        v => unb64(text(v)),
    };
    items(&res)
        .iter()
        .map(|c| Case {
            name: text(field(c, "name")).to_owned(),
            cert: bytes(field(c, "cert")),
            key: bytes(field(c, "key")),
            root: bytes(field(c, "root")),
            server_name: text(field(c, "server_name")).to_owned(),
        })
        .collect()
}

/// The result as one line, without the current time.
fn line(error: &str, warning: &str, rest: &[String]) -> String {
    let strip = |s: &str| match s.split_once("current time ") {
        Some((head, tail)) => {
            let tail = tail.split_once(" is ").map_or("", |t| t.1);
            format!("{head}current time _ is {tail}")
        }
        None => s.to_owned(),
    };
    format!(
        "error={}\nwarning={}\n{}",
        strip(error),
        strip(warning),
        rest.join("\n")
    )
}

fn go_validate(go: &mut Oracle, c: &Case) -> Option<String> {
    let res = go
        .call(&format!(
            r#"{{"op":"tls_validate","tls_validate":{{"cert":{},"key":{},"root":{},"server_name":{}}}}}"#,
            b64(&c.cert),
            b64(&c.key),
            b64(&c.root),
            String::from_utf8(agh_json::marshal(&c.server_name).unwrap()).unwrap(),
        ))
        .ok()?;
    let s = field(&res, "status");
    let show = |name: &str| {
        let v = String::from_utf8(agh_json::marshal(field(s, name)).unwrap()).unwrap();
        format!("{name}={v}")
    };
    let rest: Vec<String> = [
        "subject",
        "issuer",
        "key_type",
        "not_before",
        "not_after",
        "dns_names",
        "valid_cert",
        "valid_chain",
        "valid_key",
        "valid_pair",
    ]
    .iter()
    .map(|n| show(n))
    .collect();
    Some(line(
        text(field(&res, "error")),
        text(field(s, "warning")),
        &rest,
    ))
}

fn rust_validate(c: &Case) -> Option<String> {
    let mut roots = CertPool::default();
    if !c.root.is_empty() && !roots.append_pem(&c.root) {
        return None;
    }
    let mut conf = ExtendedTlsConfig {
        certificate_chain: String::from_utf8(c.cert.clone()).unwrap(),
        private_key: String::from_utf8(c.key.clone()).unwrap(),
        server_name: c.server_name.clone(),
        ..ExtendedTlsConfig::default()
    };
    let mut s = TlsConfigStatus::default();
    let error = load_tls_config(&Logger::discard(), &roots, &mut conf, &mut s)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let json = |v: &String| String::from_utf8(agh_json::marshal(v).unwrap()).unwrap();
    let names = if s.dns_names.is_empty() {
        "null".to_owned()
    } else {
        let names: Vec<String> = s.dns_names.iter().map(json).collect();
        format!("[{}]", names.join(","))
    };
    let rest = [
        format!("subject={}", json(&s.subject)),
        format!("issuer={}", json(&s.issuer)),
        format!("key_type={}", json(&s.key_type)),
        format!("not_before={}", json(&s.not_before.rfc3339())),
        format!("not_after={}", json(&s.not_after.rfc3339())),
        format!("dns_names={names}"),
        format!("valid_cert={}", s.valid_cert),
        format!("valid_chain={}", s.valid_chain),
        format!("valid_key={}", s.valid_key),
        format!("valid_pair={}", s.valid_pair),
    ];
    Some(line(&error, &s.warning_validation, &rest))
}

#[test]
fn corpus_as_go() {
    let mut go = Oracle::start("tls-corpus");
    let mut wrong = Vec::new();
    let cases = corpus(&mut go);
    for c in &cases {
        let (want, got) = (go_validate(&mut go, c), rust_validate(c));
        if want != got {
            wrong.push(format!(
                "== {}\n-- go\n{}\n-- rust\n{}",
                c.name,
                want.unwrap_or_default(),
                got.unwrap_or_default()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} differ\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }
}

fn damage(rng: &mut Rng, data: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(3) {
        if data.is_empty() {
            return;
        }
        let i = rng.below(data.len());
        match rng.below(6) {
            0 => data[i] ^= 1 << rng.below(8),
            1 => data[i] = [0, 1, 0x30, 0x80, 0x81, 0xff, 5, 6, 0x13][rng.below(9)],
            2 => data[i] = data[i].wrapping_add(1),
            3 => data.truncate(i),
            4 => {
                data.remove(i);
            }
            _ => data.insert(i, rng.below(256) as u8),
        }
    }
}

fn encode(kind: &str, bytes: &[u8]) -> Vec<u8> {
    let body = b64(bytes);
    let body = body.trim_matches('"');
    let mut out = format!("-----BEGIN {kind}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {kind}-----\n"));
    out.into_bytes()
}

/// Damages the DER of one block or the text of the whole input.
fn mutate(rng: &mut Rng, input: &mut Vec<u8>) {
    let mut blocks: Vec<pem::Block> = pem::blocks(input).collect();
    if blocks.is_empty() || rng.below(6) == 0 {
        damage(rng, input);
        input.retain(u8::is_ascii);
        return;
    }
    let i = rng.below(blocks.len());
    damage(rng, &mut blocks[i].bytes);
    *input = blocks
        .iter()
        .flat_map(|b| encode(&b.kind, &b.bytes))
        .collect();
}

/// Damaged certificates and keys are judged as by Go.  Run longer with
/// `AGH_FUZZ_SECONDS`.
#[test]
fn damaged_as_go() {
    let mut go = Oracle::start("tls-fuzz");
    let cases = corpus(&mut go);
    let seconds = std::env::var("AGH_FUZZ_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok());
    let start = Instant::now();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut count = 0_u64;
    loop {
        match seconds {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if count >= 600 => break,
            _ => {}
        }
        let mut c = cases[rng.below(cases.len())].clone();
        match rng.below(8) {
            0 => mutate(&mut rng, &mut c.key),
            1 => mutate(&mut rng, &mut c.root),
            _ => mutate(&mut rng, &mut c.cert),
        }
        let (want, got) = (go_validate(&mut go, &c), rust_validate(&c));
        if want != got {
            let dir = common::tmp("tls-failure");
            std::fs::write(dir.join("cert.pem"), &c.cert).unwrap();
            std::fs::write(dir.join("key.pem"), &c.key).unwrap();
            std::fs::write(dir.join("root.pem"), &c.root).unwrap();
            assert_eq!(want, got, "{} inputs in {}", c.name, dir.display());
        }
        count += 1;
    }
    println!("{count} cases");
}

#[test]
fn verify_needs_roots() {
    let mut go = Oracle::start("tls-roots");
    let cases = corpus(&mut go);
    let c = cases.iter().find(|c| c.name == "chain/ok").unwrap();
    let leaf =
        agh_net::tls::parse_certificate(&pem::blocks(&c.cert).next().unwrap().bytes).unwrap();
    let empty = CertPool::default();
    let err = verify(&leaf, "", &empty, &empty, agh_net::tls::Time::now()).unwrap_err();
    assert_eq!(err, "x509: certificate signed by unknown authority");
}

#[test]
fn root_certificates_with_pem_headers_are_skipped_like_go() {
    let mut go = Oracle::start("tls-pem-headers");
    let mut case = corpus(&mut go)
        .into_iter()
        .find(|c| c.name == "chain/ok")
        .unwrap();
    let root = String::from_utf8(case.root.clone()).unwrap();
    case.root = root
        .replacen(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n",
            1,
        )
        .into_bytes();

    assert_eq!(go_validate(&mut go, &case), rust_validate(&case));
}

#[test]
fn extended_tls_config_debug_redacts_private_key_material() {
    let conf = ExtendedTlsConfig {
        private_key: "private-key-secret".into(),
        private_key_data: Some(b"private-key-bytes-secret".to_vec()),
        ..ExtendedTlsConfig::default()
    };
    let debug = format!("{conf:?}");
    assert!(!debug.contains("private-key-secret"));
    // A `Vec<u8>` is printed as numbers.
    assert!(!debug.contains(&format!("{:?}", conf.private_key_data.unwrap())));
}

struct ShutdownWatcher(AtomicUsize);

impl FsWatcher for ShutdownWatcher {
    fn events(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }

    fn add(&self, _: &Path) -> Result<(), agh_base::Error> {
        Ok(())
    }

    fn remove(&self, _: &Path) -> Result<(), agh_base::Error> {
        Ok(())
    }

    fn shutdown(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn tls_manager_shutdown_stops_its_watcher() {
    let watcher = Arc::new(ShutdownWatcher(AtomicUsize::new(0)));
    let (manager, err) = DefaultManager::new(
        Logger::discard(),
        watcher.clone(),
        ExtendedTlsConfig::default(),
        true,
        Some(CertPool::default()),
    )
    .unwrap();
    assert!(err.is_none());

    manager.shutdown();

    assert_eq!(watcher.0.load(Ordering::SeqCst), 1);
}

fn manager(dir: &std::path::Path, c: &Case) -> DefaultManager {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, &c.cert).unwrap();
    std::fs::write(&key, &c.key).unwrap();
    let conf = ExtendedTlsConfig {
        enabled: true,
        certificate_path: cert.display().to_string(),
        private_key_path: key.display().to_string(),
        ..ExtendedTlsConfig::default()
    };
    let (m, err) = DefaultManager::new(
        Logger::discard(),
        Arc::new(EmptyWatcher),
        conf,
        true,
        Some(CertPool::default()),
    )
    .unwrap();
    assert!(err.is_none(), "{err:?}");
    m
}

/// Go's `TestDefaultManager_reload` and `_HasIPAddrs`.
#[tokio::test]
async fn manager_reloads_as_go() {
    let mut go = Oracle::start("tls-manager");
    let cases = corpus(&mut go);
    let with_ip = cases.iter().find(|c| c.name == "p256/self").unwrap();
    let without = cases.iter().find(|c| c.name == "leaf/cn-only").unwrap();
    for (i, (first, second)) in [(with_ip, without), (without, with_ip)]
        .into_iter()
        .enumerate()
    {
        let want = go
            .call(&format!(
                r#"{{"op":"tls_reload","tls_reload":{{"cert1":{},"key1":{},"cert2":{},"key2":{}}}}}"#,
                b64(&first.cert),
                b64(&first.key),
                b64(&second.cert),
                b64(&second.key),
            ))
            .unwrap();
        let dir = common::tmp(&format!("tls-manager-{i}"));
        let m = manager(&dir, first);
        m.start();
        let before = m.certificate().unwrap().chain.clone();
        assert_eq!(
            Value::Bool(m.has_ip_addrs()),
            *field(&want, "before_has_ip")
        );

        // The modification time has to differ.
        tokio::time::sleep(Duration::from_millis(20)).await;
        std::fs::write(dir.join("cert.pem"), &second.cert).unwrap();
        std::fs::write(dir.join("key.pem"), &second.key).unwrap();
        m.refresh();
        for _ in 0..100 {
            if m.certificate().unwrap().chain != before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let after = m.certificate().unwrap().chain.clone();
        assert_ne!(before, after);
        assert_eq!(after[0], pem::blocks(&second.cert).next().unwrap().bytes);
        assert_eq!(Value::Bool(m.has_ip_addrs()), *field(&want, "after_has_ip"));

        // The same configuration needs no restart, another name does.
        let same = m.extended_tls_config();
        assert!(!m.set_extended_tls_config(None, same.clone()).unwrap());
        let other = ExtendedTlsConfig {
            server_name: "other.test".into(),
            ..same
        };
        assert!(m.set_extended_tls_config(None, other).unwrap());
        m.shutdown();
    }
}
