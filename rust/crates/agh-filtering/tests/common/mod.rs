//! Helpers shared by the tests: stubs for the upstream of the hash checkers and
//! the HTTP client, and temporary directories.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agh_dnsmsg::{CLASS_INET, Msg, RData, Record, TYPE_TXT};
use agh_dnsproxy::{Exchange, Upstream};
use agh_filtering::http::{HttpClient, HttpFuture, HttpResponse};
use sha2::{Digest as _, Sha256};

/// A directory that is removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "agh-filtering-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        Self(std::fs::canonicalize(&dir).unwrap())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The local hash-prefix server, the same as in the Go oracle.
pub struct StubUpstream {
    blocked: Vec<[u8; 32]>,
    pub requests: Mutex<Vec<String>>,
    pub error: Mutex<Option<String>>,
}

impl StubUpstream {
    pub fn new<S: AsRef<str>>(hosts: impl IntoIterator<Item = S>) -> Arc<Self> {
        let blocked = hosts
            .into_iter()
            .map(|h| {
                let h = h.as_ref().trim_end_matches('.').to_lowercase();
                Sha256::digest(h.as_bytes()).into()
            })
            .collect();

        Arc::new(Self {
            blocked,
            requests: Mutex::default(),
            error: Mutex::default(),
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

impl Upstream for StubUpstream {
    fn address(&self) -> &str {
        "stub"
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            let name = request.question[0].name.clone();
            let text = String::from_utf8_lossy(&name).into_owned();
            self.requests.lock().unwrap().push(text.clone());
            if let Some(err) = self.error.lock().unwrap().clone() {
                return Err(agh_dnsproxy::Error::new(err));
            }

            let mut found = Vec::new();
            for label in text.split('.').filter(|l| l.len() == 4) {
                for full in &self.blocked {
                    if hex(&full[..2]) == label {
                        found.push(hex(full).into_bytes());
                    }
                }
            }

            let mut resp = request.clone();
            resp.response = true;
            if !found.is_empty() {
                resp.answer.push(Record {
                    name,
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 60,
                    rdlength: 0,
                    data: RData::Txt(found),
                });
            }

            Ok(resp)
        })
    }
}

/// A client that serves fixed responses by URL.
#[derive(Default)]
pub struct StubClient {
    pub responses: Mutex<HashMap<String, (u16, Vec<u8>)>>,
    pub requests: Mutex<Vec<String>>,
}

impl StubClient {
    pub fn set(&self, url: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.responses
            .lock()
            .unwrap()
            .insert(url.to_owned(), (status, body.into()));
    }
}

impl HttpClient for StubClient {
    fn get<'a>(&'a self, url: &'a str) -> HttpFuture<'a, HttpResponse> {
        self.requests.lock().unwrap().push(url.to_owned());
        let found = self.responses.lock().unwrap().get(url).cloned();

        Box::pin(async move {
            let (status, body) = found.ok_or_else(|| {
                agh_base::Error::msg(format!("Get \"{url}\": connection refused"))
            })?;

            Ok(HttpResponse {
                status,
                body: Box::new(Some(body)),
            })
        })
    }
}
