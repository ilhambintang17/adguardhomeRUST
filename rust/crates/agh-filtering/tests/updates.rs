//! The filter lists and the operations of the API on them, ported from
//! `filter_internal_test.go`, `rewritehttp_test.go`, and the handlers of
//! `http.go`.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agh_dnsmsg::TYPE_A;
use agh_filtering::http::{HttpClient, HttpFuture, HttpResponse};
use agh_filtering::{Config, DnsFilter, FilterYaml, LegacyRewrite, ListError, Reason, Settings};
use common::{StubClient, TempDir};
use tokio::sync::Notify;

const URL: &str = "http://lists.example/a.txt";
const OTHER: &str = "http://lists.example/b.txt";

struct Env {
    filter: Arc<DnsFilter>,
    client: Arc<StubClient>,
    dir: TempDir,
}

fn env(configure: impl FnOnce(&mut Config, &std::path::Path)) -> Env {
    let dir = TempDir::new();
    let client = Arc::new(StubClient::default());
    let mut conf = Config::new(dir.path(), client.clone());
    conf.filtering_enabled = true;
    conf.filters_update_interval_hours = 24;
    configure(&mut conf, dir.path());
    let filter = Arc::new(DnsFilter::new(conf).unwrap());
    filter.enable_filters(false);

    Env {
        filter,
        client,
        dir,
    }
}

impl Env {
    /// Whether the engines block the host.  Builds the queued engines first.
    async fn blocks(&self, host: &str) -> bool {
        self.filter.enable_filters(false);
        let setts = Settings {
            filtering_enabled: true,
            protection_enabled: true,
            ..Settings::default()
        };

        self.filter
            .check_host(host, TYPE_A, &setts)
            .await
            .unwrap()
            .is_filtered
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join("filters"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();

        names
    }
}

fn message(err: ListError) -> String {
    err.to_string()
}

#[tokio::test]
async fn add_refresh_and_remove() {
    let env = env(|_, _| {});
    let content = "||example.org^$third-party\n\t# Inline comment example\n\
        \t||example.com^$third-party\n\t0.0.0.0 example.com\n";
    env.client.set(URL, 200, content);

    let count = env.filter.add_url(URL, "test-filter", false).await.unwrap();
    assert_eq!(count, 3);
    assert_eq!(env.files().len(), 1);
    assert!(env.blocks("example.com").await);

    // Nothing changed.
    assert_eq!(env.filter.refresh(false).await.unwrap(), 0);
    assert_eq!(env.files().len(), 1);

    env.client.set(URL, 200, "||example.net^");
    assert_eq!(env.filter.refresh(false).await.unwrap(), 1);
    let status = env.filter.status();
    assert_eq!(status.filters[0].rules_count, 1);
    assert_eq!(status.filters[0].name, "test-filter");
    assert_eq!(env.files().len(), 1);
    assert!(env.blocks("example.net").await);
    assert!(!env.blocks("example.com").await);

    assert_eq!(env.filter.remove_url(URL, false).await, 1);
    assert!(env.filter.status().filters.is_empty());
    assert!(env.files()[0].ends_with(".txt.old"));
    assert!(!env.blocks("example.net").await);
    assert_eq!(env.filter.remove_url(URL, false).await, 0);
}

#[tokio::test]
async fn names_from_titles() {
    let env = env(|_, _| {});
    env.client
        .set(URL, 200, "! Title: src-title\n||example.com^");
    env.client.set(OTHER, 200, "||example.com^");

    env.filter.add_url(URL, "", false).await.unwrap();
    env.filter.add_url(OTHER, "", true).await.unwrap();
    let status = env.filter.status();
    assert_eq!(status.filters[0].name, "src-title");
    let white = &status.whitelist_filters[0];
    assert_eq!(white.name, format!("List {}", white.id));
}

#[tokio::test]
async fn add_errors() {
    let env = env(|_, _| {});
    env.client.set(URL, 404, "");
    env.client.set(OTHER, 200, "# only a comment\n");

    for (url, want) in [
        (
            "ftp://lists.example/a",
            "checking filter: bad http(s) url \"ftp://lists.example/a\": \
             scheme: bad enum value: \"ftp\"; want \"http\" or \"https\"",
        ),
        (
            URL,
            "Couldn't fetch filter from URL \"http://lists.example/a.txt\": \
             got status code 404, want 200",
        ),
        (
            OTHER,
            "Filter with URL \"http://lists.example/b.txt\" is invalid \
             (maybe it points to blank page?)",
        ),
    ] {
        let err = env.filter.add_url(url, "", false).await.unwrap_err();
        assert_eq!(message(err), want);
    }
    assert!(env.files().is_empty());

    env.client.set(URL, 200, "||a^");
    env.filter.add_url(URL, "", false).await.unwrap();
    let err = env.filter.add_url(URL, "", true).await.unwrap_err();
    assert_eq!(
        message(err),
        "Filter with URL \"http://lists.example/a.txt\": url already exists"
    );
}

#[tokio::test]
async fn set_url() {
    let env = env(|_, _| {});
    env.client.set(URL, 200, "||a.example^");
    env.client.set(OTHER, 200, "||b.example^");
    env.filter.add_url(URL, "a", false).await.unwrap();

    let err = env
        .filter
        .set_url(OTHER, OTHER, "x", true, false)
        .await
        .unwrap_err();
    assert_eq!(message(err), "url doesn't exist");

    // A failed download restores the list.
    let bad = "http://lists.example/bad";
    let err = env
        .filter
        .set_url(URL, bad, "x", true, false)
        .await
        .unwrap_err();
    assert_eq!(
        message(err),
        "Get \"http://lists.example/bad\": connection refused"
    );
    let flt = env.filter.status().filters.remove(0);
    assert_eq!(
        (flt.url.as_str(), flt.name.as_str(), flt.rules_count),
        (URL, "a", 1)
    );

    env.filter
        .set_url(URL, OTHER, "b", true, false)
        .await
        .unwrap();
    let flt = env.filter.status().filters.remove(0);
    assert_eq!(
        (flt.url.as_str(), flt.name.as_str(), flt.rules_count),
        (OTHER, "b", 1)
    );
    assert!(env.blocks("b.example").await);

    env.filter
        .set_url(OTHER, OTHER, "b", false, false)
        .await
        .unwrap();
    let flt = env.filter.status().filters.remove(0);
    assert_eq!((flt.enabled, flt.rules_count), (false, 0));
    assert!(!env.blocks("b.example").await);

    env.filter
        .set_url(OTHER, OTHER, "b", true, false)
        .await
        .unwrap();
    assert!(env.blocks("b.example").await);

    env.filter.add_url(URL, "a", false).await.unwrap();
    let err = env
        .filter
        .set_url(URL, OTHER, "a", true, false)
        .await
        .unwrap_err();
    assert_eq!(message(err), "url already exists");
}

/// A client that never finishes the request for the replacement URL.
struct PendingClient {
    started: Notify,
    pending_calls: AtomicUsize,
}

impl HttpClient for PendingClient {
    fn get<'a>(&'a self, url: &'a str) -> HttpFuture<'a, HttpResponse> {
        if url.ends_with("/pending") && self.pending_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Box::pin(async move {
                self.started.notify_one();
                std::future::pending().await
            });
        }

        Box::pin(async {
            Ok(HttpResponse {
                status: 200,
                body: Box::new(Some(b"||old.example^".to_vec())),
            })
        })
    }
}

#[tokio::test]
async fn cancelled_set_url_keeps_previous_list() {
    let dir = TempDir::new();
    let client = Arc::new(PendingClient {
        started: Notify::new(),
        pending_calls: AtomicUsize::new(0),
    });
    let mut conf = Config::new(dir.path(), client.clone());
    conf.filters = vec![FilterYaml::new(URL, "old", 5, true)];
    std::fs::create_dir_all(dir.path().join("filters")).unwrap();
    std::fs::write(dir.path().join("filters/5.txt"), "||old.example^").unwrap();
    let filter = Arc::new(DnsFilter::new(conf).unwrap());
    filter.enable_filters(false);

    let update = {
        let filter = Arc::clone(&filter);
        tokio::spawn(async move {
            filter
                .set_url(URL, "http://lists.example/pending", "new", true, false)
                .await
        })
    };
    client.started.notified().await;
    update.abort();
    assert!(update.await.unwrap_err().is_cancelled());

    let list = filter.status().filters.remove(0);
    assert_eq!(
        (list.url.as_str(), list.name.as_str(), list.rules_count),
        (URL, "old", 1)
    );
}

#[tokio::test]
async fn set_url_serializes_with_refresh() {
    let dir = TempDir::new();
    let client = Arc::new(PendingClient {
        started: Notify::new(),
        pending_calls: AtomicUsize::new(0),
    });
    let mut conf = Config::new(dir.path(), client.clone());
    conf.filters = vec![FilterYaml::new(URL, "old", 5, true)];
    std::fs::create_dir_all(dir.path().join("filters")).unwrap();
    std::fs::write(dir.path().join("filters/5.txt"), "||old.example^").unwrap();
    let filter = Arc::new(DnsFilter::new(conf).unwrap());
    filter.enable_filters(false);

    let update = {
        let filter = Arc::clone(&filter);
        tokio::spawn(async move {
            filter
                .set_url(URL, "http://lists.example/pending", "new", true, false)
                .await
        })
    };
    client.started.notified().await;

    // As in Go, a refresh waits for the running edit instead of failing.
    let refresh = {
        let filter = Arc::clone(&filter);
        tokio::spawn(async move { filter.try_refresh(true, false, true).await })
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!refresh.is_finished());
    update.abort();
    assert!(update.await.unwrap_err().is_cancelled());

    assert_eq!(refresh.await.unwrap(), Some((0, false)));
    let list = filter.status().filters.remove(0);
    assert_eq!(
        (list.url.as_str(), list.name.as_str(), list.rules_count),
        (URL, "old", 1)
    );
}

/// A refresh must not build the engines on the thread of the runtime.
#[tokio::test]
async fn refresh_builds_off_the_worker() {
    let dir = TempDir::new();
    let client = Arc::new(PendingClient {
        started: Notify::new(),
        pending_calls: AtomicUsize::new(0),
    });
    let mut conf = Config::new(dir.path(), client);
    conf.filters = vec![FilterYaml::new(URL, "block", 5, true)];
    conf.whitelist_filters = vec![FilterYaml::new(
        "http://lists.example/allow",
        "allow",
        6,
        true,
    )];
    let filter = DnsFilter::new(conf).unwrap();

    // Reading this list blocks the build until something is written to it.
    let fifo = dir.path().join("filters/6.txt");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let other_task_ran = rx.recv_timeout(Duration::from_secs(5)).is_ok();
        std::fs::write(fifo, "").unwrap();

        other_task_ran
    });
    let other = tokio::spawn(async move { tx.send(()) });

    assert_eq!(
        filter.try_refresh(true, false, true).await,
        Some((1, false))
    );
    other.await.unwrap().ok();
    assert!(writer.join().unwrap(), "the build blocked the runtime");
}

#[tokio::test]
async fn local_files() {
    let env = env(|conf, dir| {
        conf.safe_fs_patterns = vec![format!("{}/*.list", dir.display())];
    });
    let path = env.dir.path().join("local.list");
    std::fs::write(&path, "||local.example^\n").unwrap();
    let url = path.display().to_string();
    assert_eq!(env.filter.add_url(&url, "local", false).await.unwrap(), 1);
    assert!(env.blocks("local.example").await);

    let other = env.dir.path().join("local.txt");
    std::fs::write(&other, "||x^").unwrap();
    let err = env
        .filter
        .add_url(&other.display().to_string(), "", false)
        .await
        .unwrap_err();
    assert_eq!(
        message(err),
        format!(
            "checking filter: path \"{}\" does not match safe patterns",
            other.display()
        )
    );
    let missing = env.dir.path().join("missing.list");
    let err = env
        .filter
        .add_url(&missing.display().to_string(), "", false)
        .await
        .unwrap_err();
    assert_eq!(
        message(err),
        format!(
            "checking filter: stat {}: no such file or directory",
            missing.display()
        )
    );
}

#[tokio::test]
async fn refresh_network_error_and_interval() {
    let env = env(|_, _| {});
    env.client.set(URL, 200, "||a.example^");
    env.filter.add_url(URL, "a", false).await.unwrap();
    let updated = env.filter.status().filters[0].last_updated;

    // Not due yet.
    assert_eq!(
        env.filter.try_refresh(true, true, false).await,
        Some((0, false))
    );
    assert_eq!(env.client.requests.lock().unwrap().len(), 1);

    env.client.set(URL, 500, "");
    assert_eq!(
        env.filter.try_refresh(true, true, true).await,
        Some((0, true))
    );
    assert_eq!(env.filter.status().filters[0].last_updated, updated);
    assert!(env.blocks("a.example").await);
}

#[tokio::test]
async fn lists_are_loaded_from_disk() {
    let env = env(|conf, dir| {
        std::fs::create_dir_all(dir.join("filters")).unwrap();
        std::fs::write(dir.join("filters/5.txt"), "! Title: saved\n||a^\n||b^\n").unwrap();
        conf.filters = vec![
            FilterYaml::new(URL, "", 5, true),
            FilterYaml::new(URL, "duplicate", 6, true),
            FilterYaml::new(OTHER, "off", 5, false),
        ];
        conf.user_rules = vec!["||user.example^".into()];
    });
    let status = env.filter.status();
    assert_eq!(status.filters.len(), 2);
    assert_eq!(status.filters[0].name, "saved");
    assert_eq!(status.filters[0].rules_count, 2);
    assert!(status.filters[0].last_updated.is_some());
    assert_ne!(status.filters[1].id, 5);
    assert!(env.blocks("a").await);
    assert!(env.blocks("user.example").await);
    assert!(env.client.requests.lock().unwrap().is_empty());

    env.filter.set_user_rules(vec!["||new.example^".into()]);
    assert!(env.blocks("new.example").await);
    assert!(!env.blocks("user.example").await);

    let err = env
        .filter
        .set_filtering_config(true, 365 * 24 + 1)
        .unwrap_err();
    assert_eq!(message(err), "Unsupported interval");
    env.filter.set_filtering_config(false, 1).unwrap();
    assert!(!env.filter.settings().filtering_enabled);
}

#[tokio::test(start_paused = true)]
async fn updates_loop() {
    let env = env(|conf, _| {
        conf.filters = vec![FilterYaml::new(URL, "a", 5, true)];
    });
    env.client.set(URL, 200, "||a.example^");
    let task = tokio::spawn(Arc::clone(&env.filter).run_updates());

    // The first refresh is after five seconds.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert_eq!(env.client.requests.lock().unwrap().len(), 1);
    assert_eq!(env.filter.status().filters[0].rules_count, 1);

    env.filter.shutdown();
    task.await.unwrap();
}

#[test]
fn rewrite_operations() {
    let env = env(|_, _| {});
    let entry = |domain: &str, answer: &str, on| LegacyRewrite::new(domain, answer, on);
    env.filter
        .add_rewrite(entry("A.Example", "192.0.2.1", true))
        .unwrap();
    env.filter
        .add_rewrite(entry("b.example", "192.0.2.2", false))
        .unwrap();
    let domains = |env: &Env| -> Vec<(String, String, bool)> {
        env.filter
            .rewrites()
            .into_iter()
            .map(|r| (r.domain, r.answer, r.enabled))
            .collect()
    };
    let a = ("a.example".to_owned(), "192.0.2.1".to_owned(), true);
    assert_eq!(domains(&env)[0], a);

    // The target is compared as it is.
    let err = env
        .filter
        .update_rewrite(("A.Example", "192.0.2.1"), "c.example", "192.0.2.3", None)
        .unwrap_err();
    assert_eq!(message(err), "target rule not found");
    env.filter
        .update_rewrite(("b.example", "192.0.2.2"), "c.example", "192.0.2.3", None)
        .unwrap();
    let c = ("c.example".to_owned(), "192.0.2.3".to_owned(), false);
    assert_eq!(domains(&env), [a.clone(), c.clone()]);

    env.filter.delete_rewrite("A.Example", "192.0.2.1");
    assert_eq!(domains(&env).len(), 2);
    env.filter.delete_rewrite("a.example", "192.0.2.1");
    assert_eq!(domains(&env), [c]);

    let r = env
        .filter
        .check_host_rules("c.example", TYPE_A, &Settings::default());
    assert_eq!(r.reason, Reason::NotFilteredNotFound);
}
