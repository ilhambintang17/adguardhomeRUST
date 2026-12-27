//! Ported from `internal/filtering/rulelist/*_test.go`.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use agh_base::url::Url;
use agh_filtering::rulelist::{
    DEFAULT_MAX_RULE_LIST_SIZE, DefaultStorage, DefaultStorageConfig, Engine, Filter, FilterConfig,
    TextEngine, Uid, parse_reader,
};
use agh_urlfilter::DnsRequest;
use common::{StubClient, TempDir};

const TITLE: &str = "Test Title";
const ALLOWED: &str = "||allowed.example^\n";
const BLOCKED: &str = "||blocked.example^\n";
const BLOCKED_2: &str = "||blocked-2.example^\n";
const BAD_TAB: &str = "||bad-tab-and-comment.example^\t# A comment.\n";
const ETC_HOSTS_TAB: &str = "0.0.0.0 tab..example^\t# A comment.\n";
const HTML: &str = "<!DOCTYPE html>\n";
const TITLE_LINE: &str = "! Title:  Test Title \n";
const COSMETIC: &str = "||cosmetic.example## :has-text(/\u{200c}/i)\n";
const HTTP_URL: &str = "http://lists.example/list.txt";

#[test]
fn parser_table() {
    let long = "a".repeat(1025) + "\n";
    let two = format!("{BLOCKED}{HTML}");
    let title = format!("{TITLE_LINE}! Title: Bad, Ignored Title\n{BLOCKED}");
    for (input, want, want_title, rules) in [
        ("", "", "", 0),
        ("# Comment 1\n! Comment 2\n", "", "", 0),
        (BLOCKED, BLOCKED, "", 1),
        (&two, &two, "", 2),
        (&title, BLOCKED, TITLE, 1),
        (COSMETIC, COSMETIC, "", 1),
        (&long, &long, "", 1),
        (BAD_TAB, BAD_TAB, "", 1),
        (ETC_HOSTS_TAB, ETC_HOSTS_TAB, "", 1),
    ] {
        let mut dst = Vec::new();
        let res = parse_reader(input.as_bytes(), &mut dst).unwrap();
        assert_eq!(dst, want.as_bytes(), "{input:?}");
        assert_eq!(res.title, want_title, "{input:?}");
        assert_eq!(res.rules_count, rules, "{input:?}");
        assert_eq!(res.bytes_written, want.len(), "{input:?}");
        assert_eq!(res.checksum == 0, want.is_empty(), "{input:?}");
    }
}

#[test]
fn parser_errors() {
    let too_long = "a".repeat(65_537) + "\n";
    let binary = format!("{TITLE_LINE}{BLOCKED}>>>\x7f<<<");
    for (input, want_err, want) in [
        (HTML, "data is HTML, not plain text", ""),
        (
            binary.as_str(),
            "line 3: character 4: likely binary character '\\x7f'",
            BLOCKED,
        ),
        (
            too_long.as_str(),
            "scanning filter contents: bufio.Scanner: token too long",
            "",
        ),
    ] {
        let mut dst = Vec::new();
        let err = parse_reader(input.as_bytes(), &mut dst).unwrap_err();
        assert_eq!(err.to_string(), want_err);
        assert_eq!(dst, want.as_bytes());
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("test error"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn parser_write_error() {
    let err = parse_reader(BLOCKED.as_bytes(), &mut FailingWriter).unwrap_err();
    assert_eq!(err.to_string(), "writing rule line: test error");
}

#[test]
fn parser_checksum_ignores_comments() {
    let commented = format!("! Some comment.\n  {BLOCKED}# Another comment.\n");
    let sum = |s: &str| {
        parse_reader(s.as_bytes(), &mut Vec::new())
            .unwrap()
            .checksum
    };
    assert_eq!(sum(BLOCKED), sum(&commented));
}

fn filter(url: &str, list_id: u64) -> Filter {
    Filter::new(FilterConfig {
        url: Some(Url::parse(url).unwrap()),
        name: "test".into(),
        uid: Uid::new().unwrap(),
        list_id,
        enabled: true,
    })
    .unwrap()
}

fn file_url(dir: &Path, name: &str, data: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();

    format!("file://{}", path.display())
}

fn client(data: &str) -> StubClient {
    let client = StubClient::default();
    client.set(HTTP_URL, 200, data);

    client
}

#[test]
fn filter_construction_errors() {
    let conf = |url| FilterConfig {
        url,
        name: String::new(),
        uid: Uid::default(),
        list_id: 1,
        enabled: true,
    };
    let err = Filter::new(conf(None)).err().unwrap();
    assert_eq!(err.to_string(), "no url");
    let err = Filter::new(conf(Some(Url::parse("ftp://x").unwrap())))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "bad url scheme: \"ftp\"");
}

#[tokio::test]
async fn filter_refresh() {
    let dir = TempDir::new();
    let data = format!("{TITLE_LINE}{BLOCKED}");
    let client = client(&data);
    let file = file_url(dir.path(), "src.txt", &data);
    for url in [file.as_str(), HTTP_URL] {
        let mut f = filter(url, 1);
        let res = f
            .refresh(&client, dir.path(), DEFAULT_MAX_RULE_LIST_SIZE)
            .await
            .unwrap();
        assert_eq!(res.title, TITLE);
        assert_eq!(res.bytes_written, BLOCKED.len());
        assert_eq!(res.rules_count, 1);
        assert_eq!(f.rules_count(), 1);
    }
    let cached = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(cached, 3);
}

#[tokio::test]
async fn engine_refresh() {
    let dir = TempDir::new();
    let client = client(BLOCKED_2);
    let file = file_url(dir.path(), "src.txt", BLOCKED);
    let engine = Engine::new("Engine", vec![filter(&file, 1), filter(HTTP_URL, 2)]);
    engine
        .refresh(&client, dir.path(), DEFAULT_MAX_RULE_LIST_SIZE)
        .await
        .unwrap();
    for host in ["blocked.example", "blocked-2.example"] {
        assert!(engine.matches(&DnsRequest::new(host.as_bytes())), "{host}");
    }
}

#[test]
fn text_engine() {
    let engine = TextEngine::new(1, &[TITLE_LINE.into(), BLOCKED.into()]).unwrap();
    let res = engine.match_request(&DnsRequest::new(b"blocked.example"));
    assert_eq!(res.network_rule.unwrap().list_id(), 1);
}

#[tokio::test]
async fn storage_refresh_and_close() {
    let dir = TempDir::new();
    let allow = file_url(dir.path(), "allow.txt", ALLOWED);
    let block = file_url(dir.path(), "block.txt", BLOCKED);
    let storage = DefaultStorage::new(DefaultStorageConfig {
        client: Arc::new(StubClient::default()),
        cache_dir: dir.path().into(),
        allow_filters: vec![filter(&allow, 1)],
        block_filters: vec![filter(&block, 2)],
        custom_rules: vec![BLOCKED_2.into()],
        max_size: 1024,
    })
    .unwrap();
    storage.refresh().await.unwrap();
    assert!(
        storage
            .allow()
            .matches(&DnsRequest::new(b"allowed.example"))
    );
    assert!(
        storage
            .block()
            .matches(&DnsRequest::new(b"blocked.example"))
    );

    storage.close().unwrap();
    assert_eq!(
        storage.close().unwrap_err().to_string(),
        "storage is closed"
    );
    let err = storage.refresh().await.unwrap_err();
    assert_eq!(err.to_string(), "storage is closed");
}
