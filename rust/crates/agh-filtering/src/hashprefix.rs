//! Safe Browsing and parental control by hash prefixes,
//! `internal/filtering/hashprefix`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_base::netutil;
use agh_dnsmsg::{Msg, RData, TYPE_TXT, new_id};
use agh_dnsproxy::Upstream;
use agh_os::cache::{ByteCache, ByteCacheConfig};
use sha2::{Digest, Sha256};

use crate::suffix::public_suffix;

/// The length of a hash prefix in bytes.
const PREFIX_LEN: usize = 2;
/// The length of a hash.
const HASH_SIZE: usize = 32;
const EXPIRY_SIZE: usize = 8;

type Hash = [u8; HASH_SIZE];
type Prefix = [u8; PREFIX_LEN];

/// The future of a [`Checker`].
pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

/// A safe browsing or parental control checker, `filtering.Checker`.
pub trait Checker: Send + Sync {
    /// Whether requests for `host` must be blocked.
    fn check<'a>(&'a self, host: &'a str) -> CheckFuture<'a>;
}

/// The configuration of a [`HashPrefixChecker`].
pub struct Config {
    /// The server that gets the TXT questions.
    pub upstream: Arc<dyn Upstream>,
    /// The fully qualified suffix of the questions.
    pub txt_suffix: String,
    pub cache_time: Duration,
    /// The maximum size of the cache in bytes, or zero for no limit.
    pub cache_size: u64,
}

/// `hashprefix.Checker`.
pub struct HashPrefixChecker {
    upstream: Arc<dyn Upstream>,
    cache: ByteCache,
    txt_suffix: String,
    cache_time: Duration,
}

struct CacheItem {
    /// Seconds since the Unix epoch.
    expiry: u64,
    hashes: Vec<Hash>,
}

impl CacheItem {
    fn decode(data: &[u8]) -> Self {
        let mut expiry = [0; EXPIRY_SIZE];
        let head = data.get(..EXPIRY_SIZE).unwrap_or(data);
        expiry[..head.len()].copy_from_slice(head);
        let hashes = data
            .get(EXPIRY_SIZE..)
            .unwrap_or_default()
            .as_chunks::<HASH_SIZE>()
            .0
            .to_vec();

        Self {
            expiry: u64::from_be_bytes(expiry),
            hashes,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(EXPIRY_SIZE + self.hashes.len() * HASH_SIZE);
        data.extend_from_slice(&self.expiry.to_be_bytes());
        data.extend_from_slice(self.hashes.as_flattened());

        data
    }
}

enum Cached {
    Found(bool),
    Request(Vec<Hash>),
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn prefix(hash: &Hash) -> Prefix {
    [hash[0], hash[1]]
}

/// The hashes of the host and of the domains above it, up to four labels and
/// not including an ICANN public suffix.
fn hostname_to_hashes(host: &str) -> Vec<Hash> {
    /// How many labels are hashed.
    const SUBDOMAIN_NUM: usize = 4;

    let (suffix, icann) = public_suffix(host.as_bytes());
    let suffix = if icann { suffix } else { b"" };

    let host = host
        .rmatch_indices('.')
        .nth(SUBDOMAIN_NUM - 1)
        .map_or(host, |(i, _)| &host[i + 1..]);

    netutil::subdomains(host)
        .take_while(|s| s.as_bytes() != suffix)
        .map(|s| Sha256::digest(s.as_bytes()).into())
        .collect()
}

impl HashPrefixChecker {
    pub fn new(conf: Config) -> Self {
        Self {
            upstream: conf.upstream,
            cache: ByteCache::new(&ByteCacheConfig {
                max_size: conf.cache_size,
                ..ByteCacheConfig::default()
            }),
            txt_suffix: conf.txt_suffix,
            cache_time: conf.cache_time,
        }
    }

    /// The name of the TXT question for the hashes.
    fn question(&self, hashes: &[Hash]) -> String {
        let mut q = String::new();
        for hash in hashes {
            for b in prefix(hash) {
                q.push_str(&format!("{b:02x}"));
            }
            q.push('.');
        }
        q.push_str(&self.txt_suffix);

        q
    }

    fn find_in_cache(&self, mut hashes: Vec<Hash>) -> Cached {
        let now = unix_now();

        let mut i = 0;
        for j in 0..hashes.len() {
            let hash = hashes[j];
            let item = self
                .cache
                .get(&prefix(&hash))
                .map(|data| CacheItem::decode(&data));
            match item {
                Some(item) if now <= item.expiry => {
                    // Go compares against the slice that it compacts in place.
                    if hashes.iter().any(|h| item.hashes.contains(h)) {
                        return Cached::Found(true);
                    }
                }
                _ => {
                    hashes[i] = hash;
                    i += 1;
                }
            }
        }

        if i == 0 {
            return Cached::Found(false);
        }
        hashes.truncate(i);

        Cached::Request(hashes)
    }

    fn set_cache(&self, pref: Prefix, hashes: Vec<Hash>) {
        let item = CacheItem {
            expiry: unix_now().saturating_add(self.cache_time.as_secs()),
            hashes,
        };
        self.cache.set(&pref, &item.encode());
    }

    fn store_in_cache(&self, requested: &[Hash], received: &[Hash]) {
        let mut by_prefix: HashMap<Prefix, Vec<Hash>> = HashMap::new();
        for hash in received {
            by_prefix.entry(prefix(hash)).or_default().push(*hash);
        }
        for (pref, hashes) in by_prefix {
            self.set_cache(pref, hashes);
        }

        for hash in requested {
            if self.cache.get(&prefix(hash)).is_none() {
                self.set_cache(prefix(hash), Vec::new());
            }
        }
    }

    async fn check_host(&self, host: &str) -> Result<bool, String> {
        let requested = match self.find_in_cache(hostname_to_hashes(host)) {
            Cached::Found(blocked) => return Ok(blocked),
            Cached::Request(hashes) => hashes,
        };

        let mut req = Msg {
            id: new_id(),
            ..Msg::default()
        };
        req.set_question(self.question(&requested).into_bytes(), TYPE_TXT);

        let resp = self
            .upstream
            .exchange(&req)
            .await
            .map_err(|err| format!("getting hashes: {err}"))?;

        let received = hashes_from_answer(&resp);
        let matched = requested.iter().any(|h| received.contains(h));
        self.store_in_cache(&requested, &received);

        Ok(matched)
    }
}

impl Checker for HashPrefixChecker {
    fn check<'a>(&'a self, host: &'a str) -> CheckFuture<'a> {
        Box::pin(self.check_host(host))
    }
}

/// The well-formed hex hashes of the TXT records of the answer.
fn hashes_from_answer(resp: &Msg) -> Vec<Hash> {
    resp.answer
        .iter()
        .filter(|r| r.rtype == TYPE_TXT)
        .filter_map(|r| match &r.data {
            RData::Txt(strings) => Some(strings),
            _ => None,
        })
        .flatten()
        .filter_map(|text| decode_hex(text))
        .collect()
}

fn decode_hex(text: &[u8]) -> Option<Hash> {
    let (pairs, rest) = text.as_chunks::<2>();
    if pairs.len() != HASH_SIZE || !rest.is_empty() {
        return None;
    }

    let mut hash = [0; HASH_SIZE];
    for (out, [hi, lo]) in hash.iter_mut().zip(pairs) {
        let digit = |b: u8| char::from(b).to_digit(16);
        *out = (digit(*hi)? * 16 + digit(*lo)?) as u8;
    }

    Some(hash)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! Ported from `internal/filtering/hashprefix/*_test.go`.

    use std::sync::Mutex;

    use agh_dnsmsg::{CLASS_INET, Record};
    use agh_dnsproxy::Exchange;

    use super::*;

    const SUFFIX: &str = "sb.dns.adguard.com.";

    struct Stub {
        answer: Vec<Vec<u8>>,
        requests: Mutex<usize>,
        error: Option<&'static str>,
    }

    impl Stub {
        fn new(answer: Vec<Vec<u8>>, error: Option<&'static str>) -> Arc<Self> {
            Arc::new(Self {
                answer,
                requests: Mutex::default(),
                error,
            })
        }
    }

    impl Upstream for Stub {
        fn address(&self) -> &str {
            "stub"
        }

        fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
            Box::pin(async move {
                *self.requests.lock().unwrap() += 1;
                if let Some(err) = self.error {
                    return Err(agh_dnsproxy::Error::new(err));
                }

                let mut resp = request.clone();
                resp.answer.push(Record {
                    name: request.question[0].name.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 60,
                    rdlength: 0,
                    data: RData::Txt(self.answer.clone()),
                });

                Ok(resp)
            })
        }
    }

    fn checker(upstream: Arc<Stub>) -> HashPrefixChecker {
        HashPrefixChecker::new(Config {
            upstream,
            txt_suffix: SUFFIX.into(),
            cache_time: Duration::from_secs(600),
            cache_size: 10_000,
        })
    }

    fn hash(s: &str) -> Hash {
        Sha256::digest(s.as_bytes()).into()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn question() {
        let hashes = hostname_to_hashes("1.2.3.sub.host.com");
        assert_eq!(hashes.len(), 3);

        let q = checker(Stub::new(Vec::new(), None)).question(&hashes);
        for name in ["3.sub.host.com", "sub.host.com", "host.com"] {
            assert!(hashes.contains(&hash(name)));
            assert!(q.contains(&hex(&hash(name)[..2])));
        }
        assert!(!hashes.contains(&hash("com")));
        assert!(q.ends_with(SUFFIX));
    }

    #[test]
    fn hostname_hashes() {
        for (host, want) in [
            ("example.com", 1),
            ("www.example.com", 2),
            ("foo.co.uk", 1),
            ("bar.foo.co.uk", 2),
            ("foo.dyndns.org", 3),
            ("bar.foo.dyndns.org", 4),
        ] {
            assert_eq!(hostname_to_hashes(host).len(), want, "{host}");
        }
    }

    #[test]
    fn cache_item_encoding() {
        let item = CacheItem {
            expiry: 0x0123_4567_89ab_cdef,
            hashes: vec![[1; 32], [3; 32]],
        };
        let data = item.encode();
        let mut want = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        want.extend_from_slice(&[1; 32]);
        want.extend_from_slice(&[3; 32]);
        assert_eq!(data, want);
        assert_eq!(CacheItem::decode(&data).encode(), want);
    }

    #[test]
    fn store_and_find_in_cache() {
        let c = checker(Stub::new(Vec::new(), None));
        c.store_in_cache(
            &[hash("sub.host.com")],
            &[hash("3.sub.host.com"), hash("host.com")],
        );

        let found = c.find_in_cache(vec![
            hash("3.sub.host.com"),
            hash("sub.host.com"),
            hash("host.com"),
        ]);
        assert!(matches!(found, Cached::Found(true)));

        let found = c.find_in_cache(vec![hash("sub.host.com")]);
        assert!(matches!(found, Cached::Found(false)));

        let found = c.find_in_cache(vec![hash("sub.host.com"), hash("host.example")]);
        let Cached::Request(request) = found else {
            panic!("want a request");
        };
        assert_eq!(request, [hash("host.example")]);

        // An expired item is not used.
        let c = checker(Stub::new(Vec::new(), None));
        let h = hash("sub.host.com");
        c.cache.set(&prefix(&h), &[0; 8 + 32]);
        assert!(matches!(c.find_in_cache(vec![h]), Cached::Request(_)));
    }

    #[tokio::test]
    async fn check_caches_the_answer() {
        for (answer, want) in [
            (Vec::new(), false),
            (vec![hex(&hash("example.org")).into_bytes()], true),
        ] {
            let stub = Stub::new(answer, None);
            let c = checker(Arc::clone(&stub));

            assert_eq!(c.check("example.org").await, Ok(want));
            let stats = c.cache.stats();
            assert_eq!(stats.count, 1);
            assert_eq!(stats.hit, if want { 1 } else { 0 });
            assert_eq!(*stub.requests.lock().unwrap(), 1);

            assert_eq!(c.check("example.org").await, Ok(want));
            let stats = c.cache.stats();
            assert_eq!(stats.count, 1);
            assert_eq!(stats.hit, if want { 2 } else { 1 });
            assert_eq!(*stub.requests.lock().unwrap(), 1);
        }
    }

    #[tokio::test]
    async fn check_error() {
        let c = checker(Stub::new(Vec::new(), Some("boom")));
        assert_eq!(
            c.check("example.org").await,
            Err("getting hashes: boom".to_owned())
        );
    }

    #[test]
    fn malformed_hashes_are_ignored() {
        for text in ["", "zz", &"0".repeat(63), &"0".repeat(66), &"g".repeat(64)] {
            assert_eq!(decode_hex(text.as_bytes()), None, "{text}");
        }
        assert_eq!(decode_hex("Ab".repeat(32).as_bytes()), Some([0xab; 32]));
    }
}
