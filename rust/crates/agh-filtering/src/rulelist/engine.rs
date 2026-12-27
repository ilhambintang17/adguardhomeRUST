//! Engines and the storage of rule lists,
//! `rulelist/{engine,textengine,storage}.go`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use agh_urlfilter::{DnsEngine, DnsRequest, DnsResult, RuleList};
use parking_lot::RwLock;
use tokio::sync::Mutex;

use super::Filter;
use crate::http::HttpClient;

/// The storage was closed, `rulelist.ErrClosed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageClosed;

impl std::fmt::Display for StorageClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("storage is closed")
    }
}

impl std::error::Error for StorageClosed {}

/// An engine that downloads its lists, `rulelist.Engine`.
pub struct Engine {
    name: String,
    filters: Mutex<Vec<Filter>>,
    engine: RwLock<Option<Arc<DnsEngine>>>,
    closed: AtomicBool,
}

impl Engine {
    pub fn new(name: impl Into<String>, filters: Vec<Filter>) -> Self {
        Self {
            name: name.into(),
            filters: Mutex::new(filters),
            engine: RwLock::new(None),
            closed: AtomicBool::new(false),
        }
    }

    /// The engine of the last refresh.
    pub fn current(&self) -> Option<Arc<DnsEngine>> {
        self.engine.read().clone()
    }

    /// Whether a rule matches the request.
    pub fn matches(&self, request: &DnsRequest<'_>) -> bool {
        self.current()
            .is_some_and(|e| e.match_request(request).matched())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        *self.engine.write() = None;
    }

    /// Updates all enabled lists and rebuilds the engine from those that could
    /// be updated.
    pub async fn refresh(
        &self,
        client: &dyn HttpClient,
        cache_dir: &Path,
        max_size: u64,
    ) -> Result<(), agh_base::Error> {
        let annotate = |err: String| {
            agh_base::Error::msg(format!(
                "updating engine {}: {err}",
                agh_base::quote::quote(&self.name)
            ))
        };

        let mut filters = self.filters.lock().await;
        let mut lists = Vec::new();
        let mut errs = Vec::new();
        let mut any = false;
        for f in filters.iter_mut().filter(|f| f.enabled) {
            any = true;
            match f.refresh(client, cache_dir, max_size).await {
                Ok(_) => {
                    if let Some(rules) = &f.rules {
                        lists.push(RuleList::new(f.list_id, rules.clone()));
                    }
                }
                Err(err) => errs.push(format!("updating {}: {err}", f.uid)),
            }
        }
        if !any {
            return Ok(());
        }

        match DnsEngine::new(lists) {
            Ok(engine) => {
                if !self.closed.load(Ordering::SeqCst) {
                    *self.engine.write() = Some(Arc::new(engine));
                }
            }
            Err(err) => errs.push(format!("creating rule storage: {err}")),
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(annotate(errs.join("\n")))
        }
    }
}

/// An engine of rules given as text, `rulelist.TextEngine`.
pub struct TextEngine {
    engine: DnsEngine,
}

impl TextEngine {
    pub fn new(list_id: u64, rules: &[String]) -> Result<Self, agh_base::Error> {
        let text = rules.join("\n").into_bytes();
        let engine = DnsEngine::new([RuleList::new(list_id, text)])
            .map_err(|err| agh_base::Error::msg(format!("creating rule storage: {err}")))?;

        Ok(Self { engine })
    }

    pub fn match_request<'e>(&'e self, request: &DnsRequest<'_>) -> DnsResult<'e> {
        self.engine.match_request(request)
    }
}

/// The configuration of a [`DefaultStorage`].
pub struct DefaultStorageConfig {
    pub client: Arc<dyn HttpClient>,
    /// The directory of the cache files.
    pub cache_dir: PathBuf,
    pub allow_filters: Vec<Filter>,
    pub block_filters: Vec<Filter>,
    /// The rules of the user, which have priority over the lists.
    pub custom_rules: Vec<String>,
    /// The maximum size of a list, more than zero.
    pub max_size: u64,
}

/// `rulelist.DefaultStorage`.  AdGuard Home only uses it with the environment
/// variable `ADGUARD_HOME_RULELIST_STORAGE`, and matches nothing against it.
pub struct DefaultStorage {
    allow: Engine,
    block: Engine,
    custom: TextEngine,
    client: Arc<dyn HttpClient>,
    cache_dir: PathBuf,
    max_size: u64,
    /// Serializes the refreshes.
    refresh: Mutex<()>,
    closed: AtomicBool,
}

impl DefaultStorage {
    pub fn new(conf: DefaultStorageConfig) -> Result<Self, agh_base::Error> {
        let custom = TextEngine::new(0, &conf.custom_rules)
            .map_err(|err| agh_base::Error::msg(format!("creating custom engine: {err}")))?;

        Ok(Self {
            allow: Engine::new("allow", conf.allow_filters),
            block: Engine::new("block", conf.block_filters),
            custom,
            client: conf.client,
            cache_dir: conf.cache_dir,
            max_size: conf.max_size,
            refresh: Mutex::new(()),
            closed: AtomicBool::new(false),
        })
    }

    pub fn custom(&self) -> &TextEngine {
        &self.custom
    }

    pub fn block(&self) -> &Engine {
        &self.block
    }

    pub fn allow(&self) -> &Engine {
        &self.allow
    }

    pub fn close(&self) -> Result<(), StorageClosed> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Err(StorageClosed);
        }
        self.allow.close();
        self.block.close();

        Ok(())
    }

    pub async fn refresh(&self) -> Result<(), agh_base::Error> {
        let _guard = self.refresh.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(agh_base::Error::new(StorageClosed));
        }

        let mut errs = Vec::new();
        for engine in [&self.allow, &self.block] {
            let res = engine
                .refresh(self.client.as_ref(), &self.cache_dir, self.max_size)
                .await;
            if let Err(err) = res {
                errs.push(err.to_string());
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(agh_base::Error::msg(errs.join("\n")))
        }
    }
}
