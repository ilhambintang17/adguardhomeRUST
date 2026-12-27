//! `internal/client/upstreammanager.go`: custom upstreams of persistent
//! clients, built on demand and rebuilt after a change.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::{Opaque, PersistentClient};
use agh_base::Error;

/// The settings shared by the custom upstreams of all clients.
#[derive(Clone, Debug, Default)]
pub struct CommonUpstreamConfig {
    /// The bootstrap resolver, opaque to this crate.
    pub bootstrap: Option<Arc<dyn Any + Send + Sync>>,
    /// Timeout of the upstream requests.
    pub upstream_timeout: Duration,
    /// Whether the bootstrap prefers IPv6.
    pub bootstrap_prefer_ipv6: bool,
    /// Whether EDNS Client Subnet is enabled.
    pub edns_client_subnet_enabled: bool,
    /// Whether HTTP/3 upstreams are allowed.
    pub use_http3_upstreams: bool,
}

/// The upstream parser of dnsproxy, implemented by the component that owns it.
/// A built configuration (`agh_dnsproxy::CustomUpstreamConfig`) is opaque here;
/// dropping the last reference closes it.
pub trait ClientUpstreams: Send + Sync {
    /// `proxy.ParseUpstreamsConfig` followed by `Close`.  The error is the
    /// parser's, without the "invalid upstream servers" prefix.
    fn validate(&self, upstreams: &[String]) -> Result<(), Error>;

    /// Builds the configuration from `upstreams`, which has no comments or empty
    /// lines and is not empty.  `None` means it cannot be built.
    fn build(
        &self,
        upstreams: &[String],
        common: &CommonUpstreamConfig,
        cache_enabled: bool,
        cache_size: u32,
        client_name: &str,
    ) -> Option<Opaque>;

    /// Clears the response cache of a built configuration.
    fn clear_cache(&self, config: &Opaque);
}

struct Entry {
    config: Option<Opaque>,
    common_generation: u64,
    upstreams: Vec<String>,
    cache_size: u32,
    cache_enabled: bool,
    changed: bool,
}

/// Configurations by client UID.
#[derive(Default)]
pub(crate) struct UpstreamManager {
    entries: BTreeMap<String, Entry>,
    common: CommonUpstreamConfig,
    /// Counts the updates of `common`; Go compares the update times.
    generation: u64,
}

impl UpstreamManager {
    pub(crate) fn update_common(&mut self, conf: CommonUpstreamConfig) {
        self.common = conf;
        self.generation += 1;
    }

    pub(crate) fn update_client(&mut self, client: &PersistentClient) {
        let generation = self.generation;
        let entry = self
            .entries
            .entry(client.uid().to_owned())
            .or_insert_with(|| Entry {
                config: None,
                common_generation: generation,
                upstreams: Vec::new(),
                cache_size: 0,
                cache_enabled: false,
                changed: true,
            });
        entry.upstreams.clone_from(&client.upstreams);
        entry.cache_size = client.upstreams_cache_size;
        entry.cache_enabled = client.upstreams_cache_enabled;
        entry.changed = true;
    }

    pub(crate) fn config(
        &mut self,
        factory: &dyn ClientUpstreams,
        uid: &str,
        client_name: &str,
    ) -> Option<Opaque> {
        let entry = self.entries.get_mut(uid)?;
        if entry.common_generation == self.generation && !entry.changed {
            return entry.config.clone();
        }

        let upstreams: Vec<String> = entry
            .upstreams
            .iter()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .cloned()
            .collect();
        entry.config = if upstreams.is_empty() {
            None
        } else {
            factory.build(
                &upstreams,
                &self.common,
                entry.cache_enabled,
                entry.cache_size,
                client_name,
            )
        };
        entry.common_generation = self.generation;
        entry.changed = false;

        entry.config.clone()
    }

    pub(crate) fn clear_cache(&self, factory: &dyn ClientUpstreams) {
        for config in self.entries.values().filter_map(|e| e.config.as_ref()) {
            factory.clear_cache(config);
        }
    }

    pub(crate) fn remove(&mut self, uid: &str) {
        self.entries.remove(uid);
    }

    pub(crate) fn close(&mut self) {
        self.entries.clear();
    }
}
