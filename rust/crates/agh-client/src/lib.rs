//! Persistent and runtime DNS client state from `internal/client`.

pub mod address_processor;
pub mod ipset;
mod lru;
mod persistent;
pub mod rdns;
pub mod runtime;
mod storage;
mod upstream;
pub mod whois;

pub use persistent::{ALLOWED_TAGS, Opaque, PersistentClient, validate_client_id};
pub use storage::{
    ArpSource, ClientDhcp, EmptyDhcp, FilterSettings, FindParams, OwnSettings, Storage,
    StorageConfig,
};
pub use upstream::{ClientUpstreams, CommonUpstreamConfig};
