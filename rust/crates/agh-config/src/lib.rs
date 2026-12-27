//! `AdGuardHome.yaml`: the migrations of its schema, loading, checking, and
//! writing it.
//!
//! The behaviour is that of `internal/configmigrate`, `internal/configmgr`,
//! and the configuration part of `internal/home`, including the error texts and
//! the bytes of the written file.

mod codec;
mod load;
pub mod migrate;
mod model;
mod path;
mod routes;
mod validate;
mod yaml;

pub use codec::{ByteSize, Uid, UpstreamMode};
pub use load::{LoadError, LoadOptions, Loaded, load, parse};
pub use model::*;

/// The newest version of the configuration schema.
pub const LAST_SCHEMA_VERSION: u32 = 35;

/// Decodes a document into an arbitrary value and encodes it again, as the
/// migrations do.  It is here to compare the YAML layer with Go.
#[doc(hidden)]
pub fn yaml_round_trip(body: &[u8]) -> Result<Vec<u8>, String> {
    yaml::with_stack(body, || {
        let mut value = yaml::Value::Null;
        yaml::unmarshal(body, &mut value)?;

        Ok(yaml::encode(&yaml::Out::from(&value)))
    })?
}
