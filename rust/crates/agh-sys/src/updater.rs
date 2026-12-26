//! The updater, which is disabled.
//!
//! Official releases are Go binaries, so installing one would replace this
//! program with the original (ADR-007).  The HTTP API behaves like the original
//! with `--no-check-update`: it downloads nothing and reports that updates are
//! disabled.

/// The body of `/control/version.json`, as Go's JSON encoder writes it.
pub const VERSION_RESPONSE: &str = "{\"disabled\":true}\n";

/// The answer of `/control/update`, with status 400.  It is what the original
/// says when it knows of no new version.
pub const UPDATE_NOT_ALLOWED: &str = "update request isn't allowed now";

/// Why `--update` does nothing.
pub const UPDATE_REFUSED: &str = "updating is disabled: official AdGuard Home releases are the \
     Go version and would replace this program";
