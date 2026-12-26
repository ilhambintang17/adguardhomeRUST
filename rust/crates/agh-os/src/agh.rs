//! Interfaces that all parts of AdGuard Home share.

/// Saves the configuration.
pub trait ConfigModifier: Send + Sync {
    /// Collects the current settings of all parts and writes them to the file.
    fn apply(&self);
}

/// The [`ConfigModifier`] that does nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyConfigModifier;

impl ConfigModifier for EmptyConfigModifier {
    fn apply(&self) {}
}
