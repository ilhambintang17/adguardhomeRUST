//! The hostnames that are ignored in the query log and the statistics.

use agh_urlfilter::{DnsEngine, DnsRequest, RuleList};

/// `IgnoreEngine`.
pub struct IgnoreEngine {
    engine: DnsEngine,
    ignored: Vec<String>,
    enabled: bool,
}

impl IgnoreEngine {
    /// Makes an engine of the rules.  A disabled one ignores nothing.
    pub fn new(ignored: Vec<String>, enabled: bool) -> Result<Self, String> {
        let text = agh_base::lower::to_lower(&ignored.join("\n")).into_owned();
        let engine = DnsEngine::new([RuleList::new(0, text.into_bytes())])?;

        Ok(Self {
            engine,
            ignored,
            enabled,
        })
    }

    /// Whether the rules match the hostname.
    pub fn has(&self, host: &str) -> bool {
        self.enabled
            && self
                .engine
                .match_request(&DnsRequest::new(host.as_bytes()))
                .matched()
    }

    /// The rules.
    pub fn values(&self) -> &[String] {
        &self.ignored
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}
