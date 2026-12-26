use std::borrow::Cow;
use std::fmt;

/// An error with the text of the Go original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(Cow<'static, str>);

impl Error {
    pub(crate) fn new(text: impl Into<Cow<'static, str>>) -> Self {
        Self(text.into())
    }

    /// Prefixes the text like `fmt.Errorf("prefix: %w", err)`.
    pub(crate) fn wrap(self, prefix: &str) -> Self {
        Self(format!("{prefix}: {}", self.0).into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub(crate) const ERR_BUF: &str = "dns: buffer size too small";
pub(crate) const ERR_RDATA: &str = "dns: bad rdata";
pub(crate) const ERR_FQDN: &str = "dns: domain must be fully qualified";
pub(crate) const ERR_LONG_DOMAIN: &str = "dns: domain name exceeded 255 wire-format octets";
