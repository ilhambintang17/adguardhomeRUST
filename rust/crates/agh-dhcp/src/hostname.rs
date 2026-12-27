//! `normalizeHostname` of `internal/dhcpd`.

use agh_base::netutil::is_valid_host_outer_rune;

use crate::{Error, Result};

/// Lower-cases the name and joins its valid parts with hyphens.
pub(crate) fn normalize_hostname(hostname: &str) -> Result<String> {
    if hostname.is_empty() {
        return Ok(String::new());
    }
    let lower = agh_base::lower::to_lower(hostname);
    let parts: Vec<_> = lower
        .split(|c: char| c != '.' && !is_valid_host_outer_rune(c))
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(Error::Validation(format!(
            "normalizing {}: no valid parts",
            agh_base::quote::quote(hostname.as_bytes())
        )));
    }
    let mut name = parts.join("-");
    if name.ends_with('-') {
        name.pop();
    }

    Ok(name)
}
