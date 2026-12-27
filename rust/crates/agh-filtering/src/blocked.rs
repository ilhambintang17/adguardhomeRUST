//! Blocked services, `internal/filtering/blocked.go`.

use std::collections::HashMap;
use std::sync::LazyLock;

use agh_json::schedule::Weekly;
use agh_urlfilter::NetworkRule;

use crate::catalogue::{GROUPS, SERVICES};

/// The list ID of the rules of blocked services, `rulelist.IDBlockedService`.
const RULE_LIST_ID: u64 = u64::MAX - 1;

/// One service of the built-in catalogue.
#[derive(Debug)]
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub icon_svg: &'static str,
    pub group_id: &'static str,
    pub rules: &'static [&'static str],
}

/// All services of the catalogue, in the order of the API.
pub fn all_services() -> &'static [Service] {
    SERVICES
}

/// The IDs of the service groups, in the order of the API.
pub fn service_groups() -> &'static [&'static str] {
    GROUPS
}

/// The parsed rules by service ID.  Rules that don't parse are left out, as in
/// Go.
static RULES: LazyLock<HashMap<&'static str, Vec<NetworkRule>>> = LazyLock::new(|| {
    SERVICES
        .iter()
        .map(|s| {
            let rules = s
                .rules
                .iter()
                .filter_map(|text| NetworkRule::parse(text.as_bytes(), RULE_LIST_ID).ok())
                .collect();
            (s.id, rules)
        })
        .collect()
});

/// The rules of one blocked service in the settings of a request.
#[derive(Clone, Copy, Debug)]
pub struct ServiceEntry {
    /// The service ID, which is the `ServiceName` of results.
    pub name: &'static str,
    pub rules: &'static [NetworkRule],
}

/// Returns the entry of a known service.
pub fn service_entry(id: &str) -> Option<ServiceEntry> {
    RULES
        .get_key_value(id)
        .map(|(&name, rules)| ServiceEntry { name, rules })
}

/// The configuration of blocked services, global or of a client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockedServices {
    /// The schedule of the pauses: a service isn't blocked while it contains
    /// the current time.
    pub schedule: Weekly,
    pub ids: Vec<String>,
}

impl BlockedServices {
    /// Removes the unknown IDs and returns them, `FilterUnknownIDs`.
    pub fn filter_unknown_ids(&mut self) -> Vec<String> {
        let (known, unknown) = std::mem::take(&mut self.ids)
            .into_iter()
            .partition(|id| RULES.contains_key(id.as_str()));
        self.ids = known;

        unknown
    }

    /// `BlockedServices.Validate`.
    pub fn validate(&self) -> Result<(), agh_base::Error> {
        let errs: Vec<_> = self
            .ids
            .iter()
            .filter(|id| !RULES.contains_key(id.as_str()))
            .map(|id| format!("unknown blocked-service {}", agh_base::quote::quote(id)))
            .collect();
        if errs.is_empty() {
            return Ok(());
        }

        Err(agh_base::Error::msg(errs.join("\n")))
    }
}
