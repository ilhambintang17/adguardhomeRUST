//! The settings that the API reads and changes: protection, blocking, rewrites,
//! blocked services, safe search, safe browsing, and parental control, the
//! handlers of `internal/filtering` without the HTTP layer.

use std::time::SystemTime;

use agh_base::netip::Addr;

use crate::blocked::BlockedServices;
use crate::dnsfilter::{BlockingMode, DnsFilter};
use crate::lists::ListError;
use crate::result::FilterResult;
use crate::rewrites::LegacyRewrite;
use crate::safesearch::SafeSearchConfig;

const DEFAULT_SAFE_BROWSING_HOST: &str = "standard-block.dns.adguard.com";
const DEFAULT_PARENTAL_HOST: &str = "family-block.dns.adguard.com";

fn bad(msg: impl std::fmt::Display) -> ListError {
    ListError::BadRequest(msg.to_string())
}

impl DnsFilter {
    /// Whether protection is on and until when it is off.
    pub fn protection_status(&self) -> (bool, Option<SystemTime>) {
        let conf = self.conf.read();

        (conf.protection_enabled, conf.protection_disabled_until)
    }

    pub fn set_protection_status(&self, enabled: bool, disabled_until: Option<SystemTime>) {
        let mut conf = self.conf.write();
        conf.protection_enabled = enabled;
        conf.protection_disabled_until = disabled_until;
    }

    pub fn set_protection_enabled(&self, enabled: bool) {
        self.conf.write().protection_enabled = enabled;
    }

    /// The blocking mode and the addresses of the `custom_ip` mode.
    pub fn blocking_mode(&self) -> (BlockingMode, Addr, Addr) {
        let conf = self.conf.read();

        (
            conf.blocking_mode,
            conf.blocking_ipv4.clone(),
            conf.blocking_ipv6.clone(),
        )
    }

    /// Sets the mode.  The addresses are stored only for `custom_ip`.
    pub fn set_blocking_mode(&self, mode: BlockingMode, ipv4: Addr, ipv6: Addr) {
        let mut conf = self.conf.write();
        conf.blocking_mode = mode;
        if mode == BlockingMode::CustomIp {
            conf.blocking_ipv4 = ipv4;
            conf.blocking_ipv6 = ipv6;
        }
    }

    pub fn blocked_response_ttl(&self) -> u32 {
        self.conf.read().blocked_response_ttl
    }

    pub fn set_blocked_response_ttl(&self, ttl: u32) {
        self.conf.write().blocked_response_ttl = ttl;
    }

    /// The host that answers for hosts blocked by safe browsing.
    pub fn safe_browsing_block_host(&self) -> String {
        let conf = self.conf.read();
        if conf.safe_browsing_block_host.is_empty() {
            DEFAULT_SAFE_BROWSING_HOST.to_owned()
        } else {
            conf.safe_browsing_block_host.clone()
        }
    }

    /// The host that answers for hosts blocked by parental control.
    pub fn parental_block_host(&self) -> String {
        let conf = self.conf.read();
        if conf.parental_block_host.is_empty() {
            DEFAULT_PARENTAL_HOST.to_owned()
        } else {
            conf.parental_block_host.clone()
        }
    }

    pub fn safe_browsing_enabled(&self) -> bool {
        self.conf.read().safe_browsing_enabled
    }

    pub fn set_safe_browsing_enabled(&self, enabled: bool) {
        self.conf.write().safe_browsing_enabled = enabled;
    }

    pub fn parental_enabled(&self) -> bool {
        self.conf.read().parental_enabled
    }

    pub fn set_parental_enabled(&self, enabled: bool) {
        self.conf.write().parental_enabled = enabled;
    }

    pub fn rewrites(&self) -> Vec<LegacyRewrite> {
        self.conf.read().rewrites.clone()
    }

    /// The `rewrite/add` operation.
    pub fn add_rewrite(&self, mut entry: LegacyRewrite) -> Result<(), ListError> {
        entry
            .normalize()
            .map_err(|err| bad(format!("normalizing: {err}")))?;
        self.conf.write().rewrites.push(entry);

        Ok(())
    }

    /// The `rewrite/delete` operation: removes the entries with this domain and
    /// answer, compared as they are.
    pub fn delete_rewrite(&self, domain: &str, answer: &str) {
        self.conf
            .write()
            .rewrites
            .retain(|r| r.domain != domain || r.answer != answer);
    }

    /// The `rewrite/update` operation.  `enabled` of the update is kept from the
    /// target when it is `None`.
    pub fn update_rewrite(
        &self,
        target: (&str, &str),
        domain: &str,
        answer: &str,
        enabled: Option<bool>,
    ) -> Result<(), ListError> {
        let mut entry = LegacyRewrite::new(domain, answer, false);
        entry
            .normalize()
            .map_err(|err| bad(format!("normalizing: {err}")))?;

        let mut conf = self.conf.write();
        let Some(i) = conf
            .rewrites
            .iter()
            .position(|r| r.domain == target.0 && r.answer == target.1)
        else {
            return Err(bad("target rule not found"));
        };
        entry.enabled = enabled.unwrap_or(conf.rewrites[i].enabled);
        conf.rewrites[i] = entry;

        Ok(())
    }

    pub fn rewrites_enabled(&self) -> bool {
        self.conf.read().rewrites_enabled
    }

    pub fn set_rewrites_enabled(&self, enabled: bool) {
        self.conf.write().rewrites_enabled = enabled;
    }

    pub fn blocked_services(&self) -> Option<BlockedServices> {
        self.conf.read().blocked_services.clone()
    }

    /// The `blocked_services/update` operation.
    pub fn set_blocked_services(&self, services: BlockedServices) -> Result<(), ListError> {
        services
            .validate()
            .map_err(|err| ListError::Unprocessable(format!("validating: {err}")))?;
        self.conf.write().blocked_services = Some(services);

        Ok(())
    }

    /// The `check_host` operation: the result for a host with filtering and
    /// protection on.  `client` is an address, a ClientID, or empty.
    pub async fn check_host_as(
        &self,
        host: &str,
        qtype: u16,
        client: &str,
    ) -> Result<FilterResult, ListError> {
        let mut setts = self.settings();
        setts.filtering_enabled = true;
        setts.protection_enabled = true;
        match Addr::try_parse(client.as_bytes()) {
            Some(addr) => self.apply_additional_filtering(&addr, "", &mut setts),
            None if !client.is_empty() => {
                self.apply_additional_filtering(&Addr::default(), client, &mut setts);
            }
            None => self.apply_blocked_services(&mut setts),
        }

        self.check_host(host, qtype, &setts).await.map_err(|err| {
            ListError::Internal(format!("couldn't apply filtering: {host}: {err}"))
        })
    }

    pub fn safe_search_config(&self) -> SafeSearchConfig {
        self.conf.read().safe_search_conf.clone()
    }

    /// The `safesearch/settings` operation.
    pub fn set_safe_search_config(&self, conf: SafeSearchConfig) -> Result<(), ListError> {
        if let Some(safe_search) = self.safe_search() {
            safe_search
                .update(&conf)
                .map_err(|err| bad(format!("updating: {err}")))?;
        }
        self.conf.write().safe_search_conf = conf;

        Ok(())
    }
}
