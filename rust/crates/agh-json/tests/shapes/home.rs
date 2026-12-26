use super::*;

#[derive(Clone, Debug, Default)]
pub struct TlsConfigStatus {
    pub subject: String,
    pub issuer: String,
    pub key_type: String,
    pub not_before: Time,
    pub not_after: Time,
    pub warning_validation: String,
    pub dns_names: GoSlice<String>,
    pub valid_cert: bool,
    pub valid_chain: bool,
    pub valid_key: bool,
    pub valid_pair: bool,
}

json_struct! {
    decode encode TlsConfigStatus = "home"."tlsConfigStatus" {
        subject: "subject" omitempty,
        issuer: "issuer" omitempty,
        key_type: "key_type" omitempty,
        not_before: "not_before",
        not_after: "not_after",
        warning_validation: "warning_validation" omitempty,
        dns_names: "dns_names",
        valid_cert: "valid_cert",
        valid_chain: "valid_chain",
        valid_key: "valid_key",
        valid_pair: "valid_pair",
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsConfigSettings {
    pub certificate_chain: String,
    pub certificate_path: String,
    pub dns_crypt_config_file: String,
    pub server_name: String,
    pub private_key: String,
    pub private_key_path: String,
    pub port_dns_crypt: u16,
    pub port_dns_over_quic: u16,
    pub port_dns_over_tls: u16,
    pub port_https: u16,
    pub enabled: bool,
    pub force_https: bool,
}

json_struct! {
    decode encode TlsConfigSettings = "home"."tlsConfigSettings" {
        certificate_chain: "certificate_chain",
        certificate_path: "certificate_path",
        dns_crypt_config_file: "dnscrypt_config_file",
        server_name: "server_name" omitempty,
        private_key: "private_key",
        private_key_path: "private_key_path",
        port_dns_crypt: "port_dnscrypt",
        port_dns_over_quic: "port_dns_over_quic" omitempty,
        port_dns_over_tls: "port_dns_over_tls" omitempty,
        port_https: "port_https" omitempty,
        enabled: "enabled",
        force_https: "force_https",
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsConfig {
    pub tls_config_status: Option<TlsConfigStatus>,
    pub tls_config_settings_ext: TlsConfigSettingsExt,
}

json_struct! {
    encode TlsConfig = "home"."tlsConfig" {
        embed tls_config_status,
        embed tls_config_settings_ext,
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsConfigSettingsExt {
    pub tls_config_settings: TlsConfigSettings,
    pub private_key_saved: bool,
    pub serve_plain_dns: NullBool,
}

json_struct! {
    decode encode TlsConfigSettingsExt = "home"."tlsConfigSettingsExt" {
        embed tls_config_settings,
        private_key_saved: "private_key_saved",
        serve_plain_dns: "serve_plain_dns",
    }
}

#[derive(Clone, Debug, Default)]
pub struct ClientJson {
    pub disallowed: Option<bool>,
    pub disallowed_rule: Option<String>,
    pub whois: Option<WhoisInfo>,
    pub safe_search_conf: Option<filtering::SafeSearchConfig>,
    pub schedule: Option<Weekly>,
    pub name: String,
    pub blocked_services: GoSlice<String>,
    pub ids: GoSlice<String>,
    pub tags: GoSlice<String>,
    pub upstreams: GoSlice<String>,
    pub filtering_enabled: bool,
    pub parental_enabled: bool,
    pub safe_browsing_enabled: bool,
    pub use_global_blocked_services: bool,
    pub use_global_settings: bool,
    pub ignore_query_log: NullBool,
    pub ignore_statistics: NullBool,
    pub upstreams_cache_size: u32,
    pub upstreams_cache_enabled: NullBool,
}

json_struct! {
    decode encode ClientJson = "home"."clientJSON" {
        disallowed: "disallowed" omitempty,
        disallowed_rule: "disallowed_rule" omitempty,
        whois: "whois_info" omitempty,
        safe_search_conf: "safe_search",
        schedule: "blocked_services_schedule",
        name: "name",
        blocked_services: "blocked_services",
        ids: "ids",
        tags: "tags",
        upstreams: "upstreams",
        filtering_enabled: "filtering_enabled",
        parental_enabled: "parental_enabled",
        safe_browsing_enabled: "safebrowsing_enabled",
        use_global_blocked_services: "use_global_blocked_services",
        use_global_settings: "use_global_settings",
        ignore_query_log: "ignore_querylog",
        ignore_statistics: "ignore_statistics",
        upstreams_cache_size: "upstreams_cache_size",
        upstreams_cache_enabled: "upstreams_cache_enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct UpdateJson {
    pub name: String,
    pub data: ClientJson,
}

json_struct! {
    decode encode UpdateJson = "home"."updateJSON" {
        name: "name",
        data: "data",
    }
}

#[derive(Clone, Debug, Default)]
pub struct SearchClientJson {
    pub id: String,
}

json_struct! {
    decode encode SearchClientJson = "home"."searchClientJSON" {
        id: "id",
    }
}

#[derive(Clone, Debug, Default)]
pub struct SearchQueryJson {
    pub clients: GoSlice<SearchClientJson>,
}

json_struct! {
    decode encode SearchQueryJson = "home"."searchQueryJSON" {
        clients: "clients",
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProfileJson {
    pub name: String,
    pub language: String,
    pub theme: Theme,
}

json_struct! {
    decode encode ProfileJson = "home"."profileJSON" {
        name: "name",
        language: "language",
        theme: "theme",
    }
}

#[derive(Clone, Debug, Default)]
pub struct LoginJson {
    pub name: String,
    pub password: String,
}

json_struct! {
    decode encode LoginJson = "home"."loginJSON" {
        name: "name",
        password: "password",
    }
}

#[derive(Clone, Debug, Default)]
pub struct CheckConfReqEnt {
    pub ip: Addr,
    pub port: u16,
    pub autofix: bool,
}

json_struct! {
    decode encode CheckConfReqEnt = "home"."checkConfReqEnt" {
        ip: "ip",
        port: "port",
        autofix: "autofix",
    }
}

#[derive(Clone, Debug, Default)]
pub struct CheckConfReq {
    pub web: CheckConfReqEnt,
    pub dns: CheckConfReqEnt,
    pub language: String,
    pub set_static_ip: bool,
}

json_struct! {
    decode encode CheckConfReq = "home"."checkConfReq" {
        web: "web",
        dns: "dns",
        language: "language",
        set_static_ip: "set_static_ip",
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyConfigReqEnt {
    pub ip: Addr,
    pub port: u16,
}

json_struct! {
    decode encode ApplyConfigReqEnt = "home"."applyConfigReqEnt" {
        ip: "ip",
        port: "port",
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyConfigReq {
    pub language: String,
    pub password: String,
    pub username: String,
    pub web: ApplyConfigReqEnt,
    pub dns: ApplyConfigReqEnt,
}

json_struct! {
    decode encode ApplyConfigReq = "home"."applyConfigReq" {
        language: "language",
        password: "password",
        username: "username",
        web: "web",
        dns: "dns",
    }
}

/// Go can't decode into the embedded pointer of [`TlsConfig`].
#[derive(Clone, Debug, Default)]
pub struct TlsConfigInput {
    pub status: Option<TlsConfigStatus>,
    pub settings: TlsConfigSettingsExt,
}

json_struct! {
    decode TlsConfigInput = "home"."tlsConfigInput" {
        status: "status",
        settings: "settings",
    }
}

impl Encode for TlsConfigInput {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        TlsConfig {
            tls_config_status: self.status.clone(),
            tls_config_settings_ext: self.settings.clone(),
        }
        .encode(out)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Recheck {
    pub recheck: bool,
}

json_struct! {
    decode encode Recheck = r#"struct { Recheck bool "json:\"recheck_now\"" }"# {
        recheck: "recheck_now",
    }
}
