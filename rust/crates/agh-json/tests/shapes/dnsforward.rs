use super::*;

#[derive(Clone, Debug, Default)]
pub struct JsonDnsConfig {
    pub upstreams: Option<GoSlice<String>>,
    pub upstreams_file: Option<String>,
    pub bootstraps: Option<GoSlice<String>>,
    pub fallbacks: Option<GoSlice<String>>,
    pub protection_enabled: Option<bool>,
    pub ratelimit: Option<u32>,
    pub ratelimit_subnet_len_ipv4: Option<usize>,
    pub ratelimit_subnet_len_ipv6: Option<usize>,
    pub upstream_timeout: Option<isize>,
    pub ratelimit_whitelist: Option<GoSlice<Addr>>,
    pub blocking_mode: Option<BlockingMode>,
    pub ednscs_enabled: Option<bool>,
    pub ednscs_use_custom: Option<bool>,
    pub dnssec_enabled: Option<bool>,
    pub disable_ipv6: Option<bool>,
    pub upstream_mode: Option<JsonUpstreamMode>,
    pub blocked_response_ttl: Option<u32>,
    pub cache_size: Option<u32>,
    pub cache_min_ttl: Option<u32>,
    pub cache_max_ttl: Option<u32>,
    pub cache_enabled: Option<bool>,
    pub cache_optimistic: Option<bool>,
    pub resolve_clients: Option<bool>,
    pub use_private_rdns: Option<bool>,
    pub local_ptr_upstreams: Option<GoSlice<String>>,
    pub blocking_ipv4: Addr,
    pub blocking_ipv6: Addr,
    pub disabled_until: Option<Time>,
    pub ednscs_custom_ip: Addr,
    pub default_local_ptr_upstreams: GoSlice<String>,
}

json_struct! {
    decode encode JsonDnsConfig = "dnsforward"."jsonDNSConfig" {
        upstreams: "upstream_dns",
        upstreams_file: "upstream_dns_file",
        bootstraps: "bootstrap_dns",
        fallbacks: "fallback_dns",
        protection_enabled: "protection_enabled",
        ratelimit: "ratelimit",
        ratelimit_subnet_len_ipv4: "ratelimit_subnet_len_ipv4",
        ratelimit_subnet_len_ipv6: "ratelimit_subnet_len_ipv6",
        upstream_timeout: "upstream_timeout",
        ratelimit_whitelist: "ratelimit_whitelist",
        blocking_mode: "blocking_mode",
        ednscs_enabled: "edns_cs_enabled",
        ednscs_use_custom: "edns_cs_use_custom",
        dnssec_enabled: "dnssec_enabled",
        disable_ipv6: "disable_ipv6",
        upstream_mode: "upstream_mode",
        blocked_response_ttl: "blocked_response_ttl",
        cache_size: "cache_size",
        cache_min_ttl: "cache_ttl_min",
        cache_max_ttl: "cache_ttl_max",
        cache_enabled: "cache_enabled",
        cache_optimistic: "cache_optimistic",
        resolve_clients: "resolve_clients",
        use_private_rdns: "use_private_ptr_resolvers",
        local_ptr_upstreams: "local_ptr_upstreams",
        blocking_ipv4: "blocking_ipv4",
        blocking_ipv6: "blocking_ipv6",
        disabled_until: "protection_disabled_until",
        ednscs_custom_ip: "edns_cs_custom_ip",
        default_local_ptr_upstreams: "default_local_ptr_upstreams" omitempty,
    }
}

#[derive(Clone, Debug, Default)]
pub struct UpstreamJson {
    pub upstreams: GoSlice<String>,
    pub bootstrap_dns: GoSlice<String>,
    pub fallback_dns: GoSlice<String>,
    pub private_upstreams: GoSlice<String>,
}

json_struct! {
    decode encode UpstreamJson = "dnsforward"."upstreamJSON" {
        upstreams: "upstream_dns",
        bootstrap_dns: "bootstrap_dns",
        fallback_dns: "fallback_dns",
        private_upstreams: "private_upstream",
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProtectionJson {
    pub enabled: bool,
    pub duration: usize,
}

json_struct! {
    decode encode ProtectionJson = "dnsforward"."protectionJSON" {
        enabled: "enabled",
        duration: "duration",
    }
}

#[derive(Clone, Debug, Default)]
pub struct AccessListJson {
    pub allowed_clients: GoSlice<String>,
    pub disallowed_clients: GoSlice<String>,
    pub blocked_hosts: GoSlice<String>,
}

json_struct! {
    decode encode AccessListJson = "dnsforward"."accessListJSON" {
        allowed_clients: "allowed_clients",
        disallowed_clients: "disallowed_clients",
        blocked_hosts: "blocked_hosts",
    }
}
