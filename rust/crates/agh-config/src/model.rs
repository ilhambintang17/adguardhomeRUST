//! The structure of `AdGuardHome.yaml`.  The order of the fields is the order
//! of the keys in the file.
//!
//! `Default` gives the zero values of Go; [`Config::default_config`] gives the
//! settings of a new installation.

use agh_base::ByteString;
use agh_base::duration::{DayDuration, Duration};
use agh_base::netip::{Addr, AddrPort, Prefix};
use agh_base::netutil;
use agh_json::schedule::Weekly;

use crate::codec::{ByteSize, Named, ToOut, Uid, UpstreamMode};
use crate::yaml::time::Timestamp;
use crate::yaml::{Construction, Constructor, Out, Target};

/// Declares a structure with its keys in the file.
macro_rules! yaml_struct {
    (
        $(#[$meta:meta])*
        $name:ident = $go:literal {
            $($(#[$fmeta:meta])* $field:ident: $ty:ty = $key:literal $($omit:ident)? $(=> $gt:literal)?,)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
        }

        impl Target for $name {
            fn type_name(&self) -> String {
                $go.to_owned()
            }

            fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
                c.structure(id, $go, |c, name, v| {
                    match name {
                        $($key => c.construct(v, yaml_struct!(@target &mut self.$field $(, $gt)?))?,)*
                        _ => return Ok(false),
                    };

                    Ok(true)
                })
            }
        }

        impl ToOut for $name {
            fn to_out(&self) -> Out {
                let mut fields = Vec::new();
                $(
                    if !(yaml_struct!(@omit $($omit)?) && self.$field.is_empty_value()) {
                        fields.push((Out::str($key), self.$field.to_out()));
                    }
                )*

                Out::Map(fields)
            }
        }
    };
    (@target $field:expr) => { $field };
    (@target $field:expr, $gt:literal) => { &mut Named($field, $gt) };
    (@omit) => { false };
    (@omit omitempty) => { true };
}

yaml_struct! {
    /// The `http` block.
    HttpConfig = "configmgr.HTTPConfig" {
        doh: Option<Box<DohConfig>> = "doh",
        pprof: Option<Box<PprofConfig>> = "pprof",
        address: AddrPort = "address",
        session_ttl: DayDuration = "session_ttl",
    }
}

yaml_struct! {
    DohConfig = "configmgr.DoHConfig" {
        routes: Vec<ByteString> = "routes",
        insecure_enabled: bool = "insecure_enabled",
    }
}

yaml_struct! {
    PprofConfig = "configmgr.HTTPPprofConfig" {
        port: u16 = "port",
        enabled: bool = "enabled",
    }
}

yaml_struct! {
    /// A user of the web interface.
    WebUser = "configmgr.WebUser" {
        name: ByteString = "name",
        password_hash: ByteString = "password",
    }
}

yaml_struct! {
    /// The `dns` block.
    DnsConfig = "configmgr.DNSConfig" {
        edns_client_subnet: Option<Box<EdnsClientSubnet>> = "edns_client_subnet",
        pending_requests: Option<Box<PendingRequests>> = "pending_requests",
        ipset_file: ByteString = "ipset_file",
        upstream_dns_file: ByteString = "upstream_dns_file",
        upstream_mode: UpstreamMode = "upstream_mode",
        bind_hosts: Vec<Addr> = "bind_hosts",
        ratelimit_whitelist: Vec<Addr> = "ratelimit_whitelist",
        dns64_prefixes: Vec<Prefix> = "dns64_prefixes",
        private_networks: Vec<netutil::Prefix> = "private_networks",
        trusted_proxies: Vec<netutil::Prefix> = "trusted_proxies",
        allowed_clients: Vec<ByteString> = "allowed_clients",
        blocked_hosts: Vec<ByteString> = "blocked_hosts",
        bogus_nxdomain: Vec<ByteString> = "bogus_nxdomain",
        bootstrap_dns: Vec<ByteString> = "bootstrap_dns",
        disallowed_clients: Vec<ByteString> = "disallowed_clients",
        fallback_dns: Vec<ByteString> = "fallback_dns",
        ipset: Vec<ByteString> = "ipset",
        local_ptr_upstreams: Vec<ByteString> = "local_ptr_upstreams",
        upstream_dns: Vec<ByteString> = "upstream_dns",
        cache_optimistic_answer_ttl: DayDuration = "cache_optimistic_answer_ttl",
        cache_optimistic_max_age: DayDuration = "cache_optimistic_max_age",
        fastest_timeout: DayDuration = "fastest_timeout",
        upstream_timeout: DayDuration = "upstream_timeout",
        max_goroutines: u64 = "max_goroutines" => "uint",
        ratelimit_subnet_len_ipv4: u64 = "ratelimit_subnet_len_ipv4" => "uint",
        ratelimit_subnet_len_ipv6: u64 = "ratelimit_subnet_len_ipv6" => "uint",
        cache_ttl_max: u32 = "cache_ttl_max",
        cache_ttl_min: u32 = "cache_ttl_min",
        cache_size: u32 = "cache_size",
        ratelimit: u32 = "ratelimit",
        port: u16 = "port",
        aaaa_disabled: bool = "aaaa_disabled",
        anonymize_client_ip: bool = "anonymize_client_ip",
        bootstrap_prefer_ipv6: bool = "bootstrap_prefer_ipv6",
        cache_enabled: bool = "cache_enabled",
        cache_optimistic: bool = "cache_optimistic",
        enable_dnssec: bool = "enable_dnssec",
        handle_ddr: bool = "handle_ddr",
        hostsfile_enabled: bool = "hostsfile_enabled",
        refuse_any: bool = "refuse_any",
        serve_http3: bool = "serve_http3",
        serve_plain_dns: bool = "serve_plain_dns",
        use_dns64: bool = "use_dns64",
        use_http3_upstreams: bool = "use_http3_upstreams",
        use_private_ptr_resolvers: bool = "use_private_ptr_resolvers",
    }
}

yaml_struct! {
    EdnsClientSubnet = "configmgr.EDNSClientSubnet" {
        custom_ip: Addr = "custom_ip",
        enabled: bool = "enabled",
        use_custom: bool = "use_custom",
    }
}

yaml_struct! {
    PendingRequests = "configmgr.PendingRequests" {
        enabled: bool = "enabled",
    }
}

yaml_struct! {
    /// The `tls` block.
    TlsConfig = "configmgr.TLSConfig" {
        certificate_chain: ByteString = "certificate_chain",
        certificate_path: ByteString = "certificate_path",
        dnscrypt_config_file: ByteString = "dnscrypt_config_file",
        server_name: ByteString = "server_name",
        private_key: ByteString = "private_key",
        private_key_path: ByteString = "private_key_path",
        override_tls_ciphers: Vec<ByteString> = "override_tls_ciphers" omitempty,
        port_dnscrypt: u16 = "port_dnscrypt",
        port_dns_over_quic: u16 = "port_dns_over_quic",
        port_dns_over_tls: u16 = "port_dns_over_tls",
        port_https: u16 = "port_https",
        enabled: bool = "enabled",
        force_https: bool = "force_https",
        strict_sni_check: bool = "strict_sni_check",
    }
}

yaml_struct! {
    /// The `querylog` block.
    QueryLogConfig = "configmgr.QueryLogConfig" {
        dir_path: ByteString = "dir_path",
        ignored: Vec<ByteString> = "ignored",
        interval: DayDuration = "interval",
        size_memory: u64 = "size_memory" => "uint",
        enabled: bool = "enabled",
        file_enabled: bool = "file_enabled",
        ignored_enabled: bool = "ignored_enabled",
    }
}

yaml_struct! {
    /// The `statistics` block.
    StatsConfig = "configmgr.StatsConfig" {
        dir_path: ByteString = "dir_path",
        ignored: Vec<ByteString> = "ignored",
        interval: DayDuration = "interval",
        enabled: bool = "enabled",
        ignored_enabled: bool = "ignored_enabled",
    }
}

yaml_struct! {
    /// A rule list of `filters` or `whitelist_filters`.
    Filter = "filtering.FilterYAML" {
        enabled: bool = "enabled",
        url: ByteString = "url",
        name: ByteString = "name",
        uid: Uid = "uid",
        id: u64 = "id" => "rules.ListID",
    }
}

yaml_struct! {
    /// The `dhcp` block.
    DhcpConfig = "configmgr.DHCPConfig" {
        dhcpv4: Option<Box<Dhcpv4Config>> = "dhcpv4",
        dhcpv6: Option<Box<Dhcpv6Config>> = "dhcpv6",
        interface_name: ByteString = "interface_name",
        local_domain_name: ByteString = "local_domain_name",
        enabled: bool = "enabled",
    }
}

yaml_struct! {
    Dhcpv4Config = "configmgr.DHCPv4Config" {
        gateway_ip: Addr = "gateway_ip",
        range_start: Addr = "range_start",
        range_end: Addr = "range_end",
        subnet_mask: Addr = "subnet_mask",
        options: Vec<ByteString> = "options",
        icmp_timeout_msec: u32 = "icmp_timeout_msec",
        lease_duration: u32 = "lease_duration",
    }
}

yaml_struct! {
    Dhcpv6Config = "configmgr.DHCPv6Config" {
        range_start: Addr = "range_start",
        lease_duration: u32 = "lease_duration",
        ra_slaac_only: bool = "ra_slaac_only",
        ra_allow_slaac: bool = "ra_allow_slaac",
    }
}

yaml_struct! {
    /// The `filtering` block.
    FilteringConfig = "configmgr.FilteringConfig" {
        blocking_ipv4: Addr = "blocking_ipv4",
        blocking_ipv6: Addr = "blocking_ipv6",
        blocked_services: Option<Box<BlockedServices>> = "blocked_services",
        protection_disabled_until: Option<Timestamp> = "protection_disabled_until",
        safe_search: Option<Box<SafeSearch>> = "safe_search",
        blocking_mode: ByteString = "blocking_mode",
        parental_block_host: ByteString = "parental_block_host",
        safebrowsing_block_host: ByteString = "safebrowsing_block_host",
        rewrites: Vec<Option<Box<LegacyRewrite>>> = "rewrites",
        safe_fs_patterns: Vec<ByteString> = "safe_fs_patterns",
        max_http_size: ByteSize = "max_http_size",
        cache_time: u64 = "cache_time" => "uint",
        parental_cache_size: u64 = "parental_cache_size" => "uint",
        safebrowsing_cache_size: u64 = "safebrowsing_cache_size" => "uint",
        safesearch_cache_size: u64 = "safesearch_cache_size" => "uint",
        blocked_response_ttl: u32 = "blocked_response_ttl",
        filters_update_interval: u32 = "filters_update_interval",
        filtering_enabled: bool = "filtering_enabled",
        parental_enabled: bool = "parental_enabled",
        protection_enabled: bool = "protection_enabled",
        rewrites_enabled: bool = "rewrites_enabled",
        safebrowsing_enabled: bool = "safebrowsing_enabled",
    }
}

yaml_struct! {
    BlockedServices = "configmgr.BlockedServices" {
        schedule: Option<Box<Weekly>> = "schedule",
        ids: Vec<ByteString> = "ids",
    }
}

yaml_struct! {
    SafeSearch = "configmgr.SafeSearch" {
        enabled: bool = "enabled",
        bing: bool = "bing",
        duckduckgo: bool = "duckduckgo",
        ecosia: bool = "ecosia",
        google: bool = "google",
        pixabay: bool = "pixabay",
        yandex: bool = "yandex",
        youtube: bool = "youtube",
    }
}

yaml_struct! {
    LegacyRewrite = "configmgr.LegacyRewrite" {
        answer: ByteString = "answer",
        domain: ByteString = "domain",
        enabled: bool = "enabled",
    }
}

yaml_struct! {
    /// The `clients` block.
    ClientsConfig = "configmgr.ClientsConfig" {
        runtime_sources: Option<Box<ClientSources>> = "runtime_sources",
        persistent: Vec<Option<Box<Client>>> = "persistent",
    }
}

yaml_struct! {
    ClientSources = "configmgr.ClientSourcesConfig" {
        arp: bool = "arp",
        dhcp: bool = "dhcp",
        hosts: bool = "hosts",
        rdns: bool = "rdns",
        whois: bool = "whois",
    }
}

yaml_struct! {
    /// A persistent client.
    Client = "configmgr.Client" {
        blocked_services: Option<Box<BlockedServices>> = "blocked_services",
        safe_search: Option<Box<SafeSearch>> = "safe_search",
        name: ByteString = "name",
        ids: Vec<ByteString> = "ids",
        tags: Vec<ByteString> = "tags",
        upstreams: Vec<ByteString> = "upstreams",
        uid: Uid = "uid",
        upstreams_cache_size: ByteSize = "upstreams_cache_size",
        filtering_enabled: bool = "filtering_enabled",
        ignore_querylog: bool = "ignore_querylog",
        ignore_statistics: bool = "ignore_statistics",
        parental_enabled: bool = "parental_enabled",
        safebrowsing_enabled: bool = "safebrowsing_enabled",
        upstreams_cache_enabled: bool = "upstreams_cache_enabled",
        use_global_blocked_services: bool = "use_global_blocked_services",
        use_global_settings: bool = "use_global_settings",
    }
}

yaml_struct! {
    /// The `log` block.
    LogConfig = "configmgr.LogConfig" {
        file: ByteString = "file",
        max_age: i64 = "max_age",
        max_backups: i64 = "max_backups",
        max_size: i64 = "max_size",
        compress: bool = "compress",
        enabled: bool = "enabled",
        local_time: bool = "local_time",
        verbose: bool = "verbose",
    }
}

yaml_struct! {
    /// The `os` block.
    OsConfig = "configmgr.OSConfig" {
        group: ByteString = "group",
        user: ByteString = "user",
        rlimit_nofile: u64 = "rlimit_nofile",
    }
}

yaml_struct! {
    /// The whole configuration file.
    Config = "home.configuration" {
        http: HttpConfig = "http",
        users: Users = "users",
        auth_attempts: u64 = "auth_attempts" => "uint",
        block_auth_min: u64 = "block_auth_min" => "uint",
        http_proxy: ByteString = "http_proxy",
        language: ByteString = "language",
        theme: ByteString = "theme",
        dns: DnsConfig = "dns",
        tls: TlsConfig = "tls",
        querylog: QueryLogConfig = "querylog",
        statistics: StatsConfig = "statistics",
        filters: Vec<Filter> = "filters",
        whitelist_filters: Vec<Filter> = "whitelist_filters",
        user_rules: Vec<ByteString> = "user_rules",
        dhcp: Option<Box<DhcpConfig>> = "dhcp",
        filtering: Option<Box<FilteringConfig>> = "filtering",
        clients: Option<Box<ClientsConfig>> = "clients",
        log: Option<Box<LogConfig>> = "log",
        os: Option<Box<OsConfig>> = "os",
        schema_version: u64 = "schema_version" => "uint",
        unsafe_use_custom_update_index_url: bool = "unsafe_use_custom_update_index_url" omitempty,
    }
}

/// The users of the web interface, `configmgr.WebUsers`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Users(pub Vec<Option<Box<WebUser>>>);

impl Target for Users {
    fn type_name(&self) -> String {
        "configmgr.WebUsers".to_owned()
    }

    fn null(&mut self) -> bool {
        self.0.clear();

        true
    }

    fn sequence(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        self.0.sequence(c, id)
    }
}

impl ToOut for Users {
    fn to_out(&self) -> Out {
        self.0.to_out()
    }
}

fn strings(items: &[&str]) -> Vec<ByteString> {
    items.iter().map(|&s| ByteString::from(s)).collect()
}

fn boxed<T>(v: T) -> Option<Box<T>> {
    Some(Box::new(v))
}

fn days(d: i64) -> DayDuration {
    DayDuration(Duration(Duration::DAY.0 * d))
}

fn duration(unit: Duration, n: i64) -> DayDuration {
    DayDuration(Duration(unit.0 * n))
}

impl Config {
    /// The settings of a new installation, the `config` variable of
    /// `internal/home`.
    pub fn default_config() -> Self {
        let prefix = |s: &str| netutil::Prefix(Prefix::parse(s).unwrap_or_default());
        let filter = |id, enabled, url: &str, name: &str| Filter {
            enabled,
            url: ByteString::from(url),
            name: ByteString::from(name),
            uid: Uid::default(),
            id,
        };

        Self {
            http: HttpConfig {
                doh: boxed(DohConfig {
                    routes: strings(&[
                        "GET /dns-query",
                        "POST /dns-query",
                        "GET /dns-query/{ClientID}",
                        "POST /dns-query/{ClientID}",
                    ]),
                    insecure_enabled: false,
                }),
                pprof: boxed(PprofConfig {
                    port: 6060,
                    enabled: false,
                }),
                address: AddrPort::parse("0.0.0.0:3000").unwrap_or_default(),
                session_ttl: days(30),
            },
            auth_attempts: 5,
            block_auth_min: 15,
            theme: ByteString::from("auto"),
            dns: DnsConfig {
                edns_client_subnet: boxed(EdnsClientSubnet::default()),
                pending_requests: boxed(PendingRequests { enabled: true }),
                upstream_mode: UpstreamMode(ByteString::from(UpstreamMode::LOAD_BALANCE)),
                bind_hosts: vec![Addr::parse("0.0.0.0").unwrap_or_default()],
                trusted_proxies: vec![prefix("127.0.0.0/8"), prefix("::1/128")],
                cache_optimistic_answer_ttl: duration(Duration::SECOND, 30),
                cache_optimistic_max_age: duration(Duration::HOUR, 12),
                fastest_timeout: duration(Duration::SECOND, 1),
                upstream_timeout: duration(Duration::SECOND, 10),
                max_goroutines: 300,
                ratelimit_subnet_len_ipv4: 24,
                ratelimit_subnet_len_ipv6: 56,
                cache_size: 4 * 1024 * 1024,
                ratelimit: 20,
                port: 53,
                cache_enabled: true,
                enable_dnssec: true,
                handle_ddr: true,
                hostsfile_enabled: true,
                refuse_any: true,
                serve_plain_dns: true,
                use_private_ptr_resolvers: true,
                ..DnsConfig::default()
            },
            tls: TlsConfig {
                port_https: 443,
                port_dns_over_tls: 853,
                port_dns_over_quic: 853,
                ..TlsConfig::default()
            },
            querylog: QueryLogConfig {
                interval: days(90),
                size_memory: 1000,
                enabled: true,
                file_enabled: true,
                ..QueryLogConfig::default()
            },
            statistics: StatsConfig {
                interval: days(1),
                enabled: true,
                ..StatsConfig::default()
            },
            filters: vec![
                filter(
                    1,
                    true,
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
                    "AdGuard DNS filter",
                ),
                filter(
                    2,
                    false,
                    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt",
                    "AdAway Default Blocklist",
                ),
            ],
            filtering: boxed(FilteringConfig {
                blocked_services: boxed(BlockedServices {
                    schedule: boxed(Weekly::empty()),
                    ids: Vec::new(),
                }),
                safe_search: boxed(SafeSearch {
                    enabled: false,
                    bing: true,
                    duckduckgo: true,
                    ecosia: true,
                    google: true,
                    pixabay: true,
                    yandex: true,
                    youtube: true,
                }),
                blocking_mode: ByteString::from("default"),
                parental_block_host: ByteString::from("family-block.dns.adguard.com"),
                safebrowsing_block_host: ByteString::from("standard-block.dns.adguard.com"),
                max_http_size: ByteSize(256 << 20),
                cache_time: 30,
                parental_cache_size: 1 << 20,
                safebrowsing_cache_size: 1 << 20,
                safesearch_cache_size: 1 << 20,
                blocked_response_ttl: 10,
                filters_update_interval: 24,
                filtering_enabled: true,
                protection_enabled: true,
                rewrites_enabled: true,
                ..FilteringConfig::default()
            }),
            dhcp: boxed(DhcpConfig {
                dhcpv4: boxed(Dhcpv4Config {
                    icmp_timeout_msec: 1000,
                    lease_duration: 86_400,
                    ..Dhcpv4Config::default()
                }),
                dhcpv6: boxed(Dhcpv6Config {
                    lease_duration: 86_400,
                    ..Dhcpv6Config::default()
                }),
                local_domain_name: ByteString::from("lan"),
                ..DhcpConfig::default()
            }),
            clients: boxed(ClientsConfig {
                runtime_sources: boxed(ClientSources {
                    arp: true,
                    dhcp: true,
                    hosts: true,
                    rdns: true,
                    whois: true,
                }),
                persistent: Vec::new(),
            }),
            os: boxed(OsConfig::default()),
            schema_version: crate::LAST_SCHEMA_VERSION.into(),
            ..Self::default()
        }
    }

    /// Returns the file as the Go version writes it.
    pub fn to_yaml(&self) -> Vec<u8> {
        crate::yaml::encode(&self.to_out())
    }
}
