# Matriks fitur

Dibuat oleh `rust/tools/features.py`. Jangan diedit tangan: tandai baris di `rust/features.done`.

**3 dari 447 baris selesai.**


## Route HTTP (0/73)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `http:GET:/control/dhcp/status` | internal/dhcpd/http_unix.go | app-cases: 28 | belum |
| `http:GET:/control/dhcp/interfaces` | internal/dhcpd/http_unix.go | - | belum |
| `http:POST:/control/dhcp/set_config` | internal/dhcpd/http_unix.go | app-cases: 19 | belum |
| `http:POST:/control/dhcp/find_active_dhcp` | internal/dhcpd/http_unix.go | app-cases: 12 | belum |
| `http:POST:/control/dhcp/add_static_lease` | internal/dhcpd/http_unix.go | app-cases: 19 | belum |
| `http:POST:/control/dhcp/remove_static_lease` | internal/dhcpd/http_unix.go | app-cases: 12 | belum |
| `http:POST:/control/dhcp/update_static_lease` | internal/dhcpd/http_unix.go | app-cases: 13 | belum |
| `http:POST:/control/dhcp/reset` | internal/dhcpd/http_unix.go | app-cases: 5 | belum |
| `http:POST:/control/dhcp/reset_leases` | internal/dhcpd/http_unix.go | app-cases: 4 | belum |
| `http:GET:/control/dns_info` | internal/dnsforward/http.go | app-cases: 74 | belum |
| `http:POST:/control/dns_config` | internal/dnsforward/http.go | app-cases: 76 | belum |
| `http:POST:/control/test_upstream_dns` | internal/dnsforward/http.go | app-cases: 17 | belum |
| `http:POST:/control/protection` | internal/dnsforward/http.go | app-cases: 14 | belum |
| `http:GET:/control/access/list` | internal/dnsforward/http.go | app-cases: 12 | belum |
| `http:POST:/control/access/set` | internal/dnsforward/http.go | app-cases: 18 | belum |
| `http:POST:/control/cache_clear` | internal/dnsforward/http.go | app-cases: 5 | belum |
| `http:PUT:/control/safebrowsing` | internal/filtering/http.go | app-cases: 5 | belum |
| `http:POST:/control/safebrowsing/enable` | internal/filtering/http.go | app-cases: 4 | belum |
| `http:POST:/control/safebrowsing/disable` | internal/filtering/http.go | app-cases: 4 | belum |
| `http:GET:/control/safebrowsing/status` | internal/filtering/http.go | app-cases: 9 | belum |
| `http:PUT:/control/parental` | internal/filtering/http.go | app-cases: 5 | belum |
| `http:POST:/control/parental/enable` | internal/filtering/http.go | app-cases: 4 | belum |
| `http:POST:/control/parental/disable` | internal/filtering/http.go | app-cases: 4 | belum |
| `http:GET:/control/parental/status` | internal/filtering/http.go | app-cases: 9 | belum |
| `http:GET:/control/safesearch/status` | internal/filtering/http.go | app-cases: 5 | belum |
| `http:PUT:/control/safesearch/settings` | internal/filtering/http.go | app-cases: 13 | belum |
| `http:GET:/control/rewrite/list` | internal/filtering/http.go | app-cases: 6 | belum |
| `http:GET:/control/rewrite/settings` | internal/filtering/http.go | app-cases: 7 | belum |
| `http:POST:/control/rewrite/add` | internal/filtering/http.go | app-cases: 23 | belum |
| `http:POST:/control/rewrite/delete` | internal/filtering/http.go | app-cases: 12 | belum |
| `http:PUT:/control/rewrite/settings/update` | internal/filtering/http.go | app-cases: 13 | belum |
| `http:PUT:/control/rewrite/update` | internal/filtering/http.go | app-cases: 12 | belum |
| `http:GET:/control/blocked_services/all` | internal/filtering/http.go | app-cases: 4 | belum |
| `http:GET:/control/blocked_services/get` | internal/filtering/http.go | app-cases: 15 | belum |
| `http:PUT:/control/blocked_services/update` | internal/filtering/http.go | app-cases: 21 | belum |
| `http:GET:/control/filtering/status` | internal/filtering/http.go | app-cases: 8 | belum |
| `http:POST:/control/filtering/config` | internal/filtering/http.go | app-cases: 16 | belum |
| `http:POST:/control/filtering/add_url` | internal/filtering/http.go | app-cases: 23 | belum |
| `http:POST:/control/filtering/remove_url` | internal/filtering/http.go | app-cases: 13 | belum |
| `http:POST:/control/filtering/set_url` | internal/filtering/http.go | app-cases: 16 | belum |
| `http:POST:/control/filtering/refresh` | internal/filtering/http.go | app-cases: 12 | belum |
| `http:POST:/control/filtering/set_rules` | internal/filtering/http.go | app-cases: 12 | belum |
| `http:GET:/control/filtering/check_host` | internal/filtering/http.go | app-cases: 189 | belum |
| `http:POST:/control/login` | internal/home/authhttp.go | app-cases: 12 | belum |
| `http:GET:/control/logout` | internal/home/authhttp.go | app-cases: 2 | belum |
| `http:GET:/control/clients` | internal/home/clientshttp.go | app-cases: 7 | belum |
| `http:POST:/control/clients/add` | internal/home/clientshttp.go | app-cases: 30 | belum |
| `http:POST:/control/clients/delete` | internal/home/clientshttp.go | app-cases: 14 | belum |
| `http:POST:/control/clients/update` | internal/home/clientshttp.go | app-cases: 16 | belum |
| `http:POST:/control/clients/search` | internal/home/clientshttp.go | app-cases: 14 | belum |
| `http:GET:/control/tls/status` | internal/home/control.go | app-cases: 5 | belum |
| `http:POST:/control/tls/configure` | internal/home/control.go | app-cases: 11 | belum |
| `http:POST:/control/tls/validate` | internal/home/control.go | app-cases: 30 | belum |
| `http:ANY:/control/version.json` | internal/home/control.go | app-cases: 4 | belum |
| `http:POST:/control/update` | internal/home/control.go | - | belum |
| `http:GET:/control/status` | internal/home/control.go | app-cases: 9 | belum |
| `http:GET:/control/profile` | internal/home/control.go | app-cases: 11 | belum |
| `http:PUT:/control/profile/update` | internal/home/control.go | app-cases: 17 | belum |
| `http:ANY:/apple/doh.mobileconfig` | internal/home/control.go | app-cases: 12 | belum |
| `http:ANY:/apple/dot.mobileconfig` | internal/home/control.go | app-cases: 12 | belum |
| `http:GET:/control/install/get_addresses` | internal/home/controlinstall.go | app-cases: 1 | belum |
| `http:ANY:/control/install/check_config` | internal/home/controlinstall.go | app-cases: 1 | belum |
| `http:ANY:/control/install/configure` | internal/home/controlinstall.go | - | belum |
| `http:ANY:/` | internal/home/web.go | app-cases: 2 | belum |
| `http:ANY:/install.html` | internal/home/web.go | app-cases: 2 | belum |
| `http:GET:/control/querylog` | internal/querylog/http.go | app-cases: 20 | belum |
| `http:POST:/control/querylog_clear` | internal/querylog/http.go | app-cases: 4 | belum |
| `http:GET:/control/querylog/config` | internal/querylog/http.go | app-cases: 18 | belum |
| `http:PUT:/control/querylog/config/update` | internal/querylog/http.go | app-cases: 24 | belum |
| `http:GET:/control/stats` | internal/stats/http.go | app-cases: 12 | belum |
| `http:POST:/control/stats_reset` | internal/stats/http.go | app-cases: 4 | belum |
| `http:GET:/control/stats/config` | internal/stats/http.go | app-cases: 16 | belum |
| `http:PUT:/control/stats/config/update` | internal/stats/http.go | app-cases: 22 | belum |

## Flag CLI (0/15)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `cli:--help` | `-h` Print this help. | - | belum |
| `cli:--config` | `-c` Path to the config file. | - | belum |
| `cli:--work-dir` | `-w` Path to the working directory. | - | belum |
| `cli:--web-addr` | Address to serve the web UI on, in the host:port format. | - | belum |
| `cli:--service` | `-s` Service control action: status, install (as a service),  uninstall (as a service), start, stop, restart, reload (configuration). | - | belum |
| `cli:--logfile` | `-l` Path to log file.  If empty, write to stdout;  if  , write to system log. | - | belum |
| `cli:--pidfile` | Path to a file where PID is stored. | - | belum |
| `cli:--check-config` | Check configuration and exit. | - | belum |
| `cli:--no-check-update` | Don't check for updates. | - | belum |
| `cli:--update` | Update the current binary and restart the service in case it's installed. | - | belum |
| `cli:--local-frontend` | Use local frontend directories. | - | belum |
| `cli:--verbose` | `-v` Enable verbose output. | - | belum |
| `cli:--glinet` | Run in GL-Inet compatibility mode. | - | belum |
| `cli:--no-permcheck` | Skip checking and migration of permissions  of security-sensitive files. | - | belum |
| `cli:--version` | Show the version and exit.  Show more detailed version description with -v. | - | belum |

## Kunci config (0/195)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `config:ClientsConfig.runtime_sources` | clients.go | - | belum |
| `config:ClientsConfig.persistent` | clients.go | - | belum |
| `config:ClientSourcesConfig.arp` | clients.go | - | belum |
| `config:ClientSourcesConfig.dhcp` | clients.go | - | belum |
| `config:ClientSourcesConfig.hosts` | clients.go | - | belum |
| `config:ClientSourcesConfig.rdns` | clients.go | - | belum |
| `config:ClientSourcesConfig.whois` | clients.go | - | belum |
| `config:Client.blocked_services` | clients.go | - | belum |
| `config:Client.safe_search` | clients.go | - | belum |
| `config:Client.name` | clients.go | - | belum |
| `config:Client.ids` | clients.go | - | belum |
| `config:Client.tags` | clients.go | - | belum |
| `config:Client.upstreams` | clients.go | - | belum |
| `config:Client.uid` | clients.go | - | belum |
| `config:Client.upstreams_cache_size` | clients.go | - | belum |
| `config:Client.filtering_enabled` | clients.go | - | belum |
| `config:Client.ignore_querylog` | clients.go | - | belum |
| `config:Client.ignore_statistics` | clients.go | - | belum |
| `config:Client.parental_enabled` | clients.go | - | belum |
| `config:Client.safebrowsing_enabled` | clients.go | - | belum |
| `config:Client.upstreams_cache_enabled` | clients.go | - | belum |
| `config:Client.use_global_blocked_services` | clients.go | - | belum |
| `config:Client.use_global_settings` | clients.go | - | belum |
| `config:Config.clients` | config.go | - | belum |
| `config:Config.dhcp` | config.go | - | belum |
| `config:Config.dns` | config.go | - | belum |
| `config:Config.filtering` | config.go | - | belum |
| `config:Config.http` | config.go | - | belum |
| `config:Config.log` | config.go | - | belum |
| `config:Config.querylog` | config.go | - | belum |
| `config:Config.os` | config.go | - | belum |
| `config:Config.statistics` | config.go | - | belum |
| `config:Config.tls` | config.go | - | belum |
| `config:Config.http_proxy` | config.go | - | belum |
| `config:Config.language` | config.go | - | belum |
| `config:Config.theme` | config.go | - | belum |
| `config:Config.filters` | config.go | - | belum |
| `config:Config.user_rules` | config.go | - | belum |
| `config:Config.users` | config.go | - | belum |
| `config:Config.whitelist_filters` | config.go | - | belum |
| `config:Config.auth_attempts` | config.go | - | belum |
| `config:Config.block_auth_min` | config.go | - | belum |
| `config:Config.schema_version` | config.go | - | belum |
| `config:Config.unsafe_use_custom_update_index_url` | config.go | - | belum |
| `config:DHCPConfig.dhcpv4` | dhcp.go | - | belum |
| `config:DHCPConfig.dhcpv6` | dhcp.go | - | belum |
| `config:DHCPConfig.interface_name` | dhcp.go | - | belum |
| `config:DHCPConfig.local_domain_name` | dhcp.go | - | belum |
| `config:DHCPConfig.enabled` | dhcp.go | - | belum |
| `config:DHCPv4Config.gateway_ip` | dhcp.go | - | belum |
| `config:DHCPv4Config.range_start` | dhcp.go | - | belum |
| `config:DHCPv4Config.range_end` | dhcp.go | - | belum |
| `config:DHCPv4Config.subnet_mask` | dhcp.go | - | belum |
| `config:DHCPv4Config.options` | dhcp.go | - | belum |
| `config:DHCPv4Config.icmp_timeout_msec` | dhcp.go | - | belum |
| `config:DHCPv4Config.lease_duration` | dhcp.go | - | belum |
| `config:DHCPv6Config.range_start` | dhcp.go | - | belum |
| `config:DHCPv6Config.lease_duration` | dhcp.go | - | belum |
| `config:DHCPv6Config.ra_slaac_only` | dhcp.go | - | belum |
| `config:DHCPv6Config.ra_allow_slaac` | dhcp.go | - | belum |
| `config:DNSConfig.edns_client_subnet` | dns.go | - | belum |
| `config:DNSConfig.pending_requests` | dns.go | - | belum |
| `config:DNSConfig.ipset_file` | dns.go | - | belum |
| `config:DNSConfig.upstream_dns_file` | dns.go | - | belum |
| `config:DNSConfig.upstream_mode` | dns.go | - | belum |
| `config:DNSConfig.bind_hosts` | dns.go | - | belum |
| `config:DNSConfig.ratelimit_whitelist` | dns.go | - | belum |
| `config:DNSConfig.dns64_prefixes` | dns.go | - | belum |
| `config:DNSConfig.private_networks` | dns.go | - | belum |
| `config:DNSConfig.trusted_proxies` | dns.go | - | belum |
| `config:DNSConfig.allowed_clients` | dns.go | - | belum |
| `config:DNSConfig.blocked_hosts` | dns.go | - | belum |
| `config:DNSConfig.bogus_nxdomain` | dns.go | - | belum |
| `config:DNSConfig.bootstrap_dns` | dns.go | - | belum |
| `config:DNSConfig.disallowed_clients` | dns.go | - | belum |
| `config:DNSConfig.fallback_dns` | dns.go | - | belum |
| `config:DNSConfig.ipset` | dns.go | - | belum |
| `config:DNSConfig.local_ptr_upstreams` | dns.go | - | belum |
| `config:DNSConfig.upstream_dns` | dns.go | - | belum |
| `config:DNSConfig.cache_optimistic_answer_ttl` | dns.go | - | belum |
| `config:DNSConfig.cache_optimistic_max_age` | dns.go | - | belum |
| `config:DNSConfig.fastest_timeout` | dns.go | - | belum |
| `config:DNSConfig.upstream_timeout` | dns.go | - | belum |
| `config:DNSConfig.max_goroutines` | dns.go | - | belum |
| `config:DNSConfig.ratelimit_subnet_len_ipv4` | dns.go | - | belum |
| `config:DNSConfig.ratelimit_subnet_len_ipv6` | dns.go | - | belum |
| `config:DNSConfig.cache_ttl_max` | dns.go | - | belum |
| `config:DNSConfig.cache_ttl_min` | dns.go | - | belum |
| `config:DNSConfig.cache_size` | dns.go | - | belum |
| `config:DNSConfig.ratelimit` | dns.go | - | belum |
| `config:DNSConfig.port` | dns.go | - | belum |
| `config:DNSConfig.aaaa_disabled` | dns.go | - | belum |
| `config:DNSConfig.anonymize_client_ip` | dns.go | - | belum |
| `config:DNSConfig.bootstrap_prefer_ipv6` | dns.go | - | belum |
| `config:DNSConfig.cache_enabled` | dns.go | - | belum |
| `config:DNSConfig.cache_optimistic` | dns.go | - | belum |
| `config:DNSConfig.enable_dnssec` | dns.go | - | belum |
| `config:DNSConfig.handle_ddr` | dns.go | - | belum |
| `config:DNSConfig.hostsfile_enabled` | dns.go | - | belum |
| `config:DNSConfig.refuse_any` | dns.go | - | belum |
| `config:DNSConfig.serve_http3` | dns.go | - | belum |
| `config:DNSConfig.serve_plain_dns` | dns.go | - | belum |
| `config:DNSConfig.use_dns64` | dns.go | - | belum |
| `config:DNSConfig.use_http3_upstreams` | dns.go | - | belum |
| `config:DNSConfig.use_private_ptr_resolvers` | dns.go | - | belum |
| `config:EDNSClientSubnet.custom_ip` | dns.go | - | belum |
| `config:EDNSClientSubnet.enabled` | dns.go | - | belum |
| `config:EDNSClientSubnet.use_custom` | dns.go | - | belum |
| `config:PendingRequests.enabled` | dns.go | - | belum |
| `config:Filter.url` | filter.go | - | belum |
| `config:Filter.name` | filter.go | - | belum |
| `config:Filter.id` | filter.go | - | belum |
| `config:Filter.enabled` | filter.go | - | belum |
| `config:FilteringConfig.blocking_ipv4` | filtering.go | - | belum |
| `config:FilteringConfig.blocking_ipv6` | filtering.go | - | belum |
| `config:FilteringConfig.blocked_services` | filtering.go | - | belum |
| `config:FilteringConfig.protection_disabled_until` | filtering.go | - | belum |
| `config:FilteringConfig.safe_search` | filtering.go | - | belum |
| `config:FilteringConfig.blocking_mode` | filtering.go | - | belum |
| `config:FilteringConfig.parental_block_host` | filtering.go | - | belum |
| `config:FilteringConfig.safebrowsing_block_host` | filtering.go | - | belum |
| `config:FilteringConfig.rewrites` | filtering.go | - | belum |
| `config:FilteringConfig.safe_fs_patterns` | filtering.go | - | belum |
| `config:FilteringConfig.max_http_size` | filtering.go | - | belum |
| `config:FilteringConfig.cache_time` | filtering.go | - | belum |
| `config:FilteringConfig.parental_cache_size` | filtering.go | - | belum |
| `config:FilteringConfig.safebrowsing_cache_size` | filtering.go | - | belum |
| `config:FilteringConfig.safesearch_cache_size` | filtering.go | - | belum |
| `config:FilteringConfig.blocked_response_ttl` | filtering.go | - | belum |
| `config:FilteringConfig.filters_update_interval` | filtering.go | - | belum |
| `config:FilteringConfig.filtering_enabled` | filtering.go | - | belum |
| `config:FilteringConfig.parental_enabled` | filtering.go | - | belum |
| `config:FilteringConfig.protection_enabled` | filtering.go | - | belum |
| `config:FilteringConfig.rewrites_enabled` | filtering.go | - | belum |
| `config:FilteringConfig.safebrowsing_enabled` | filtering.go | - | belum |
| `config:BlockedServices.schedule` | filtering.go | - | belum |
| `config:BlockedServices.ids` | filtering.go | - | belum |
| `config:SafeSearch.enabled` | filtering.go | - | belum |
| `config:SafeSearch.bing` | filtering.go | - | belum |
| `config:SafeSearch.duckduckgo` | filtering.go | - | belum |
| `config:SafeSearch.ecosia` | filtering.go | - | belum |
| `config:SafeSearch.google` | filtering.go | - | belum |
| `config:SafeSearch.pixabay` | filtering.go | - | belum |
| `config:SafeSearch.yandex` | filtering.go | - | belum |
| `config:SafeSearch.youtube` | filtering.go | - | belum |
| `config:LegacyRewrite.answer` | filtering.go | - | belum |
| `config:LegacyRewrite.domain` | filtering.go | - | belum |
| `config:LegacyRewrite.enabled` | filtering.go | - | belum |
| `config:HTTPConfig.doh` | http.go | - | belum |
| `config:HTTPConfig.pprof` | http.go | - | belum |
| `config:HTTPConfig.address` | http.go | - | belum |
| `config:HTTPConfig.session_ttl` | http.go | - | belum |
| `config:DoHConfig.routes` | http.go | - | belum |
| `config:DoHConfig.insecure_enabled` | http.go | - | belum |
| `config:HTTPPprofConfig.port` | http.go | - | belum |
| `config:HTTPPprofConfig.enabled` | http.go | - | belum |
| `config:LogConfig.file` | log.go | - | belum |
| `config:LogConfig.max_age` | log.go | - | belum |
| `config:LogConfig.max_backups` | log.go | - | belum |
| `config:LogConfig.max_size` | log.go | - | belum |
| `config:LogConfig.compress` | log.go | - | belum |
| `config:LogConfig.enabled` | log.go | - | belum |
| `config:LogConfig.local_time` | log.go | - | belum |
| `config:LogConfig.verbose` | log.go | - | belum |
| `config:OSConfig.group` | os.go | - | belum |
| `config:OSConfig.user` | os.go | - | belum |
| `config:OSConfig.rlimit_nofile` | os.go | - | belum |
| `config:QueryLogConfig.dir_path` | querylog.go | - | belum |
| `config:QueryLogConfig.ignored` | querylog.go | - | belum |
| `config:QueryLogConfig.interval` | querylog.go | - | belum |
| `config:QueryLogConfig.size_memory` | querylog.go | - | belum |
| `config:QueryLogConfig.enabled` | querylog.go | - | belum |
| `config:QueryLogConfig.file_enabled` | querylog.go | - | belum |
| `config:QueryLogConfig.ignored_enabled` | querylog.go | - | belum |
| `config:StatsConfig.dir_path` | stats.go | - | belum |
| `config:StatsConfig.ignored` | stats.go | - | belum |
| `config:StatsConfig.interval` | stats.go | - | belum |
| `config:StatsConfig.enabled` | stats.go | - | belum |
| `config:StatsConfig.ignored_enabled` | stats.go | - | belum |
| `config:TLSConfig.certificate_chain` | tls.go | - | belum |
| `config:TLSConfig.certificate_path` | tls.go | - | belum |
| `config:TLSConfig.dnscrypt_config_file` | tls.go | - | belum |
| `config:TLSConfig.server_name` | tls.go | - | belum |
| `config:TLSConfig.private_key` | tls.go | - | belum |
| `config:TLSConfig.private_key_path` | tls.go | - | belum |
| `config:TLSConfig.override_tls_ciphers` | tls.go | - | belum |
| `config:TLSConfig.port_dnscrypt` | tls.go | - | belum |
| `config:TLSConfig.port_dns_over_quic` | tls.go | - | belum |
| `config:TLSConfig.port_dns_over_tls` | tls.go | - | belum |
| `config:TLSConfig.port_https` | tls.go | - | belum |
| `config:TLSConfig.enabled` | tls.go | - | belum |
| `config:TLSConfig.force_https` | tls.go | - | belum |
| `config:TLSConfig.strict_sni_check` | tls.go | - | belum |
| `config:WebUser.name` | web.go | - | belum |
| `config:WebUser.password` | web.go | - | belum |

## Migrasi config (0/35)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `migrate:v1` | skema 0 ke 1 | - | belum |
| `migrate:v2` | skema 1 ke 2 | - | belum |
| `migrate:v3` | skema 2 ke 3 | - | belum |
| `migrate:v4` | skema 3 ke 4 | - | belum |
| `migrate:v5` | skema 4 ke 5 | - | belum |
| `migrate:v6` | skema 5 ke 6 | - | belum |
| `migrate:v7` | skema 6 ke 7 | - | belum |
| `migrate:v8` | skema 7 ke 8 | - | belum |
| `migrate:v9` | skema 8 ke 9 | - | belum |
| `migrate:v10` | skema 9 ke 10 | - | belum |
| `migrate:v11` | skema 10 ke 11 | - | belum |
| `migrate:v12` | skema 11 ke 12 | - | belum |
| `migrate:v13` | skema 12 ke 13 | - | belum |
| `migrate:v14` | skema 13 ke 14 | - | belum |
| `migrate:v15` | skema 14 ke 15 | - | belum |
| `migrate:v16` | skema 15 ke 16 | - | belum |
| `migrate:v17` | skema 16 ke 17 | - | belum |
| `migrate:v18` | skema 17 ke 18 | - | belum |
| `migrate:v19` | skema 18 ke 19 | - | belum |
| `migrate:v20` | skema 19 ke 20 | - | belum |
| `migrate:v21` | skema 20 ke 21 | - | belum |
| `migrate:v22` | skema 21 ke 22 | - | belum |
| `migrate:v23` | skema 22 ke 23 | - | belum |
| `migrate:v24` | skema 23 ke 24 | - | belum |
| `migrate:v25` | skema 24 ke 25 | - | belum |
| `migrate:v26` | skema 25 ke 26 | - | belum |
| `migrate:v27` | skema 26 ke 27 | - | belum |
| `migrate:v28` | skema 27 ke 28 | - | belum |
| `migrate:v29` | skema 28 ke 29 | - | belum |
| `migrate:v30` | skema 29 ke 30 | - | belum |
| `migrate:v31` | skema 30 ke 31 | - | belum |
| `migrate:v32` | skema 31 ke 32 | - | belum |
| `migrate:v33` | skema 32 ke 33 | - | belum |
| `migrate:v34` | skema 33 ke 34 | - | belum |
| `migrate:v35` | skema 34 ke 35 | - | belum |

## Opsi aturan filter (0/57)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `rule:$third-party` | rules/network.go | - | belum |
| `rule:$~first-party` | rules/network.go | - | belum |
| `rule:$~third-party` | rules/network.go | - | belum |
| `rule:$first-party` | rules/network.go | - | belum |
| `rule:$match-case` | rules/network.go | - | belum |
| `rule:$~match-case` | rules/network.go | - | belum |
| `rule:$important` | rules/network.go | - | belum |
| `rule:$badfilter` | rules/network.go | - | belum |
| `rule:$elemhide` | rules/network.go | - | belum |
| `rule:$generichide` | rules/network.go | - | belum |
| `rule:$genericblock` | rules/network.go | - | belum |
| `rule:$jsinject` | rules/network.go | - | belum |
| `rule:$urlblock` | rules/network.go | - | belum |
| `rule:$content` | rules/network.go | - | belum |
| `rule:$stealth` | rules/network.go | - | belum |
| `rule:$popup` | rules/network.go | - | belum |
| `rule:$empty` | rules/network.go | - | belum |
| `rule:$mp4` | rules/network.go | - | belum |
| `rule:$script` | rules/network.go | - | belum |
| `rule:$~script` | rules/network.go | - | belum |
| `rule:$stylesheet` | rules/network.go | - | belum |
| `rule:$~stylesheet` | rules/network.go | - | belum |
| `rule:$subdocument` | rules/network.go | - | belum |
| `rule:$~subdocument` | rules/network.go | - | belum |
| `rule:$object` | rules/network.go | - | belum |
| `rule:$~object` | rules/network.go | - | belum |
| `rule:$image` | rules/network.go | - | belum |
| `rule:$~image` | rules/network.go | - | belum |
| `rule:$xmlhttprequest` | rules/network.go | - | belum |
| `rule:$~xmlhttprequest` | rules/network.go | - | belum |
| `rule:$media` | rules/network.go | - | belum |
| `rule:$~media` | rules/network.go | - | belum |
| `rule:$font` | rules/network.go | - | belum |
| `rule:$~font` | rules/network.go | - | belum |
| `rule:$websocket` | rules/network.go | - | belum |
| `rule:$~websocket` | rules/network.go | - | belum |
| `rule:$ping` | rules/network.go | - | belum |
| `rule:$~ping` | rules/network.go | - | belum |
| `rule:$other` | rules/network.go | - | belum |
| `rule:$~other` | rules/network.go | - | belum |
| `rule:$extension` | rules/network.go | - | belum |
| `rule:$~extension` | rules/network.go | - | belum |
| `rule:$dnstype` | rules/network.go | - | belum |
| `rule:$dnsrewrite` | rules/network.go | - | belum |
| `rule:$domain` | rules/network.go | - | belum |
| `rule:$denyallow` | rules/network.go | - | belum |
| `rule:$ctag` | rules/network.go | - | belum |
| `rule:$client` | rules/network.go | - | belum |
| `rule:$document` | rules/network.go | - | belum |
| `rule:$respgeo` | rules/network.go | - | belum |
| `rule:adblock-domain` | `\|\|domain^` | - | belum |
| `rule:adblock-allow` | `@@\|\|domain^` | - | belum |
| `rule:hosts` | `ip host1 host2` | - | belum |
| `rule:plain` | nama domain saja | - | belum |
| `rule:regexp` | `/.../` | - | belum |
| `rule:wildcard` | `*`, `\|`, `^` | - | belum |
| `rule:comment` | `!` dan `#` | - | belum |

## Protokol DNS server (0/10)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `server:udp` | UDP, truncation, balasan dari IP penerima | - | belum |
| `server:tcp` | TCP, pipelining | - | belum |
| `server:dot` | DNS-over-TLS, RFC 7858 | - | belum |
| `server:doh1` | DoH HTTP/1.1 | - | belum |
| `server:doh2` | DoH HTTP/2 | - | belum |
| `server:doh3` | DoH HTTP/3 | - | belum |
| `server:doq` | DNS-over-QUIC, RFC 9250 | - | belum |
| `server:dnscrypt` | DNSCrypt v2 UDP dan TCP | - | belum |
| `server:clientid` | ClientID lewat SNI dan path DoH | - | belum |
| `server:ddr` | DDR, `_dns.resolver.arpa` | - | belum |

## Protokol DNS upstream (0/16)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `upstream:plain` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:tcp` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:dot` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:doh` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:doh3` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:doq` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:dnscrypt` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:sdns` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:domain-specific` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:fallback` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:bootstrap` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:load-balance` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:parallel` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:fastest-addr` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:private-ptr` | dnsproxy/upstream, dnsproxy/proxy | - | belum |
| `upstream:hosts` | dnsproxy/upstream, dnsproxy/proxy | - | belum |

## Fitur DNS (0/20)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `dns:cache` | cache umum dan per subnet | - | belum |
| `dns:optimistic` | cache optimistic | - | belum |
| `dns:pending` | penggabungan query kembar | - | belum |
| `dns:ratelimit` | rate limit per subnet | - | belum |
| `dns:dns64` | DNS64 | - | belum |
| `dns:ecs` | EDNS Client Subnet | - | belum |
| `dns:dnssec` | DNSSEC AD dan DO | - | belum |
| `dns:bogus-nxdomain` | bogus NXDOMAIN | - | belum |
| `dns:recursion` | deteksi rekursi PTR | - | belum |
| `dns:refuse-any` | REFUSE ANY | - | belum |
| `dns:access` | akses klien dan host | - | belum |
| `dns:proxy-protocol` | trusted proxies | - | belum |
| `dns:safebrowsing` | hash prefix safe browsing | - | belum |
| `dns:parental` | hash prefix parental | - | belum |
| `dns:safesearch` | safe search | - | belum |
| `dns:blocked-services` | layanan terblokir dan jadwal | - | belum |
| `dns:rewrites` | legacy rewrite | - | belum |
| `dns:dhcp-hosts` | jawaban dari lease DHCP | - | belum |
| `dns:ipset` | ipset Linux | - | belum |
| `dns:etc-hosts` | berkas hosts | - | belum |

## Format file (2/9)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `file:AdGuardHome.yaml` | config skema 35, dibaca dan ditulis | - | belum |
| `file:stats.db` | bbolt + gob | cargo test -p agh-bbolt --test gob real_stats_db -- --ignored --nocapture PASS (1 passed; Go-written stats.db; 5 units on four page sizes) | selesai |
| `file:sessions.db` | bbolt | - | belum |
| `file:querylog.json` | JSON per baris, rotasi `.1` | - | belum |
| `file:filters` | `data/filters/<id>.txt` | - | belum |
| `file:leases.json` | lease DHCP | - | belum |
| `file:dnscrypt.yaml` | config resolver DNSCrypt | - | belum |
| `file:pidfile` | berkas PID | agh-sys/tests/oracle.rs::same_as_go pidfile cases; included in adapted cargo test --workspace PASS (197 passed, 0 failed, 0 ignored) | selesai |
| `file:logfile` | log dan syslog | - | belum |

## Aplikasi (1/12)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `app:first-run` | alur instalasi awal | - | belum |
| `app:login` | login, sesi, rate limit | - | belum |
| `app:static` | frontend tertanam | - | belum |
| `app:gzip` | kompresi balasan | - | belum |
| `app:https` | HTTPS, redirect, HSTS | - | belum |
| `app:h2c` | HTTP/2 tanpa TLS | - | belum |
| `app:sighup` | SIGHUP memuat ulang | - | belum |
| `app:sigterm` | berhenti bersih | - | belum |
| `app:service` | kontrol service | - | belum |
| `app:permcheck` | izin berkas | agh-sys/tests/oracle.rs::same_as_go perm case; included in adapted cargo test --workspace PASS (197 passed, 0 failed, 0 ignored) | selesai |
| `app:pprof` | pprof | - | belum |
| `app:e2e` | tes Playwright client_v2 | - | belum |

## DHCP (0/5)

| Id | Keterangan | Kasus uji | Status |
|---|---|---|---|
| `dhcp:v4` | DHCPv4: discover sampai release | - | belum |
| `dhcp:v6` | DHCPv6 dan RA | - | belum |
| `dhcp:static` | lease statis | - | belum |
| `dhcp:options` | opsi DHCP kustom | - | belum |
| `dhcp:find` | cari server DHCP lain | - | belum |
