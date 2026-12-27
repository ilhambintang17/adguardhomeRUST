# Go test mapping: agh-dnsproxy

Go source: `github.com/AdguardTeam/dnsproxy@v0.87.1/{proxy,upstream}`.

Statuses describe the live Rust test tree. A counterpart in source is not a
PASS until it is rerun against the current worktree. Historical results are
not current evidence. Tests which use public DNS servers need equivalent
loopback coverage before this scope can be called complete.

## DNS64 P2 cases

| Go test case | Rust fixed Go-oracle case | Coverage |
|---|---|---|
| `proxy.TestProxy_Resolve_dns64Synthesis/soa_ttl` | `plain_proxy_go`, `soa.example.test. AAAA` | Synthesized AAAA TTL is capped by the matching SOA TTL. Previous handoff reports this passing; current rerun is pending. |
| `proxy.TestProxy_Resolve_dns64Synthesis/cname_chain_no_aaaa` | `plain_proxy_go`, `cname.example.test. AAAA` | CNAME is preserved and a terminal A record is synthesized as AAAA. Previous handoff reports this passing; current rerun is pending. |
| `proxy.TestProxy_Resolve_dns64Filtered` | `plain_proxy_go`, `filtered.example.test. AAAA` | AAAA inside the configured NAT64 prefix is removed; CNAME survives when the A lookup is empty. Previous handoff reports this passing; current rerun is pending. |
| `proxy.TestProxy_Resolve_dns64PTR/local` | `plain_proxy_go`, `upstream_case=dns64-ptr`, DNS64-prefix IPv6 PTR | A PTR query under the DNS64 prefix uses the private reverse-DNS upstream. Previous handoff reports this passing; current rerun is pending. |
| `proxy.TestProxy_Resolve_dns64PTR/global` | `plain_proxy_go`, `upstream_case=dns64-ptr`, `8.8.8.8.in-addr.arpa. PTR` | A non-DNS64 public IPv4 PTR query uses the normal upstream. Previous handoff reports this passing; current rerun is pending. |

These cases compare complete DNS wire replies and upstream counters with the Go
oracle. They are retained from the earlier DNS64 work and are not evidence for
the encrypted-transport rows below.

## Encrypted transport scope 5

| Go test | Rust counterpart | Current status / remaining gap |
|---|---|---|
| `proxy.TestProxy_HandleDNSRequest_quic` | `tests/transports.rs::doq_listener_answers_one_length_prefixed_query` | Counterpart exists: one loopback framed DoQ query, DNS reply and ID. Rerun pending. |
| `proxy.TestProxy_HandleDNSRequest_quicLargePackets` | `tests/transports.rs::doq_listener_returns_large_response` | Counterpart exists: large TXT reply through a framed DoQ stream. Rerun pending. |
| `proxy.TestProxy_HandleDNSRequest_quicTruncatedRequest` | `tests/transports.rs::doq_listener_rejects_a_truncated_dns_request_before_handler` | Counterpart added but not run: sends a length-prefixed truncated DNS message and checks the listener closes it before calling the handler. |
| `proxy.TestProxy_HandleDNSRequest_tls` | `tests/transports.rs::dot_and_doh_http1_http2_upstreams_restore_ids`, `tests/transports.rs::dot_and_doh_upstreams_reuse_and_replace_connections` | Partial: Rust exercises valid local TLS exchanges, caller-ID restoration, pooled reuse and recovery after a loopback relay drops the connection. Go also covers its shared request cases and concurrent requests. Rerun pending. |
| `proxy.TestProxy_HandleDNSRequest_https` | `tests/transports.rs::dot_and_doh_http1_http2_upstreams_restore_ids`, `tests/transports.rs::doh3_listener_answers_post_request`, `https::tests::doh_get_decoder_accepts_go_raw_url_query_at_h3_handler_boundary`; Go boundary oracle `TestDoH3ServerVisibleGETHandlerBoundary` | Partial: Go's H3 request uses `GET_0RTT`; quic-go rewrites it to server-visible GET, and the proxy decodes the raw URL-safe `dns` parameter. The Go handler-boundary oracle passes and the Rust shared decoder unit test is added, but its Cargo run is pending. Rust still has no H3 GET listener test, and QUIC early-data dispatch/acceptance is unverified; do not claim listener or 0-RTT parity from the decoder test. Existing H1/H2 and H3 POST tests also need rerun. |
| `proxy.TestProxy_HandleDNSRequest_trustedProxies`, `TestProxy_HandleDNSRequest_realIPFromHeader`, `TestProxy_HandleDNSRequest_realIPFromHeaderXFF` | `tests/oracle.rs::doh_client_address_matches_go` | Counterpart checks trusted and untrusted proxies, four real-IP headers, malformed values, priority and XFF parsing against the Go oracle. Rerun pending. |
| `proxy.TestRemoteAddr_direct`, `TestRemoteAddr_proxied` | `tests/oracle.rs::doh_client_address_matches_go` | Partial: Rust checks client-IP selection after the listener has parsed the peer as `SocketAddr`; Go also unit-tests malformed textual `RemoteAddr` values and exact parse errors, which have no `SocketAddr` input counterpart. |
| `proxy.TestProxy_HandleDNSRequest_dnscrypt` | — | Missing: Go starts one DNSCrypt proxy and verifies stamped requests over both UDP and TCP, with proxy cache and EDNS client subnet enabled. Rust `agh-dnsproxy::ListenerConfig` has no DNSCrypt listener. `agh-dnscrypt::Resolver::start` also cannot express a handler that drops a blocked query; see the integration gap below. |
| `upstream.TestUpstream_dnsOverTLS` | `tests/transports.rs::dot_and_doh_upstreams_reuse_and_replace_connections` | Counterpart added but not run: sends ten serial requests over one DoT upstream, then verifies exchanges after the idle connection is dropped. |
| `upstream.TestUpstream_dnsOverTLS_race` | `tests/transports.rs::dot_upstream_handles_concurrent_requests` | Counterpart added but not run: ten concurrent exchanges share one DoT upstream and check each response ID and question. |
| `upstream.TestUpstream_dnsOverTLS_poolReconnect` | `tests/transports.rs::dot_and_doh_upstreams_reuse_and_replace_connections` | Partial counterpart already present: the loopback relay drops the pooled connection, and the same upstream reconnects. Rust does not currently expose Go's session-resumption assertion. |
| `upstream.TestUpstream_dnsOverTLS_poolDeadline` | `tests/transports.rs::dot_upstream_deadlines_a_stalled_pooled_exchange` | Partial counterpart added but not run: the first successful request populates the pool, then a delayed response must hit the exchange deadline. Go additionally forces a pooled connection deadline into the past and checks that direct reuse fails. |
| `upstream.TestDNSOverQUIC` | `src/upstream_quic.rs::tests::doq_upstream_advertises_go_compatibility_alpn_protocols`, `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt`, `tests/transports.rs::doq_and_doh3_upstreams_share_listener_and_restore_ids` | Partial: Rust checks Go's four ALPN tokens, serial connection reuse, and accepted resumed 0-RTT after reconnect. It does not assert Go's `tls.ConnectionState.DidResume` directly. The owned bootstrap adapter is currently DoT-only; DoQ still needs lookup at QUIC connection creation/reconnect, not before each cached connection use. The current full crate run fails the 0-RTT unit test because QUIC socket binding returns `Operation not permitted`. |
| `upstream.TestDNSOverQUIC_Exchange_quicCloseConn` | `src/upstream_quic.rs::tests::doq_server_close_recovers_ten_concurrent_exchanges_without_sockets`, `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt`, `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | Partial: added an unverified kernel-free fake that closes the cached generation, barriers ten stale exchanges, and exercises the same production retry driver until all ten succeed on one replacement generation. It does not exercise Quinn, TLS, or UDP. Existing QUIC tests close a client connection and separately cover listener restart; Go closes active server connections while the server remains up. Real server-close transport parity remains unverified. |
| `upstream.TestDNSOverQUIC_serverRestart` | `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | Counterpart exists for rebinding the same loopback port and reconnecting; rerun pending. |
| `upstream.TestDNSOverQUIC_0RTT` | `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` | Counterpart exists for resumed DoQ early data. Prior focused pass is historical; rerun pending. |
| `upstream.TestDNSOverQUIC_ReadMsg_partialRead` | `src/upstream_quic.rs::tests::quic_frame_reader_handles_one_byte_reads` | Counterpart exists for one-byte prefix/payload reads; rerun pending. |
| `upstream.TestUpstreamDoH` | `tests/transports.rs::dot_and_doh_http1_http2_upstreams_restore_ids`, `tests/transports.rs::doh_auto_falls_back_to_http1_when_server_offers_only_http1`, `tests/transports.rs::doh_race_falls_back_between_http2_and_http3`, `tests/transports.rs::doq_and_doh3_upstreams_share_listener_and_restore_ids`, `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` | Partial: Rust exercises H1/H2, H1 fallback, H3 GET upstream exchanges, and resumed H3 early data. The H2/H3 race test uses separate H2-only and H3-only listeners; it does not reproduce Go's same-server delayed-handshake winner cases. Rust also has no direct H1/H2 TLS `DidResume` assertion after reconnect. The owned bootstrap adapter is DoT-only; DoH lookup must follow cached HTTP-client creation/reset lifecycle. Rerun pending. |
| `upstream.TestUpstreamDoH_raceReconnect` | `tests/transports.rs::doh_race_handles_concurrent_requests_and_server_restart`, `src/upstream_config.rs::tests::doh_race_returns_the_lower_latency_protocol_response` | Partial: Rust covers concurrent exchanges, server restart, and a synthetic first-success choice. It does not cover Go's H2-versus-H3 delayed-handshake selection on one dual-protocol server. Rerun pending. |
| `upstream.TestUpstreamDoH_serverRestart` | `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | Counterpart exists for H3 restart recovery; rerun pending. |
| `upstream.TestUpstreamDoH_hungTLSHandshake` | `tests/transports.rs::doh_upstream_deadlines_a_stalled_tls_handshake` | Counterpart exists for a stalled loopback TLS peer and exchange deadline; rerun pending. |
| `upstream.TestUpstreamDoH_0RTT` | `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` | Counterpart exists for resumed H3 early data. Prior focused pass is historical; rerun pending. |
| `upstream.TestUpstreamDNSCrypt` | `tests/transports.rs::dnscrypt_upstream_uses_sdns_stamp_and_restores_query_id` | Counterpart exists for a local resolver, `sdns://` stamp and caller-ID restoration; rerun pending. |
| `upstream.TestDNSCrypt_Exchange_truncated` | `tests/transports.rs::dnscrypt_upstream_retries_truncated_udp_over_tcp` | Counterpart exists for UDP truncation followed by TCP retry; rerun pending. |
| `upstream.TestDNSCrypt_Exchange_deadline` | `tests/transports.rs::dnscrypt_upstream_defers_dial_and_observes_deadline` | Counterpart exists for lazy setup and deadline error; rerun pending. |
| `upstream.TestDNSCrypt_Exchange_dialFail` | `tests/transports.rs::dnscrypt_upstream_recovers_after_resolver_restart` | Counterpart exists for a failed first dial and local resolver restart; rerun pending. |
| `upstream.TestAddressToUpstream` | `tests/oracle.rs::upstream_address_parser_matches_go`, `tests/oracle.rs::quic_upstream_construction_matches_go_without_socket_access`, `tests/transports.rs::upstream_address_parser_selects_schemes_and_default_ports` | Partial: current differential cases use IP-literal upstreams and stamps. Go also checks domain names such as `one.one.one.one` and `h3://one.one.one.one`; add domain-constructor parity with a deterministic local bootstrap result. Rerun pending. |
| `upstream.TestAddressToUpstream_bads`, `TestAddPort` | `tests/oracle.rs::upstream_address_parser_matches_go`, `tests/oracle.rs::invalid_sdns_addresses_match_go`, `tests/transports.rs::upstream_address_parser_selects_schemes_and_default_ports` | Source counterparts cover invalid-address text, malformed `sdns://` input and protocol default ports. Historical focused runs are not current evidence; rerun pending. |
| `upstream.TestAddressToUpstream_StaticResolver` | `tests/oracle.rs::custom_bootstrap_for_domain_upstream_matches_go` | Partial: Go exercises encrypted DoT/DoH and stamp addresses with static bootstrap results; Rust's current oracle case exercises plain UDP only. |
| `upstream.TestNewUpstreamResolver` | `BootstrapResolver` trait; no direct counterpart | Gap: Go adapts an `Upstream` into a host-to-IP resolver. Rust exposes only the host-to-IP trait; there is no upstream-to-resolver adapter or adapter test. Assign ownership with the config/runtime scope. |
| `upstream.TestNewUpstreamResolver_validity` | `tests/oracle.rs::upstream_address_parser_matches_go` | Partial: current address oracle checks protocol construction using IP literals and stamps. Go additionally checks resolver bootstrap validity and rejects domain names used as bootstrap addresses; those cases are not represented. |
| `upstream.TestHostsResolver_LookupNetIP` | — | Missing deterministic hosts-file parity. Go tests aliases, IPv4/IPv6 filtering and unsupported network names against an in-memory hosts file; Rust currently delegates to `tokio::net::lookup_host` or a caller-provided `BootstrapResolver`, with no injectable hosts-file counterpart. Confirm ownership with the net/bootstrap scope. |
| `upstream.TestCachingResolver_staleness`, `TestUpstreamResolver_RequestResult_expire`, `TestCachingResolver_LookupNetIP_empty`, `TestCachingResolver_LookupNetIP_concurrent` | — | Missing: Rust `agh-dnsproxy` has no `CachingResolver`/`UpstreamResolver` adapter. Go tests TTL-based address staleness, request-result expiry, empty lookup results, and concurrent lookup. `BootstrapResolver` delegates lookup and cache policy to its caller; assign this lifecycle/cache parity to the application bootstrap owner or record a scope exception. |
| `internal/bootstrap.TestLookupParallel` | — | Missing composition test: Rust accepts a caller-provided `BootstrapResolver`, but this crate does not provide Go's first-success parallel resolver across multiple resolver implementations. Confirm whether this belongs to the app bootstrap owner. |
| `internal/bootstrap.TestResolveDialContext` | `upstream_from_address_with_bootstrap`, `FallbackUpstream`; no direct `DialHandler` counterpart | Partial only for trying multiple upstream candidates after exchange errors. Rust has no equivalent resolver-backed dial handler or `preferIPv6` ordering; its `Vec<IpAddr>` input cannot represent Go's invalid `netip.Addr` entries. The DoT wrapper now checks the exact empty-result text and aggregates dial failures, but there is still no separate resolver-backed dial handler or actual TCP candidate fallback test. |
| `upstream.TestUpstream_bootstrapTimeout` | `tests/oracle.rs::owned_dot_bootstrap_defers_to_exchange_and_matches_go`, `src/upstream_tls.rs::dot_bootstrap_tests::dot_bootstrap_refreshes_before_pool_and_reconnects_with_latest_address`, `src/upstream_tls.rs::dot_bootstrap_tests::dot_bootstrap_resolver_errors_match_go_wrapping`, `src/upstream_tls.rs::dot_bootstrap_tests::dot_bootstrap_empty_and_candidate_errors_match_go`, `src/upstream_tls.rs::dot_bootstrap_tests::dot_tls_dial_is_not_capped_by_exchange_deadline`, `rust/oracle/dnsproxy/bootstrap_timeout_test.go::TestBootstrapTimeout` | Go in-process delayed-resolver oracle passed in the coordinator rerun. The owned API is explicitly DoT-only: lookup is bounded before the pool check on each exchange; a persistent DotUpstream keeps pooled sockets across changed answers and reconnect dials use that exchange's targets. Four focused fake-dial unit tests and the Go-oracle test pass. They cover Go-style resolver/setup wrapping, the exact `no addresses` text, newline-aggregated candidate errors, and distinct TCP/exchange (`opts.Timeout`) versus TLS-handshake (10s) timeouts. Full crate test is not green: 9/10 unit tests pass; QUIC 0-RTT fails with `Operation not permitted`. AArch64 is blocked by absent `aarch64-linux-gnu-gcc`; the 600s differential run fails before fuzzing because loopback bind is denied. The borrowed generic constructor remains eager. |
| `upstream.TestUpstreamDoTBootstrap` | — | Missing local-only equivalent: Go test queries public bootstrap addresses and a public DoT provider. Do not run it against the network; port the behavior with loopback stubs. |
| `upstream.TestUpstreamsInvalidBootstrap` | — | Missing local-only equivalent: Go test uses public DNS servers/provider addresses. Port candidate fallback and all-invalid behavior with local stubs before claiming coverage. |
| `upstream.TestUpstreams` | — | Not run: the Go test contacts public resolvers. It needs a local-stub equivalent for encrypted upstream exchange cases. |

The `internal/bootstrap` rows are included because `dnsproxy` upstream transport
construction depends on this package. Any ownership transfer to `agh-config`,
`agh-net`, or `agh-dnsforward` must be recorded by the coordinator; do not mark
the rows complete solely because `BootstrapResolver` exists.

## Known integration gap

`agh-dnscrypt::Resolver::start` currently requires a handler future returning
`Result<Msg, Error>`. Its packet processor can drop malformed/non-query packets,
but every valid request passed to the handler must produce a `Msg` (handler
errors are converted to SERVFAIL). The Go proxy can drop a blocked DNSCrypt
request without sending a reply, so the listener needs a handler result such as
`Result<Option<Msg>, Error>`. This API belongs to `agh-dnscrypt`; it must be
implemented by that crate's owner or connected through a crate-local trait. No
cross-crate source change is made here.

## Certificate fixture path

Go's DoT/DoH/DoQ listener tests create a local certificate authority and leaf
certificate with `dnsproxytest.NewTLSConfig`. Rust's transport tests use
`tests/testdata/transport-leaf-cert.pem` and
`tests/testdata/transport-leaf-key.pem`, trusted through
`rust/app-inputs/cert.pem`. Current rows exercise valid local certificate
chains; invalid-certificate configuration parity belongs to the TLS/config
scope and is not demonstrated by this transport map.

There are no Go `Fuzz*` functions in the `upstream` or `proxy` packages for
these transport paths. The required parser differential fuzz campaign is the
Rust/Go `plain_proxy_go` suite, not a Go fuzz target. `upstream.TestMain` is
test setup that disables QUIC GSO; it has no runtime behavior to port.

## `plain_proxy_go` differential

`tests/oracle.rs::plain_proxy_go` compares each fixed or seeded script's full
JSON output against the Go oracle. The handoff records one intermittent failure
at the assertion near line 989, followed by three passes, without the failed
seed or full diff. The failure is unresolved until a targeted rerun records the
exact script/output or establishes a repeatable clean run.
