# Go test mapping: DNS64 P2 cases

Source: `github.com/AdguardTeam/dnsproxy@v0.87.1/proxy/dns64_test.go`.

| Go test case | Rust fixed Go-oracle case | What the case proves |
|---|---|---|
| `TestProxy_Resolve_dns64Synthesis/soa_ttl` | `plain_proxy_go`, `soa.example.test. AAAA` | Synthesized AAAA TTL is capped by the matching SOA TTL. |
| `TestProxy_Resolve_dns64Synthesis/cname_chain_no_aaaa` | `plain_proxy_go`, `cname.example.test. AAAA` | CNAME is preserved and a terminal A record is synthesized as AAAA. |
| `TestProxy_Resolve_dns64Filtered` | `plain_proxy_go`, `filtered.example.test. AAAA` | AAAA inside the configured NAT64 prefix is removed; CNAME survives when the A lookup is empty. |
| `TestProxy_Resolve_dns64PTR/local` | `plain_proxy_go`, `upstream_case=dns64-ptr`, DNS64-prefix IPv6 PTR | A PTR query for an address under the configured DNS64 prefix uses the private reverse-DNS upstream. |
| `TestProxy_Resolve_dns64PTR/global` | `plain_proxy_go`, `upstream_case=dns64-ptr`, `8.8.8.8.in-addr.arpa. PTR` | A non-DNS64 public IPv4 PTR query uses the normal upstream. |

The cases compare the complete DNS wire reply and upstream counters against the Go oracle. The repository did not contain a `GO-TEST-MAP.md` before this crate-local mapping was added.

## Encrypted transport scope 5

Source: `github.com/AdguardTeam/dnsproxy@v0.87.1/{proxy,upstream}`.

| Go test | Rust counterpart | Status |
|---|---|---|
| `proxy.TestProxy_HandleDNSRequest_quic` | `tests/transports.rs::doq_listener_answers_one_length_prefixed_query` | PASS: one framed loopback DoQ query, DNS reply and ID. |
| `proxy.TestProxy_HandleDNSRequest_quicLargePackets` | `tests/transports.rs::doq_listener_returns_large_response` | PASS: 45 KB TXT response crosses a framed DoQ stream without truncation. |
| `upstream.TestDNSOverQUIC` | `src/upstream_quic.rs::tests::doq_upstream_advertises_go_compatibility_alpn_protocols`, `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt`, `tests/transports.rs::doq_and_doh3_upstreams_share_listener_and_restore_ids` | Partial: the exact four Go DoQ ALPN tokens pass 1/1. Caller-ID restoration and stable-ID reuse assertions are in the network test, which is blocked here by denied socket binding. |
| `upstream.TestDNSOverQUIC_Exchange_quicCloseConn` | `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | PASS: eight concurrent exchanges recover after the server closes the cached connection and restarts on the same port. |
| `upstream.TestDNSOverQUIC_serverRestart` | `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | PASS: same high port is rebound after shutdown and both DoQ/H3 clients answer again. |
| `upstream.TestDNSOverQUIC_0RTT` | `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` | PASS: after a first handshake, a resumed DoQ connection accepts early DNS data. |
| `upstream.TestDNSOverQUIC_ReadMsg_partialRead` | `src/upstream_quic.rs::tests::quic_frame_reader_handles_one_byte_reads` | PASS: a duplex stream supplies the two-byte prefix and DNS payload one byte at a time. |
| `upstream.TestUpstreamDoH` | `tests/transports.rs::dot_and_doh_http1_http2_upstreams_restore_ids`, `tests/transports.rs::doh_auto_falls_back_to_http1_when_server_offers_only_http1`, `tests/transports.rs::doh_race_falls_back_between_http2_and_http3`, `tests/transports.rs::doq_and_doh3_upstreams_share_listener_and_restore_ids` | PASS: DoT, H1, H2, H3, GET with DNS ID 0, both HTTP-version fallback paths, and first-success race selection pass. |
| `upstream.TestUpstreamDoH_raceReconnect` | `tests/transports.rs::doh_race_handles_concurrent_requests_and_server_restart`, `src/upstream_config.rs::tests::doh_race_returns_the_lower_latency_protocol_response` | PASS: concurrent H2/H3 requests recover after listener restart, and deterministic faster-H2/faster-H3 futures each win. |
| `upstream.TestUpstreamDoH_serverRestart` | `tests/transports.rs::doq_and_doh3_upstreams_reconnect_after_server_restart` | PASS: H3 upstream reconnects after the local listener restarts. |
| `upstream.TestUpstreamDoH_hungTLSHandshake` | `tests/transports.rs::doh_upstream_deadlines_a_stalled_tls_handshake` | PASS: a loopback TCP peer accepts but does not complete TLS; the exchange returns by its deadline. |
| `upstream.TestUpstreamDoH_0RTT` | `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` | PASS: after a first handshake, a resumed H3 connection accepts early GET DNS data. |
| `upstream.TestUpstreamDNSCrypt` | `tests/transports.rs::dnscrypt_upstream_uses_sdns_stamp_and_restores_query_id` | PASS: local resolver, `sdns://` stamp and caller ID restoration. |
| `upstream.TestDNSCrypt_Exchange_truncated` | `tests/transports.rs::dnscrypt_upstream_retries_truncated_udp_over_tcp` | PASS: UDP truncation retries TCP and returns the full answer. |
| `upstream.TestDNSCrypt_Exchange_deadline` | `tests/transports.rs::dnscrypt_upstream_defers_dial_and_observes_deadline` | PASS: lazy setup and a short dial deadline return an error. |
| `upstream.TestDNSCrypt_Exchange_dialFail` | `tests/transports.rs::dnscrypt_upstream_recovers_after_resolver_restart` | PASS: the first dial fails after shutdown and the same lazy upstream succeeds after the resolver restarts at the same loopback port. |
| `upstream.TestAddressToUpstream`, `TestAddressToUpstream_bads`, `TestAddressToUpstream_StaticResolver`, `TestAddPort` | `tests/oracle.rs::upstream_address_parser_matches_go`, `tests/oracle.rs::invalid_sdns_addresses_match_go`, `tests/oracle.rs::quic_upstream_construction_matches_go_without_socket_access`, `tests/oracle.rs::custom_bootstrap_for_domain_upstream_matches_go`, `tests/transports.rs::upstream_address_parser_selects_schemes_and_default_ports` | Partial: the 13 historical invalid-address cases and four new malformed-stamp cases match Go; `invalid_sdns_addresses_match_go` passed 1/1. New H3/DoQ constructor parity test is pending; Go constructors are lazy, while current Rust constructors bind QUIC sockets eagerly. Address normalization/default ports are covered; encrypted stamps use provider names and protocol ports. |

Until each row has a passing Rust case and differential evidence, this scope is incomplete.
