# Go DHCP test inventory

Inventory is based on every `Test*` function in `internal/dhcpd` and
`internal/dhcpsvc` at `prep-dhcp`. Go oracle cases pin legacy Go behavior;
they do not prove Rust parity by themselves. Rust parity names a Rust
integration test that compares the externally visible result with the live Go
oracle. `Partial` states the remaining gap; these entries are not full parity
claims. `Exception` records why that Go test cannot be represented by this
packet/JSON oracle.

## `internal/dhcpd`

This is the package the application runs (`internal/home` calls `dhcpd.Create`).
Case names refer to `legacy_test.go`; their full output is in
`testdata/legacy.golden.json`.

| Go test | Oracle evidence or exception |
|---|---|
| `TestMain` | Go test harness initialization only; no behavior to port. |
| `TestDB` | Partial: `v4_db_invalid_rows` and the `restart` steps capture `leases.json` as written by `writeDB` and reload it; the Go fixture itself is not replayed. |
| `TestV4Server_badRange` | Covered: `TestLegacyDHCPv4ConfigValidationOracle` checks gateway-in-range and both subnet boundary errors exactly. |
| `TestParseOpt` | Partial: Go-only `v4_explicit_options` covers hex, ips, ip, text, u8, u16, bool, dur, del and a rejected string; Rust wire parity covers hex, ip, text, deletion, and composite `2h5s` duration in `legacy_v4_explicit_options_match_go_wire` and `legacy_v4_composite_duration_option_matches_go_wire`. Other duration forms, parser error logs, and bool/ips/u8/u16 Rust wire parity remain open. |
| `TestPrepareOptions` | Partial: Rust wire parity is covered by `legacy_v4_parameter_request_list_matches_go_wire` (including DNS option 6) and `legacy_v4_explicit_options_match_go_wire`; the Go-only frame cases also cover overrides/deletion. Multiple interface DNS addresses and the full implicit table remain open. |
| `TestDHCPConn_WriteTo_common` (Linux) | Partial: the real `dhcpConn.WriteTo` runs over recording connections for unicast-MAC, unicast-IP and broadcast; write and wrap errors are not injected. |
| `TestDHCPConn_WriteTo_common` (BSD) | Exception: BSD-only file, not built on Linux. |
| `TestBuildEtherPkt` (Linux) | Partial: whole Ethernet frames are in the oracle output; the golden file records MACs, IPs, ports and TTL, not checksums. |
| `TestBuildEtherPkt` (BSD) | Exception: BSD-only. |
| `TestV4Server_Send` (Linux) | Covered: relay, relay NAK, NAK broadcast, `ciaddr` unicast, MAC unicast and broadcast-flag destinations in `TestLegacyOracle`. |
| `TestV4Server_Send` (BSD) | Exception: BSD-only. |
| `TestNewIPRange` | Partial: range validation and allocation only; constructor errors are not. |
| `TestIPRange_Contains` | Partial: in-range and out-of-range leases (`v4_db_invalid_rows`); not the full table. |
| `TestIPRange_Find` | Partial: free-address allocation, exhaustion and expired reclaim (`v4_exhaustion_and_reclaim`). |
| `TestIPRange_Offset` | Exception: internal offsets. Note the observable quirk: a static lease outside the range marks offset 0, so `RangeStart` is never offered (`v4_decline`, `v4_hostname_conflict`). |
| `TestV6_AddRemove_static` | Partial: `v6_http_static_lifecycle` (add, update, remove, file contents). |
| `TestV6_AddReplace` | Partial: HTTP replace path only. |
| `TestV6GetLease` | Partial: Go-only `v6_solicit_request`, `v6_bound_transitions`; Rust wire parity for initial SOLICIT and matching REQUEST is covered by `legacy_v6_solicit_reply_matches_go_wire` and `legacy_v6_request_with_dns_matches_go_wire`; valid DUID-LLT extraction, the no-IA_NA `ADGH` fallback, Rapid Commit echo, unsupported-DUID outer replies, and malformed IA/ORO/DUID/option parse errors have regressions pending execution. Lease list/file assertions remain Go-only. |
| `TestV6GetDynamicLease` | Partial: `v6_exhaustion_and_reclaim`; not the Go fixture. |
| `TestIP6InRange` | Exception: private helper; no direct case. |
| `TestV6_FindMACbyIP` | Partial: `lookup` step on one active v6 lease. |
| `TestV6Server_HostByIP` | Partial: the application-level `HostByIP` returns "" for IPv6; the `v6Server` method is not reachable through it. |
| `TestV6Server_IPByHost` | Partial: `IPByHost` of the application only consults DHCPv4. |
| `TestCreateICMPv6RAPacket` | Exception: Router Advertisement, not DHCP; no oracle. |
| `TestV4Server_leasing` | Partial: discover/request, static and dynamic selection, hostname conflict; not the Go table. |
| `TestV4Server_AddRemove_static` | Partial: `v4_http_static_lifecycle`; change notifications recorded in `notify`. |
| `TestV4_AddReplace` | Partial: HTTP add/update only. |
| `TestV4Server_handle_optionsPriority` | Partial: `legacy_v4_parameter_request_list_matches_go_wire` compares the single interface DNS option 6 from the Go harness, and `legacy_v4_explicit_options_match_go_wire` checks configured override/deletion. Multiple interface DNS addresses and the full priority matrix remain open. |
| `TestV4Server_updateOptions` | Partial: Rust wire parity is covered by `legacy_v4_parameter_request_list_matches_go_wire` and `legacy_v4_explicit_options_match_go_wire`; see `TestPrepareOptions` for remaining implicit values. |
| `TestV4StaticLease_Get` | Partial: static offer/ACK including FQDN option 81 and `leases`. |
| `TestV4DynamicLease_Get` | Partial: dynamic offer/ACK, lease file and `leases`. |
| `TestNormalizeHostname` | Partial: only `My Host_1`, `STAT` and `Renamed!`. |
| `TestV4Server_FindMACbyIP` | Partial: `lookup` step; static and expired variants are not queried. |
| `TestV4Server_handleDecline` | Partial: Go-only `v4_decline` covers new lease/state/file behavior; Rust complete-wire comparisons cover known decline in `legacy_v4_decline_reallocates_and_acks_like_go` and unknown decline without a message type in `legacy_v4_unknown_decline_has_no_message_type_like_go`. Duplicate lease listing and file persistence remain Go-only. |
| `TestV4Server_handleRelease` | Partial: Go-only `v4_release` covers persisted file/state; Rust wire comparisons cover static NAK, unknown ACK, and wrong-`ciaddr` preservation in `legacy_v4_static_release_naks_like_go`, `legacy_v4_unknown_release_acks_like_go`, and `legacy_v4_release_with_wrong_ciaddr_preserves_lease_like_go`. Full release file/state parity remains open. |
| `TestV4Server_validateStaticLease_emptyHostname` | Covered through `TestHTTPStaticLeaseRoutes`. |
| `TestV4Server_HostByIP` | Partial: one active lease. |
| `TestV4Server_IPByHost` | Partial: one active lease and one unbound offer. |
| `TestServer_handleDHCPStatus` | Partial: status through HTTP routes; exact legacy fixture not asserted. |
| `TestServer_HandleUpdateStaticLease` | Covered for v4 and v6 by `TestHTTPStaticLeaseRoutes` and the legacy lifecycle cases. |
| `TestServer_HandleUpdateStaticLease_validation` | Covered for unknown MAC, duplicate IP and duplicate hostname. |
| `TestDHCPConn_Broadcast` (non-BSD, includes Linux) | Covered: broadcast replies go to 255.255.255.255 and the subnet broadcast address. |
| `TestDHCPConn_Broadcast` (BSD) | Exception: BSD-only. |
| `TestBitSet` | Partial: indirect only. |
| `TestServer_notImplemented` (Windows) | Exception: Windows-only. |

## `internal/dhcpsvc`

The application does not run this package yet: `dhcpsvc.New` has no non-test
caller. These rows cover the future service, not current behavior.

| Go test | Oracle evidence or exception |
|---|---|
| `TestIPv4Config_Validate` | Covered: `TestIPv4ConfigValidationOracle` mirrors nil, disabled, valid, clock, duration, address family, mask, range, and option cases with exact errors. |
| `TestIPv6Config_Validate` | Covered: `TestIPv6ConfigValidationOracle` mirrors nil, disabled, valid, clock, duration, range, prefix, and option cases with exact errors. |
| `TestConfig_Validate` | Covered: `TestDHCPServiceConfigValidationOracle` covers enabled/disabled, nil, valid, dependencies, domain, empty/missing interfaces, nil interface pointer/fields, and disabled-interface errors. |
| `TestConfigValidate_ipv4` | Covered: service config oracle checks single v4 interface, nil v4 config, and overlapping v4 ranges. |
| `TestConfigValidate_ipv6` | Covered: service config oracle checks nil v6 config, v6-only interface, and overlapping v6 ranges. |
| `TestLease_Validate` | Partial: `TestLeaseValidation` checks required IP and MAC errors; hostname/static combinations are not exhaustively ported. |
| `TestNew_databaseLoadError` | Partial: `TestBadDatabaseJSON` exercises malformed data; database load failure classes such as permission/I/O are not injected. |
| `TestDHCPServer_AddLease` | Partial: script oracle tests successful add and duplicate add; full per-family/range/expiry cases are not. |
| `TestDHCPServer_index` | Partial: script oracle tests add/update/remove, host/IP/MAC lookup, and persistence; all index collision/error branches are not. |
| `TestDHCPServer_indexBlocked` | Partial: v4/v6 decline tests persist blocked leases; restart/index reconstruction and allocation avoidance cases are not. |
| `TestDHCPServer_UpdateStaticLease` | Partial: `TestStaticLeaseMutationOracle` now asserts unknown-MAC, duplicate-IP, and duplicate-hostname rejection through the direct service script; interface/gateway/network/broadcast errors and successful out-of-pool updates remain open. |
| `TestDHCPServer_UpdateStaticLease_rename` | Partial: `TestStaticLeaseMutationOracle` pins case-folded hostname collision; non-conflicting case-folded rename cases remain open. |
| `TestDHCPServer_RemoveLease` | Partial: script and DHCPv4/v6 release exercise removal; all blocked/static edge cases are not. |
| `TestDHCPServer_RemoveLease_blocked` | Partial: `TestBlockedLeaseRemovalOracle` seeds the persisted zero-MAC, empty-hostname blocked lease and asserts direct removal succeeds and clears the file; matching Rust direct-service parity remains open. |
| `TestDHCPServer_emptyHostname` | Partial: static empty hostname is exercised by `TestHTTPStaticLeaseRoutes`; dynamic empty hostname cases are not. |
| `TestDHCPServer_Reset` | Partial: HTTP `reset` and `reset_leases` are exercised; concurrent reset and every persisted state case are not. |
| `TestServer_Leases` | Partial: frame output returns sorted active leases for v4 and v6. |
| `TestServer_Leases_expired` | Covered: `TestDHCPFrameOracleExpiredLeases` seeds expired v4 and v6 leases under the fixed clock and checks that neither appears in active leases. |
| `TestDHCPServer_ServeEther6_solicit` | Partial: rapid-commit and regular Advertise are covered; all existing/static/expired hostname subcases are not. |
| `TestDHCPServer_ServeEther6_solicitExhausted` | Covered: `v6_solicit_exhausted_two_addresses` (and `_rapid_commit`) use the Go range `2001:db8::fe`-`::ff`. |
| `TestDHCPServer_ServeEther6_solicitRapidCommit` | Covered for successful raw-frame rapid commit by `TestDHCPv6FrameOracle`, which compares the full response option list including Server ID, Client ID, IA_NA, Preference, SOL_MAX_RT, and Rapid Commit; exhaustion and failed-store variants remain uncovered. |
| `TestDHCPServer_ServeEther6_request` | Partial: full replies, leases and file are pinned by `v6_request_with_lease` and `v6_request_without_leases` (`testdata/service.golden.json`); static, expired, multi-address and identifier-mismatch rows are not. |
| `TestDHCPServer_ServeEther6_requestWithSolicit` | Covered: `TestDHCPv6FrameOracleRequestWithSolicit` and `v6_rapid_commit_then_request`. |
| `TestDHCPServer_ServeEther6_confirm` | Partial: full replies, leases and file are pinned by `v6_confirm_with_lease` and `v6_confirm_without_leases` (`testdata/service.golden.json`); static, expired, multi-address and identifier-mismatch rows are not. |
| `TestDHCPServer_ServeEther6_renew` | Partial: base replies and file are pinned by the service golden; `TestDHCPv6ServiceEdgeOracle` now pins static renewal, expired dynamic renewal, first-IA_NA handling, and mismatched Server ID silence. Rust wire/state parity and other IA combinations remain open. |
| `TestDHCPServer_ServeEther6_rebind` | Partial: base replies and file are pinned by the service golden; `TestDHCPv6ServiceEdgeOracle` pins rejection of an unexpected Server ID. Static/expired lease transitions, first-IA_NA cases, and Rust wire/state parity remain open. |
| `TestDHCPServer_ServeEther6_info` | Partial: base replies and file are pinned by the service golden; `TestDHCPv6ServiceEdgeOracle` pins mismatched optional Server ID silence. Other option/lease variants and Rust wire parity remain open. |
| `TestDHCPServer_ServeEther6_release` | Partial: base replies and file are pinned by the service golden; `TestDHCPv6ServiceEdgeOracle` pins mismatched Server ID silence. Static/expired/multi-IA transitions and Rust wire/state parity remain open. |
| `TestDHCPServer_ServeEther6_decline` | Partial: base replies and file are pinned by the service golden; `TestDHCPv6ServiceEdgeOracle` pins mismatched Server ID silence. Static/expired/multi-IA transitions and Rust wire/state parity remain open. |
| `TestJSONDatabase_Load` | Partial: `TestJSONDatabaseLoadEdgeOracle` now asserts missing file, `{}` envelope, ignored version, and skipping invalid MAC/expiry rows; matching Rust cases and file I/O failure injection remain open. |
| `TestJSONDatabase_Store` | Partial: frame and script cases verify persisted bytes and reopen; exact full Go fixture formatting/order table is not. |
| `TestIPv4Config_Options` | Partial: custom v4 domain-name option is emitted exactly; all option priority/deletion/built-in cases are not. |
| `TestBitSet` | Partial: allocation and block behavior exercise the bitset indirectly; every bit boundary case is not. |
| `TestICMPAddressChecker_IsAvailable` | Covered: `TestICMPCheckerOracle` (`icmp_check`) over a scripted connection; IPv4 peers only, no IPv6 or zone rows. |
| `TestICMPAddressChecker_IsAvailable_unrelated` | Covered: `unrelated_then_reply`. |
| `TestICMPAddressChecker_IsAvailable_otherPeer` | Covered: `other_peer`, `unknown_peer`. |
| `TestICMPAddressChecker_IsAvailable_connError` | Covered: `write_error`, `read_error`, `no_reply`. |
| `TestICMPAddressChecker_IsAvailable_closeError` | Covered: `close_error_after_reply`, `close_error_no_reply`. |
| `TestICMPAddressChecker_IsAvailable_badDialer` | Covered: `dial_error`. |
| `TestICMPAddressCheckerConfig_Validate` | Covered without network access by `TestICMPValidationOracle/checker`, including nil, valid, timeout, dialer, clock, and logger cases through `validate_icmp_checker`. |
| `TestDefaultICMPDialerConfig_Validate` | Covered without constructing a socket by `TestICMPValidationOracle/default_dialer` through `validate_icmp_dialer`. |
| `TestNewIPRange` | Partial: `TestLegacyIPRangeConstructorErrorsOracle` reaches the IPv4 start-after/end-equal constructor errors through `V4ServerConf.Validate`; the private helper's IPv6 and oversized-range rows cannot be reached through legacy DHCPv4 configuration, and Rust parity remains open. |
| `TestIPRange_Contains` | Partial: on-link and out-of-range packet cases are covered; the full range table is not. |
| `TestIPRange_Find` | Partial: ordinary address allocation and release are covered; exhaustion and all scan starts are not. |
| `TestIPRange_Offset` | Exception: private range offset representation is not an external protocol contract. |
| `TestDHCPServer_ServeEther4_discover` | Partial: new-client OFFER plus subsequent ACK are covered; static/dynamic/near-expiry/expired offers are not all represented. |
| `TestDHCPServer_ServeEther4_discoverBadHWAddr` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/bad_hardware_address` and `v4_bad_hardware_address`. Both Go and oracle serialize with `FixLengths`, so HLen on the wire is 1, not 6. |
| `TestDHCPServer_ServeEther4_discoverZeroHWAddr` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/zero_hardware_address`, which checks that a zero-MAC DISCOVER receives an Offer. |
| `TestDHCPServer_ServeEther4_discoverExpired` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/expired_lease_reallocated`, which seeds the matching static/dynamic/expired/near-expiry v4 lease set and checks that an unknown client receives the first free range address. |
| `TestDHCPServer_ServeEther4_discoverReset` | Covered: `v4_discover_after_reset` (`actions` between frames). |
| `TestDHCPServer_ServeEther4_discoverMovedLease` | Covered: `v4_discover_moved_lease`. |
| `TestDHCPServer_ServeEther4_discoverUnavailable` | Covered by `TestDHCPv4FrameOracleDiscoverUnavailable`: `address_unavailable` injects a deterministic local busy-address result, and `address_checks` plus response/persisted lease assert probe order and allocation. |
| `TestDHCPServer_ServeEther4_release` | Covered for matched lease removal by `TestDHCPv4FrameOracleLeaseTransitions`; unknown MAC, mismatched IP, and other subnet cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestSelecting` | Partial: successful OFFER→REQUEST→ACK and wrong-IP NAK are covered; wrong server ID and non-zero ciaddr cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestSelectingNoLease` | Covered by `TestDHCPv4FrameOracleLeaseTransitions/selecting_request_nak`. |
| `TestDHCPServer_ServeEther4_requestInitReboot` | Covered: the `v4_init_reboot_*` cases mirror success, wrong subnet, no lease, wrong IP with and without broadcast, expired and non-zero `ciaddr`. |
| `TestDHCPServer_ServeEther4_requestRenewSuccess` | Covered for dynamic renewal and relay forwarding; static and near-expiry cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestRenewFail` | Partial: wrong requested subnet NAK is covered; wrong-IP and unknown lease silent cases remain uncovered. |
| `TestDHCPServer_ServeEther4_decline` | Covered for matched lease block/persistence; mismatch, bad-subnet, and missing requested-IP cases remain uncovered. |
| `TestDHCPServer_ServeEther4_declineReleasesHostname` | Covered: `v4_decline_releases_hostname` and `v4_decline_then_hostname_reused`. |
| `TestNewIPRange` (service) | Partial: service config and ordinary allocator paths are covered; full constructor table is not. |
| `TestIPRange_Contains` (service) | Partial: packet on-link/off-link response cases are covered; full table is not. |
| `TestIPRange_Find` (service) | Partial: allocation and release are covered; exhaustion scan table is not. |
| `TestIPRange_Offset` (service) | Exception: internal offset representation is not an external contract. |

## Explicit protocol limits

- DHCPv6 relay-forward/relay-reply is not implemented in the Go `dhcpsvc`
  handler (the Go source has a TODO for relayed Information-Request); no
  relay parity case can be claimed. DHCPv4 relay agent forwarding is covered.
- NAK is a DHCPv4 message. DHCPv6 rejection paths are status-code Replies;
  the NotOnLink case is included in the v6 request flow.
- No DHCPv4/v6 socket bind, live interface probe, raw ICMP, or low-port test is
  claimed by this oracle. Packet tests use the injected fake device.
- The legacy conflict probe (`addrAvailable`) sends real ICMP, so the oracle
  sets `ICMPTimeout` to 0. Probe and blocklisting on conflict are not captured.
- `server4`/`server6` sockets, `Start`, interface address discovery and Router
  Advertisement are not exercised.
