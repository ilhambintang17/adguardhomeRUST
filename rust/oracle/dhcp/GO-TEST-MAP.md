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
| `TestDB` | Covered: round trips, the load envelope cases (`legacy_database_envelope_edges_match_go`), and read, open and replace failures with their texts (`database_io_errors_match_go`). |
| `TestV4Server_badRange` | Covered: `TestLegacyDHCPv4ConfigValidationOracle` checks gateway-in-range and both subnet boundary errors exactly. |
| `TestParseOpt` | Partial: valid values of every type are compared on the wire, and `option_strings_match_go` compares which strings are accepted. The log line for a bad string (`dhcpv4: bad option string at index N`) is not written by Rust. |
| `TestPrepareOptions` | Partial: all implicit options, explicit types, deletion, repeated-code priority and two interface DNS addresses (`declines_lookups_and_two_addresses_match_go`) are compared. The bad-option log line is not written. |
| `TestDHCPConn_WriteTo_common` (Linux) | Partial: the real `dhcpConn.WriteTo` runs over recording connections for unicast-MAC, unicast-IP and broadcast; write and wrap errors are not injected. |
| `TestDHCPConn_WriteTo_common` (BSD) | Exception: BSD-only file, not built on Linux. |
| `TestBuildEtherPkt` (Linux) | Partial: whole Ethernet frames are in the oracle output; the golden file records MACs, IPs, ports and TTL, not checksums. `TestGoDHCPv4FrameHelperOversizeLengths` separately records actual Go helper behavior for a 65,508-byte payload: 65,550-byte frame, wrapped IPv4 Total Length 0, UDP length 65,516. This direct-helper quirk is unreachable through Go's production server receive buffer. |
| `TestBuildEtherPkt` (BSD) | Exception: BSD-only. |
| `TestV4Server_Send` (Linux) | Covered: relay, relay NAK, NAK broadcast, `ciaddr` unicast, MAC unicast and broadcast-flag destinations in `TestLegacyOracle`. |
| `TestV4Server_Send` (BSD) | Exception: BSD-only. |
| `TestNewIPRange` | Partial: range validation and allocation only; constructor errors are not. |
| `TestIPRange_Contains` | Partial: in-range and out-of-range leases (`v4_db_invalid_rows`); not the full table. |
| `TestIPRange_Find` | Partial: free-address allocation, exhaustion and expired reclaim (`v4_exhaustion_and_reclaim`). |
| `TestIPRange_Offset` | Exception: internal offsets. Note the observable quirk: a static lease outside the range marks offset 0, so `RangeStart` is never offered (`v4_decline`, `v4_hostname_conflict`). |
| `TestV6_AddRemove_static` | Partial: `v6_http_static_lifecycle` (add, update, remove, file contents). |
| `TestV6_AddReplace` | Partial: HTTP replace path only. |
| `TestV6GetLease` | Partial: Go-only `v6_solicit_request`, `v6_bound_transitions`; Rust wire parity covers initial SOLICIT, matching REQUEST, static/dynamic RENEW, and wrong-Server-ID silence in `legacy_v6_*` tests. `v6_static_lease_solicit_and_request_match_go` ports static-lease SOLICIT→REQUEST and final lease state; its 1/1 PASS (34.39 s) predates the added app lookup step, so the current test is pending coordinator rerun. Passing Rust full-wire regressions cover expired dynamic Confirm (`legacy_v6_confirm_with_expired_dynamic_lease_matches_go_wire`) and no-lease Confirm (`legacy_v6_confirm_without_lease_returns_empty_reply_like_go`). Valid DUID-LLT extraction, no-IA_NA `ADGH` fallback, Rapid Commit echo, unsupported-DUID outer replies, malformed options, and relay peer EUI-64 MAC selection (`relay_peer_eui64_overrides_duid_mac_like_go`) pass. The full Go lease-table test matrix remains partial. |
| `TestV6GetDynamicLease` | Partial: `v6_exhaustion_and_reclaim`; `legacy_v6_renewal_and_server_id_policy_match_go` and the `legacy_v6` unit test pass dynamic renewal wire/expiry checks. |
| `TestIP6InRange` | Exception: private helper; no direct case. |
| `TestV6_FindMACbyIP` | Partial: `v6_static_lease_solicit_and_request_match_go` checks one active static v6 lease; `v6_dynamic_mac_lookup_expiry_and_absence_match_go` adds active→expired dynamic and absent-address lookups through the application's `MACByIP` wrapper. Both cases need the queued focused Rust run. The direct v6 method's IPv4-address row is not reachable through the wrapper, which dispatches IPv4 to v4. |
| `TestV6Server_HostByIP` | Partial: the added lookup in `v6_static_lease_solicit_and_request_match_go` is intended to assert that application-level `HostByIP` returns `""` for IPv6, as the Go wrapper explicitly does; rerun pending. The direct `v6Server` method matrix remains inaccessible through the application oracle. |
| `TestV6Server_IPByHost` | Partial: the same application lookup is intended to assert that `IPByHost` remains v4-only; rerun pending. The direct `v6Server` method matrix remains inaccessible through the application oracle. |
| `TestCreateICMPv6RAPacket` | Exception: Router Advertisement, not DHCP; no oracle. |
| `TestV4Server_leasing` | Partial: discover/request, static and dynamic selection, hostname conflict; not the Go table. |
| `TestV4Server_AddRemove_static` | Partial: `v4_http_static_lifecycle`; change notifications recorded in `notify`. |
| `TestV4_AddReplace` | Partial: HTTP add/update only. |
| `TestV4Server_handle_optionsPriority` | Covered: implicit table, one and two interface addresses, configured types, deletion and repeated codes. |
| `TestV4Server_updateOptions` | Covered: the same wire tests as the options priority row. |
| `TestV4StaticLease_Get` | Partial: static ACK, FQDN, and DISCOVER/OFFER wire behavior are compared with Go in passing live-wire tests. Lease-list/state parity remains open. |
| `TestV4DynamicLease_Get` | Partial: dynamic DISCOVER/ACK wire behavior, including configured FQDN and relay-agent options, is compared with Go in passing tests. Lease-list/state parity remains open. |
| `TestNormalizeHostname` | Partial: the original rows cover spaces/underscores, invalid punctuation, and all-invalid input; `legacy_v4_hostname_dots_and_hyphens_match_go_wire` now passes and fixes the discovered dot-preservation/hyphen-separator mismatch. The full Go table remains only partially ported. |
| `TestV4Server_FindMACbyIP` | Covered: static, dynamic and expired leases (`declines_lookups_and_two_addresses_match_go`). |
| `TestV4Server_handleDecline` | Covered: known, unknown, duplicate-IP, other client, other address, other subnet, no requested address and `ciaddr` only. |
| `TestV4Server_handleRelease` | Covered: static, unknown, other client, other address, other subnet, no requested address, state, file and rediscovery. |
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

**NOT_APPLICABLE to the shipped application path:** `internal/home/home.go`
calls `internal/dhcpd.Create`; `dhcpsvc.New` has no non-test caller. The rows
below describe future-service behavior only. Scope 6 parity is measured against
`internal/dhcpd` and the `legacy` oracle operation, so do not port
`dhcpsvc`-specific behavior into the legacy server.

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
| `TestDHCPServer_UpdateStaticLease` | NOT_APPLICABLE to current app path: direct service-script coverage is future `dhcpsvc` behavior; legacy HTTP mutation is tracked by `TestServer_HandleUpdateStaticLease`. |
| `TestDHCPServer_UpdateStaticLease_rename` | NOT_APPLICABLE to current app path: no non-test `dhcpsvc.New` caller; legacy HTTP mutation is tracked by `TestServer_HandleUpdateStaticLease`. |
| `TestDHCPServer_RemoveLease` | Partial: script and DHCPv4/v6 release exercise removal; all blocked/static edge cases are not. |
| `TestDHCPServer_RemoveLease_blocked` | NOT_APPLICABLE to current app path: the direct service API is not wired; legacy DB and packet behavior remain in `internal/dhcpd` rows. |
| `TestDHCPServer_emptyHostname` | Partial: static empty hostname is exercised by `TestHTTPStaticLeaseRoutes`; dynamic empty hostname cases are not. |
| `TestDHCPServer_Reset` | Partial: HTTP `reset` and `reset_leases` are exercised; concurrent reset and every persisted state case are not. |
| `TestServer_Leases` | Partial: frame output returns sorted active leases for v4 and v6. |
| `TestServer_Leases_expired` | Covered: `TestDHCPFrameOracleExpiredLeases` seeds expired v4 and v6 leases under the fixed clock and checks that neither appears in active leases. |
| `TestDHCPServer_ServeEther6_solicit` | Partial: rapid-commit and regular Advertise are covered; `relay_peer_eui64_overrides_duid_mac_like_go` compares lease identity when a relay peer address carries an EUI-64; all existing/static/expired hostname subcases are not. |
| `TestDHCPServer_ServeEther6_solicitExhausted` | Covered: `v6_solicit_exhausted_two_addresses` (and `_rapid_commit`) use the Go range `2001:db8::fe`-`::ff`. |
| `TestDHCPServer_ServeEther6_solicitRapidCommit` | Covered for successful raw-frame rapid commit by `TestDHCPv6FrameOracle`, which compares the full response option list including Server ID, Client ID, IA_NA, Preference, SOL_MAX_RT, and Rapid Commit; exhaustion and failed-store variants remain uncovered. |
| `TestDHCPServer_ServeEther6_request` | Partial: full replies, leases and file are pinned by `v6_request_with_lease` and `v6_request_without_leases` (`testdata/service.golden.json`); static, expired, multi-address and identifier-mismatch rows are not. |
| `TestDHCPServer_ServeEther6_requestWithSolicit` | Covered: `TestDHCPv6FrameOracleRequestWithSolicit` and `v6_rapid_commit_then_request`. |
| `TestDHCPServer_ServeEther6_confirm` | Partial: full replies, leases and file are pinned by `v6_confirm_with_lease` and `v6_confirm_without_leases` (`testdata/service.golden.json`); static, expired, multi-address and identifier-mismatch rows are not. |
| `TestDHCPServer_ServeEther6_renew` | NOT_APPLICABLE to current app path: this is the future `dhcpsvc` handler; legacy renewal is covered separately by `legacy_v6_renewal_and_server_id_policy_match_go`. |
| `TestDHCPServer_ServeEther6_rebind` | NOT_APPLICABLE to current app path: this is the future `dhcpsvc` handler; legacy Server ID policy is covered separately by `legacy_v6_renewal_and_server_id_policy_match_go`. |
| `TestDHCPServer_ServeEther6_info` | NOT_APPLICABLE to current app path: this is the future `dhcpsvc` handler and has different optional-Server-ID rules from legacy `internal/dhcpd`. |
| `TestDHCPServer_ServeEther6_release` | NOT_APPLICABLE to current app path: this is the future `dhcpsvc` handler; legacy release is covered by `legacy_v6_release_reply_matches_go_wire`. |
| `TestDHCPServer_ServeEther6_decline` | NOT_APPLICABLE to current app path: this is the future `dhcpsvc` handler; legacy decline is covered by legacy DHCPv6 tests. |
| `TestJSONDatabase_Load` | NOT_APPLICABLE to current app path: `dhcpd.dbLoad` reads the same on-disk format with its own loader; legacy parity is covered by `legacy_database_envelope_edges_match_go`. |
| `TestJSONDatabase_Store` | NOT_APPLICABLE to current app path: production uses `internal/dhcpd.writeDB`; its Rust cross-read/reopen parity is tracked under `TestDB`. |
| `TestIPv4Config_Options` | Partial: custom v4 domain-name option is emitted exactly; all option priority/deletion/built-in cases are not. |
| `TestBitSet` | Partial: allocation and block behavior exercise the bitset indirectly; every bit boundary case is not. |
| `TestICMPAddressChecker_IsAvailable` | Covered: `TestICMPCheckerOracle` (`icmp_check`) over a scripted connection; IPv4 peers only, no IPv6 or zone rows. |
| `TestICMPAddressChecker_IsAvailable_unrelated` | Covered: `unrelated_then_reply`; Rust's `answered_has_total_deadline_when_irrelevant_packets_keep_arriving` additionally proves a stream of irrelevant packets cannot extend the overall 3-second deadline (RED before fix, GREEN after). |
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

## Added boundary regressions

`receive_limit_test.go::TestGoDHCPv4ServerUses4096ByteReceiveBuffer` invokes
the actual Go `server4.Server.Serve` with a fake `net.PacketConn` and verifies
the server reads into a 4096-byte buffer. Both Go DHCPv4 and DHCPv6 server
implementations use that receive size. Rust's service now uses the same buffer
size; its production parity is covered by the Go boundary test and the seeded
service differential run, which remains pending for the newest Rust changes.
Rust's `oversized_unicast_reply_rejects_unrepresentable_frame_length` is a
defensive serializer test: Go's direct helper wraps the length fields as
documented above, while a production packet from the Go receive path cannot
contain a payload larger than 4096 bytes.

The service differential `duplicate_v6_option_request_lists_are_merged_like_go`
uses the exact 82-byte DHCPv6 fuzz request from seed `2026160953`, step 18. The
request has two ORO options and asks for DNS option 23 only in the second. Go's
cached DHCPv6 library merges repeated ORO options; Rust now checks every ORO
without allocating. The regression was RED before the fix and GREEN after it.
The post-fix 600-second seeded service differential is recorded in the crate
`HANDOFF.md`.

## Explicit protocol limits

- DHCPv6 relay-forward/relay-reply is not implemented in the Go `dhcpsvc`
  handler (the Go source has a TODO for relayed Information-Request). The
  legacy `dhcpd` oracle covers one relayed SOLICIT's client-MAC selection from
  the peer EUI-64, not full relay reply encapsulation. DHCPv4 relay agent
  forwarding is covered.
- NAK is a DHCPv4 message. DHCPv6 rejection paths are status-code Replies;
  the NotOnLink case is included in the v6 request flow.
- No DHCPv4/v6 socket bind, live interface probe, raw ICMP, or low-port test is
  claimed by this oracle. Packet tests use the injected fake device.
- The legacy conflict probe (`addrAvailable`) sends real ICMP, so the oracle
  sets `ICMPTimeout` to 0. Probe and blocklisting on conflict are not captured.
- `server4`/`server6` sockets, `Start`, interface address discovery and Router
  Advertisement are not exercised.
