# Go DHCP test inventory

Inventory is based on every `Test*` function in `internal/dhcpd` and
`internal/dhcpsvc` at `prep-dhcp`. `Covered` means a named oracle test exercises
the same externally visible behavior. `Partial` states the precise gap; these
entries are not parity claims. `Exception` records why that Go test cannot be
represented by this packet/JSON oracle.

## `internal/dhcpd`

| Go test | Oracle evidence or exception |
|---|---|
| `TestMain` | Go test harness initialization only; no behavior to port. |
| `TestDB` | Partial: `TestScriptAndBothDatabaseReaders` opens service JSON via both service and legacy readers; legacy write/round-trip behavior is not fully covered. |
| `TestV4Server_badRange` | Covered: `TestLegacyDHCPv4ConfigValidationOracle` checks gateway-in-range and both subnet boundary errors exactly. |
| `TestParseOpt` | Exception: legacy DHCP option text grammar is not part of the `dhcpsvc` frame input API; custom wire options are covered separately. |
| `TestPrepareOptions` | Partial: service wire custom-option output is checked by `TestDHCPv4FrameOracleLeaseTransitions/relay_and_custom_server_option`; legacy option priority and built-in option composition remain uncovered. |
| `TestDHCPConn_WriteTo_common` (Linux) | Exception: raw packet socket write path needs an OS socket; fake-device response bytes are covered, socket I/O is not. |
| `TestDHCPConn_WriteTo_common` (BSD) | Exception: BSD-specific raw packet socket path is not available in the Linux oracle run. |
| `TestBuildEtherPkt` (Linux) | Exception: platform-specific legacy Ethernet packet construction. |
| `TestBuildEtherPkt` (BSD) | Exception: BSD-specific Ethernet packet construction. |
| `TestV4Server_Send` (Linux) | Exception: legacy raw socket send path. |
| `TestV4Server_Send` (BSD) | Exception: BSD-specific legacy raw socket send path. |
| `TestNewIPRange` | Partial: service range validation and allocation paths are exercised; legacy internal range constructor errors are not. |
| `TestIPRange_Contains` | Partial: valid in-range and out-of-range packet allocation behavior is represented; full legacy interval table is not. |
| `TestIPRange_Find` | Partial: ordinary free-address allocation is represented; legacy exhaustion/scan cases are not. |
| `TestIPRange_Offset` | Exception: internal offset representation is not an external protocol contract. |
| `TestV6_AddRemove_static` | Partial: HTTP v6 static add/update is exercised; legacy v6 removal semantics and all lease fixtures are not. |
| `TestV6_AddReplace` | Partial: HTTP v6 static add/update is exercised; legacy replacement edge cases are not. |
| `TestV6GetLease` | Partial: `legacy_db` reads legacy data, but the complete v6 lease selection matrix is not represented. |
| `TestV6GetDynamicLease` | Partial: initial dynamic leases and frame renewals are exercised in `TestDHCPv6FrameOracleLeaseTransitions`; legacy v6 filtering cases remain uncovered. |
| `TestIP6InRange` | Exception: private legacy v6 allocation helper has no public oracle operation; service v6 packet handling is covered separately. |
| `TestV6_FindMACbyIP` | Partial: `TestScriptAndBothDatabaseReaders` checks service MAC lookup; legacy v6 lookup and expiry cases are not. |
| `TestV6Server_HostByIP` | Partial: script oracle checks service hostname lookup; full legacy v6 behavior is not. |
| `TestV6Server_IPByHost` | Partial: script oracle checks service reverse lookup; full legacy v6 behavior is not. |
| `TestCreateICMPv6RAPacket` | Exception: legacy Router Advertisement construction is a separate raw ICMPv6 subsystem, not DHCP frame processing. |
| `TestV4Server_leasing` | Partial: v4 DISCOVER/REQUEST and HTTP CRUD cover common lease creation; legacy static/dynamic lease selection branches are not fully covered. |
| `TestV4Server_AddRemove_static` | Partial: HTTP v4 add/remove is covered; legacy direct server indexes and callbacks are not asserted. |
| `TestV4_AddReplace` | Partial: HTTP add/update maps successful replace and duplicate cases; the full direct replace table is not. |
| `TestV4Server_handle_optionsPriority` | Exception: legacy v4 option precedence is not exercised by `dhcpsvc` option fixtures. |
| `TestV4Server_updateOptions` | Exception: legacy option string parsing/update/delete behavior is not represented. |
| `TestV4StaticLease_Get` | Partial: HTTP static lease state is visible in status; direct legacy lease serialization fields are not fully compared. |
| `TestV4DynamicLease_Get` | Partial: frame oracle checks active v4 leases and expiration update; the complete legacy dynamic lease JSON matrix is not. |
| `TestNormalizeHostname` | Exception: legacy hostname normalization is not an HTTP or frame oracle operation. |
| `TestV4Server_FindMACbyIP` | Partial: service script checks MAC lookup; legacy v4 helper behavior is not fully covered. |
| `TestV4Server_handleDecline` | Partial: v4 service decline/block is covered; legacy DHCPv4 server decline behavior is separate. |
| `TestV4Server_handleRelease` | Partial: v4 service release is covered; legacy DHCPv4 server release behavior is separate. |
| `TestV4Server_validateStaticLease_emptyHostname` | Covered through `TestHTTPStaticLeaseRoutes` empty-hostname static lease add. |
| `TestV4Server_HostByIP` | Partial: script oracle checks service host lookup; legacy v4 lookup/expiry cases are not. |
| `TestV4Server_IPByHost` | Partial: script oracle checks service reverse lookup; legacy v4 lookup/expiry cases are not. |
| `TestServer_handleDHCPStatus` | Partial: HTTP status, static CRUD, reset, and disabled set-config are exercised; exact legacy status fixture/ordering is not fully asserted. |
| `TestServer_HandleUpdateStaticLease` | Covered for HTTP v4 and v6 update success by `TestHTTPStaticLeaseRoutes`; status route also reads the resulting state. |
| `TestServer_HandleUpdateStaticLease_validation` | Covered for unknown MAC, duplicate IP, and duplicate hostname in `TestHTTPStaticLeaseRoutes`; response body fragments are asserted. |
| `TestDHCPConn_Broadcast` (other OSes) | Exception: raw broadcast socket behavior is OS-specific. |
| `TestDHCPConn_Broadcast` (BSD) | Exception: BSD raw broadcast socket behavior is not exercised in this Linux oracle. |
| `TestBitSet` | Partial: allocation and blocked address behavior are exercised; internal bitset boundary table is not. |
| `TestServer_notImplemented` (Windows) | Exception: Windows-only unimplemented stub; this Linux build does not compile that file. |

## `internal/dhcpsvc`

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
| `TestDHCPServer_UpdateStaticLease` | Partial: HTTP and script exercise successful updates; the complete direct service collision matrix is not. |
| `TestDHCPServer_UpdateStaticLease_rename` | Partial: script changes a hostname; case-folding and rename collision details are not. |
| `TestDHCPServer_RemoveLease` | Partial: script and DHCPv4/v6 release exercise removal; all blocked/static edge cases are not. |
| `TestDHCPServer_RemoveLease_blocked` | Partial: decline stores a blocked lease and hides it from active leases; direct removal behavior for blocked entries is not. |
| `TestDHCPServer_emptyHostname` | Partial: static empty hostname is exercised by `TestHTTPStaticLeaseRoutes`; dynamic empty hostname cases are not. |
| `TestDHCPServer_Reset` | Partial: HTTP `reset` and `reset_leases` are exercised; concurrent reset and every persisted state case are not. |
| `TestServer_Leases` | Partial: frame output returns sorted active leases for v4 and v6. |
| `TestServer_Leases_expired` | Covered: `TestDHCPFrameOracleExpiredLeases` seeds expired v4 and v6 leases under the fixed clock and checks that neither appears in active leases. |
| `TestDHCPServer_ServeEther6_solicit` | Partial: rapid-commit and regular Advertise are covered; all existing/static/expired hostname subcases are not. |
| `TestDHCPServer_ServeEther6_solicitExhausted` | Partial: `TestDHCPv6FrameOracleSolicitExhausted` seeds all 256 addresses in the fixed frame pool and checks `NoAddrsAvail`; the input cannot reproduce the Go test's custom `2001:db8::fe`–`::ff` two-address range. |
| `TestDHCPServer_ServeEther6_solicitRapidCommit` | Covered for successful raw-frame rapid commit by `TestDHCPv6FrameOracle`, which compares the full response option list including Server ID, Client ID, IA_NA, Preference, SOL_MAX_RT, and Rapid Commit; exhaustion and failed-store variants remain uncovered. |
| `TestDHCPServer_ServeEther6_request` | Covered for successful Request and NotOnLink Reply by `TestDHCPv6FrameOracleRequestFlows`; static and extending existing binding variants remain uncovered. |
| `TestDHCPServer_ServeEther6_requestWithSolicit` | Partial: `TestDHCPv6FrameOracleRequestWithSolicit` sends Solicit then Request on one server and checks Advertise, Reply, and the resulting lease; the rapid-commit variant remains uncovered. |
| `TestDHCPServer_ServeEther6_confirm` | Covered for on-link success by `TestDHCPv6FrameOracleRequestFlows`; all-address and no-address variants remain uncovered. |
| `TestDHCPServer_ServeEther6_renew` | Covered for successful renewal and NoBinding response by the v6 frame tests; static/expiry/no-IA variants remain uncovered. |
| `TestDHCPServer_ServeEther6_rebind` | Covered for successful Rebind by `TestDHCPv6FrameOracleLeaseTransitions`; static/expiry/no-binding cases remain uncovered. |
| `TestDHCPServer_ServeEther6_info` | Covered for basic Information-Request Reply by `TestDHCPv6FrameOracleRequestFlows`; optional client/server identifier combinations remain uncovered. |
| `TestDHCPServer_ServeEther6_release` | Covered for successful release by `TestDHCPv6FrameOracleLeaseTransitions`; missing binding, mismatch, and absent IA cases remain uncovered. |
| `TestDHCPServer_ServeEther6_decline` | Covered for successful decline and persisted block by `TestDHCPv6FrameOracleLeaseTransitions`; missing binding, mismatch, and absent IA cases remain uncovered. |
| `TestJSONDatabase_Load` | Partial: both readers cover valid and malformed input; empty, partially invalid, and version fixtures are not all asserted. |
| `TestJSONDatabase_Store` | Partial: frame and script cases verify persisted bytes and reopen; exact full Go fixture formatting/order table is not. |
| `TestIPv4Config_Options` | Partial: custom v4 domain-name option is emitted exactly; all option priority/deletion/built-in cases are not. |
| `TestBitSet` | Partial: allocation and block behavior exercise the bitset indirectly; every bit boundary case is not. |
| `TestICMPAddressChecker_IsAvailable` | Partial: upstream cases use `fakenet.PacketConn` and an injected fake dialer (`internal/dhcpsvc/icmp_test.go:97-98`), so they do not need live/raw sockets. Frame input only supports a generic deterministic `address_unavailable` checker, not scripted ICMP replies and peers. |
| `TestICMPAddressChecker_IsAvailable_unrelated` | Partial: upstream uses fake packet data; the oracle has no scripted ICMP response field for unrelated replies. |
| `TestICMPAddressChecker_IsAvailable_otherPeer` | Partial: upstream uses a fake packet connection and peer address; the oracle does not expose the ICMP peer. |
| `TestICMPAddressChecker_IsAvailable_connError` | Partial: upstream injects a dialer error; the oracle has no ICMP dialer error input. |
| `TestICMPAddressChecker_IsAvailable_closeError` | Partial: upstream injects a fake connection close error; the oracle has no close-result input. |
| `TestICMPAddressChecker_IsAvailable_badDialer` | Partial: upstream injects a dialer error; the oracle has no ICMP dialer input. |
| `TestICMPAddressCheckerConfig_Validate` | Covered without network access by `TestICMPValidationOracle/checker`, including nil, valid, timeout, dialer, clock, and logger cases through `validate_icmp_checker`. |
| `TestDefaultICMPDialerConfig_Validate` | Covered without constructing a socket by `TestICMPValidationOracle/default_dialer` through `validate_icmp_dialer`. |
| `TestNewIPRange` | Partial: valid config and packet allocation are covered; constructor error table is not. |
| `TestIPRange_Contains` | Partial: on-link and out-of-range packet cases are covered; the full range table is not. |
| `TestIPRange_Find` | Partial: ordinary address allocation and release are covered; exhaustion and all scan starts are not. |
| `TestIPRange_Offset` | Exception: private range offset representation is not an external protocol contract. |
| `TestDHCPServer_ServeEther4_discover` | Partial: new-client OFFER plus subsequent ACK are covered; static/dynamic/near-expiry/expired offers are not all represented. |
| `TestDHCPServer_ServeEther4_discoverBadHWAddr` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/bad_hardware_address`, which sends the upstream malformed one-byte client hardware address with HLen 6 and expects silence. |
| `TestDHCPServer_ServeEther4_discoverZeroHWAddr` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/zero_hardware_address`, which checks that a zero-MAC DISCOVER receives an Offer. |
| `TestDHCPServer_ServeEther4_discoverExpired` | Covered by `TestDHCPv4FrameOracleDiscoverEdgeCases/expired_lease_reallocated`, which seeds the matching static/dynamic/expired/near-expiry v4 lease set and checks that an unknown client receives the first free range address. |
| `TestDHCPServer_ServeEther4_discoverReset` | Partial: reset cannot be interleaved into the frame operation; it accepts initial leases and frames but has no reset step between them. |
| `TestDHCPServer_ServeEther4_discoverMovedLease` | Partial: the frame operation cannot update a static lease/index between frames; `initial_leases` only sets initial state. |
| `TestDHCPServer_ServeEther4_discoverUnavailable` | Covered by `TestDHCPv4FrameOracleDiscoverUnavailable`: `address_unavailable` injects a deterministic local busy-address result, and `address_checks` plus response/persisted lease assert probe order and allocation. |
| `TestDHCPServer_ServeEther4_release` | Covered for matched lease removal by `TestDHCPv4FrameOracleLeaseTransitions`; unknown MAC, mismatched IP, and other subnet cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestSelecting` | Partial: successful OFFER→REQUEST→ACK and wrong-IP NAK are covered; wrong server ID and non-zero ciaddr cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestSelectingNoLease` | Covered by `TestDHCPv4FrameOracleLeaseTransitions/selecting_request_nak`. |
| `TestDHCPServer_ServeEther4_requestInitReboot` | Partial: `TestDHCPv4FrameOracleRequestInitReboot` checks a successful static lease ACK with the exact response options (message type, Server Identifier, 24-hour lease time, and hostname); wrong-subnet, no-lease, mismatch, expired, and non-zero-ciaddr table rows remain uncovered. |
| `TestDHCPServer_ServeEther4_requestRenewSuccess` | Covered for dynamic renewal and relay forwarding; static and near-expiry cases remain uncovered. |
| `TestDHCPServer_ServeEther4_requestRenewFail` | Partial: wrong requested subnet NAK is covered; wrong-IP and unknown lease silent cases remain uncovered. |
| `TestDHCPServer_ServeEther4_decline` | Covered for matched lease block/persistence; mismatch, bad-subnet, and missing requested-IP cases remain uncovered. |
| `TestDHCPServer_ServeEther4_declineReleasesHostname` | Exception: the blocked lease is persisted, but hostname lookup after decline is not compared. |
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
