# Scope 8 Go test map: clients and address processing

Fixed input cases are in `cases.jsonl`; `cases_test.go` asserts persistent add/update/find/remove/conflict behavior, subnet-only settings, client settings by DHCP MAC, DHCP/ARP runtime sources, and WHOIS parse/redirect with the dialed hosts, and compares all output with `golden.jsonl`. `address_processing_test.go` uses a local rDNS exchanger, `net.Pipe` WHOIS stub, and a mutable loopback-free ARP stub to verify address updates and ARP refresh.

| Go test | Oracle case or status | What the evidence covers / remains open |
|---|---|---|
| `internal/client/persistent_internal_test.go::TestPersistent_EqualIDs` | `tests/identity.rs::persistent_equal_ids_matches_all_go_identifier_cases` | All 15 upstream equality cases are ported and pass. |
| `internal/client/index_internal_test.go::TestClientIndex_Find`; `::TestClientIndex_Clashes` | `tests/storage.rs::find_ip_uses_longest_subnet_and_find_params_priority`; `::index_clashes_cover_ip_subnet_mac_and_client_id`; `::subnet_lookup_strips_zone_for_link_local_addresses` | IP/subnet/MAC/ClientID clashes, longest-prefix selection, and link-local zone stripping are tested. Full per-identifier lookup precedence and every upstream case still need comparison. |
| `::TestMACToKey`; `::TestIndex_FindByIPWithoutZone`; `::TestClientIndex_RangeByName`; `::TestIndex_FindByName`; `::TestIndex_FindByMAC` | `tests/identity.rs`; `tests/storage.rs::range_by_name_is_sorted_like_go_storage`; `::subnet_lookup_strips_zone_for_link_local_addresses` | MAC spellings, name ordering, and zone-less lookup have direct Rust tests. Individual index APIs are not represented by the JSONL script. |
| `internal/client/storage_test.go::TestStorage_Add_hostsfile` | NOT_REPRESENTABLE | Current runtime oracle accepts DHCP/ARP inputs only; host-file updates require a `HostsContainer` operation. |
| `::TestStorage_Add_arp` | `TestClientARPRefreshOracle` (partial) | Mutable local ARP refresh replaces a stale neighbor. Periodic ticker timing is not tested. |
| `::TestStorage_Add_whois` | PARTIAL | The direct address processor verifies a parsed WHOIS update and the JSONL case verifies WHOIS parsing/redirect; storage persistence/precedence against persistent clients is open. |
| `::TestClientsDHCP` | `dhcp_arp_runtime_and_filtering` (partial) | DHCP runtime source; `find`, `find_loose` and `apply_filtering` select the persistent client by lease MAC. Lease conflicts and updates are open. |
| `::TestClientsAddExisting`; `::TestStorage_Add` | `persistent_mutations_and_conflict`; `cidr_conflict` (partial) | Duplicate IP and exact CIDR conflict are asserted. Other malformed IDs, MAC collisions, and duplicate-name cases remain open. |
| `::TestStorage_RemoveByName`; `::TestStorage_Update`; `::TestStorage_Find` | `persistent_mutations_and_conflict` | Update keeps the UID, the old IP and ClientID stop matching, removal empties the storage. Full field validation is open. |
| `::TestStorage_FindLoose` | `dhcp_arp_runtime_and_filtering` (partial) | DHCP-MAC match and no match for an ARP-only MAC. Zone stripping is not covered. |
| `::TestStorage_RangeByName` | `tests/storage.rs::range_by_name_is_sorted_like_go_storage` | Ordering and the resulting persistent client list are asserted. |
| `::TestStorage_CustomUpstreamConfig` | NOT_REPRESENTABLE | Client JSONL output does not expose the effective upstream selector; source: `internal/client/storage.go::CustomUpstreamConfig`. |
| `internal/client/addrproc_test.go::TestEmptyAddrProc` | NOT_APPLICABLE | Empty implementation lifecycle only; no address data behavior. |
| `::TestDefaultAddrProc_Process_rDNS`; `::TestDefaultAddrProc_Process_WHOIS` | `TestClientAddressProcessingOracle` (partial) | Combined successful rDNS and WHOIS update through local stubs. Private/loopback skips, errors, and cache behavior remain open. |
| `::TestDefaultAddrProc_Close` | PARTIAL | Processor is closed after queued work in the local test; duplicate close/error semantics are not asserted. |
| `internal/whois/whois_test.go::TestDefault_Process` | `whois_redirect`; `TestClientAddressProcessingOracle` (partial) | Local parser redirect and one structured WHOIS response are asserted. Invalid records, redirects limits, and size bounds remain open. |
| `internal/ipset/ipset_linux_internal_test.go::TestManager_Add` | `tests/ipset.rs::manager_add_routes_ipv4_and_ipv6_like_go_test_manager_add` (partial) | Trait-backed manager routes IPv4 and IPv6, performs suffix/catch-all lookup, persistent deduplication, and close. A real Linux netfilter adapter and its namespace behavior are still missing. |
| `internal/client/client_test.go::TestMain` | NOT_APPLICABLE | Go test harness setup, not a behavior case. |

`go test` and `go vet` evidence is recorded in [`../runtime/HANDOFF.md`](../runtime/HANDOFF.md). Rows marked PARTIAL or NOT_REPRESENTABLE remain open for Rust parity.
