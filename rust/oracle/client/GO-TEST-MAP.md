# Scope 8 Go test map: clients and address processing

Rust consumer coverage is in agh-client/tests/oracle.rs::representable_golden_client_cases_match_public_api. It reads the same five cases and golden rows, checking storage operations, DHCP-MAC lookup, DHCP/ARP runtime source selection, and WHOIS redirects against the public crate API. It compares only persistent identity projections (name, uid, normalized ids), because the crate has no settings or upstream model. The six apply_filtering steps are explicitly skipped because filtering settings belong to another scope; this test does not establish filtering parity. Address processor worker behavior remains covered only by its separate focused tests.

Fixed input cases are in `cases.jsonl`; `cases_test.go` asserts persistent add/update/find/remove/conflict behavior, subnet-only settings, client settings by DHCP MAC, DHCP/ARP runtime sources, and WHOIS parse/redirect with the dialed hosts, and compares all output with `golden.jsonl`. `address_processing_test.go` uses a local rDNS exchanger, `net.Pipe` WHOIS stub, and a mutable loopback-free ARP stub to verify address updates and ARP refresh.

| Go test | Go oracle (`gotests.golden.jsonl`) | Rust test | Open |
|---|---|---|---|
| `persistent_internal_test.go::TestPersistent_EqualIDs` | (Rust port only) | `tests/identity.rs::persistent_equal_ids_matches_all_go_identifier_cases` | none |
| `index_internal_test.go::TestClientIndex_Find` | yes, + precedence, unmasked subnet tie | partial: `tests/storage.rs` | subnet tie |
| `index_internal_test.go::TestClientIndex_Clashes` | yes, exact errors | partial: `storage.rs::index_clashes_cover_ip_subnet_mac_and_client_id` (no messages) | messages |
| `index_internal_test.go::TestMACToKey` | yes; 3-byte panic is unexported (only the parse rejection) | partial: `identity.rs` MAC tests | none known |
| `index_internal_test.go::TestIndex_FindByIPWithoutZone` | yes | partial: `storage.rs::find_uses_dhcp_mac_and_loose_zone_fallback` | zero address, zoned argument |
| `index_internal_test.go::TestClientIndex_RangeByName` | yes | `storage.rs::range_by_name_is_sorted_like_go_storage` | none |
| `index_internal_test.go::TestIndex_FindByName` | yes, via Update/RemoveByName | missing (not-found update untested) | error prefix |
| `index_internal_test.go::TestIndex_FindByMAC` | yes | partial: MAC lookup via DHCP test | none known |
| `storage_test.go::TestStorage_Add_hostsfile` | yes | missing | runtime storage |
| `storage_test.go::TestStorage_Add_arp` | yes, + empty/error refresh, periodic | missing (`oracle.rs` only fills the index) | runtime storage |
| `storage_test.go::TestStorage_Add_whois` | yes | missing | runtime storage |
| `storage_test.go::TestClientsDHCP` | yes | partial: `oracle.rs` DHCP source selection | runtime storage |
| `storage_test.go::TestClientsAddExisting` | yes; dhcpd replaced by MACByIP fake | missing | runtime storage |
| `storage_test.go::TestStorage_Add` | yes, all errors, order, tags, upstreams, SetIDs errors | partial: `storage.rs::add_conflict_update_and_remove_match_go_storage` | tags, upstreams, messages |
| `storage_test.go::TestStorage_RemoveByName` | yes | `storage.rs` (add/remove test) | none |
| `storage_test.go::TestStorage_Find` | yes (shared with TestClientIndex_Find) | partial: `storage.rs` | parse step |
| `storage_test.go::TestStorage_FindLoose` | yes, + id/DHCP/zoneless order | partial: `storage.rs` | none known |
| `storage_test.go::TestStorage_Update` | yes, exact errors | partial: success path only | messages |
| `storage_test.go::TestStorage_RangeByName` | yes | `storage.rs::range_by_name_is_sorted_like_go_storage` | none |
| `storage_test.go::TestStorage_CustomUpstreamConfig` | yes (config identity) | missing | upstream manager |
| `storage_test.go::BenchmarkFindParams_Set` | yes, as parse cases | missing: no `FindParams::set` | parser |
| `storage_test.go::BenchmarkStorage_Find` | behavior covered by find cases | NOT_APPLICABLE (benchmark) | none |
| `addrproc_test.go::TestEmptyAddrProc` | yes | `address_processor.rs::empty_processor_close_is_idempotent` | none |
| `addrproc_test.go::TestDefaultAddrProc_Process_rDNS` | yes, all 6 + loopback with private enabled | partial: loopback and success only | private, no host, error |
| `addrproc_test.go::TestDefaultAddrProc_Process_WHOIS` | yes, all 3 + private/loopback | partial: success only | no info, error |
| `addrproc_test.go::TestDefaultAddrProc_Close` | yes | `address_processor.rs` close tests | none |
| `client_test.go::TestMain` | NOT_APPLICABLE | NOT_APPLICABLE | harness |
| `internal/whois/whois_test.go::TestDefault_Process` | yes, all 14 + limits, redirect loop, cache | partial: `whois.rs` tests | read limit |
| `internal/ipset::TestManager_Add` | not part of this oracle | `tests/ipset.rs` | real kernel untested |

`gotests_test.go` records one case per line in `gotests.golden.jsonl`
(`go_test`, `case`, ordered `ops` with arguments and `out`). Client UID `n` is
`00000000-0000-7000-8000-%012d`. No Rust test reads this file yet.
Run: `go test ./rust/oracle/client` (`ORACLE_REGEN=1` rewrites the file).

## Gaps the Rust writer must close

1. Runtime storage is missing: update_address, update_dhcp, reload_arp and the
   periodic update, hosts updates, client_runtime (lazy DHCP), range_runtime,
   WHOIS skip for persistent IP/subnet matches (not DHCP MAC).
2. Upstream manager and custom_upstream_config are missing.
3. PersistentClient has no tags, upstreams or settings: allowed_tags, tag and
   upstream validation, apply_client_filtering.
4. Error texts differ (read from `src/lib.rs`, not yet run): UID clash must name
   the stored client (`another client "x" uses the same uid`); `adding client: `
   and `updating client: ` prefixes are absent; MAC clash must quote the MAC;
   invalid clientid lacks the reason suffix.
5. No `FindParams::set` equivalent (parse_id ops).
6. `find_by_ip` with equal-length subnets takes the last client by name; Go takes
   the lowest prefix address (`equal_length_unmasked_subnets`).
7. WHOIS over the read limit: Go fails the query (no info); Rust truncates and
   parses (`read_limit`).
