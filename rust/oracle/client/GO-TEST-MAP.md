# Scope 8 Go test map: clients and address processing

Rust replays every row of `gotests.golden.jsonl` in `agh-client/tests/gotests.rs`
and the scripts of `cases.jsonl` in `tests/oracle.rs`. `tests/fuzz.rs` compares
random operations with the Go code through `diff/main.go`.

Fixed input cases are in `cases.jsonl`; `cases_test.go` asserts persistent add/update/find/remove/conflict behavior, subnet-only settings, client settings by DHCP MAC, DHCP/ARP runtime sources, and WHOIS parse/redirect with the dialed hosts, and compares all output with `golden.jsonl`. `address_processing_test.go` uses a local rDNS exchanger, `net.Pipe` WHOIS stub, and a mutable loopback-free ARP stub to verify address updates and ARP refresh.

| Go test | Go oracle (`gotests.golden.jsonl`) | Rust test | Open |
|---|---|---|---|
| `persistent_internal_test.go::TestPersistent_EqualIDs` | (Rust port only) | `tests/gotests.rs` | none |
| `index_internal_test.go::TestClientIndex_Find` | yes, + precedence, unmasked subnet tie | `tests/gotests.rs` | none |
| `index_internal_test.go::TestClientIndex_Clashes` | yes, exact errors | `tests/gotests.rs` | none |
| `index_internal_test.go::TestMACToKey` | yes; 3-byte panic is unexported (only the parse rejection) | `tests/gotests.rs` | none |
| `index_internal_test.go::TestIndex_FindByIPWithoutZone` | yes | `tests/gotests.rs` | none |
| `index_internal_test.go::TestClientIndex_RangeByName` | yes | `tests/gotests.rs` | none |
| `index_internal_test.go::TestIndex_FindByName` | yes, via Update/RemoveByName | `tests/gotests.rs` | none |
| `index_internal_test.go::TestIndex_FindByMAC` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Add_hostsfile` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Add_arp` | yes, + empty/error refresh, periodic | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Add_whois` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestClientsDHCP` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestClientsAddExisting` | yes; dhcpd replaced by MACByIP fake | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Add` | yes, all errors, order, tags, upstreams, SetIDs errors | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_RemoveByName` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Find` | yes (shared with TestClientIndex_Find) | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_FindLoose` | yes, + id/DHCP/zoneless order | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_Update` | yes, exact errors | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_RangeByName` | yes | `tests/gotests.rs` | none |
| `storage_test.go::TestStorage_CustomUpstreamConfig` | yes (config identity) | `tests/gotests.rs` | none |
| `storage_test.go::BenchmarkFindParams_Set` | yes, as parse cases | `tests/gotests.rs` | none |
| `storage_test.go::BenchmarkStorage_Find` | behavior covered by find cases | NOT_APPLICABLE (benchmark) | none |
| `addrproc_test.go::TestEmptyAddrProc` | yes | `tests/gotests.rs` | none |
| `addrproc_test.go::TestDefaultAddrProc_Process_rDNS` | yes, all 6 + loopback with private enabled | `tests/gotests.rs` | none |
| `addrproc_test.go::TestDefaultAddrProc_Process_WHOIS` | yes, all 3 + private/loopback | `tests/gotests.rs` | none |
| `addrproc_test.go::TestDefaultAddrProc_Close` | yes | `tests/gotests.rs` | none |
| `client_test.go::TestMain` | NOT_APPLICABLE | NOT_APPLICABLE | harness |
| `internal/whois/whois_test.go::TestDefault_Process` | yes, all 14 + limits, redirect loop, cache | `tests/gotests.rs` | none |
| `internal/ipset::TestManager_Add` | not part of this oracle | `tests/ipset.rs` | real kernel untested |

`gotests_test.go` records one case per line in `gotests.golden.jsonl`
(`go_test`, `case`, ordered `ops` with arguments and `out`). Client UID `n` is
`00000000-0000-7000-8000-%012d`.

`address_processing_test.go::TestClientUpdateDHCPSerializesLeaseReads` is a
direct live-Go concurrency check: a gated second refresh cannot read its lease
snapshot until the first refresh has updated runtime state. Rust verifies the
same lock ordering deterministically in
`agh-client/src/storage.rs::storage::tests::update_dhcp_holds_state_lock_while_reading_leases`;
the injected lease-snapshot closure asserts that the state mutex is already
held.
Run: `go test ./rust/oracle/client` (`ORACLE_REGEN=1` rewrites the file).
