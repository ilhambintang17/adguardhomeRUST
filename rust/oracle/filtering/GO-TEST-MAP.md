# Scope 7 Go test map: filtering

Go source: `internal/filtering` with `hashprefix`, `rewrite`, `rulelist`,
`safesearch`. Rust paths are under `rust/crates/agh-filtering`.

| Go test | Rust test |
|---|---|
| `filtering_internal_test.go`: `TestDNSFilter_CheckHost_hostRules` | `tests/filtering.rs::host_rules` |
| `TestSafeBrowsing`, `TestParentalControl` | `tests/filtering.rs::safe_browsing_and_parental` |
| `TestParallelSB` | `tests/filtering.rs::parallel_safe_browsing` |
| `TestMatching`, `TestWhitelist`, `TestClientSettings` | `tests/filtering.rs::matching`, `allow_lists`, `client_settings` |
| `hosts_test.go` | `tests/filtering.rs::hosts_files` |
| `dnsrewrite_test.go` | `tests/filtering.rs::dns_rewrite_rules` |
| `rewrites_internal_test.go` | `tests/filtering.rs::rewrites_table`, `rewrite_levels`, `rewrite_exceptions`, `rewrite_trailing_dot` |
| `filter_internal_test.go::TestDNSFilter_Update` (`download`, `refresh_idle`, `refresh_actually`) and `TestFilterYAML_EnsureName` | `tests/updates.rs::add_refresh_and_remove`, `names_from_titles`, `set_url`. Go's `load_unload` subtest only calls `load` then `FilterYAML.unload` and makes no assertions; the Go source `unload` clears only `RulesCount` and `checksum`. `src/lists.rs::tests::unload_clears_derived_state_only` asserts exactly those field changes. The `set_url` test separately covers disabling a list and observing zero rules. |
| `http_internal_test.go::TestDNSFilter_handleFilteringSetURL` (`success`, `non-existing`, `existing`) | `tests/updates.rs::set_url` covers the filtering API state changes. HTTP status/body and `ConfModifier.Apply` behavior belong to scope 12 and are not tested by `agh-filtering`. |
| `http_internal_test.go::TestDNSFilter_handleFilteringSetURL/bad_rules` | `src/lists.rs::tests::set_url_bad_rules_rolls_back_properties_and_resets_checksum` checks the HTML error, visible-field rollback, and Go's checksum reset. HTTP status/body and `ConfModifier.Apply` behavior remain scope 12. |
| `rulelist/filter_test.go::TestFilter_Refresh` | `tests/rulelist.rs::filter_refresh`, `filter_construction_errors` (nil URL and bad scheme cases) |
| `rulelist/engine_test.go::TestEngine_Refresh` | `tests/rulelist.rs::engine_refresh` |
| `rulelist/storage_test.go::TestStorage_Refresh` | `tests/rulelist.rs::storage_refresh_and_close` |
| `rulelist/textengine_test.go::TestNewTextEngine` | `tests/rulelist.rs::text_engine` constructs a single text engine, matches the blocked host, and checks the rule-list ID. |
| `idgenerator_internal_test.go`, `path_unix_internal_test.go` | unit tests in `src/lists.rs` (Go's panics on invalid input are not ported) |
| `path_windows_internal_test.go` | not applicable (Linux only) |
| `hashprefix/*_test.go` | unit tests in `src/hashprefix.rs`, including cache entry/hit counters and cached block/allow results |
| `rewrite/storage_internal_test.go::TestNewDefaultStorage`, `TestDefaultStorage_CRUD`, `TestDefaultStorage_MatchRequest`, `TestDefaultStorage_MatchRequest_Levels`, `TestDefaultStorage_MatchRequest_ExceptionCNAME`, `TestDefaultStorage_MatchRequest_ExceptionIP` | `tests/rewrite.rs::{add_list_and_remove,match_request,levels_and_exceptions}` |
| `rewrite/item_internal_test.go::TestItem_equal` | `tests/rewrite.rs::item_equality_matches_go` covers the equal and distinct non-null cases; nil-pointer subcases `nil_left`, `nil_right`, `nils` are N/A because Rust `Item` is a non-null value type. |
| `rewrite/item_internal_test.go::TestItem_toRule` | `src/rewrite.rs::tests::item_to_rule_matches_go`; `tests/rewrite.rs::match_request` (exact text: IPv4, IPv6, CNAME, wildcard, lowercase domain, A/AAAA exceptions; nil is N/A for the non-null Rust `Item`) |
| `rulelist/*_test.go` | `tests/rulelist.rs`; `FuzzParser_Parse` by the differential fuzz in `src/download.rs` |
| `rulelist/rulelist_test.go`: `TestIDs` | constants in `src/result.rs::list_id` |
| `safesearch_internal_test.go::TestSafeSearch`, `safesearch_test.go::TestDefault_CheckHost_google`, `TestDefault_CheckHost_duckduckgoAAAA` | `tests/filtering.rs::safe_search_cnames` |
| `safesearch_internal_test.go::TestSafeSearchCacheYandex`, `safesearch_test.go::TestDefault_CheckHost_yandex` | `tests/filtering.rs::safe_search_yandex`, `safe_search_disabled_and_update`, `src/safesearch.rs::tests::yandex_result_is_cached` |
| `safesearch_test.go::TestDefault_Update` | `tests/filtering.rs::safe_search_disabled_and_update` |
| `rewritehttp_test.go`, `http_internal_test.go` | scope 12; the operations behind them are in `tests/updates.rs` and `tests/ops.rs` |

## Route-level cases still owned by Scope 12

The following Go tests exercise HTTP handlers that are not part of
`agh-filtering`; the handler behavior must be represented by the `agh-home`
oracle and must not be counted as covered by the crate-only state tests above:

| Go test | Required Rust route coverage |
|---|---|
| `http_internal_test.go::TestDNSFilter_handleSettings` | `agh-home` filtering settings route: request validation, status/body, and persisted config. |
| `http_internal_test.go::TestDNSFilter_handleSafeBrowsingStatus` | `agh-home` safe-browsing status route and response encoding. |
| `http_internal_test.go::TestDNSFilter_handleParentalStatus` | `agh-home` parental status route and response encoding. |
| `http_internal_test.go::TestDNSFilter_HandleCheckHost` | `agh-home` check-host request parsing, filtering result encoding, and errors. |
| `rewritehttp_test.go::TestDNSFilter_HandleRewriteHTTP`, `TestDNSFilter_HandleRewriteHTTP_errors`, `TestDNSFilter_HandleRewriteSettings` | `agh-home` rewrite CRUD/settings routes, HTTP status/body, and persisted config. |

These are still open until Scope 12 adds a Rust route oracle and runs it against
the live Go handlers. `agh-filtering` behavior tests only cover the underlying
filter/rewrite operations.

## Differential tests

| Rust test | Go oracle | Compares |
|---|---|---|
| `tests/oracle.rs` | `rust/oracle/runtime` (`filter_check`) | the whole `filtering.Result` |
| `src/download.rs` | `rust/oracle/filtering/parser` | parser output, counts, checksum, title, error |
| `tests/ops.rs` | `rust/oracle/filtering/ops` | status and body of the HTTP handlers over random operation sequences |
| `tests/rewrite.rs::catalogue_is_generated_from_go` | `rust/oracle/filtering/gencatalogue` | the blocked-service catalogue |

`AGH_FUZZ_SECS` and `AGH_FUZZ_SEED` set the length and seed of the three
randomized tests. `cases.jsonl`, `golden.jsonl`, `cases_test.go` and
`refresh_test.go` here are the earlier fixed cases.

Coordinator campaign targets (each needs a fresh 600-second run after the
final source change; historical runs do not satisfy this checkpoint):

| Rust target | Go oracle | Required invocation suffix |
|---|---|---|
| `--lib download::tests::differential_parser_fuzz -- --exact --nocapture` | `rust/oracle/filtering/parser` | `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122801` |
| `--test oracle differential_filtering_fuzz -- --exact --nocapture` | `rust/oracle/runtime` (`filter_check`) | `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122802` |
| `--test ops differential_operations -- --exact --nocapture` | `rust/oracle/filtering/ops` | `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122803` |

All three invocations use `cargo test --offline -p agh-filtering` through
`rust/tools/slot.sh`. The older 300-second operations campaign is not a PASS
for this requirement.

Concurrency coverage: Go `filter_internal_test.go::TestDNSFilter_Update`
(`download`, `refresh_idle`, `refresh_actually`, `load_unload`),
`http_internal_test.go::TestDNSFilter_handleFilteringSetURL`
(`success`, `non-existing`, `existing`, `bad_rules`),
`rulelist/filter_test.go::TestFilter_Refresh`,
`rulelist/engine_test.go::TestEngine_Refresh`, and
`rulelist/storage_test.go::TestStorage_Refresh` are sequential. None checks
cancellation, overlapping set-URL/refresh file replacement, or an older engine
build finishing after a newer one. Go's
`filterSetProperties` holds `filtersMu` during its update, while refresh uses a
separate `refreshLock` and performs list updates before reacquiring `filtersMu`;
these tests do not establish same-file serialization between the two paths.
Rust `cancelled_set_url_keeps_previous_list` covers dropped-future behavior,
`set_url_serializes_with_refresh` checks the new shared refresh-lock policy, and
`lists::tests::older_engine_snapshot_cannot_restore_disabled_rules` manually
publishes newer then older snapshots as a deterministic stale-publication
completion-order case. These Rust regressions have no direct Go test twin and
are pending Cargo verification. The cancellation case has no direct Go
future-cancellation twin because Go performs the update synchronously. Treat
lock serialization and stale-generation rejection as Rust race-safety
invariants, not as behavior proven by the listed Go tests.
