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
| `filter_internal_test.go` | `tests/updates.rs::add_refresh_and_remove`, `names_from_titles` |
| `idgenerator_internal_test.go`, `path_unix_internal_test.go` | unit tests in `src/lists.rs` (Go's panics on invalid input are not ported) |
| `path_windows_internal_test.go` | not applicable (Linux only) |
| `hashprefix/*_test.go` | unit tests in `src/hashprefix.rs` (cache hit counters are not checked) |
| `rewrite/storage_internal_test.go`, `item_internal_test.go` | `tests/rewrite.rs` |
| `rulelist/*_test.go` | `tests/rulelist.rs`; `FuzzParser_Parse` by the differential fuzz in `src/download.rs` |
| `rulelist/rulelist_test.go`: `TestIDs` | constants in `src/result.rs::list_id` |
| `safesearch_internal_test.go::TestSafeSearch`, `safesearch_test.go::TestDefault_CheckHost_google`, `TestDefault_CheckHost_duckduckgoAAAA` | `tests/filtering.rs::safe_search_cnames` |
| `safesearch_internal_test.go::TestSafeSearchCacheYandex`, `safesearch_test.go::TestDefault_CheckHost_yandex` | `tests/filtering.rs::safe_search_yandex`, `safe_search_disabled_and_update`, `src/safesearch.rs::tests::yandex_result_is_cached` |
| `safesearch_test.go::TestDefault_Update` | `tests/filtering.rs::safe_search_disabled_and_update` |
| `rewritehttp_test.go`, `http_internal_test.go` | scope 12; the operations behind them are in `tests/updates.rs` and `tests/ops.rs` |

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

The Rust `cancelled_set_url_keeps_previous_list` regression has no direct Go
future-cancellation twin: Go's set-URL handler performs the update synchronously
and restores the prior visible fields when the update returns an error. The
existing Go filter-update/set-URL cases remain the parity oracle for ordinary
success and failure; the Rust-only case checks that dropping its async future
also leaves the prior list visible.
