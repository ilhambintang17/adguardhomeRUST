# Scope 9 Go test map: query log

`diff/` answers the calls of `rust/crates/agh-querylog/tests/oracle.rs`, which compares status and body of the routes and the written `querylog.json` lines byte for byte (current times are masked). Core = `rust/crates/agh-querylog/tests/core.rs`; unit = tests in `src/file.rs`.

| Go test (`internal/querylog`) | Rust evidence |
|---|---|
| `TestQueryLog_DecodeLogEntry_success`, `TestQueryLog_DecodeLogEntry`, `TestDecodeLogEntry_backwardCompatability` | oracle: every line of these tests is a fixed `search` case. Only the shown response is compared; members the response does not show (DNSRewriteResult, IPList built from old lines) are not kept by Rust. Go's log messages are not ported. |
| `TestQuerylog_HandleQueryLog_reasonSearchCriterion` | oracle: fixed and random `reason=` queries, with the error texts |
| `TestQuerylog_ParseSearchParams_pagination` | core `bad_parameters_and_pagination`; oracle random `limit`/`offset` |
| `TestQLogFile_ReadNext`, `TestQLogFile` | unit `reads_every_line_of_every_file` |
| `TestQLogFile_SeekTS_good` | unit `seeks_to_a_line_by_its_time` |
| `TestQLogFile_SeekTS_bad`, `TestQLog_Seek`, `TestQLogReader_Seek` | unit `reports_where_a_missing_time_is`; oracle `older_than` on and between every row, one file and two. The search depth is not observed. |
| `TestQLogReader`, `TestQLogReader_ReadNext` | unit `reads_every_line_of_every_file` |
| `TestQueryLog` | oracle `add` and `search`; core `memory_keeps_the_newest_entries` |
| Initial `GET /control/querylog/config` | first fixed `initial_config` oracle call before any update; Go's nil ignored slice encodes as `null`, compared by `matches_go`. |
| Explicit empty `ignored` config | fixed `config` oracle body with `"ignored":[]`; PUT then GET preserves `[]`, distinct from the initial nil list. |
| Valid PUT with `ignored:null`, then GET | fixed `config` oracle case submits the valid null-list update, then GETs config; `matches_go` compares both response status/body pairs and preserves `ignored:null`. |
| `TestQueryLogOffsetLimit` | core `bad_parameters_and_pagination`; oracle |
| `TestQueryLogMaxFileScanEntries` | core `scans_at_most_50000_records_without_pagination`; `file_scan_test.go` |
| `TestQueryLogFileDisabled` | core `memory_keeps_the_newest_entries` |
| `TestQueryLogShouldLog` | oracle `should_log`; core `ignored_hosts_and_clients_are_not_logged` |
| `TestQueryLog_Shutdown_emptyBuffer` | oracle `add` with a rejected question (shutdown with an empty buffer) |
| `TestQueryLog_Search_findClient` | oracle searches with clients; core `statuses_and_client_names_apply_to_the_files`. The number of client lookups is not asserted. |
| `BenchmarkAnonymizeIP` (benchmark) | core `anonymizes_addresses`; no benchmark |

`cases.jsonl`, `golden.jsonl`, `cases_test.go` and `file_scan_test.go` are Go-only checks of the original; Rust does not replay `golden.jsonl`.
