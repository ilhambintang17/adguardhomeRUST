# Scope 9 Go test map: query log

Fixed inputs are in `cases.jsonl`. `cases_test.go` checks pagination, client-name search/enrichment, ignored hosts/client IDs, disabled logging, reason search, backward decode, file-disabled memory behavior, the resolved client-name/HTTP payload, and `response_status` against `Result.IsFiltered`; it compares all output with `golden.jsonl`. `file_scan_test.go` generates 50,101 ordered local file entries and verifies the default 50,000-entry scan limit through the registered HTTP route.

| Go test | Oracle case or status | What the evidence covers / remains open |
|---|---|---|
| `internal/querylog/qlog_internal_test.go::TestQueryLog` | PARTIAL | Add/search/shutdown and fixed answer/result serialization are exercised; full ring-buffer and filtering-result matrix is open. |
| `::TestQueryLogOffsetLimit`; `internal/querylog/http_internal_test.go::TestQuerylog_ParseSearchParams_pagination` | `file_pagination_client_search` (partial) | Valid `limit`/`offset` page is asserted. Negative, overflow, and malformed parameter fallbacks remain open. |
| `::TestQueryLogMaxFileScanEntries` | `TestQueryLogDefaultFileScanLimit` | The default search stops before the oldest matching row after 50,100 newer rows. Controls: a recent row is found, and `limit` lifts the cap and finds the oldest. |
| `::TestQueryLogFileDisabled` | `memory_only_file_disabled` | File output disabled while the two newest in-memory entries remain searchable. |
| `::TestQueryLogShouldLog` | `should_log_ignore_rules` | Exact host, domain, wildcard, root, and client-ignore cases. |
| `::TestQueryLog_Shutdown_emptyBuffer` | `disabled_querylog` (partial) | Shutdown after a no-entry search is exercised; close error and buffer race cases are not. |
| `internal/querylog/http_internal_test.go::TestQuerylog_HandleQueryLog_reasonSearchCriterion` | `reason_search` (partial) | One valid block-list reason filter is fixed; all reasons, multiple reasons, and invalid status are open. |
| `internal/querylog/search_internal_test.go::TestQueryLog_Search_findClient` | `file_pagination_client_search` | Search by client ID returns the matching rows and the resolved client display name. Callback caching/count semantics are not asserted. |
| `rust/oracle/querylog::TestQueryLogRuntimeCases` | `querylog_http_client_filter_matrix` | Search by resolved client display name; blocked/filtered/whitelisted/processed criteria distinguish `IsFiltered` from `Reason`; full generated HTTP payload checks answer/original answer, DNSSEC, protocol, cache, upstream, client ID and elapsed time. Other result/status fields remain open. |
| `internal/querylog/decode_internal_test.go::TestQueryLog_DecodeLogEntry_success`; `::TestQueryLog_DecodeLogEntry` | `legacy_result_decode` (partial) | Old result shape and one historical reason decode. Invalid and complete field matrices remain open. |
| `::TestDecodeLogEntry_backwardCompatability` | `legacy_result_decode` | Legacy `Result.IPList`/`Reason` record is returned as `RewriteEtcHosts`. |
| `internal/querylog/qlogfile_internal_test.go::TestQLogFile_ReadNext`; `::TestQLogFile_SeekTS_good`; `::TestQLogFile_SeekTS_bad`; `::TestQLogFile`; `::TestQLog_Seek` | PARTIAL | File-backed search and scan direction are exercised through HTTP; private reader seek boundaries, malformed timestamps, and direct cursor semantics are not observable from the current JSONL operation. |
| `internal/querylog/qlogreader_internal_test.go::TestQLogReader`; `::TestQLogReader_Seek`; `::TestQLogReader_ReadNext` | NOT_REPRESENTABLE | Internal reader cursor API is unexported; source: `internal/querylog/qlogreader.go`. The public file-search path has separate evidence above. |
All listed tests ran in the Go package command recorded in [`../runtime/HANDOFF.md`](../runtime/HANDOFF.md). The direct reader/invalid-parameter rows marked PARTIAL or NOT_REPRESENTABLE remain open for Rust parity.
