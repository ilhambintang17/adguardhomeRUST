# Scope 9 Go test map: statistics

Fixed inputs are in `cases.jsonl`. `cases_test.go` checks month/day versus recent-hour units, ignored domains/client IDs, upstream response/latency rollups, and reset, and compare all output except `db_file` with `golden.jsonl`. `large_count_test.go` checks a 12,000-query `/control/stats` response. `persistence_test.go` closes and reopens the Go stats database and checks the persisted count.

| Go test | Oracle case or status | What the evidence covers / remains open |
|---|---|---|
| `internal/stats/stats_test.go::TestStats` | `monthly_unit_upstream_recent`; `stats_reset` (partial) | Query, blocked, top-client, upstream, recent window, and reset paths are fixed. Full domain/result aggregation matrix is not. |
| `::TestLargeNumbers` | `TestLargeCountOracle` | 12,000 deterministic updates produce the exact HTTP `num_dns_queries` count. Larger boundary values and overflow cases remain open. |
| `::TestShouldCount` | `monthly_unit_upstream_recent` | Normal, ignored-domain, and ignored-client decisions are asserted. Other query types/class combinations are not. |
| `internal/stats/stats_internal_test.go::TestStats_races` | PARTIAL | Large deterministic update volume is checked; concurrent update/reset race behavior has no oracle case. |
| `internal/stats/stats_internal_test.go::TestStatsCtx_FillCollectedStats_daily`; `::TestStatsCtx_DataFromUnits_month` | `monthly_unit_upstream_recent` (partial) | Real flush across three units: 30 daily buckets, the oldest unit counted only in totals, and the 24-hour window excluding both older units. Other calendar offsets are open. |
| `internal/stats/unit_internal_test.go::TestUnit_Deserialize` | `TestStatsPersistenceOracle` (partial) | Public close/reopen persistence is verified through the HTTP response; direct malformed gob/unit decoding is private and remains open. |
| `::TestTopUpstreamsPairs` | `monthly_unit_upstream_recent` | Upstream response and average-duration output include the local stub addresses. Pair ordering/tie matrix is partial. |
| `rust/oracle/stats::TestAverageTimeRoundingOracle` | dedicated 10 µs response case | Confirms Go's float multiplication output is `9.9999999999999991e-06` seconds; Rust's exact expected value must use the same `float64(micros) * 1e-6` operation. |
| `rust/oracle/stats::TestStatsGoWrittenFixture` | `testdata/go-stats.db` | Opens a DB generated through Go `stats.New`/`Close` and confirms the public stats response contains one query and one block. Rust `agh-stats` fixture read remains a separate proof. |
| `internal/stats/http_internal_test.go::TestStatsCtx_handleStats` | `stats_reset`; `TestLargeCountOracle` | GET stats and reset route behavior are asserted. Invalid `recent` query error cases are open. |
| `::TestHandleStatsConfig` | SCOPE 12 | Admin configuration endpoint; keep with `agh-home` route tests, separate from scope 9 runtime statistics. |

`go test` and `go vet` evidence is recorded in [`../runtime/HANDOFF.md`](../runtime/HANDOFF.md). Rows marked PARTIAL or SCOPE 12 remain open for Rust parity.
