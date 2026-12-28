# agh-stats handoff (scope 9, `internal/stats`)

## Done

- Hourly units, Go's `stats.db` (bbolt and gob through `agh-bbolt`), aggregation, the four routes, flush and clear.
- `tests/oracle.rs` against Go (`rust/oracle/stats/diff`): command scripts over the routes, and database files read across both programs. `tests/core.rs`.
- Added a Go-backed case that opens statistics with a nil ignored list and immediately GETs config. The current WIP preserves that nil state and returns `ignored:null`; existing PUT cases preserve an explicit empty `ignored:[]`.
- Go test map: `rust/oracle/stats/GO-TEST-MAP.md`.
- 600 s differential fuzz of the route scripts: 16200 random cases, seed 1798395417, 0 differences. The file exchange test ran only for its default few seconds.
- Passed: fmt check, workspace clippy `-D warnings`, crate tests, aarch64 check.

## Public API

`Stats::{new, settings, update, should_count, tick, close, clear, data, top_clients_ip}`, routes `handle_stats(query)`, `handle_reset`, `handle_get_config`, `handle_put_config(body)`; `Config`, `Settings`, `Entry`, `UpstreamStat{address, duration, cached, failed}`, `ResultCode`, `StatsResp`, `validate_interval`, `hour_id`.

## Adapter for `agh-dnsforward::deps::Stats`

- `should_count(host, qtype, qclass, ids)`: drop `qtype` and `qclass`.
- `update`: `StatsResult` maps to `ResultCode`; copy `UpstreamStat` with `failed`, which is not counted.
- The owner runs `tick` in a task and sleeps the returned time, calls `close` at exit, and saves `settings()` after `handle_put_config` answers 200.
- `should_count_client` is called while routes run; it must not call back into `Stats`.

## Differences

- Equal counts are ordered by name (Go: random).
- A stored unit with fewer results counts them as zero (Go panics).

## Not tested

- The hourly flush against a running Go process (read from the source only).
- File errors of `tick`, `close` and `clear` (full disk, locked file).
- A second process holding the lock on `stats.db`.
- The initial nil-versus-empty config mismatch is fixed in the current WIP by carrying `ignored_nil` in the public `Config`. Scope12 must pass the original parsed nil-versus-empty state when it constructs this crate.

## Rust-only transaction-begin failure guard

- `tests::begin_failure_keeps_current_unit` injects an error through the
  `begin_then_rotate` test seam and verifies the current unit ID and serialized
  contents remain unchanged. The production `tick` path uses this helper. Go's
  `internal/stats/stats.go` begins the transaction before replacing the current
  unit, but has no test that injects a transaction-begin failure. The Rust test
  therefore checks that source-derived ordering; it does not induce a real
  `agh-bbolt::Db::begin` failure, which currently cannot fail.

## Author checkpoint 2026-12-28

- Before the Rust lane opened, the Go baseline passed: `go test -count=1 ./rust/oracle/querylog ./internal/querylog ./rust/oracle/stats ./internal/stats` (19.107 s, 0.917 s, 3.205 s, 0.152 s respectively); matching `go vet` exited 0 with no diagnostics.
- Coordinator reran the unchanged Go baseline at `af21d7a`: four packages PASS (`querylog oracle` 26.095 s, querylog 1.292 s, stats oracle 5.004 s, stats 0.086 s); matching `go vet` exited 0 with no diagnostics. Direct Go outputs are `null` on initial nil and `[]` after explicit empty PUT.
- Review follow-up Go baseline: the stats diff oracle accepted a valid `PUT` with `ignored:null` and then returned `200 200 {"ignored":null,"interval":86400000,"enabled":true,"ignored_enabled":false}` on the subsequent GET. A fixed Rust differential case now covers this state; it is not yet run. Existing production handler already records `req.ignored.is_nil()`, so no production change is made without a failing regression.

## Current author verification after `7f9409e` (2026-12-28)

- RED before the fix: `initial_ignored_config_is_null` returned `ignored:[]`; GREEN after `ignored_nil` wiring: 1/1.
- RED before the fix: `tests::begin_failure_keeps_current_unit` changed current id to 500001 on failed begin; GREEN after reordering begin and rotate: 1/1.
- Combined `cargo test -p agh-querylog -p agh-stats --all-targets -- --test-threads=1` → PASS, exit 0: querylog 3 unit + 9 core + 1 oracle; stats 1 unit + 5 core + 3 oracle; example target 0 tests.
- These are author-run focused/package results. Coordinator reruns, final 600 s stats-route differential fuzz on this source, fmt/clippy/AArch64 checks after the API change, and independent review remain pending.

## Coordinator and review follow-up at `a6c81e47`

- Coordinator reran combined `cargo test -p agh-querylog -p agh-stats --all-targets -- --test-threads=1` on the latest Scope9 branch: PASS. Querylog had 3 unit + 9 core + 1 oracle tests; stats had 1 unit + 5 core + 3 oracle; example target had 0 tests. The stats oracle includes initial null, valid PUT null→GET, explicit empty PUT→GET, and database two-way checks.
- Independent review re-review returned MERGE for the nil PUT→GET evidence gap. Still pending: post-change 600 s stats-route differential fuzz, fmt, clippy `-D warnings`, AArch64, and coordinator reruns of the focused author checks.
