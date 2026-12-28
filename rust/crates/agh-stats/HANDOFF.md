# agh-stats handoff (scope 9, `internal/stats`)

## Done

- Hourly units, Go's `stats.db` (bbolt and gob through `agh-bbolt`), aggregation, the four routes, flush and clear.
- `tests/oracle.rs` against Go (`rust/oracle/stats/diff`): command scripts over the routes, and database files read across both programs. `tests/core.rs`.
- Added a Go-backed case that opens statistics with a nil ignored list and immediately GETs config. The current Rust behavior is expected to be RED until initial `ignored_nil` is fixed; the comparison and explicit assertion have not run because the Cargo lane is held.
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
- A test seam and injected `tick` transaction-begin failure regression are now present; it has not run, and `tick` currently moves `state.current` before the injected begin callback returns.
- A second process holding the lock on `stats.db`.
- P2 pending: initial GET config still serializes `ignored` as `[]`; the live Go oracle returns `null` for the nil list.

## Author checkpoint 2026-12-28

- Before the Rust lane opened, the Go baseline passed: `go test -count=1 ./rust/oracle/querylog ./internal/querylog ./rust/oracle/stats ./internal/stats` (19.107 s, 0.917 s, 3.205 s, 0.152 s respectively); matching `go vet` exited 0 with no diagnostics.
- Direct Go differential oracle outputs confirm both wire states: initial nil `ignored` is JSON `null`; PUT with explicit `ignored: []` then GET returns `[]`. New Rust regression has not run yet; do not infer Rust parity from these Go results.
