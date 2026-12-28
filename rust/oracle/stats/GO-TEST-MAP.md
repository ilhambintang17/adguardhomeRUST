# Scope 9 Go test map: statistics

`diff/` answers the calls of `rust/crates/agh-stats/tests/oracle.rs`: command scripts over the HTTP routes (equal counts are sorted by name, Go orders them at random) and `stats.db` files in both directions. Core = `rust/crates/agh-stats/tests/core.rs`.

| Go test (`internal/stats`) | Rust evidence |
|---|---|
| `TestStats` | oracle `script` (fixed and random) |
| `TestLargeNumbers` | core `many_counts_survive_the_file` (1000 updates); oracle times above 32 bits |
| `TestShouldCount` | oracle `count` |
| `TestStats_races` | core `updates_are_safe_while_the_file_is_read_and_written` |
| `TestStatsCtx_FillCollectedStats_daily`, `TestStatsCtx_DataFromUnits_month` | oracle limits of 192 and 720 hours over several units |
| `TestUnit_Deserialize` | oracle `interop` (Rust reads Go units, Go reads Rust units); core `reads_the_database_fixtures` |
| `TestTopUpstreamsPairs` | oracle upstream statistics, cached and failed ones included |
| `TestHandleStatsConfig` | oracle fixed `put` and `config` script with the same bodies; an added first script GETs config immediately after opening with Go's nil ignored slice |
| Valid `PUT` with `ignored:null`, then GET | fixed differential script submits a valid config update with a nil ignored slice and immediately GETs it; Go returns `ignored:null`. |
| `TestStatsCtx_handleStats` | oracle fixed `stats recent=` script with the same values |

The hourly flush (`periodicFlush`) has no differential case: Go does not export it. Core `tick_writes_the_past_hour_and_drops_the_oldest` checks it against the Go source.

`cases.jsonl`, `golden.jsonl` and the `*_test.go` files here are Go-only checks of the original. `testdata/rust-stats.db` is written by `agh-stats/examples/write_fixture.rs` and read by `TestStatsRustWrittenFixture`.
