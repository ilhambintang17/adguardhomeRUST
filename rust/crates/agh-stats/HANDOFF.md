# agh-stats handoff

Status: **WIP / partial scope 9**. The crate has hourly aggregation, response rollups, ignore checks, and bbolt/gob persistence through `agh-bbolt`. It does not yet match all `internal/stats` behavior or replay all Go golden cases.

## Latest evidence

- The latest combined focused Rust command predates the new `stats_reset` test and later querylog changes: `rtk env TMPDIR="$PWD/rust/target/s9-cargo-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats`. At that point `agh-stats`: 10 passed; `agh-querylog`: 14 passed; doc tests passed. The reset test's focused command passed 1/1 with 10 filtered out. After the stats checked-division fix, current `agh-stats` package tests and required package gates also pass (commands below).
- Both persistence directions now have fixed evidence. `testdata/go-stats.db` is generated through Go and read by the Rust crate test. `testdata/rust-stats.db` is emitted by `agh-stats/examples/write_fixture.rs` and read by Go's `TestStatsRustWrittenFixture`. Both Rust tests passed in the focused command, and the current Go packages passed: `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/stats ./internal/stats`.
- Go's 10 µs oracle records `9.9999999999999991e-06` seconds from `float64(micros) * 1e-6`; the Rust test uses the same operation for exact parity.
- Rust formatting was run before the focused test; `git diff --check` passed at that checkpoint.
- `reset_matches_checked_in_go_golden_response` replays the `stats_reset` case from `rust/oracle/stats/cases.jsonl` row 2 and asserts the complete response from `rust/oracle/stats/golden.jsonl` row 2, `steps[3].ok`. Its expected data was copied from that checked-in Go golden. Focused command: `rtk env TMPDIR="$PWD/rust/target/s9-stats-reset-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-stats --test core reset_matches_checked_in_go_golden_response -- --exact` — 1 passed, 0 failed, 10 filtered out.
- After replacing all three manual zero-guarded divisions with `checked_div(...).unwrap_or(0)`, preserving the Go zero-average fallbacks (`internal/stats/unit.go:258-262, 475-477`), the full package command `rtk env TMPDIR="$PWD/rust/target/s9-stats-gates-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-stats` passed 11 tests and doc tests. `cargo fmt --manifest-path rust/Cargo.toml -p agh-stats -- --check`, `cargo clippy --manifest-path rust/Cargo.toml -p agh-stats --all-targets -- -D warnings`, and `cargo check --manifest-path rust/Cargo.toml -p agh-stats --target aarch64-unknown-linux-gnu` also passed through `rust/tools/slot.sh`. No workspace, fuzz, or Go rerun is claimed.
- Coordinator rerun on `0b7afe42`: the full `cargo test --offline --manifest-path rust/Cargo.toml -p agh-stats` passed 11/11 core tests plus doc tests. Coordinator also reran package fmt check, clippy `-D warnings`, and `cargo check --target aarch64-unknown-linux-gnu`; all passed. This does not establish the missing complete golden consumer, differential fuzz, workspace gate, or remaining parity rows.

## Remaining parity gaps

- Rust tests do not yet replay all `rust/oracle/stats/cases.jsonl` results against `golden.jsonl`.
- Go `aghnet.IgnoreEngine` semantics are approximated by a small matcher. Client callbacks, config changes, HTTP routes, reset lifecycle, race behavior, and error handling are not represented by this core API.
- Larger boundary/overflow values, the complete aggregation matrix, additional calendar offsets, malformed gob/unit decoding, invalid `recent` errors, and concurrency semantics remain open.
- The cross-language DB tests validate the two fixture records and selected public values, not arbitrary Go/Rust-written databases or the full persistence schema.

## Next steps

Expand fixed oracle coverage and connect Rust outputs to the Go golden cases. Then run `fmt`, clippy `-D warnings`, workspace tests, applicable differential fuzz, and aarch64 check in scheduled Cargo slots. Keep scope partial until reviewed and all required evidence is recorded.
