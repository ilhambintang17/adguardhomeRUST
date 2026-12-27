# agh-stats handoff

Status: **WIP / partial scope 9**. The crate has hourly aggregation, response rollups, ignore checks, and bbolt/gob persistence through `agh-bbolt`. It does not yet match all `internal/stats` behavior or replay all Go golden cases.

## Latest evidence

- Latest focused Rust command before the new querylog between-row test passed: `rtk env TMPDIR="$PWD/rust/target/s9-cargo-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats`. `agh-stats`: 10 passed; `agh-querylog`: 14 passed; doc tests passed. Workspace, clippy, fuzz, and aarch64 checks have not been run for the current changes.
- Both persistence directions now have fixed evidence. `testdata/go-stats.db` is generated through Go and read by the Rust crate test. `testdata/rust-stats.db` is emitted by `agh-stats/examples/write_fixture.rs` and read by Go's `TestStatsRustWrittenFixture`. Both Rust tests passed in the focused command, and the current Go packages passed: `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/stats ./internal/stats`.
- Go's 10 µs oracle records `9.9999999999999991e-06` seconds from `float64(micros) * 1e-6`; the Rust test uses the same operation for exact parity.
- Rust formatting was run before the focused test; `git diff --check` passed at that checkpoint.

## Remaining parity gaps

- Rust tests do not yet replay all `rust/oracle/stats/cases.jsonl` results against `golden.jsonl`.
- Go `aghnet.IgnoreEngine` semantics are approximated by a small matcher. Client callbacks, config changes, HTTP routes, reset lifecycle, race behavior, and error handling are not represented by this core API.
- Larger boundary/overflow values, the complete aggregation matrix, additional calendar offsets, malformed gob/unit decoding, invalid `recent` errors, and concurrency semantics remain open.
- The cross-language DB tests validate the two fixture records and selected public values, not arbitrary Go/Rust-written databases or the full persistence schema.

## Next steps

Expand fixed oracle coverage and connect Rust outputs to the Go golden cases. Then run `fmt`, clippy `-D warnings`, workspace tests, applicable differential fuzz, and aarch64 check in scheduled Cargo slots. Keep scope partial until reviewed and all required evidence is recorded.
