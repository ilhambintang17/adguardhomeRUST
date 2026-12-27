# agh-stats handoff

Status: **WIP / partial scope 9**. The crate has hourly aggregation, response rollups, simple ignore checks, and bbolt/gob persistence through `agh-bbolt`. It does not yet match all `internal/stats` behavior or demonstrate full Rust-vs-Go case parity.

## Evidence

- Go oracle passed on the current scope-9 oracle source:
  `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 1.144 s; stats 1.319 s). `TestAverageTimeRoundingOracle` confirms 10 µs serializes to `9.9999999999999991e-06` seconds using Go's float multiply.
- Before the latest querylog additions, Rust passed `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` and `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` (5 querylog tests, 8 stats tests, doc tests). The stats crate itself has not changed since that run; the current querylog source and its six new tests are not compiled yet. Workspace, clippy, fuzz, and aarch64 checks remain open.
- Rust tests cover basic result/client/upstream aggregation, recent windows, the monthly fixture's aggregate outputs, daily midnight alignment, average-time rounding, 12,000 updates, and Rust-written DB reopen. The persistence test does not prove that `agh-stats::Stats` reads a Go-written database.
- `agh-bbolt` has its own Go-written stats DB interoperability evidence, but that evidence validates the database/gob layer rather than this crate's aggregate semantics.

## Known parity gaps

- The stats test suite does not replay `rust/oracle/stats/cases.jsonl` against Rust or compare its response with `golden.jsonl`.
- Go `aghnet.IgnoreEngine` semantics are approximated by a small matcher. Client callbacks, config changes, HTTP routes, reset lifecycle, race behavior, and error handling are not represented by this core API.
- Persistence serializes only the same top 100 pairs per unit as Go. A Rust-level read of a Go-written DB and a Go read of a Rust-written `Stats` DB remain to be proven.
- Calendar rollup and average processing-time edge fixes are present in source but are unverified until the reserved Cargo slot is available.

## Next work

Run the Rust tests, add exact daily/remainder and Go-written DB interoperability evidence, connect Rust outputs to the Go golden cases, and port the remaining public `StatsCtx` semantics. Then run fmt, clippy, workspace tests, applicable differential fuzzing, and the aarch64 check. Record each command and result here.
