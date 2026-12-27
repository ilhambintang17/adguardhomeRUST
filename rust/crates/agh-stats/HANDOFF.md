# agh-stats handoff

Status: **WIP / partial scope 9**. The crate has hourly aggregation, response rollups, simple ignore checks, and bbolt/gob persistence through `agh-bbolt`. It does not yet match all `internal/stats` behavior or demonstrate full Rust-vs-Go case parity.

## Evidence

- Go source packages passed `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./internal/querylog ./internal/stats` (0.423 s / 0.089 s).
- Latest combined Go verification passed: `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats ./internal/querylog ./internal/stats` (oracle 1.042 s / 1.228 s; source 0.507 s / 0.128 s).
- Re-run after restoring the checked-in Go DB fixture passed the same combined command (oracle querylog 0.984 s, stats 1.219 s; source querylog 0.506 s, stats 0.110 s). Direct `rustfmt --edition 2024 --check` and `git diff --check` pass on the current worktree; Cargo has not verified the current Rust changes.
- Go oracle passed after adding a 10 µs rounding case and a Go-written database fixture:
  `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 0.910 s; stats 1.227 s). Go reports 10 µs as `9.9999999999999991e-06` seconds using float multiplication.
- `go run ./rust/oracle/stats/fixture ./rust/oracle/stats/testdata/go-stats.db` generated a 32,768-byte Go bbolt/gob fixture; `TestStatsGoWrittenFixture` reads it through Go and confirms one query and one block.
- Before the latest querylog and fixture-reader additions, Rust passed `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` and `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` (5 querylog tests, 8 stats tests, doc tests). Current source has 9 stats tests and 11 querylog tests; none of the new tests have run. Workspace, clippy, fuzz, and aarch64 checks remain open.
- Rust tests cover basic result/client/upstream aggregation, recent windows, the monthly fixture's aggregate outputs, daily midnight alignment, average-time rounding, 12,000 updates, Rust-written DB reopen, and a Go-written fixture read. The latest fixture-reader test has not run yet.
- `agh-bbolt` has its own Go-written stats DB interoperability evidence, but that evidence validates the database/gob layer rather than this crate's aggregate semantics.

## Known parity gaps

- The stats test suite does not replay `rust/oracle/stats/cases.jsonl` against Rust or compare its response with `golden.jsonl`.
- Go `aghnet.IgnoreEngine` semantics are approximated by a small matcher. Client callbacks, config changes, HTTP routes, reset lifecycle, race behavior, and error handling are not represented by this core API.
- Persistence serializes only the same top 100 pairs per unit as Go. The Rust-level read of the Go-written fixture is implemented but not Cargo-verified; a Go read of a Rust-written `Stats` DB remains unproven.
- Calendar rollup and average processing-time edge fixes are present in source but are unverified until the reserved Cargo slot is available.

## Next work

Run the Rust tests, add exact daily/remainder and Go-written DB interoperability evidence, connect Rust outputs to the Go golden cases, and port the remaining public `StatsCtx` semantics. Then run fmt, clippy, workspace tests, applicable differential fuzzing, and the aarch64 check. Record each command and result here.
