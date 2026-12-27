# agh-querylog handoff

Status: **WIP / partial scope 9**. This crate currently covers bounded in-memory records, simple search filters, ignore checks, and IPv4/IPv6 anonymization. It does not implement the Go query log file writer/rotation, file-backed search and scan cap, record JSON/legacy decoding, full reason/status criteria, HTTP parameter parsing, client lookup/enrichment, or config lifecycle. Do not treat the crate as a replacement for `internal/querylog` yet.

## Evidence

- Go oracle passed on the current scope-9 oracle source:
  `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 1.144 s; stats 1.319 s).
- Current Rust source passed `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` and `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` (5 querylog tests, 8 stats tests, doc tests). Workspace, clippy, fuzz, and aarch64 checks remain open.
- Five querylog tests cover anonymization, ring retention, memory search, the Go default limit, and a narrow host/client ignore subset. They do not compare Rust results directly with `golden.jsonl`.

## Known parity gaps

- `SearchParams` is an internal convenience API, not Go's public JSON response or URL parameter contract. `Default` now uses Go's 500-row default; malformed and overflow URL parameter fallbacks remain unimplemented.
- File history, default 50,000-record scan cap, pagination over files, legacy record decode, and search by resolved client display name are missing.
- `host_matches` implements only exact, `||domain^`, `*.domain`, and root matching; it is not the full `aghnet.IgnoreEngine`.
- Memory layout/record fields are simplified compared with Go's full `logEntry` and filtering result.

## Next work

Port file rotation and compatible JSON record decoding; add disk-backed search and the default scan cap; port all public query criteria/config behavior; connect Rust case outputs to the Go golden cases; then run fmt, clippy, workspace tests, the applicable differential fuzz target, and the aarch64 check. Update this handoff with measured results after each step.
