# agh-querylog handoff

Status: **WIP / partial scope 9**. This crate currently covers bounded in-memory records, simple search filters, ignore checks, and IPv4/IPv6 anonymization. It does not implement the Go query log file writer/rotation, file-backed search and scan cap, record JSON/legacy decoding, full reason/status criteria, HTTP parameter parsing, client lookup/enrichment, or config lifecycle. Do not treat the crate as a replacement for `internal/querylog` yet.

## Evidence

- Go oracle baseline passed before the current Rust edits:
  `go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 13.005 s; stats 3.270 s).
- Before the latest static parity edits, `cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` passed 4 querylog and 4 stats tests. The latest source changes have not been compiled or tested yet because the coordinator reserved the Cargo slot for a 600-second fuzz run.
- Five querylog tests cover anonymization, ring retention, memory search, the Go default limit, and a narrow host/client ignore subset. They do not compare Rust results directly with `golden.jsonl`.

## Known parity gaps

- `SearchParams` is an internal convenience API, not Go's public JSON response or URL parameter contract. `Default` now uses Go's 500-row default; malformed and overflow URL parameter fallbacks remain unimplemented.
- File history, default 50,000-record scan cap, pagination over files, legacy record decode, and search by resolved client display name are missing.
- `host_matches` implements only exact, `||domain^`, `*.domain`, and root matching; it is not the full `aghnet.IgnoreEngine`.
- Memory layout/record fields are simplified compared with Go's full `logEntry` and filtering result.

## Next work

Port file rotation and compatible JSON record decoding; add disk-backed search and the default scan cap; port all public query criteria/config behavior; connect Rust case outputs to the Go golden cases; then run fmt, clippy, workspace tests, the applicable differential fuzz target, and the aarch64 check. Update this handoff with measured results after each step.
