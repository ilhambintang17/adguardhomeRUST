# Config oracle handoff

## Status

- This branch contains Go oracle and spec work only. No Rust config crate or Rust parity is claimed.
- Every subcase of `migrations_internal_test.go` is an oracle case with byte-exact output or exact error text.
- `ParseAddrPort` and `IgnoreEngine` upstream tables are complete. Hosts snapshots dump every record in storage order and list watched paths.
- Session load-time pruning, bcrypt cost, TLS server name and mismatched pair, and home config load/rewrite are covered.
- Regenerate the home config expectation with `AGH_ORACLE_UPDATE=1` only after reviewing why Go output changed.

## Open

- Interface enumeration (`TestInterfaceByIP`, `TestCollectAllIfacesAddrs`), Linux `TestHasStaticIP`, `home.configFilePath`, and the glob strings of `pathsToPatterns` need private seams.
- Partial mutation left by a failed migration is not observable through `Migrate`.
- No Rust parity, migration or `sessions.db` cross-read/write, or fuzz.

## Go verification

From the worktree root with a unique `TMPDIR` under `rust/target/`, removed afterwards:
`go test -count=1`, `go vet` on `./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home`, `gofmt -l rust/oracle/config`, and `git diff --check`: all pass.
Responses from two separate test runs differ only in bcrypt salt, session tokens/`db_file`, and test-generated certificates.
