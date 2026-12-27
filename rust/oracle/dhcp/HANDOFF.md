# DHCP oracle handoff (2026-12-27)

## Position

Branch `prep-dhcp` is a local, unmerged branch based on `rust-rewrite`. The
application uses legacy `internal/dhcpd` (`internal/home` calls `dhcpd.Create`);
`dhcpsvc.New` has no non-test caller. Rust parity must follow the legacy
implementation. See [`GO-TEST-MAP.md`](GO-TEST-MAP.md) for the Go test inventory
and the remaining porting gaps.

## Oracle surface

- `legacy`: config, optional initial `leases.json`, and packet, clock, HTTP,
  restart, lease-list, and lookup steps. Results include raw/UDP writes,
  notifications, errors, and the database file after each step. The overlay is
  compiled into `internal/dhcpd` with `go test -overlay`; no product Go file is
  modified. The clock starts at 2000-01-01 UTC.
- `v4_frame` / `v6_frame` (`dhcpsvc`): frame cases, starting leases, actions,
  lookups, and ranges.
- `icmp_check`, config validation, HTTP route, database, service, and script
  oracles cover other isolated legacy behaviors.

The `legacy` DHCPv6 oracle includes lease-state comparison for a relayed SOLICIT
whose peer address contains an EUI-64. It does not claim complete relay-reply
encapsulation parity.

## Verified at this checkpoint

- `go test ./rust/oracle/dhcp` passed before the current Rust-only fixes; the
  overlay has no behavioral changes in this work.
- `cargo test -p agh-dhcp`: unit tests 5/5 and database tests 42/42 pass; service
  tests 8/9 pass. The only failure is namespace-dependent
  `configuration_requests_match_go` (Go gets `netlinkrib: operation not
  permitted`, Rust gets `no such network interface`). Native `unshare -Urnm`
  and a temporary `rootlesskit unshare -nm` adapter both fail because user
  namespaces are denied by the environment.
- A post-parser-fix differential fuzz run with seed `2026122601` passed for
  601.31 s: 11,500 sequences, 396,097 steps, 194,833 writes, 0 Go panics, and
  statuses `{200, 400}`. The coordinator requested an independent rerun.
- `cargo fmt --check`, `cargo clippy -D warnings`, and the
  `aarch64-unknown-linux-gnu` check pass after the latest source changes.
- The focused regressions for duplicate-IP DHCPv4 DECLINE state and relayed
  DHCPv6 peer EUI-64 selection pass against the live Go oracle.

## Remaining gaps

- Database permission/read/write I/O error injection and exact error parity are
  still open.
- The test map marks remaining DHCPv4/v6 table rows partial; full lease-table,
  option-log, lookup, and error-path parity is not complete.
- The historical namespace/veth run (28 frames per side) predates the latest
  changes and is not current evidence. This environment cannot currently run
  its `unshare -Urnm` setup.
- Workspace integration, application wiring, and other-crate changes belong to
  the coordinator; this worktree has not been merged.
