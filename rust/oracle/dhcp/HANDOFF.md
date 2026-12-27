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

## Verified on 2026-12-28

- `cargo test -p agh-dhcp`: unit 5/5, database 42/42, service 11/11.
- `netns/run.sh` on a veth pair inside `unshare -Urnm`: 28 frames per side,
  0 differences.
- The `legacy` harness has two more steps, `db_dir` and `db_noperm`.

## Remaining gaps

- Rust does not write the Go log line for a bad DHCPv4 option string.
- Rows that the test map still marks partial, mostly DHCPv6 lease tables.
- Workspace integration and application wiring belong to the coordinator.
