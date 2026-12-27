# agh-dhcp handoff (2026-12-27)

The application runs legacy `internal/dhcpd`, not the unwired `dhcpsvc` package.
This crate ports that legacy DHCPv4, DHCPv6, database, HTTP, and Linux service
behavior. The branch `prep-dhcp` is local and unmerged.

## Current fixes and regressions

- DHCPv4 DECLINE preserves the Go shared-lease alias while removing an earlier
  duplicate-IP dynamic lease. The later hostname read observes the same Go
  slice mutation. `duplicate_ip_decline_uses_go_slice_iteration` compares the
  ACK/raw+UDP outputs, lease list, and persisted file to Go. The test failed
  against the prior clone-based implementation and passes with the fix.
- DHCPv6 relay peer EUI-64 extraction follows Go: a peer address with the
  `ff:fe` IID pattern is considered regardless of address scope, and takes
  precedence over the inner DUID MAC. `relay_peer_eui64_overrides_duid_mac_like_go`
  is a live-Go lease-list regression; it failed before the parser fix and
  passes after it.
- `tests/service.rs` option strings, hostname cases, and seeded random sequences
  compare against the live Go oracle. `GO-TEST-MAP.md` records remaining gaps.

## Verification (2026-12-28)

Cargo ran through `rust/tools/slot.sh` with `CARGO_BUILD_JOBS=2`, toolchain 1.97.

- `cargo test -p agh-dhcp`: unit 5/5, database 42/42, service 11/11.
- Fuzz, seed `2026122601`, 601.52 s: 9750 sequences, 336088 steps, 165127
  writes, 0 Go panics, statuses `{200, 400}`, 0 differences.
- `oracle/dhcp/netns/run.sh` inside `unshare -Urnm`: DHCPv4, DHCPv6 and RA over
  a veth pair, 28 frames per side, 0 differences.
- `cargo fmt --check`, `clippy --all-targets -D warnings` and
  `cargo check --target aarch64-unknown-linux-gnu` pass.

Database read, open and replace errors now carry the Go text (`reading db: open
PATH: ...`, `writing db: ...`); `database_io_errors_match_go` failed before.

## Remaining gaps / next actions

- Rust does not write the Go log line `dhcpv4: bad option string at index N`.
- `oracle/dhcp/GO-TEST-MAP.md` lists the rows still partial, mostly DHCPv6.
- Application wiring and workspace integration are coordinator work. This
  branch has not been merged.
