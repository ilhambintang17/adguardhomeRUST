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

## Verification at this checkpoint

- Focused DECLINE regression: PASS 1/1 after fix; pre-fix run exited 101 with
  Go raw unicast plus UDP broadcasts versus Rust UDP broadcasts only.
- Focused relay EUI-64 regression: PASS 1/1; pre-fix run exited 101 because Go
  leases MAC `02:00:00:00:00:01` while Rust leases DUID MAC
  `02:00:00:00:00:02`.
- Full `cargo test -p agh-dhcp`: unit 5/5, database 42/42, service 8/9. All
  packet, DB, HTTP, option, hostname, random, and new regression tests pass.
  Only `configuration_requests_match_go` fails at case 0 step 69 because this
  environment denies user namespaces: Go reports `netlinkrib: operation not
  permitted`, Rust reports `no such network interface`. Native `unshare -Urnm`
  and the temporary `rootlesskit unshare -nm` adapter both return
  `unshare: Operation not permitted`.
- Coordinator rerun of `cargo test --offline --manifest-path rust/Cargo.toml
  -p agh-dhcp`: unit 5/5, database 42/42, service 8/9. The sole failure is
  still `configuration_requests_match_go` at case 0 step 69, for the host
  namespace error text above. The initial run without writable `GOCACHE`
  failed because Go attempted to write its read-only default cache; the rerun
  used `GOCACHE=rust/target/coord-dhcp-cache` and reached all tests.
- Coordinator differential fuzz rerun: seed `2026122601`, 601.28 s,
  11,650 sequences, 401,612 steps, 197,530 writes, 0 Go panics, statuses
  `{200, 400}`. `random_sequences_match_go` passed.
- `cargo fmt -p agh-dhcp -- --check`: PASS.
- `cargo clippy -p agh-dhcp --all-targets -- -D warnings`: PASS.
- `cargo check --target aarch64-unknown-linux-gnu -p agh-dhcp`: PASS.

All Cargo commands used `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2` through
`rust/tools/slot.sh`.

## Remaining gaps / next actions

- Namespace/veth evidence is stale: the historical 28-frame-per-side run
  predates the current code, and this environment cannot execute `unshare`.
- Permission/read/write I/O failures and their exact Go error text are not
  injected; `GO-TEST-MAP.md` lists the remaining DHCPv4/v6 test gaps.
- Application wiring and workspace integration are coordinator work. This
  branch has not been merged.
