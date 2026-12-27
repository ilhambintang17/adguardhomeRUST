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
- Linux ICMP address checks now use one three-second deadline for the whole
  receive loop. Repeated unrelated packets cannot restart the timeout;
  `answered_has_total_deadline_when_irrelevant_packets_keep_arriving` was RED
  before the fix and GREEN after it.
- DHCP receive buffers are 4096 bytes, matching Go `server4.Server.Serve` and
  `server6.Server.Serve`. `TestGoDHCPv4ServerUses4096ByteReceiveBuffer` checks
  the actual Go server boundary. The direct Go Ethernet helper separately
  accepts an oversized payload and wraps IPv4 total length; production cannot
  reach that input through the 4096-byte receive path. Rust now checks frame
  length arithmetic and rejects unrepresentable serialized lengths without a
  panic (`oversized_unicast_reply_rejects_unrepresentable_frame_length`).
- `tests/service.rs` option strings, hostname cases, and seeded random sequences
  compare against the live Go oracle. `GO-TEST-MAP.md` records remaining gaps.

## Verification (2026-12-28; veth pending)

Cargo ran through `rust/tools/slot.sh` with `CARGO_BUILD_JOBS=2`, toolchain 1.97.
The focused deadline test failed before the source change (5.00 s, 11 unrelated
reads) and passes after it (1/1, 3.00 s). The oversized frame test failed before
the source change with an integer overflow panic and passes after it (1/1).
The focused Go tests passed, and the full Go oracle package passed after adding
the receive-boundary and helper-length checks:
`go test -count=1 ./rust/oracle/dhcp` (10.798 s).

The first full Rust package attempt used the host read-only Go cache and failed
to launch Go tests; this was an environment setup failure. Retried unchanged
with a writable `GOCACHE` under `unshare -Urnm` and elevated sandbox:
`unshare -Urnm sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml
-p agh-dhcp` passed, unit 7/7, database 42/42, service 11/11, doc tests 0.
The prior restricted run's
`configuration_requests_match_go` error was environmental (Go netlink
permission denied; Rust could not find the test interface).

- `cargo fmt --manifest-path rust/Cargo.toml -p agh-dhcp -- --check`: PASS.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp --all-targets -- -D warnings`: PASS.
- `cargo check --manifest-path rust/Cargo.toml -p agh-dhcp --target aarch64-unknown-linux-gnu`: PASS.
  Each command ran through `rust/tools/slot.sh`.

- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601` with
  `cargo test --manifest-path rust/Cargo.toml -p agh-dhcp --test service
  random_sequences_match_go -- --exact` through `rust/tools/slot.sh`: PASS,
  1/1, 601.36 s, no mismatch, panic, or oracle error. The harness does not
  print sequence/step/write counters on success.
- The current-source veth/netns test for DHCPv4, DHCPv6 and Router Advertisement
  remains open. The old 28-frame-per-side result and old lint/target checks
  predate these fixes and do not satisfy those gates.

Database read, open and replace errors now carry the Go text (`reading db: open
PATH: ...`, `writing db: ...`); `database_io_errors_match_go` failed before.

## Remaining gaps / next actions

- Rust does not write the Go log line `dhcpv4: bad option string at index N`.
- `oracle/dhcp/GO-TEST-MAP.md` lists the rows still partial, mostly DHCPv6.
- Application wiring and workspace integration are coordinator work. This
  branch has not been merged.
