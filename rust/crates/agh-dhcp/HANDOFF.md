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
- DHCPv4 empty relay-agent option 82 is omitted from replies, matching Go's
  `append(nil, data...)` behavior and `WithOptionCopied` nil check. The exact
  fuzz request is preserved in `empty_relay_agent_option_is_not_copied_like_go`;
  RED was confirmed, then GREEN against the complete normalized Go/Rust output.
- `duplicate_v6_option_request_lists_are_merged_like_go` now contains the exact
  81-byte DHCPv6 request from seed `2026160953`, step 18. It was added after a
  second fuzz mismatch and has not yet been run; do not claim it RED or GREEN.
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
-p agh-dhcp` passed before the empty-option regression, unit 7/7, database
42/42, service 11/11, doc tests 0. After the empty-option fix the direct host
run had one namespace-dependent config test difference; the unchanged suite
then passed in the rootless namespace, unit 7/7, database 42/42, service 12/12,
doc tests 0. These suite results predate the unrun DHCPv6 regression above.
The prior restricted run's
`configuration_requests_match_go` error was environmental (Go netlink
permission denied; Rust could not find the test interface).

- `cargo fmt --manifest-path rust/Cargo.toml -p agh-dhcp -- --check`: PASS.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp --all-targets -- -D warnings`: PASS.
- `cargo check --manifest-path rust/Cargo.toml -p agh-dhcp --target aarch64-unknown-linux-gnu`: PASS.
  Each command ran through `rust/tools/slot.sh`.

- The prior agent-reported 601.36 s fuzz PASS is invalidated by a coordinator
  rerun of the same seed `2026122601`, which found a DHCPv4 empty-option-82
  mismatch after 89.91 s (batch `2026142601..2026142650`, case 49, step 7).
  The captured request/output is `/tmp/adguardrust-dhcp-fuzz-repro.log`.
- After fixing empty option 82, the full seed `2026122601` fuzz found another
  DHCPv6 mismatch after 170.75 s (batch `2026160951..2026161000`, case 2,
  step 18). The exact captured request/output is
  `/tmp/adguardrust-dhcp-fuzz-v6-repro.log`. The added v6 regression is unrun.
  There is no valid post-final-change 600 s fuzz PASS yet.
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
