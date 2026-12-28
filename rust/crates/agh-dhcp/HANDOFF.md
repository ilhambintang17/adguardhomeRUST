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
- `duplicate_v6_option_request_lists_are_merged_like_go` contains the exact
  82-byte DHCPv6 request from seed `2026160953`, step 18. An earlier 81-byte
  fixture omitted one zero before the second ORO header and did not reproduce
  the mismatch. The corrected fixture failed first because Go included DNS
  option 23 from the second ORO while Rust checked only the first; it passes
  after Rust checks all ORO options, matching Go's `RequestedOptions` merge.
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
- After fixing empty option 82, fuzz found a DHCPv6 mismatch after 170.75 s
  (batch `2026160951..2026161000`, case 2, step 18). The saved log had expired
  before this follow-up; the exact 82-byte request is retained in the Rust
  regression. The test first failed on the DNS option difference, then passed
  after the ORO fix. Post-fix 600 s results are recorded below.
- The current-source veth/netns test for DHCPv4, DHCPv6 and Router Advertisement
  is permission-blocked: `rust/oracle/dhcp/netns/run.sh` binds standard DHCP
  UDP ports 67/547 inside its disposable namespace, and PROMPT.md §11 requires
  explicit permission before using ports below 1024. It was not run and no
  host interface was touched. The old 28-frame-per-side result and old
  lint/target checks predate these fixes and do not satisfy those gates.

Database read, open and replace errors now carry the Go text (`reading db: open
PATH: ...`, `writing db: ...`); `database_io_errors_match_go` failed before.

## Remaining gaps / next actions

- Rust does not write the Go log line `dhcpv4: bad option string at index N`.
- `oracle/dhcp/GO-TEST-MAP.md` lists the rows still partial, mostly DHCPv6.
- Current follow-up adds a `v6_static_lease_solicit_and_request_match_go`
  case for the static-lease SOLICIT→REQUEST path from Go `TestV6GetLease`.
  Focused Rust execution passed 1/1 in 34.39 s with no Go/Rust mismatch. It is
  coverage-only; no production code changed. Full crate gates and independent
  review remain open. Go baseline evidence for this session is listed below.
- Application wiring and workspace integration are coordinator work. This
  branch has not been merged.

## DHCPv6 ORO follow-up (2026-12-28)

- Go baseline: `go test -count=1 ./rust/oracle/dhcp` → PASS (11.524 s).
- Exact test-first regression: with the 82-byte fuzz request, the test failed
  before the Rust fix: Go replied with DNS option 23 requested in the second
  ORO, while Rust omitted it after looking only at the first ORO. After the
  fix, `duplicate_v6_option_request_lists_are_merged_like_go` passed (1/1).
- Seed reproduction:
  `AGH_FUZZ_SECS=0 AGH_FUZZ_SEED=2026160951 cargo test --manifest-path rust/Cargo.toml -p agh-dhcp --test service random_sequences_match_go -- --exact --nocapture`
  via `rust/tools/slot.sh` → PASS, 200 sequences, 6,803 steps, 3,227 writes,
  0 Go panics, 5.75 s.
- Post-fix differential fuzz:
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026160951 cargo test --manifest-path rust/Cargo.toml -p agh-dhcp --test service random_sequences_match_go -- --exact --nocapture`
  via `rust/tools/slot.sh` → PASS, 601.32 s, 11,500 sequences, 399,566 steps,
  195,220 writes, 0 Go panics, 0 differences.
- Isolated package tests via `unshare -Urnm` and `rust/tools/slot.sh`:
  `cargo test --manifest-path rust/Cargo.toml -p agh-dhcp --all-targets` →
  PASS (7 unit, 42 database, 13 service; 0 failed). The ordinary sandboxed
  `unshare -Urnm true` preflight is blocked; the test run used the approved
  isolated namespace execution path. No host interfaces were created.
- `cargo fmt --manifest-path rust/Cargo.toml -p agh-dhcp -- --check` → PASS.
  `cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp --all-targets -- -D warnings` → PASS.
  `cargo check --manifest-path rust/Cargo.toml -p agh-dhcp --target aarch64-unknown-linux-gnu` → PASS.
- Remaining: current-source DHCPv4/v6 veth tests (permission-blocked on UDP
  ports 67/547 under PROMPT.md §11), independent review, remaining partial
  Go-test-map rows, and merge/workspace integration.

## Author recheck and test preparation (2026-12-28)

- Re-ran the Go-side packages from this worktree with an isolated writable
  cache: `GOCACHE=rust/target/dhcp-go-cache TMPDIR=rust/target/dhcp-go-tmp go
  test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` → PASS
  (`oracle/dhcp` 12.154 s, `internal/dhcpd` 0.063 s,
  `internal/dhcpsvc` 1.039 s). This is Go baseline evidence only; it does not
  verify Rust parity or revalidate the old Rust fuzz claim.
- Added `v6_static_lease_solicit_and_request_match_go` for the static lease
  SOLICIT→REQUEST behavior from `TestV6GetLease`, then extended it to verify
  application lookup semantics for a static IPv6 lease. Focused Rust command
  through `rust/tools/slot.sh` before the lookup step was added:
  `cargo test --offline --manifest-path rust/Cargo.toml -p agh-dhcp --test
  service v6_static_lease_solicit_and_request_match_go -- --exact --nocapture`
  → PASS 1/1, 34.39 s, 13 filtered out, no mismatch. No production source was
  changed. The added `Step::Lookup` has not run yet. Added
  `v6_dynamic_mac_lookup_expiry_and_absence_match_go` to exercise the
  application `MACByIP` path for an active dynamic lease, its expiration after
  virtual time advances, and an absent IPv6 address. Both updated cases need a
  focused Rust run; package gates and independent review remain open.
