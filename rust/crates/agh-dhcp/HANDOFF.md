# agh-dhcp handoff

## Status

Scope 6 is in progress. The crate implements `leases.json`, DHCPv4 config
validation, and pure DHCPv4 packet handling for DISCOVER, REQUEST, DECLINE, and
RELEASE, plus an initial DHCPv6 packet handler for SOLICIT, REQUEST, and
RELEASE. It is not yet a complete DHCP server and does not satisfy the scope or
project completion criteria.

## Implemented

- Reads the legacy `leases.json` file, including the missing-file case.
- Skips lease rows with invalid MAC addresses or invalid dynamic expiry times.
- Writes compact Go-compatible lease JSON, sorts by hostname, and omits
  uncommitted dynamic leases with the zero expiry. Uses `agh-os::renameio` for
  atomic replacement and Go-compatible file permissions.
- Ports the legacy DHCPv4 config validation order and error strings, including
  mapped IPv4 addresses and non-contiguous subnet masks.
- Starts a pure DHCPv4 packet handler for DISCOVER and REQUEST (selecting,
  INIT-REBOOT, and renewal checks), with legacy reply header, option ordering,
  300-byte minimum padding, pool-full NAK, the offset-zero reservation caused
  by static leases outside the dynamic pool, and expired-lease reuse after pool
  exhaustion.
- Handles DHCPv4 DECLINE and RELEASE, including static lease rejection, lease
  reallocation after decline, and exact MAC/IP matching before a release can
  clear lease state. Static DHCPREQUEST replies encode the Go FQDN option flags
  and response codes.
- DHCPv4 replies include requested implicit defaults and configured options
  (override, delete, hex, IP, text, and composite Go-style duration values).
  DNS option 6 uses the configured server address. The full option parser and
  complete implicit option table remain partial.
- Initial DHCPv6 packet handling supports SOLICIT/ADVERTISE, matching REQUEST
  and IA validation, DNS option requests, RELEASE replies, DUID-LLT/LL MAC
  extraction, and Go's default IAID when SOLICIT has no IA_NA. Go's DUID
  length rules are checked for LLT, EN, LL, and UUID; valid non-link DUIDs still
  receive the outer reply without IA data, as in Go. IA_NA/IA_TA/IA_PD and
  nested IA-address/prefix option framing, ORO parity, and several recognized
  option payload lengths are checked. Rapid-commit echo parity has a direct
  Go-wire regression. The DHCPv6 protocol state machine and config/route
  integration remain partial.
- DHCPv4 replies clear unused BOOTP fields like Go, and short datagrams return
  parse errors like the Go parser.
- Cross-read tests compare Rust loading and storing against the Go
  `legacy_db` oracle; configuration tests compare directly with the Go
  `validate_legacy_v4` oracle; DHCPv4 packet regressions compare complete UDP
  payloads with the live legacy Go oracle.

## Verification

- Go oracle behavior checkpoint: the Go oracle's
  `TestLegacyOracleBehaviors` now checks every byte of all 21 requested
  implicit DHCPv4 options, plus IP-list, text, hex, bool, u8, u16, duration,
  IP, and deletion outputs. With worktree-local `GOCACHE` and `TMPDIR`,
  `rtk proxy go test -count=1 -v ./rust/oracle/dhcp -run
  '^TestLegacyOracleBehaviors$'` passes, including repeated option priority,
  hostname dot/hyphen normalization, configured dynamic-lease options, and the
  two new DHCPv6 Confirm cases below.
- Rust live-Go wire regressions
  `legacy_v4_all_implicit_options_match_go_wire` and
  `legacy_v4_explicit_options_match_go_wire` — PASS, one test each, using
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2` and
  `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  <test> -- --exact`. The explicit-options test now uses the same valid option
  types and values as the legacy Go fixture. These tests did not expose a Rust
  mismatch; no red-before-fix result is claimed.
- The new repeated-option priority, static-offer, dynamic-option, and hostname
  regressions all pass in the current full `agh-dhcp` run. The Go oracle was run
  first. `legacy_v4_hostname_dots_and_hyphens_match_go_wire` failed before the
  fix: Rust emitted `my--printer-example`, while Go emitted
  `my-printer.example`. `normalize_hostname` now preserves dots and treats
  hyphens as separators; the complete wire regression passes.
- With `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2` and commands routed through
  `sh rust/tools/slot.sh cargo`, the current `cargo test -p agh-dhcp` passes
  3 unit and 37 integration tests. `cargo fmt --all -- --check`,
  `cargo clippy -p agh-dhcp --all-targets -- -D warnings`, and
  `cargo check -p agh-dhcp --target aarch64-unknown-linux-gnu` all pass after
  the latest source/test changes. Clippy first found `expect_used` in the new
  packet test helper; the helper now returns an error instead of panicking.
- The required 600-second differential fuzz and workspace test have not run.
  Do not claim Scope 6 complete; namespace/veth is still blocked as recorded
  below.
- The next mapped DHCPv6 slice is legacy Confirm with an expired dynamic
  lease. Go oracle subtest `v6_confirm_with_expired_dynamic_lease` passes and
  asserts the wire-decoded lifetime `1193022h28m16s` (`2^32 - 86400` seconds):
  the Go packet encoder wraps the negative remaining duration to uint32. A
  worktree-local-cache invocation of
  `rtk proxy go test -count=1 -v ./rust/oracle/dhcp -run
  '^TestLegacyOracleBehaviors/v6_confirm_with_expired_dynamic_lease$'` passed.
  A separate oracle case shows Confirm without a matching lease still writes
  an empty Reply (Client ID and Server ID, no IA_NA); that Go subtest also
  passes. Rust full-wire regressions for both cases are added
  but have not run because Scope 9 owns the Cargo slot. Static source review
  predicts the current Rust `saturating_sub` emits zero for the expired case;
  verify the regression red before changing production code when the slot is
  allocated.
- Go oracle subtest `release_frees_dynamic_ip` passes: after releasing the
  active dynamic `192.0.2.120` lease, a DISCOVER by that MAC receives an OFFER
  for `192.0.2.100`. Rust full-wire regression
  `legacy_v4_release_frees_dynamic_ip_for_next_discover_like_go` is added but
  awaits the Cargo slot. Production code has not been changed for this case.
- Test-first commit `a562319` adds `legacy_database_envelope_edges_match_go`
  for legacy DB comparisons covering a missing file, `{}`, JSON `null`, unknown
  integer version, invalid rows, array root, and string `version`; the loader
  rejects the last two shapes like `internal/dhcpd.dbLoad`. The new
  `legacy_v6_renewal_and_server_id_policy_match_go` compares legacy renew
  replies and wrong Server ID silence; a private unit test checks dynamic
  expiry extension while static expiry stays zero. The Go oracle has
  `TestLegacyDatabaseEnvelopeTypeOracle`.
- `GOCACHE=<worktree rust/target/go-cache-dhcp-a2> TMPDIR=<worktree rust/target/tmp-dhcp-a2>
  rtk go test -count=1 ./rust/oracle/dhcp` — PASS, 157 tests. The unique cache
  and temp directories were removed afterward. The global cache under
  `/home/atomic/.cache` is read-only in this environment.
- All Cargo commands below used `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`,
  a worktree-local `TMPDIR`, and `sh rust/tools/slot.sh cargo`. The initial
  `agh-dhcp` test build inherited the global read-only Go cache; rerunning with
  the worktree-local `GOCACHE` passed.
- `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt
  --manifest-path rust/Cargo.toml --all -- --check` — PASS.
- `cargo test -p agh-dhcp legacy_database_envelope_edges_match_go -- --exact`
  — PASS with the worktree-local `GOCACHE` and `TMPDIR`.
- `cargo test -p agh-dhcp legacy_v6_renewal_and_server_id_policy_match_go
  -- --exact` — PASS. It checks static and expired-dynamic renew replies plus
  wrong Server ID silence for Request, Renew, Rebind, Release and Decline.
- `cargo test -p agh-dhcp
  legacy_v6::tests::renewal_extends_dynamic_expiry_and_preserves_static_expiry
  -- --exact` — PASS.
- `cargo test -p agh-dhcp` — PASS, 3 unit + 32 integration tests, 0 failures.
- `cargo clippy -p agh-dhcp --all-targets -- -D warnings` — PASS. Fixed the
  DHCPv6 parser's needless explicit lifetime and manual modulo checks in the
  parser fuzz test without removing cases or mutations.
- `cargo check -p agh-dhcp --target aarch64-unknown-linux-gnu` — PASS, 2.32 s.
- `git diff --check` and cargo fmt check — PASS. Rust regressions were not run
  before the database fix, so no red-before-fix result is claimed. A first
  targeted compile caught a moved `server_id`; it was fixed before the passing
  tests. A first test launch inherited the global read-only Go cache; rerunning
  with a worktree-local `GOCACHE` passed.
- `GO-TEST-MAP.md` marks future-service-only `dhcpsvc` handler/database rows
  `NOT_APPLICABLE` to the shipped app path: `internal/home/home.go` calls
  `internal/dhcpd.Create`, and no non-test caller uses `dhcpsvc.New`. The new
  service v6 cases have different Server ID semantics and are not ported into
  the legacy server.
- Earlier oracle-only continuation: `GOCACHE=/tmp/agh-dhcp-oracle-gocache-prep-dhcp
  rtk go test ./rust/oracle/dhcp` — PASS, 153 tests. Added Go cases for static
  update collisions (including case-folded hostname), direct blocked-lease
  removal, missing/empty/versioned/partially invalid JSON databases, reachable
  legacy IPv4 range-constructor errors, and DHCPv6 renew/rebind Server ID,
  static/expired renewal, and first-IA_NA behavior. The new legacy envelope
  oracle case brings the uncached count to 157.
- `go test ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` — pass,
  706 tests in 3 packages.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_discover_reply_matches_go_wire` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_selecting_request_reply_matches_go_wire` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_full_pool_nak_matches_go_wire` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_release_with_wrong_ciaddr_preserves_lease_like_go -- --exact` —
  pass after the Go differential regression exposed incorrect broad lease
  removal.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_static_request_fqdn_matches_go_wire -- --exact` — pass after the
  Go differential regression exposed incorrect FQDN flags/response codes.
- `legacy_v4_unknown_decline_has_no_message_type_like_go` and
  `legacy_v4_unknown_release_acks_like_go` — pass; complete DHCPv4 UDP payloads
  compared against live Go.
- `legacy_v4_parameter_request_list_matches_go_wire` and
  `legacy_v4_explicit_options_match_go_wire` — pass; complete DHCPv4 UDP
  payloads compared against live Go.
- `legacy_v4_composite_duration_option_matches_go_wire` — pass in the last
  complete crate run; `2h5s` is compared as a complete DHCPv4 UDP payload.
- `legacy_v4_reply_clears_unused_bootp_fields_like_go` and
  `legacy_v4_short_packet_is_parse_error_like_go` — PASS in the latest full
  crate run, including Go's zeroed `siaddr` behavior.
- `legacy_v6_solicit_reply_matches_go_wire`,
  `legacy_v6_request_with_dns_matches_go_wire`,
  `legacy_v6_release_reply_matches_go_wire`, and
  `legacy_v6_request_with_mismatched_ia_is_ignored_like_go` — pass; complete
  DHCPv6 payloads compared against live Go.
- `legacy_v6_solicit_with_valid_duid_llt_matches_go_wire` — pass in the last
  complete crate run. `legacy_v6_solicit_without_ia_uses_go_default_iaid` —
  targeted pass after matching Go's `ADGH` fallback.
- `legacy_v6_rapid_commit_echo_matches_go_wire` and the echo implementation
  pass in the latest full crate run.
- Static review of Go's `dhcpv6.FromBytes` found that messages shorter than
  the four-byte header are parse errors; `legacy_v6_short_packet_is_parse_error_like_go`
  and the Rust error path pass in the latest full crate run.
- Go's `OptIANA` decoder requires its 12-byte fixed header and validates nested
  option lengths; Go's ORO decoder rejects an odd byte count. Rust regressions
  and matching parse validation pass in the latest full crate run. Static review
  then found the same nested-option framing requirement inside IA Address; a
  Go-wire regression now covers a one-byte truncated inner option.
- The Go DHCPv6 decoder runs `DUIDFromBytes` for Client ID and Server ID. Rust
  now mirrors its typed DUID minimums (LLT 8, EN 6, LL 4, UUID exactly 18
  bytes) and accepts opaque unknown types with the two-byte type. New Go-wire
  tests cover malformed DUID lengths and a valid DUID-EN outer reply; all pass
  in the latest full crate run.
- The latest differential fuzz smoke (`AGH_FUZZ_SECS=3`, seed
  `2026122701`) found a DHCPv4 response mismatch at case 30: Go clears
  `siaddr` (BOOTP bytes 20..24), while Rust preserved it. The fixed Go-wire
  regression and zeroing change pass in the latest full crate run. Static
  review also found Rapid Commit echo parity; its Rust wire regression passes.
- The same static review found the Go parser rejects DHCPv6 packets shorter
  than four bytes; the regression and matching Rust parse error pass.
- Further static review found malformed IA_NA bodies and odd-length ORO values
  are parse errors in Go; the Rust regressions and validation pass.
- Static comparison against the pinned `insomniacslk/dhcp` parser found that
  IA Address parses its own nested options. Rust now validates nested option
  headers/values and fixed payloads for DUID, IA, ORO, preference, elapsed-time,
  status-code, and DNS options. `legacy_v6_malformed_options_are_parse_errors_like_go`
  now includes malformed IA_NA, IA Address (including its inner TLVs), IA_TA,
  IA_PD, IA Prefix, ORO, preference, elapsed-time, status-code, and DNS cases.
  This Go-wire regression passes in the latest full crate run.
- Earlier smoke findings already fixed: implicit DNS option 6; clearing
  `secs`, unused `chaddr`, `sname`, and `file`; short DHCPv4 datagrams as Go
  parse errors; and DHCPv6's `ADGH` default IAID.

## Remaining work

- Match Go JSON decoding failures for malformed database envelope and invalid
  IP fields; root shape and version type now match, while invalid IP fields,
  atomic replacement and file permissions still need tests.
- Finish the DHCPv4 option parser and implicit option table, destination
  selection, raw Ethernet responses, static lease HTTP routes, DHCPv6 protocol
  coverage/config, and lookup/update notifications.
- Port the applicable legacy Go test inventory and close every `Partial` entry in
  `rust/oracle/dhcp/GO-TEST-MAP.md` or record an evidence-backed exception.
- Add the Rust side of remaining frame and HTTP oracle comparisons; run the
  required 600-second differential fuzz after parser changes. The current Rust
  packet fuzz test is `tests/database.rs::differential_legacy_packet_parsers_match_go`;
  only 2- and 3-second smoke runs have been attempted. The earlier `siaddr`
  mismatch is fixed and its Go-wire regression passes, but no 600-second
  campaign has run after the latest changes.
- Run DHCPv4 and DHCPv6 in an isolated namespace/veth, then capture evidence.
- Namespace setup is currently blocked: `rootlesskit unshare -nm true` returns
  `[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: operation not permitted`.
- Native namespace setup is also blocked: `unshare -Urnm true` returns
  `unshare failed: Operation not permitted`.
- Workspace tests and the 600-second DHCP differential fuzz remain pending.
  The coordinator's prior workspace gate is blocked by rootless UID-map and
  loopback restrictions. The local namespace preflight is blocked by
  `unshare -Urnm true` returning `unshare failed: Operation not permitted`.
- Run the remaining Scope 6 integration gates before marking the crate
  complete.

## Current slot state

- Scope 9 currently owns the Cargo slot. No Cargo process is running for this
  worktree. The newly added expired-Confirm Rust regression is pending; do not
  run Cargo here until the coordinator assigns the next slot. The 600-second
  fuzz and any later workspace run also need separate allocation.
- Namespace/veth remains blocked by the recorded `unshare -Urnm true` failure
  (`Operation not permitted`); no DHCPv4/v6 namespace proof is available.

## Notes

The application uses legacy `internal/dhcpd`. The `dhcpsvc` oracle operations
are not the app's current DHCP behavior. The required test cases and veth plan
are in `rust/spec/dhcp.md`; treat all `Partial` rows as open.
