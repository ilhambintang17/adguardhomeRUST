# agh-dhcp handoff

## Status

Scope 6 is in progress. The crate implements `leases.json`, DHCPv4 config
validation, and pure DHCPv4 packet handling for DISCOVER, REQUEST, DECLINE, and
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
- Cross-read tests compare Rust loading and storing against the Go
  `legacy_db` oracle; configuration tests compare directly with the Go
  `validate_legacy_v4` oracle; DHCPv4 packet regressions compare complete UDP
  payloads with the live legacy Go oracle.

## Verification

- `cargo fmt --manifest-path rust/Cargo.toml --all` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp`
  — pass, 13 tests (2 unit + 11 integration); live Go oracle ran for storage,
  config, and DHCPv4 packet cases.
- `sh rust/tools/slot.sh cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp --all-targets -- -D warnings`
  — pass.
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
- `sh rust/tools/slot.sh cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp
  --all-targets -- -D warnings` — pass after the latest changes.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_full_pool_nak_matches_go_wire` — pass.

## Remaining work

- Match Go JSON decoding failures for malformed database envelope and invalid
  IP fields; cover atomic file replacement and file permissions with tests.
- Finish DHCPv4 option behavior, destination selection, raw Ethernet responses,
  static lease HTTP routes, DHCPv6 handlers/config, and lookup/update
  notifications.
- Port the Go test inventory and close every `Partial` entry in
  `rust/oracle/dhcp/GO-TEST-MAP.md` or record an evidence-backed exception.
- Add the Rust side of frame and HTTP oracle comparisons; run differential
  fuzzing for 600 seconds after handler changes.
- Run DHCPv4 and DHCPv6 in an isolated namespace/veth, then capture evidence.
- Namespace setup is currently blocked: `rootlesskit unshare -nm true` returns
  `[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: operation not permitted`.
- 600-second DHCP parser fuzz, workspace tests, and AArch64 check remain
  pending.
- Run fmt, clippy, crate and workspace tests, AArch64 check, and the remaining
  scope 6 integration gates before marking the crate complete.

## Notes

The application uses legacy `internal/dhcpd`. The `dhcpsvc` oracle operations
are not the app's current DHCP behavior. The required test cases and veth plan
are in `rust/spec/dhcp.md`; treat all `Partial` rows as open.
