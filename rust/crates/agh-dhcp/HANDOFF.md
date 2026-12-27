# agh-dhcp handoff

## Status

Scope 6 is in progress. The crate implements `leases.json`, DHCPv4 config
validation, and an initial pure DHCPv4 DISCOVER reply path. It is not yet a
complete DHCP server and does not satisfy the scope or project completion
criteria.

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
- Cross-read tests compare Rust loading and storing against the Go
  `legacy_db` oracle; configuration tests compare directly with the Go
  `validate_legacy_v4` oracle; a new DISCOVER regression compares the complete
  UDP DHCP payload with the live legacy Go oracle.

## Verification

- `cargo fmt --manifest-path rust/Cargo.toml --all` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp`
  — pass, 4 tests; Go oracle built and ran for each storage/config case.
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
- `sh rust/tools/slot.sh cargo clippy --manifest-path rust/Cargo.toml -p agh-dhcp
  --all-targets -- -D warnings` — pass.
- `sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dhcp
  legacy_v4_full_pool_nak_matches_go_wire` — pass.

## Remaining work

- Match Go JSON decoding failures for malformed database envelope and invalid
  IP fields; cover atomic file replacement and file permissions with tests.
- Finish DHCPv4 decline/release, lease indexes, static lease HTTP routes,
  option behavior, destination selection, raw Ethernet responses,
  DHCPv6 handlers/config, and lookup/update notifications.
- Port the Go test inventory and close every `Partial` entry in
  `rust/oracle/dhcp/GO-TEST-MAP.md` or record an evidence-backed exception.
- Add the Rust side of frame and HTTP oracle comparisons; run differential
  fuzzing for 600 seconds after handler changes.
- Run DHCPv4 and DHCPv6 in an isolated namespace/veth, then capture evidence.
- Run fmt, clippy, crate and workspace tests, AArch64 check, and the remaining
  scope 6 integration gates before marking the crate complete.

## Notes

The application uses legacy `internal/dhcpd`. The `dhcpsvc` oracle operations
are not the app's current DHCP behavior. The required test cases and veth plan
are in `rust/spec/dhcp.md`; treat all `Partial` rows as open.
