# DHCP Go oracle preparation

## Current state

Branch `prep-dhcp` is an unmerged, local WIP. Go oracle now has:

- `http_routes`: method/path registry from `dhcpd.Create`.
- `http`: sequence of HTTP calls through the registered Go handlers, returning status and body.
- `v4_frame` / `v6_frame`: supplied Ethernet frame(s) processed through a fake `dhcpsvc.NetworkDeviceManager`, returning response frame bytes, sorted lease state, and persisted JSON bytes.
- Cases: v4 DISCOVER → OFFER → REQUEST → ACK; v6 SOLICIT with rapid commit → REPLY; static lease add/update/remove, reset leases, disabled `set_config`, reset, invalid JSON and wrong HTTP method.

## Verified

- `go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: all packages passed.
- `go vet ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: passed.
- `go test ./rust/oracle/dhcp -run 'TestHTTP(RouteCalls|Routes)$|TestDHCPv[46]FrameOracle' -count=1`: 4 tests passed.
- Temporary directory was under this worktree's `rust/target/dhcp-tmp` and removed after the run.

## Still open

- Port the full relevant DHCPv4/v6 handler matrices from Go tests (NAK, release, decline, renew/rebind, relay and custom options), plus `set_config` validation/error cases and reset persistence cases.
- Add the Rust differential tests that feed these same JSON inputs to Go and Rust.
- Test DHCPv4/v6 on a veth pair in a network namespace. The current host run of `rootlesskit unshare -nm` fails before the test with `newuidmap ... write to uid_map failed: Operation not permitted` (the process has `NoNewPrivs: 1`). No namespace test was skipped or counted as passing.
- Run independent review, then merge only after those gaps are closed.
