# DHCP Go oracle preparation handoff

## Position

Branch `prep-dhcp` remains a local, unmerged preparation branch. The added
oracle cases cover DHCPv4 and DHCPv6 common request/response transitions,
service and legacy-v4 config validation, route errors, and v4/v6 static lease
updates. The function-by-function Go test inventory is in
[`GO-TEST-MAP.md`](GO-TEST-MAP.md); entries marked `Partial` and `Exception`
remain open. This is Go oracle evidence only. No Rust DHCP implementation or
Rust parity test has been written or claimed.

## Oracle surface

- `v4_frame` / `v6_frame`: raw frame sequences, optional `initial_leases`,
  per-frame `no_response`, deterministic `address_unavailable` checker input
  and `address_checks` output, server `v4_options` / `v6_options`, response
  bytes, active leases, and persisted lease file.
- `validate_v4`, `validate_v6`, `validate_service`, `validate_legacy_v4`:
  config values and exact Go validation errors.
- `validate_icmp_checker` / `validate_icmp_dialer`: pure config validation with
  fixed dependencies; this path does not open an ICMP socket.
- `http_routes` / `http`: registered paths and HTTP status/body sequences.
- `legacy_db`, `service_db`, `script`, and `validate_lease` retain their
  existing operations.

## Verified in this worktree

- `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-dhcp/rust/target/dhcp-oracle-review-tmp go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: passed all three packages.
- `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-dhcp/rust/target/dhcp-oracle-review-tmp go vet ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: passed.
- `rtk proxy gofmt -d rust/oracle/dhcp/main.go rust/oracle/dhcp/frames.go rust/oracle/dhcp/main_test.go rust/oracle/dhcp/frames_test.go`: clean; `rtk git diff --check`: passed.
- Added expired-lease v4/v6, full fixed-pool v6 exhaustion, Solicit→Request, malformed/zero-MAC DISCOVER, INIT-REBOOT success, and deterministic unavailable-address probe cases. The Go test map records the remaining partial matrices.
- Closed the review assertion gaps in `TestDHCPv6FrameOracle` and `TestDHCPv4FrameOracleRequestInitReboot`: the first compares the exact six-option Reply (including Rapid Commit), and the second compares all four ACK options (message type, server ID, lease time, hostname). The map now states the remaining INIT-REBOOT matrix gaps separately.
- Latest verification after those assertions: `rtk proxy env TMPDIR="$PWD/rust/target/dhcp-oracle-options-20261227" go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` passed all three packages; matching `go vet` passed; `rtk gofmt -d rust/oracle/dhcp/frames_test.go` and `rtk git diff --check` were clean.
- No Rust build, veth namespace test, or live interface/low-port test was run.

## Remaining work

- Remove the unique temporary directory and commit local `wip:` if proof remains incomplete; hand this branch to an independent reviewer. The previous reviewer findings for rows 83 and 118 are now closed by exact response-option assertions.
- `GO-TEST-MAP.md` retains partial coverage for the custom two-address v6
  exhaustion range (the frame config is fixed), v6 rapid-commit request
  sequence, remaining DHCPv4 INIT-REBOOT rows, reset/moved-lease state changes,
  actual ICMP checker reply/error injection, platform raw-socket behavior,
  legacy option parser/priority, and database fault matrices.
- Go `dhcpsvc` has no DHCPv6 relay handler (source has a TODO); this is an
  upstream implementation limit. DHCPv4 relay-agent handling is tested.
- Rootless namespace setup was previously blocked by `newuidmap`/`uid_map`
  `Operation not permitted` with `NoNewPrivs: 1`; do not report DHCP veth
  coverage as passing.
- The 600-second Go-vs-Rust differential fuzz step and Rust parity gates are
  blocked until a Rust DHCP implementation and comparable runner exist.
