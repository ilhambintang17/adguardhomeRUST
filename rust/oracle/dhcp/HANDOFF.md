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
  per-frame `no_response`, server `v4_options` / `v6_options`, response bytes,
  active leases, and persisted lease file.
- `validate_v4`, `validate_v6`, `validate_service`, `validate_legacy_v4`:
  config values and exact Go validation errors.
- `http_routes` / `http`: registered paths and HTTP status/body sequences.
- `legacy_db`, `service_db`, `script`, and `validate_lease` retain their
  existing operations.

## Verified in this worktree

- `TMPDIR="$PWD/rust/target/dhcp-tmp-final2" go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: passed, 660 tests across all three packages.
- `TMPDIR="$PWD/rust/target/dhcp-tmp-final2" go vet ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc`: passed.
- Focused frame, config, static lease route, and route validation tests passed; `git diff --check` passed.
- No Rust build, veth namespace test, or live interface/low-port test was run.

## Remaining work

- Clean the unique temporary directories, then commit local `wip:` and hand
  this branch to an independent reviewer.
- `GO-TEST-MAP.md` explicitly lists the remaining DHCP handler subcases,
  platform raw-socket behavior, legacy option parser/priority, full database
  fault matrix, and ICMP checker cases.
- Go `dhcpsvc` has no DHCPv6 relay handler (source has a TODO); this is an
  upstream implementation limit. DHCPv4 relay-agent handling is tested.
- Rootless namespace setup was previously blocked by `newuidmap`/`uid_map`
  `Operation not permitted` with `NoNewPrivs: 1`; do not report DHCP veth
  coverage as passing.
- The 600-second Go-vs-Rust differential fuzz step and Rust parity gates are
  blocked until a Rust DHCP implementation and comparable runner exist.
