# DHCP Go oracle preparation handoff

## Position

Branch `prep-dhcp` is a local, unmerged preparation branch. It holds Go oracle
evidence only; no Rust DHCP implementation or parity test exists.

**The application serves DHCP with legacy `internal/dhcpd`.**
`internal/home/home.go` calls `dhcpd.Create`; `dhcpsvc.New` has no non-test
caller. A port must match the `legacy` operation. The `dhcpsvc` operations
describe a service that is not wired in. The function-by-function inventory is
in [`GO-TEST-MAP.md`](GO-TEST-MAP.md).

## Oracle surface

- `legacy`: `config`, optional `file` (initial `leases.json`) and `steps`
  (`v4`, `v6` DHCP payloads with `peer`; `advance`; `http`; `restart`;
  `leases`; `lookup`). Each result has `outcome` (`reply`, `silent`, `panic`,
  `parse_error`, `no_listener`), every write (connection, destination, bytes;
  `raw` writes are Ethernet frames), logged errors, change notifications and
  `leases.json` as written. `legacy/harness.go.overlay` is compiled into
  `internal/dhcpd` with `go test -overlay`; nothing under `internal/` changes.
  Time is a `testing/synctest` clock starting 2000-01-01T00:00:00Z, time zone
  UTC, DHCPv4 server 192.0.2.2, DHCPv6 server 2001:db8::1 with DUID-LLT time 0.
- `v4_frame` / `v6_frame` (`dhcpsvc`): frames, `initial_leases`, `actions`
  between frames, `lookups`, `range_start`/`range_end`, per-frame `errors`.
- `icmp_check`: `dhcpsvc.ICMPAddressChecker` over a scripted connection.
- `validate_*`, `http_routes`, `http` (now with `leases.json` after each call),
  `legacy_db`, `service_db`, `script`, `validate_lease`.
- `legacy_db`, `http` and `script` use the wall clock or a fixed `dhcpsvc`
  clock; use `legacy` for anything that depends on expiry.

`dhcpsvc` writes leases with equal hostnames in random map order. The oracle
sorts each equal-hostname run by IP, then MAC (`canonicalDB`), after checking
that re-encoding reproduces the original bytes. Apply the same rule to a port.
Legacy `dhcpd` needs no normalization.

Golden files are in `testdata/`; regenerate with
`go test ./rust/oracle/dhcp -update-golden` and review the difference.

## Shipped behavior a port must decide on

- DECLINE ACKs a new lease, keeps it twice in memory and does not rewrite
  `leases.json` (the store runs before the change).
- A static lease outside the range marks offset 0 as used.
- DISCOVER with a full pool is answered with NAK.
- Release of a static lease is NAKed; release of an unknown lease is ACKed.
- DHCPv6 rejections without a binding are Replies with no status option.

## Remaining work

- Legacy ICMP conflict probe, `Start`, sockets and Router Advertisement have no
  oracle. `panic` outcomes are captured but no case triggers one.
- Many legacy rows in `GO-TEST-MAP.md` are still `Partial` (hostname
  normalization table, option table, lookup variants, DHCPv6 lease tables).
- No Rust build, veth namespace test, live interface or low-port test was run.
- The Go-vs-Rust differential fuzz step waits for a Rust implementation.
