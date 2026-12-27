# agh-dhcp handoff (2026-12-27, stopped on a usage limit)

The application runs `internal/dhcpd` (not `dhcpsvc`); the crate copies its behaviour.
The last commit is WIP: `tests/service.rs` does not compile.

## Done
- Crate rewritten after dhcpd: DHCPv4, DHCPv6, `leases.json`, config validation, service
  facade, `/control/dhcp/*` routes, Linux sockets, RA, ICMP probe, other-server check.
- `tests/service.rs`: whole service against the Go harness (packets, API, clock, restart).
- `rust/oracle/dhcp/netns/run.sh`: Go and Rust over real sockets in `unshare -Urnm` with
  veth. Last run: 28 frames per side, client check requests, check results and lease
  file equal.
- Differential fuzz 642 s, seed 2000000: 9250 sequences, 317808 steps, 0 differences.
  An earlier run found an overflow in the DHCPv6 lifetime rounding (fixed, unit test).

## Not done
- Fix the compile error: `tests/service.rs` line 1309, the `options: vec![..]` literal
  needs `String`s (`["6 ips x", "300 hex 01", "1 dur 1h", ""].map(str::to_owned).into()`).
- Run the new tests `option_strings_match_go` and `hostnames_match_go` (never run).
- `GO-TEST-MAP.md` rows not updated; `rust/oracle/dhcp/HANDOFF.md` still says no Rust exists.
- No tests for database permission and I/O errors. Read error text is Rust's, not Go's
  (`agh_os::errno` has the Go form).
- Integration (other crates): `agh-home` must implement `SystemNet`, call `handle_http`,
  and set `on_change` and `on_config_modified`.

## Unverified since the last code changes
- Last full `cargo test -p agh-dhcp`, clippy, fmt: before the zone and rounding changes
  or before the new tests. aarch64 check: not run since the rewrite.
- Netns comparison: not rerun after `Lease.zone` and the `v4_writes` move.
- Workspace tests and clippy: not run.

## Known differences
- Lease rows with an empty address are dropped.
- A `null` lease row: Go crashes, Rust returns a load error.
- Go's `%+v` lease in "is different" errors: zone name exact only for UTC, no `m=+` suffix.
- Equal-key sort order for more than 12 leases may differ.
- Packets are handled one at a time, not one goroutine each.

## Next commands
Run from `rust/`; set `TMPDIR` and `GOCACHE` under `rust/target`; `S=<absolute>/rust/tools/slot.sh`.

    sh $S cargo test -p agh-dhcp
    sh $S cargo fmt -p agh-dhcp
    sh $S cargo clippy -p agh-dhcp --all-targets -- -D warnings
    sh $S cargo check --target aarch64-unknown-linux-gnu -p agh-dhcp
    sh $S cargo build -p agh-dhcp --example netns_server
    AGH_FUZZ_SECS=640 sh $S cargo test -p agh-dhcp --test service -- random_sequences --nocapture

Netns comparison, from the repository root (overlay maps
`internal/dhcpd/zz_oracle_serve_internal_test.go` to `rust/oracle/dhcp/netns/serve.go.overlay`):

    go test -c -overlay <overlay.json> -o rust/target/dhcpd-serve.test ./internal/dhcpd
    sh rust/oracle/dhcp/netns/run.sh rust/target/dhcpd-serve.test <netns_server> rust/target/netns-out
