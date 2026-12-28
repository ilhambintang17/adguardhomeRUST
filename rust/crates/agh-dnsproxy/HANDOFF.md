# agh-dnsproxy handoff

## Current state — 2026-12-28

Branch `s3-dnsproxy`, `rust-rewrite` merged (`680b7829`). DNSCrypt audit
findings are fixed in `91fcb3dc`; each new test failed without the fix.

Fixed there:

- `DnsCryptUpstream` fetches a new certificate after `NotAfter`, holds no lock
  while connecting, uses one deadline per exchange (the TCP retry gets its
  own), returns `dns: id mismatch`, and wraps errors like Go. Its extra checks
  of the response bit and question are gone: Go has none.
- A stamp with a host name as server address is rejected (`invalid server stamp
  address X`) instead of going to system DNS.
- DoT/DoH/DoQ stamps take port and SNI from a `host:port` provider name.
- `plain_proxy_go` flakiness: cached TTL across a second (see GO-TEST-MAP.md).

Review fixes in `1e827fb5` (each new test failed without the fix, except the
two HTTP/3 huge-frame tests):

- h3 0.0.9 already refuses HEADERS over 1 MiB and SETTINGS over 64 KiB at the
  frame header, and streams unknown and DATA frames, so no wrapper was added.
  The two tests guard an upgrade.
- DoQ listener: request slot per connection and stream, 10 s stream
  read/write deadline, 30 s without a new stream closes, edns-tcp-keepalive
  closes with code 2, packets under 17 bytes are dropped.
- DoQ/DoT/DoH upstreams check only what Go checks; DoT keeps the request ID and
  always redials once; error texts are Go's (oracle mode `exchange`). Network
  causes after the Go prefix are Rust's wording.
- URL credentials go out as Basic auth; the address redacts the password.
- `RaceHttp3` probes once, under a lock, and keeps the winner until an exchange
  fails; it retries a cached winner only after a timeout or a dropped QUIC
  connection.
- HTTP/3 setup is under the deadline; a failed client is dropped and a cached
  one retried after a timeout or lost connection.

DoQ slot blocker (re-review of `c6736d44`): every unvalidated address now gets
a Retry, and the connection slot is taken after the handshake. Test
`doq_unfinished_handshakes_take_no_request_slot`. Two differences from Go: it
skips the Retry for an IP it has seen in the last 30 minutes, and it takes the
slot before the handshake ends, so half-open connections are bounded there and
not here.

For KNOWN_BUGS (same as Go, replicated): N idle DoQ connections hold all N
request slots, shared with every protocol, until 30 s without a stream. With
all slots held by connections, each new stream waits for a slot that only its
own connection could free; while it waits the idle timer is not polled, so the
slots are not released (`server.rs`, `serve_doq`).

Not ported: Go refuses non-QUERY/NOTIFY DoQ requests received as 0-RTT data;
a failed DoQ exchange on a new connection does not drop that connection.

Commands (all with `RUSTUP_TOOLCHAIN=1.97`, prefixed by
`sh <repo>/rust/tools/slot.sh env CARGO_BUILD_JOBS=2`, from the worktree root):

```text
cargo test --no-fail-fast --manifest-path rust/Cargo.toml -p agh-dnsproxy
  12 lib, 10 behaviour, 10 oracle, 42 transports: all pass (after the DoQ slot fix)
cargo clippy --manifest-path rust/Cargo.toml -p agh-dnsproxy --all-targets -- -D warnings
  pass
cargo fmt --manifest-path rust/Cargo.toml -p agh-dnsproxy -- --check
  pass
cargo check --manifest-path rust/Cargo.toml --target aarch64-unknown-linux-gnu -p agh-dnsproxy
  fails: aws-lc-sys cannot find aarch64-linux-gnu-gcc (not installed)
AGH_FUZZ_SECS=600 cargo test --manifest-path rust/Cargo.toml -p agh-dnsproxy --test oracle plain_proxy_go -- --exact --nocapture
  pass: 20310 scripts, 0 differences, seed 1740982397065458011; repeated on 1e827fb5: 17494 scripts, 0 differences, 601.87 s
```

Requests for the `agh-dnscrypt` owner:

- Handler returning `Result<Option<Msg>, Error>` so a listener can drop a
  blocked query (no DNSCrypt listener in this crate yet).
- A way to reuse a session over TCP (for example `Client::with_transport`), so
  the truncation retry does not fetch the certificate again.

Still open:

- DoH and DoQ have no owned-bootstrap lifecycle (lookup on client or connection
  creation); only DoT does. The borrowed `&dyn BootstrapResolver` constructors
  resolve once, at construction.
- No upstream-to-resolver adapter, caching or hosts-file resolver (Go
  `upstream/resolver.go`, `internal/bootstrap`); owner to be decided.
- Partial rows in GO-TEST-MAP.md: H2/H3 race on one server, `DidResume`, H3 GET
  listener with 0-RTT, real DoQ server-side connection close.
- Not reviewed by an independent reviewer since these changes.

## Scope 3 interfaces available to dependents

- `Config::messages`: injectable `MessageConstructor` for NXDOMAIN, SERVFAIL,
  NOTIMP, and FORMERR.
- `Request::connection`: `ConnectionInfo` carries SNI, Host, and encoded path.
- `Resolution::statistics`: per-request `QueryStatistics` with main/fallback
  upstream results, including cache hits and errors.
- `Config::trusted_proxies`, `Config::http_server_header`, and
  `Proxy::doh_client_address`.
- `BootstrapResolver`, `upstream_from_address_with_bootstrap`, and
  `upstream_from_stamp_with_bootstrap` use caller-provided IP results for
  provider names without changing the TLS authority.

`agh-dnsforward` must consume `Request::connection` and
`Resolution::statistics` in its own crate; do not edit it from this worktree.

## DNSCrypt error-wrapper regression — 2026-12-28

`dnscrypt_fetch_error` now preserves the `fetching cert:` cause from the
DNSCrypt client, and `dnscrypt_exchange_error` returns an existing
`exchanging: decrypting response:` chain unchanged. Go wraps these once: the
client adds `fetching cert:` or `exchanging:`, and dnsproxy adds only the
resolver-address context for certificate errors.

The two direct helper tests in `upstream.rs` failed before the fix with the
duplicated prefixes and pass after it. They assert the exact Go strings. The
full cross-crate call path still needs verification after the DNSCrypt `d63fc2c9`
merge. No new 600-second fuzz campaign was started, per coordinator direction.

Verification after the fix:

```text
cargo fmt --manifest-path rust/Cargo.toml --all -- --check: pass
cargo clippy --manifest-path rust/Cargo.toml -p agh-dnsproxy --all-targets -- -D warnings: pass
cargo test --manifest-path rust/Cargo.toml -p agh-dnsproxy --lib dnscrypt_error_tests -- --nocapture: 2 passed
unshare -Urnm (loopback up) cargo test --manifest-path rust/Cargo.toml -p agh-dnsproxy --all-targets: 14 lib, 10 behaviour, 10 oracle, 42 transports passed
cargo check --manifest-path rust/Cargo.toml --target aarch64-unknown-linux-gnu -p agh-dnsproxy: blocked; aarch64-linux-gnu-gcc is not installed
```

The first unnamespaced all-targets run failed only in the existing
`quic_upstreams_accept_resumed_0rtt` test because the sandbox denied socket
setup. The isolated loopback namespace rerun passed, including that test. This
wrapper change has not yet had an independent review; full DNSCrypt integration
is still pending.
