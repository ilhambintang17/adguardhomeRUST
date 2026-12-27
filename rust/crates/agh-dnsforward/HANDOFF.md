# agh-dnsforward

Port of the request path of Go `internal/dnsforward` as an `agh-dnsproxy::Handler`: `Server.Wrap` (access settings, ClientID) and the nine stages of `requesthandler.go` in their Go order.

## Selesai

- Stages: initial (AAAA disabled, `use-application-dns.net`, healthcheck, protection pause), DDR, DHCP hosts, DHCP addresses, request filtering (`$dnsrewrite`, blocking modes, safe search, safe browsing and parental block hosts), upstream (DHCP names, custom upstreams, bogus NXDOMAIN, failures), response filtering (CNAME, A, AAAA, HTTPS hints), ipset, query log and statistics.
- `refuse_any` answers NOTIMP in `Handler::handle`. The proxy config must keep its own `refuse_any` off.
- Access lists, ClientID rules, access list validation, `Exchange` (reverse DNS).
- `src/`: `server.rs` (pipeline), `access.rs`, `clientid.rs`, `msg.rs`, `rewrite.rs`, `deps.rs` (traits).
- `tests/behavior.rs` (ported Go tests and required cases), `tests/oracle.rs` (fixed and random differential against `rust/oracle/runtime`), `tests/support/` (fakes).

## Trait yang dibutuhkan (`src/deps.rs`)

The other crates implement these; tests use fakes.

| Trait | Go source | Methods |
|---|---|---|
| `Filtering` | `filtering.DNSFilter` | `settings`, `apply_additional_filtering`, `check_host`, `check_host_rules`, `blocking_mode`, `blocked_response_ttl`, `safe_browsing_block_host`, `parental_block_host`, `protection_status`, `resume_protection` |
| `Dhcp` | `dnsforward.DHCP` | `enabled`, `host_by_ip`, `ip_by_host` |
| `Clients` | `ClientsContainer` | `custom_upstream` |
| `AddrProcessor` | `client.AddressProcessor` | `process` |
| `Ipset` | `ipset.Manager` | `add` |
| `QueryLog` | `querylog.QueryLog` | `should_log`, `add` |
| `Stats` | `stats.Interface` | `should_count`, `update` |

## Permintaan ke agh-dnsproxy

- A message constructor hook. The proxy builds its private-ARPA NXDOMAIN without the SOA of AdGuard Home, and its FORMERR is not built by the server. A rate-limited ANY is dropped instead of getting NOTIMP.
- `Request` should carry the TLS server name, the HTTP host and the path ClientID. The handler passes `Transport::default()`, so ClientIDs of DoT, DoH and DoQ do not work over real listeners yet.
- `Resolution` should carry the address of the upstream of a cached answer and the statistics of failed and fallback upstreams.

## Perilaku Go yang ditiru

- A hosts-file match reports the rules of both address families, with values of the asked family only.
- A failed upstream exchange or filter error ends the pipeline, so the request is neither logged nor counted.
- With AAAA disabled, IPv6 hints are removed from HTTPS answers.

## Belum

- Upstream, bootstrap and TLS preparation, `configvalidator`, lifecycle and reconfiguration.
- HTTP handlers (scope 12), rate limit and log middleware.
- `internal/ipset` itself; only the trait exists.
- IPv6 zones of peers. A SVCB rewrite drops an `ipv6hint` with an IPv4 value where Go fails to pack. No AAAA answer from an IPv6 DHCP lease.

## Belum diuji

- Real DoT, DoH and DoQ listeners.
- The real implementations of the traits.
- HTTPS hint filtering and custom upstreams have Rust tests only; the oracle stub cannot express them.

## Catatan tes

The random differential (`AGH_FUZZ_SECS`, `AGH_FUZZ_SEED`, `AGH_FUZZ_SKIP`) asks the Go oracle a second time when its query log file comes back empty. This happened once in about 16000 cases and did not repeat for the same case or in 4000 runs of another.

The aarch64 check does not run on this machine: `aws-lc-sys`, pulled in by `agh-dnsproxy`, needs `aarch64-linux-gnu-gcc`.

## Review findings (2026-12-27, stopped early)

| Finding | State |
|---|---|
| 1 `check_host` sync | Fixed (9d85e95f): returns a boxed future. `host` stays `&[u8]`; the adapter converts for the `&str` of `agh-filtering`. |
| 2 ClientID over DoT/DoH/DoQ | Our side only (9d85e95f): `Transport::from_connection`, `Server::handle_connection`. Real listeners stay broken until `agh-dnsproxy` passes the connection. |
| 3 cached upstream and failed stats | Our side only (9d85e95f): `UpstreamStat::failed`, `logged_upstream`. A cache hit still logs `Upstream ""`. |
| 4 bogus NXDOMAIN on fallback and DNS64 | Fixed (9d85e95f) with `Config::fallbacks`; a cached fallback answer is still checked. |
| 6 retry on empty query log | WIP, unverified: the Go oracle reads `querylog.json.1`, the retry is removed. |
| cache, ECS, DNSSEC, custom upstreams, fallback in the differential | WIP, FAILING. |

Fields needed from `agh-dnsproxy` (being added on branch `s3-dnsproxy`): `Request::connection` (`ConnectionInfo { tls_server_name, http_host, http_path }`), passed to `Transport::from_connection` in `Handler::handle`; `Resolution::statistics` (`QueryStatistics { main, fallback }` of `UpstreamStatistics { address, duration, error, cached }`), to fill `UpstreamStat` for main and fallback (`failed = error.is_some()`); its `MessageConstructor` hook. Set `server_name.strict` only once `connection` is wired.

Open failure (`AGH_FUZZ_SECS=60`, seed 2026122701, case 7, with cache and DNSSEC): for a filtered `Laptop.LAN` CNAME query Go answers with an OPT record (DO set) and Rust without; the query log differs too. Not analysed. The failing case is in `target/slots/*/tmp/dnsforward-failed.json`.

## Deterministic regression staged (2026-12-27)

- Added `filtered_cname_with_dnssec_keeps_do_and_querylog` in `tests/oracle.rs`. It constructs a filtered `Laptop.LAN` CNAME response with cache and DNSSEC enabled, repeats the query, calls the live Go oracle, asserts that Go's response has the DO bit, then compares Rust response packets and query logs.
- This is test-only: no production code or recorded `cases.jsonl` / `golden.jsonl` files changed. The expected RED against Rust is **unverified** because the Cargo slot is held by A2; the Go assertion itself is also unrun.
- Pending focused command from `rust/`: `sh tools/slot.sh cargo test -p agh-dnsforward --test oracle filtered_cname_with_dnssec_keeps_do_and_querylog -- --exact --nocapture`.

Not run since the last edits: fmt check, clippy, `--lib --test behavior`, the fixed oracle cases, the Go tests of `rust/oracle/dnsforward`, the 600 s differential, aarch64 (blocked).

Next commands, from `rust/` (S is `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh`):

```sh
AGH_FUZZ_SECS=60 sh $S cargo test -p agh-dnsforward --test oracle -- --nocapture
sh $S cargo test -p agh-dnsforward
sh $S cargo fmt --check -p agh-dnsforward
sh $S cargo clippy --workspace --all-targets -- -D warnings
(cd .. && go test -count=1 ./rust/oracle/dnsforward ./rust/oracle/runtime)
AGH_FUZZ_SECS=600 sh $S cargo test -p agh-dnsforward --test oracle -- --nocapture
```

## State at stop (2026-12-28)

This section replaces the older review table and "Next commands" above.

Done (wip commit, built and run once with `cargo test -p agh-dnsforward`):
- `Handler::handle` reads the ClientID from `Request.connection`; `handle_connection` removed.
- Statistics and cached upstream come from `Resolution.statistics`.
- `Server` is the proxy's `MessageConstructor`; the integrator sets `messages` and `refuse_any` in the proxy config.
- ECS and DO are mirrored into the request after `resolve`; new `Config::cache_enabled` and `Config::dnssec`. This fixes the filtered CNAME case (deterministic test passes).
- `Clients` returns `CustomUpstream { config, cache_enabled }`; `src/adapters.rs`: `ClientStorage`, `ClientAddrProc`, `Ipset` for `IpSetManager`, `system_ipset`. The oracle test uses the real `agh_client::Storage`.
- Go oracle reads `querylog.json`, else `querylog.json.1`.
- At that run: 27 behavior tests and the fixed oracle cases passed.

Failing: random differential, seed 2026122701, case 1087 (cache, ECS, DNSSEC, bogus NXDOMAIN): Go's OPT has DO=0, Rust DO=1.

Not done, in order:
1. In `process_upstream`, the bogus NXDOMAIN reply must take the OPT records of `resolution.message` (the proxy scrubbed it with the client's flags): `resp.extra = take(&mut resolution.message.extra)`, retain `TYPE_OPT`, `compress = true`.
2. Same place: when no upstream answered, use `resolution.message` as is instead of rebuilding it (Go's SERVFAIL has no OPT).
3. Remove the unused `started` variable.
4. `tests/listeners.rs`: real DoT, DoH, DoQ on loopback with ClientID from SNI and strict SNI (dev-deps quinn, rustls, tokio-rustls added; cert in `agh-dnsproxy/tests/testdata` covers only `dns.example.com`, so use a test-only verifier).
5. Tests for `system_ipset`, `ClientAddrProc`; `Filtering`, `Dhcp`, `QueryLog`, `Stats` stay traits with fakes.
6. 600 s differential, fmt, clippy, aarch64 check.

Request to scope 8: `IpSetManager::new` drops the errno chain, so `system_ipset` probes `list_all` first.

Next, from `rust/`: `AGH_FUZZ_SECS=60 sh $S env CARGO_BUILD_JOBS=2 cargo test -p agh-dnsforward`, then fmt, clippy, `AGH_FUZZ_SECS=600 ... --test oracle`, `cargo check --target aarch64-unknown-linux-gnu -p agh-dnsforward`.
