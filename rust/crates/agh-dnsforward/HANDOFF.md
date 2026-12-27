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
