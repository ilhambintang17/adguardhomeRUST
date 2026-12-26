# Go test mapping: DNS64 P2 cases

Source: `github.com/AdguardTeam/dnsproxy@v0.87.1/proxy/dns64_test.go`.

| Go test case | Rust fixed Go-oracle case | What the case proves |
|---|---|---|
| `TestProxy_Resolve_dns64Synthesis/soa_ttl` | `plain_proxy_go`, `soa.example.test. AAAA` | Synthesized AAAA TTL is capped by the matching SOA TTL. |
| `TestProxy_Resolve_dns64Synthesis/cname_chain_no_aaaa` | `plain_proxy_go`, `cname.example.test. AAAA` | CNAME is preserved and a terminal A record is synthesized as AAAA. |
| `TestProxy_Resolve_dns64Filtered` | `plain_proxy_go`, `filtered.example.test. AAAA` | AAAA inside the configured NAT64 prefix is removed; CNAME survives when the A lookup is empty. |
| `TestProxy_Resolve_dns64PTR/local` | `plain_proxy_go`, `upstream_case=dns64-ptr`, DNS64-prefix IPv6 PTR | A PTR query for an address under the configured DNS64 prefix uses the private reverse-DNS upstream. |
| `TestProxy_Resolve_dns64PTR/global` | `plain_proxy_go`, `upstream_case=dns64-ptr`, `8.8.8.8.in-addr.arpa. PTR` | A non-DNS64 public IPv4 PTR query uses the normal upstream. |

The cases compare the complete DNS wire reply and upstream counters against the Go oracle. The repository did not contain a `GO-TEST-MAP.md` before this crate-local mapping was added.
