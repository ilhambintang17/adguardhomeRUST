# agh-filtering handoff

Status: scope 7 ported, awaiting review by another agent. Go source:
`internal/filtering` with `hashprefix`, `rewrite`, `rulelist`, `safesearch`.

## Public API

### DNS pipeline (agh-dnsforward)

```rust
let filter: Arc<DnsFilter> = Arc::new(DnsFilter::new(config)?);
filter.enable_filters(false);                      // build the engines
tokio::spawn(Arc::clone(&filter).run_updates());   // updates loop, Go's Start

// Per request.
let mut setts = filter.settings();
setts.protection_enabled = filter.protection_status().0; // caller's duty, as in Go
filter.apply_additional_filtering(&client_addr, client_id, &mut setts);
let res: FilterResult = filter.check_host(qname, qtype, &setts).await?;
// Response filtering (CNAMEs and addresses of the answer), rules only:
let res = filter.check_host_rules(name, rrtype, &setts);
```

- `qname` is without the trailing dot.
- `FilterResult`: `reason`, `is_filtered`, `rules` (`text`, `ip`,
  `filter_list_id`; special IDs in `list_id`), `canon_name`, `ip_list`,
  `service_name`, `dns_rewrite_result` (`rcode`, `response` by RR type with
  `agh_urlfilter::RewriteValue`; an empty vector is Go's nil slice).
- Answering blocked requests: `blocking_mode()`, `blocked_response_ttl()`,
  `safe_browsing_block_host()`, `parental_block_host()`.
- `shutdown()` stops `run_updates`.

### Clients (agh-client)

- `Config.apply_client_filtering: Fn(client_id, addr, &mut Settings)`.
- `Settings`: `client_name`, `client_tags`, the five `*_enabled` flags,
  `blocked_services: Option<BlockedServices>` (replaces the global list),
  `client_safe_search: Option<Arc<dyn SafeSearch>>`.
- `BlockedServices { schedule, ids }` with `validate()` and
  `filter_unknown_ids()`; `apply_service_list`, `service_entry`,
  `all_services`, `service_groups`.
- `safesearch::DefaultSafeSearch::new(&conf, cache_bytes, ttl)` for one client.

### What the integrator (agh-home) provides

- `http::HttpClient` for list downloads. Its error text is what the API shows
  (`Get "http://…": …`). Go's client dials through the DNS server and honours
  the proxy and TLS settings.
- `hashprefix::HashPrefixChecker` for safe browsing and parental: upstream
  `https://family.adguard-dns.com/dns-query`, timeout 3 s, suffixes
  `sb.dns.adguard.com.` and `pc.dns.adguard.com.`, cache size and time from the
  configuration.
- `hosts::HostsSource` (implemented for `agh_base::hostsfile::DefaultStorage`);
  watching the hosts files is not part of this crate.
- `Config.safe_search`, the logger, and the mapping of `Config` and
  `FilterYaml` from the YAML file. `status()`, `blocking_mode()`,
  `rewrites()` and the other getters give the values to write back. The crate
  does not call a configuration modifier: save after each mutating call.

### Web API (scope 12)

One method per handler: `status`, `set_filtering_config`, `add_url`,
`remove_url`, `set_url`, `refresh`, `set_user_rules`, `check_host_as`,
`add_rewrite`, `delete_rewrite`, `update_rewrite`, `rewrites`,
`rewrites_enabled`, `set_blocked_services`, `set_safe_search_config`, and the
safe browsing and parental getters and setters. `ListError` carries the Go
text; `BadRequest` is 400, `Unprocessable` 422, `Internal` 500. The HTTP layer
(JSON decoding, `stringToDNSType`, response encoding) is not here.

## Requests to other crates

- agh-urlfilter: export `suffix::public_suffix`. This crate includes
  `../../agh-urlfilter/src/suffix.rs` with `#[path]` until then.
- agh-dnsproxy: the `Upstream` trait brings in `aws-lc-sys`, so an aarch64
  check of this crate needs a C cross compiler.

## Go behaviour kept on purpose (candidates for KNOWN_BUGS.md)

- `hashprefix.findInCache` compares against the slice it compacts in place.
- An expired cache entry is not replaced by an empty one.
- A failed `set_url` restores the URL, name, flag, time and rule count, but not
  the checksum.
- A refresh reports zero changes if every list of one kind failed, even when
  lists of the other kind changed.
- A list of exactly the size limit is rejected.
- `ADGUARD_HOME_RULELIST_STORAGE` builds a second storage that nothing matches
  against.

## Known differences

- List titles with invalid UTF-8 are replaced with U+FFFD (Go keeps the bytes
  until it encodes them).
- `status().user_rules` is `[]` where Go prints `null` for a nil slice, which a
  configuration file does not produce.
- Rule lists are read into memory to build an engine.
- Fewer log messages than Go (errors only, no debug lines).
- `run_updates` builds queued engines on a blocking thread; `refresh` builds
  them inline, so run it outside latency-critical tasks.

## Evidence

Final run on 2026-12-27. All cargo commands through `rust/tools/slot.sh`.
See `rust/oracle/filtering/GO-TEST-MAP.md` for the test mapping.

- `cargo fmt --check`: pass.
- `cargo clippy --workspace --all-targets -- -D warnings`: pass.
- `cargo test -p agh-filtering`: pass, 53 tests (11 lib, 15 filtering,
  1 ops, 4 oracle, 4 rewrite, 9 rulelist, 9 updates).
- `cargo check --target aarch64-unknown-linux-gnu -p agh-filtering`: pass
  only with a fake C compiler and archiver (`CC_`/`AR_aarch64_unknown_linux_gnu`),
  because no aarch64 C compiler is installed and `aws-lc-sys` needs one.  This
  is a Rust type check; the C dependencies were not built.

Differential fuzz against Go, 0 differences:

| Target | Time | Seed | Cases |
|---|---|---|---|
| rule-list parser | 600 s | 2026122701 | 2,808,284 |
| DNS `check_host` | 600 s | 2026122702 | 107,486 |
| list and settings operations | 300 s | 2026122703 | 193 sequences, 15,440 operations |

## Not tested

- The real safe browsing and parental servers (local stubs only).
- A real `HttpClient` implementation (none exists yet).
- aarch64 code generation, linking, or execution.
- Performance and memory with large lists.
- The rule-list storage behind the environment variable against Go.
- Behaviour across DST changes of the schedule (`agh-json` owns it).
