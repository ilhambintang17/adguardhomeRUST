# agh-filtering handoff

Status: scope 7 ported; production fixes are committed as WIP `511da99` and
need Cargo verification. Go source: `internal/filtering` with `hashprefix`,
`rewrite`, `rulelist`, `safesearch`. Regression commits `140a4ec` and `0dda045`
add cancellation and Yandex-cache coverage. Before the production fix,
`yandex_result_is_cached` passed and `cancelled_set_url_keeps_previous_list`
failed as intended: the canceled operation exposed URL `/pending`, name `new`,
and rules count 0 instead of the original URL/name/count 1. The current fix has
not been compiled or rerun because the shared Cargo slot is occupied.

Current WIP in `src/dnsfilter.rs` and `src/lists.rs` stages `set_url` state
until the download finishes, holds `refresh_lock` across that operation, and
uses engine generations to reject stale builds at publication. Error rollback
keeps Go's visible old fields and its checksum-reset behavior. New tests
`set_url_serializes_with_refresh` and
`lists::tests::older_engine_snapshot_cannot_restore_disabled_rules` are
unverified. `lists::tests::set_url_bad_rules_rolls_back_properties_and_resets_checksum`
now maps the Go HTML `bad_rules` set-URL case and is also unverified.

Expected pre-fix outcomes (reasoned from `14582d68`, not yet run):
`older_engine_snapshot_cannot_restore_disabled_rules` should fail because the
old enabled snapshot is stored last and `old.example` remains filtered;
`set_url_serializes_with_refresh` should fail because an overlapping forced
refresh returns `Some((1, false))` instead of `None`. Do not mark either RED
until the pre-fix source is actually tested after the slot is available.
The bad-rules rollback test is expected to pass on both revisions because the
previous implementation already restored visible fields and retained the
candidate's zero checksum after a URL change; verify this rather than assume it.

## Next commands (after Cargo slot release)

Run from `rust/`, with the worktree-unique temporary paths below:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering cancelled_set_url_keeps_previous_list -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering --test updates set_url_serializes_with_refresh -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering lists::tests::older_engine_snapshot_cannot_restore_disabled_rules -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering lists::tests::set_url_bad_rules_rolls_back_properties_and_resets_checksum -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering safesearch::tests::yandex_result_is_cached -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-filtering
```

Preserve the first regression failure output if any. Then run `cargo fmt`,
`cargo clippy -p agh-filtering --all-targets -- -D warnings`,
`cargo test --workspace`, and
`cargo check --workspace --target aarch64-unknown-linux-gnu` through the same
slot wrapper and environment. Fuzz 600 seconds after the source changes and
review; no post-fix fuzz has run yet.

## Review findings to close

- Large-list RSS is not acceptable yet. Rust reads each saved list into a
  `Vec<u8>` in `DnsFilter::init_filtering`, then `agh-urlfilter::DnsEngine`
  retains the bytes along with its parsed rule/index structures. Go's
  `filterlist.File` holds an open file, streams its scanner, and parses rules on
  demand into a cache. Matching that memory model needs a lazy file-backed
  `agh-urlfilter` design, outside this crate's current edit scope. The reported
  million-rule memory figures are historical and need a fresh comparable
  measurement.
- `refresh_lists` calls synchronous engine construction from the async refresh
  path. Move the file reads and engine build off the Tokio worker after adding
  a regression test for executor responsiveness.
- Engine publication ordering has an unverified implementation: generation
  tickets are assigned with the list snapshot, and publication rejects stale
  tickets. Run `lists::tests::older_engine_snapshot_cannot_restore_disabled_rules`
  against the pre-fix source (expected RED) and fixed source (expected PASS).
- `set_url` now has an unverified staged-state implementation and holds the
  refresh lock while updating the candidate and publishing it. Rerun the
  cancellation test and `set_url_serializes_with_refresh`.
- The Go bad-rules set-URL case now has a test for the response error, restored
  URL/name/enabled/LastUpdated/rules_count, and zero checksum after URL change.
  Run it on the old and patched source when the slot is free.
- `refresh_lists` still builds engines synchronously on the Tokio task. Add an
  executor-responsiveness regression before moving file reads and engine build
  to `spawn_blocking`.
- The future `agh-dnsforward` adapter is not present in this worktree. Confirm
  its input type and protection-resume API when that crate is integrated.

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

## Historical evidence (not revalidated after the latest merge)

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
