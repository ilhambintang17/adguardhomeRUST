# agh-filtering handoff

## `TestDNSFilter_Update` unload coverage checkpoint (2026-12-28)

- CodeGraph/source mapping: Go `TestDNSFilter_Update/load_unload` at
  `internal/filtering/filter_internal_test.go:136-141` calls `dnsFilter.load`
  and `f.unload()` but asserts no state. Go `FilterYAML.unload` at
  `internal/filtering/filter.go:52-55` clears only `RulesCount` and `checksum`.
- Added Rust unit coverage in `src/lists.rs::tests::unload_clears_derived_state_only`:
  it asserts those two fields reset and the rest of `FilterYaml` is unchanged.
  `tests/updates.rs::set_url` already covers the separate disabled-list path and
  asserts `enabled == false` and `rules_count == 0`.
- Focused Go oracle attempt:
  `unshare -Urnm ... go test -count=1 -run '^TestDNSFilter_Update$' ./internal/filtering`
  failed before startup (`unshare failed: Operation not permitted`). The
  `rootlesskit unshare -nm` retry also failed before startup
  (`fork/exec /proc/self/exe: operation not permitted`). No Go test result is
  claimed. Cargo is still held by DNSCrypt; the new Rust test and current
  filtering gates have not been run.

## Coordinator verification queue at `9b50959e` (2026-12-28)

- The latest commit adds test assertions for Go hash-prefix cache entry/hit
  counters and exact generated rewrite text. It changes no production code; the
  added assertions have no pre-fix RED claim.
- Coordinator Go-only baseline command:
  `GOCACHE=/tmp/agh-filtering-s7-coord-gocache TMPDIR=/tmp/agh-filtering-s7-coord-tmp go test -count=1 ./rust/oracle/filtering ./internal/filtering/...`
  first exited 1 because the host sandbox denied loopback binds (`listen tcp6
  [::1]:0` and `listen tcp :0: socket: operation not permitted`). A
  `rootlesskit unshare -nm` retry could bind but the isolated loopback was down,
  so local HTTP requests failed with `network is unreachable`. The successful
  baseline was:
  `unshare -Urnm sh -c 'ip link set lo up && export GOCACHE=/tmp/agh-filtering-s7-coord-gocache TMPDIR=/tmp/agh-filtering-s7-coord-tmp; exec go test -count=1 ./rust/oracle/filtering ./internal/filtering/...'`
  → all six packages PASS. Only the loopback interface inside this ephemeral
  namespace was enabled; no host interfaces were changed.
- Fresh post-final-change differential campaigns are still required for all
  three distinct targets: parser (`download::tests::differential_parser_fuzz`),
  DNS `check_host` (`tests/oracle.rs::differential_filtering_fuzz`), and
  filtering operations (`tests/ops.rs::differential_operations`). Each is to
  run for 600 seconds with seeds `2026122801`, `2026122802`, and `2026122803`,
  respectively. Historical parser runs and the historical 300-second
  operations run below are not current proof.
- Exact Rust commands from this worktree root (all Cargo invocations go
  through `slot.sh`):

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122801 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --lib download::tests::differential_parser_fuzz -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122802 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --test oracle differential_filtering_fuzz -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122803 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --test ops differential_operations -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --all-targets
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml -p agh-filtering -- --check
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo clippy --offline --manifest-path rust/Cargo.toml -p agh-filtering --all-targets -- -D warnings
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-coord-tmp GOCACHE=/tmp/agh-filtering-s7-coord-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo check --offline --manifest-path rust/Cargo.toml -p agh-filtering --all-targets --target aarch64-unknown-linux-gnu
```

- The Cargo lane is pending coordinator release. No Rust gates or RSS
  measurements are claimed by this checkpoint.

## Author validation at `508b9f06` (2026-12-28)

- Closed two Go-test-map assertion gaps without changing production code:
  cache entry/hit counters for blocked and allowed hash-prefix checks, and
  exact rewrite rule text for IPv4, IPv6, CNAME, wildcard, lowercase domains,
  and A/AAAA exceptions. The Rust implementation already matched, so these
  tests are coverage additions; no pre-fix RED is claimed.
- `go test -count=1 ./rust/oracle/filtering ./internal/filtering/...` → PASS
  (all six packages) with worktree-local `GOCACHE` and permission for ephemeral
  loopback test listeners. The unprivileged first attempt failed only on the
  read-only default Go cache and denied localhost binds.
- Full `cargo test --offline -p agh-filtering` → PASS after the additions:
  15 unit, 15 filtering, 1 ops, 4 oracle, 4 rewrite, 9 rulelist, and 12 updates
  tests (60 total; 0 failed). Both new focused tests also passed individually.
- `cargo fmt -p agh-filtering -- --check` and
  `cargo clippy --offline -p agh-filtering --all-targets -- -D warnings` → PASS.
- AArch64 `cargo check --all-targets` remains BLOCKED: the default attempt has
  no `aarch64-linux-gnu-gcc`; the clang retry lacks the target libc sysroot
  (`bits/libc-header-start.h`).
- A new 600-second filtering fuzz attempt was stopped at test startup with exit
  130 after the coordinator reserved the fuzz lane for DNSCrypt. It produced
  no campaign result and is not a PASS. RSS/rebuild measurement, the fresh
  600-second parser/filter campaigns, workspace gate, and independent review
  remain pending; historical RSS figures below are not current proof.

## Historical verification after merge 08e6591 (2026-12-28; see author validation above)

- `prep-runtime` was clean before merging the then-current clean `rust-rewrite`
  branch; merge `08e6591` completed without conflicts, including `Cargo.lock`.
- Fresh `agh-urlfilter` differential run: 600.009749438 s, seed `2026122801`,
  5,867 fixed and 3,639,936 generated inputs, 0 differences/crashes. Fresh
  `agh-filtering` parser run: 600.03 s, seed `2026122802`, 3,595,460 cases,
  0 mismatch/crash. Both exact test commands are shown below.
- `cargo fmt -p agh-filtering` and its `--check` pass. `cargo fmt --all --
  --check` still reports one unrelated formatting diff at
  `agh-urlfilter/tests/oracle.rs:1600`; this agent did not edit that crate.
  `cargo clippy --offline -p agh-urlfilter -p agh-filtering --all-targets --
  -D warnings` passes.
- Full `agh-urlfilter` package passes (unit 1, matches 3, oracle 1). Full
  `agh-filtering` package passes under direct sandbox elevation (lib 14,
  filtering 15, ops 1, oracle 4, rewrite 4, rulelist 9, updates 12). The
  elevated `ops::differential_operations` run passed 1/1 in 6.36 s; no test,
  assertion, or corpus changes were made. A non-elevated attempt could not bind
  IPv4 loopback; an `unshare -Urnm` attempt allowed bind but its isolated Go
  namespace could not connect to the local stub. The final direct elevated
  invocation is the passing package evidence.
- The focused `updates::refresh_builds_off_the_worker` test passes 1/1 and
  confirms the current `spawn_blocking` path. Its expected RED result against
  the pre-fix implementation was not rerun in this checkpoint.
- `cargo check --offline -p agh-filtering --all-targets --target
  aarch64-unknown-linux-gnu` is BLOCKED: `aarch64-linux-gnu-gcc` is missing.
  Retrying with `/usr/bin/clang` and `/usr/lib/llvm-21/bin/llvm-ar` reaches
  `aws-lc-sys` but is BLOCKED by missing aarch64 libc headers/sysroot
  (`bits/libc-header-start.h`). The Rust target is installed.
- Workspace tests were not run by this agent while the coordinator's A3
  workspace gate was active. RSS runs are also deferred until all agents and
  builds are idle. Required assessment: use the unchanged Go and Rust `rss`
  harnesses, deterministic one-million-rule host and adblock files, 30 host
  rebuilds and 10 adblock rebuilds, five alternating Go/Rust rounds, then
  report median `built`, `rebuilt`, and `peak` RSS. Do not change the scenarios.

### Cross-crate requests

- Large-list RSS still needs an `agh-urlfilter` API/storage design. The current
  `agh-filtering` builder reads a full file into a `Vec<u8>` before calling
  `RuleList::new`; `agh-urlfilter::RuleList` owns a `Box<[u8]>`, `DnsEngine`
  retains it, and matching reads the rule text from those owned bytes. A
  file-backed source and rule-text lifetime/ownership change belongs to the
  `agh-urlfilter` scope; this agent made no cross-crate source edit.
- For `agh-dnsforward`, the existing filtering API has its own `Settings`,
  `FilterResult`, and `BlockingMode`; `DnsFilter::blocking_mode()` returns the
  mode plus IPv4 and IPv6 addresses. `check_host` takes `&str`, while the DNS
  pipeline carries label bytes. The adapter needs an explicit byte/string
  boundary with Go-compatible behavior and must translate the result and
  blocking addresses. There is no `resume_protection` method; use or adapt
  `set_protection_status` in the `agh-dnsforward` boundary. Do not edit that
  crate from this worktree.

Exact current validation commands, from `rust/`:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-prep-runtime GOCACHE=/tmp/agh-filtering-s7-gocache AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122801 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-urlfilter --test oracle differential_urlfilter -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-prep-runtime GOCACHE=/tmp/agh-filtering-s7-gocache AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122802 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --lib download::tests::differential_parser_fuzz -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-prep-runtime GOCACHE=/tmp/agh-filtering-s7-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt -p agh-filtering -- --check
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-s7-prep-runtime GOCACHE=/tmp/agh-filtering-s7-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo clippy --offline -p agh-urlfilter -p agh-filtering --all-targets -- -D warnings
```

The last command above documents the slot-wrapper form used in earlier
attempts; the passing full-package retry was run from the worktree root with
sandbox elevation using exactly:

```sh
RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test --offline --manifest-path rust/Cargo.toml -p agh-filtering
```

## Historical author checkpoint before current validation (2026-12-28)

Done, tests of agh-urlfilter and agh-filtering passed (ops included):

- RAM: `agh-urlfilter` keeps hosts rule names as hashes (`HostIndex` in
  `engine.rs`) and interns their addresses. MiB built / after rebuilds / peak,
  1M hosts lines: 3 rebuilds Go 158/199/399, Rust 71/155/155 (before the fix
  227/353/502); 10 rebuilds Go 157/199/403, Rust 72/198/216. 1M adblock lines,
  3 rebuilds: Go 100/114/259, Rust 53/105/127. Lookup time equal to before
  within noise, far below Go. Harness: `examples/rss.rs` and
  `oracle/filtering/rss` (arguments: data directory, rebuild count).
- Refresh builds on `spawn_blocking`; `set_url` and refresh share `files_lock`
  (a refresh waits, as in Go). Both new tests were seen failing with the fix
  removed. Cancelled `set_url` and stale engine publication were already fixed.
- urlfilter differential: 5,867 fixed + 24,672 generated, 0 differences.

Not done:

- Adblock 10 rebuilds measurement (stopped). Hosts rebuilt RSS grows with the
  rebuild count (155 at 3, 198 at 10, Go 199): check 30, probably glibc arenas
  of the blocking threads.
- Fuzz 600 s of parser and urlfilter engine on this code, fmt, clippy, aarch64.
- Describe the adapter for the `Filtering` trait of agh-dnsforward
  (`s1-os` `src/deps.rs`): host is `&[u8]` against `&str`, own
  `Settings`/`FilterResult`/`BlockingMode` types (`blocking_mode()` here also
  returns the two addresses), errors as `String`, and `resume_protection` does
  not exist here.
- Reading a large local-file list in a refresh still blocks a worker.

Next commands (from `rust/`, prefix
`sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2`):

```sh
cargo fmt --all -- --check
cargo clippy -p agh-urlfilter -p agh-filtering --all-targets -- -D warnings
AGH_FUZZ_SECS=600 cargo test -p agh-urlfilter --test oracle -- --nocapture
AGH_FUZZ_SECS=600 cargo test -p agh-filtering --lib differential_parser_fuzz -- --nocapture
cargo check --target aarch64-unknown-linux-gnu -p agh-urlfilter -p agh-filtering
```

The sections below are older.

Status: Scope 7 implementation remains WIP. Production changes are in
`511da99`; current focused tests pass, while the full crate suite and aarch64
check are blocked by local socket and cross-toolchain restrictions. Go source:
`internal/filtering` with `hashprefix`, `rewrite`, `rulelist`, `safesearch`.
Regression commit `140a4ec` proved
`cancelled_set_url_keeps_previous_list` RED before the staged-state fix: the
canceled operation exposed URL `/pending`, name `new`, and rule count 0 instead
of the original URL/name/count 1. Current focused result is green.

Current WIP in `src/dnsfilter.rs` and `src/lists.rs` stages `set_url` state
until the download finishes, holds `refresh_lock` across that operation, and
uses engine generations to reject stale builds at publication. Error rollback
keeps Go's visible old fields and its checksum-reset behavior. New tests
`set_url_serializes_with_refresh` and
`lists::tests::older_engine_snapshot_cannot_restore_disabled_rules` pass on the
current WIP; their expected RED behavior against pre-fix source is reasoned but
not demonstrated. `lists::tests::set_url_bad_rules_rolls_back_properties_and_resets_checksum`
passes and maps the Go HTML `bad_rules` case; its pre-fix result is unverified.

## Current validation evidence

Commands ran from `rust/` with `RUSTUP_TOOLCHAIN=1.97`,
`CARGO_BUILD_JOBS=2`, `TMPDIR=/tmp/agh-filtering-prep-runtime-tmp`,
`GOCACHE=/tmp/agh-filtering-prep-runtime-gocache`, and the shared slot wrapper.
Each focused command selected exactly one test and passed:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering cancelled_set_url_keeps_previous_list -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --test updates set_url_serializes_with_refresh -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering lists::tests::older_engine_snapshot_cannot_restore_disabled_rules -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering lists::tests::set_url_bad_rules_rolls_back_properties_and_resets_checksum -- --exact
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering safesearch::tests::yandex_result_is_cached -- --exact
```

The unaffected targets passed: lib 14/14, filtering 15/15, oracle 4/4,
rewrite 4/4, rulelist 9/9, updates 11/11, using:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline -p agh-filtering --lib --test filtering --test rewrite --test rulelist --test updates --test oracle
```

The full package command `cargo test --offline -p agh-filtering` failed in
`tests/ops.rs::differential_operations` because the Go oracle's default
`httptest.NewServer` could not bind `[::1]:0` (`socket: operation not
permitted`). The oracle listener now explicitly uses `127.0.0.1:0` (same
handler, assertions, and fixtures). The focused retry
`cargo test --offline -p agh-filtering --test ops` still fails because IPv4
socket creation is also denied: `listen tcp4 127.0.0.1:0: socket: operation
not permitted` at seed `1798384771070955822`. No assertion or fixture was
changed; the full package suite remains blocked on this environment.

These formatting commands pass; `cargo fmt --all` corrected the existing
assertion layout in `src/safesearch.rs`:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt --all
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt --check --all
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo clippy --offline -p agh-filtering --all-targets -- -D warnings
```

Clippy passes. The default aarch64 check is BLOCKED because
`aarch64-linux-gnu-gcc` is absent. Its command was
`cargo check --offline -p agh-filtering --all-targets --target aarch64-unknown-linux-gnu`.
The exact clang/llvm-ar retry was:

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/agh-filtering-prep-runtime-tmp GOCACHE=/tmp/agh-filtering-prep-runtime-gocache CC_aarch64_unknown_linux_gnu=/usr/bin/clang AR_aarch64_unknown_linux_gnu=/usr/lib/llvm-21/bin/llvm-ar CFLAGS_aarch64_unknown_linux_gnu=--target=aarch64-unknown-linux-gnu sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo check --offline -p agh-filtering --all-targets --target aarch64-unknown-linux-gnu
```

It reaches `aws-lc-sys` but fails because the aarch64 libc/kernel headers and
sysroot are missing
(`bits/libc-header-start.h`, `asm/types.h`). `rustup target list
--installed` contains only `x86_64-unknown-linux-gnu`.

Parser differential fuzz PASS using `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601`:
600.01 seconds, 4,436,071 cases, 0 differences/crashes. It uses only the Go
oracle's stdin/stdout pipe. Test command:
`cargo test --offline -p agh-filtering --lib download::tests::differential_parser_fuzz -- --exact --nocapture`.

Coordinator rerun on the committed worktree (`41967d56`): the same six
unaffected targets passed 57/57 with
`cargo test --offline --manifest-path rust/Cargo.toml -p agh-filtering --lib
--test filtering --test oracle --test rewrite --test rulelist --test updates`.
`cargo fmt --manifest-path rust/Cargo.toml -p agh-filtering -- --check` and
`cargo clippy --offline --manifest-path rust/Cargo.toml -p agh-filtering
--all-targets -- -D warnings` passed. The focused ops rerun failed before
parity comparison because `listen tcp4 127.0.0.1:0: socket: operation not
permitted` (seed `1798385792744066839`). Coordinator parser fuzz passed for
600.01 seconds, seed `2026122601`, 4,484,454 cases, 0 mismatches or crashes.
Coordinator's aarch64 check reproduced the missing `aarch64-linux-gnu-gcc`
tool error in `aws-lc-sys`; the clang retry and missing-target/sysroot details
above remain the documented alternative blocker.

Still pending: rerun full package and workspace tests when loopback binding is
available; rerun aarch64 with the Rust target and an aarch64 libc/toolchain;
run the generation and refresh-lock regression tests against the pre-fix
implementation to substantiate their expected RED results; address the
executor-responsiveness test and the large-list RSS design in their owning
scopes. No package PASS claim is made while `ops::differential_operations` is
blocked.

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
- Engine publication generation and the refresh-lock tests pass on current WIP;
  neither new test's RED result has been verified against pre-fix source.
- `set_url` stages properties, holds `refresh_lock`, and passes the focused
  cancellation and serialization tests. The Go bad-rules regression passes on
  patched source; its expected old-source result has not been rerun.
- The Go bad-rules set-URL case now has a test for the response error, restored
  URL/name/enabled/LastUpdated/rules_count, and zero checksum after URL change.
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

## Stop checkpoint 2026-12-28

- Scope 7 WIP commit: `3226fe41`. The fuzz/package/lint results above are the
  author's run; the coordinator has not rerun them, and no independent Scope 7
  review has completed. Do not mark the crate PASS from these notes alone.
- RSS/performance measurement is still pending and was intentionally deferred
  until all builds are idle. Workspace formatting still includes the unrelated
  `agh-urlfilter/tests/oracle.rs:1600` difference; no fix was made here.

## Coordinator resume run (author evidence; not yet coordinator-verified)

- At clean worktree HEAD `195e350b`, parser differential fuzz passed with the
  exact command (via `rust/tools/slot.sh`, toolchain 1.97,
  `CARGO_BUILD_JOBS=2`):
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122801 cargo test --offline --manifest-path rust/Cargo.toml -p agh-filtering --lib download::tests::differential_parser_fuzz -- --exact --nocapture`
  Result: 600.13 s, 1,950,860 cases, 0 mismatch/crash, exit 0. The worktree
  root lacks Cargo.toml, so an earlier attempt without `--manifest-path`
  exited 101 before compilation and produced no campaign result.
- This is author-run evidence and remains unverified by the coordinator.
  Fresh 600 s `check_host` and operations campaigns remain open (seeds
  `2026122802` and `2026122803`). Current package gates, aarch64, RSS/rebuild
  measurement, and independent review are also open.

## Second author campaign 2026-12-28 (not coordinator-verified)

- `tests/oracle.rs::differential_filtering_fuzz` passed on worktree HEAD
  `77c35578` with seed `2026122802`: 601.09 s, 83,319 cases, 0 differences
  or crashes. The command ran through `rust/tools/slot.sh` with
  `--manifest-path rust/Cargo.toml`, toolchain 1.97, and
  `CARGO_BUILD_JOBS=2`.
- Result categories: FilteredBlackList 2,674; FilteredBlockedService 9,818;
  FilteredParental 6,184; FilteredSafeBrowsing 7,668; FilteredSafeSearch
  1,501; NotFilteredNotFound 49,283; NotFilteredWhiteList 2,729; Rewrite
  2,036; RewriteEtcHosts 670; RewriteRule 756.
- This is author-run evidence and remains unverified by the coordinator. The
  operations campaign (seed `2026122803`), current package gates, aarch64,
  RSS/rebuild measurement, and independent review remain open.

## Sequence 185 replay checkpoint (2026-12-28)

- Worktree `prep-runtime` is clean at `2420e295`. `f03f2932` introduced an
  opt-in zero-based `AGH_FUZZ_SEQUENCE` hook. The first skip implementation
  manually reproduced RNG draws. The coordinator's check of its pin found
  actual state `0xb455ff675eafb382` instead of the asserted
  `0x8b19702ddf60ecc1`.
- `2420e295` refactors live operation construction into pure
  `generate_operation` / `generate_sequence`; live fuzzing and replay now use
  the same generator. `replay_sequence_185_input_is_stable` compares both the
  full generated sequence and final RNG state against sequential generation.
  The unit test and exact replay have not yet been rerun after this change.
- The earlier author operations campaign with seed `2026122803` failed at
  sequence 185 (exit 101). Its full mismatch JSON and history tail were not
  retained. A coordinator campaign on pre-hook-fix `8bbe3ac0` passed sequence
  331 without mismatch. This does not establish whether the old failure was
  input drift or a runtime race; the mismatch remains unresolved.
- Go oracle `ops/main.go` still uses a local `127.0.0.1:0` stub and after each
  mutating request sleeps 20 ms then calls synchronous `EnableFilters(false)`.
  Current Go baseline attempt in this execution environment failed because
  loopback binds are denied; `unshare -Urnm` and `rootlesskit unshare -nm`
  also failed with `Operation not permitted`. The historical successful
  namespace baseline above is not a fresh run.
- A possible nondeterminism path is unproven: mutating Go handlers enqueue
  `EnableFilters(true)` (for example `http.go:169`, `254`, `336`, `358`,
  `484`), while the oracle later calls `EnableFilters(false)`. Both paths build
  in `initFiltering`; construction occurs before `engineLock` is acquired for
  publication (`internal/filtering/filtering.go:870–893`). An older queued
  snapshot could therefore publish after the synchronous rebuild if its build
  finishes later. Do not attribute the missing sequence-185 mismatch to this
  path without a reproducible exact replay.
- Exact fresh baseline attempt:
  `rtk env TMPDIR=/tmp/agh-filtering-s7-resume-tmp GOCACHE=/tmp/agh-filtering-s7-resume-gocache go test -count=1 ./rust/oracle/filtering ./internal/filtering/...`
  exited 1. `hashprefix`, `rewrite`, and `safesearch` passed; filtering,
  rulelist, and the oracle failed only while binding loopback listeners.
- No-build plan: while the coordinator holds Cargo, do only static review and
  documentation. Once the lane is released, run
  `replay_sequence_185_input_is_stable`; replay seed `2026122803`, sequence
  185 repeatedly and preserve the first full mismatch if one appears; then
  run the three 600-second parser/check_host/operations campaigns, package
  all-targets, fmt, Clippy `-D warnings`, AArch64, and the required RSS/rebuild
  measurement. No production change is justified without a reproducible
  mismatch.

Exact replay commands (run only after the Cargo lane is released):

```sh
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/agh-filtering-s7-replay-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/agh-filtering-s7-replay-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-filtering --test ops replay_sequence_185_input_is_stable -- --exact --nocapture
rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/agh-filtering-s7-replay-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/agh-filtering-s7-replay-gocache AGH_FUZZ_SEED=2026122803 AGH_FUZZ_SEQUENCE=185 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-filtering --test ops differential_operations -- --exact --nocapture
```

## Read-only publication-order review and sequence 185 plan

- Static comparison: Go `EnableFilters(true)` snapshots and queues work. The
  single updates worker builds outside `engineLock` and publishes under that
  lock without a generation check. The ops oracle waits 20 ms after a mutating
  request and then calls synchronous `EnableFilters(false)`. A build already
  running in the worker can therefore publish an older snapshot after that
  synchronous build. This is only a plausible nondeterminism path; the old
  sequence-185 mismatch JSON was not retained, so it is not a proven cause.
- Current Rust takes a monotonically increasing generation while holding the
  list snapshot read lock. `build_and_install` publishes only if that
  generation is still current. This rejects stale completion; no Rust
  production change is justified without a reproduced differential mismatch.
- The deterministic generator makes sequence index 185 exactly 80 operations.
  A read-only trace of the current xorshift generator gives RNG state
  `0xb455ff675eafb382` immediately before that sequence and
  `0xc9b53f4e32e8bc77` after it. The sequence includes filtering mutations at
  operation indices 0, 1, 5–7, 11–12, 15–16, 18, 21–22, 25, 31, 33–34, 36–37,
  42–43, 45–46, 48, 50–51, 54–55, 61, 65, 76, and 78. This trace is planning
  evidence only; rerun `replay_sequence_185_input_is_stable` to verify it in
  Rust after the Cargo lane opens.
- After the coordinator releases Cargo, run the pin test first, then run the
  exact replay command above in 20 fresh test processes, each with a distinct
  stdout/stderr log under the worktree-local replay TMPDIR. Preserve the first
  nonzero run's complete mismatch JSON and history. If all runs pass, keep the
  old mismatch unresolved: its missing payload prevents proving that the
  historical failure was caused by stale publication or fixed by the replay
  hook.
