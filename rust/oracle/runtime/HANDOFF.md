# Runtime oracle audit handoff

## Status

Go baseline verification only. This worktree contains no Rust implementation for scopes 7–10; the audit does not claim Rust parity or completion. Scope behavior and the oracle contract are described in [`../../spec/runtime.md`](../../spec/runtime.md).

## Go package audit

Commands ran from the repository root with a unique temporary directory at `rust/target/oracle-runtime-audit-tmp`; that directory was removed afterward.

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/oracle-runtime-audit-tmp go test -count=1 ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime                 0.110s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering                   0.074s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/hashprefix        0.013s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/rewrite            0.012s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist           0.026s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch         0.023s
ok   github.com/AdguardTeam/AdGuardHome/internal/client                       0.523s
ok   github.com/AdguardTeam/AdGuardHome/internal/whois                        0.004s
ok   github.com/AdguardTeam/AdGuardHome/internal/querylog                     0.429s
ok   github.com/AdguardTeam/AdGuardHome/internal/stats                        0.082s
ok   github.com/AdguardTeam/AdGuardHome/internal/dnsforward                   2.517s
```

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/oracle-runtime-audit-tmp go vet ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
exit status: 0; no diagnostics
```

## Go test to oracle/spec mapping

| Oracle test | JSONL operation / covered behavior | Remaining Go coverage not represented by this fixed oracle test |
|---|---|---|
| `TestFilterCheckOracle` | `filter_check`: block/allow, safe browsing, blocked service, Safe Search, legacy rewrite; documented under filtering in [`../../spec/runtime.md`](../../spec/runtime.md) | Rule parser/checksum/write-error, list refresh/storage/IDs, host file refresh, rewrite CRUD/levels/exceptions, hashprefix cache/protocol details, Safe Search provider/cache updates, filtering HTTP settings/status handlers. Their Go tests ran, but this test does not make an individual oracle case for each behavior. |
| `TestClientScriptOracle` | `client_script`: initial client, DHCP lease lookup, `find`, `find_loose`, `apply_filtering`, and one WHOIS parse | Client add/update/remove/list and conflict/range/index cases, runtime source refresh from hosts/ARP, rDNS processing, and WHOIS transport processing are not directly asserted by this fixture. Go tests ran. |
| `TestQueryLogAndStatsOracle` | `querylog_script`: anonymize, ignore, add, search, shutdown, seeded-file pagination/`older_than`; `stats_script`: ignored domain, updates, top clients, 10-day rollup, bbolt close/reopen | Querylog decode/backward-compatibility, file seek/read and scan limits, complete HTTP search behavior; stats unit deserialization, large-number and calendar rollups, reset and HTTP handlers are not individually represented by this oracle test. Go tests ran. |
| `TestDNSForwardScriptOracle` | `dnsforward_script`: 8 scripted queries covering normal A, blocklist, blocked CNAME, local DHCP host, DNS64, DDR, `ANY`/NOTIMP, and denied client | Full upstream server/middleware, rate limit, DoT/DoQ, client-ID extraction, access-list combinations, ipset, upstream validation and HTTP config cases, and all nine pipeline-stage interactions are not individually asserted by this fixture. Go tests ran. |

The four oracle tests are Go-side tests of the recorder itself, not Rust parity tests. The command ran every non-fuzz test in the listed Linux packages. It did not run `FuzzParser_Parse` or any Go benchmark (`BenchmarkParser_Parse`, `BenchmarkAnonymizeIP`, `BenchmarkFindParams_Set`, `BenchmarkStorage_Find`, or filtering Safe Search/Safe Browsing benchmarks). Windows-only `internal/filtering/path_windows_internal_test.go::TestPathInAnyDir` was excluded by platform build constraints; the Unix variant ran on Linux. No Rust tests, Rust fuzzing, aarch64 check, benchmark, or non-Linux Go test run was performed.

## Scope 7–10 oracle audit follow-up

This follow-up is still Go-only. The five scope folders now have dedicated `cases.jsonl`, Go assertion tests, and `GO-TEST-MAP.md` files. Every Go `Test*`/`Fuzz*` function name found under the in-scope packages appears in one map: filtering 55, client/WHOIS 26, querylog 20, stats 10, dnsforward 57 (168 names total). Admin HTTP tests are explicitly labeled SCOPE 12. PARTIAL/NOT_REPRESENTABLE rows state the missing behavior and source reason.

Fixed case counts at that audit: filtering 9; client 4; querylog 6; stats 2; dnsforward 2. Additional scope-local Go tests cover loopback rule-list replacement, ARP refresh, local rDNS/WHOIS processing, a 50,101-entry querylog file (50,100 newer filler rows around the old match), 12,000 stats updates, stats close/reopen persistence, and DNSForward `ServeDNS` querylog/stats capture. At that time the nine-stage order was unproven (see the review follow-up below); upstream HTTPS/SVCB hint mutation remains open because the existing DNS stub only constructs A/AAAA/CNAME/RCode records.

The DNS-forward map separates two formerly grouped entries. `TestServer_timeout` is a deterministic custom/default timeout assertion after `Server.Prepare` (`internal/dnsforward/dnsforward_internal_test.go:451–492`), but `dnsforward_script` exposes request results and cannot inspect private effective `Server.conf`, so no exact config-output case was added. `TestServerRace` is marked skipped because the upstream body calls `t.Skip` at `internal/dnsforward/dnsforward_internal_test.go:572`. Neither correction closes HTTPS/SVCB hint filtering.

Revalidation after this map-only correction used TMPDIR `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-map-review-0d76fa46-20261226`, which was removed after the run:

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-map-review-0d76fa46-20261226 go test -count=1 ./rust/oracle/filtering ./rust/oracle/client ./rust/oracle/querylog ./rust/oracle/stats ./rust/oracle/dnsforward ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
PASS: all 16 listed Go packages

rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-map-review-0d76fa46-20261226 go vet ./rust/oracle/filtering ./rust/oracle/client ./rust/oracle/querylog ./rust/oracle/stats ./rust/oracle/dnsforward ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
PASS: exit 0, no diagnostics

rtk proxy gofmt -l rust/oracle/filtering/*.go rust/oracle/client/*.go rust/oracle/querylog/*.go rust/oracle/stats/*.go rust/oracle/dnsforward/*.go rust/oracle/runtime/*.go
PASS: no files listed

rtk git diff --check
PASS: clean
```

The complete current Go suite ran from the repository root with the following exact command and result:

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-oracle-audit-tmp go test -count=1 ./rust/oracle/filtering ./rust/oracle/client ./rust/oracle/querylog ./rust/oracle/stats ./rust/oracle/dnsforward ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/filtering  0.515s
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/client     0.423s
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/querylog   0.777s
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/stats      0.482s
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/dnsforward 0.321s
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime    0.122s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering    0.259s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/hashprefix 0.013s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/rewrite 0.012s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist 0.036s
ok   github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch 0.024s
ok   github.com/AdguardTeam/AdGuardHome/internal/client      0.533s
ok   github.com/AdguardTeam/AdGuardHome/internal/whois       0.016s
ok   github.com/AdguardTeam/AdGuardHome/internal/querylog    0.621s
ok   github.com/AdguardTeam/AdGuardHome/internal/stats       0.133s
ok   github.com/AdguardTeam/AdGuardHome/internal/dnsforward  2.450s
```

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-oracle-audit-tmp go vet ./rust/oracle/filtering ./rust/oracle/client ./rust/oracle/querylog ./rust/oracle/stats ./rust/oracle/dnsforward ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward
exit status: 0; no diagnostics
```

```text
rtk proxy gofmt -l rust/oracle/filtering/*.go rust/oracle/client/*.go rust/oracle/querylog/*.go rust/oracle/stats/*.go rust/oracle/dnsforward/*.go
exit status: 0; no files listed
```

No Cargo command ran. This worktree has no Rust scope 7–10 implementation, so none of these Go results proves Rust parity; parser fuzz, non-Linux Go tests, and all Rust gates remain unrun.

## Independent review follow-up

Gaps verified against the Go source and fixed in the oracle, still Go-only:

- Subnet-only clients are filtered by `ApplyClientFiltering`; spec corrected, CIDR cases added.
- `stats_script` rotation now waits for the real flush. The earlier day-rollup assertion passed without any rotation.
- Non-`via_udp` queries go through `Server.Wrap`. The step output has drop/REFUSED, reason, result, CNAMEs, stats and a context-logger trace, which proves the stage order.
- Outputs are normalized (see the spec) and compared with `golden.jsonl` per scope.

Fixed case counts: filtering 13; client 5; querylog 6; stats 2; dnsforward 4.

Still open: DoQ and real TLS/QUIC listeners, allowlist access mode, upstream HTTPS/SVCB hint filtering, custom/null blocking modes through dnsforward, partial-day schedules, ipset side effects, admin HTTP routes (scope 12), and every Rust parity gate.

Verified after these fixes, from the repository root with TMPDIR under `rust/target/` (removed afterwards):

```text
rtk proxy go test -count=1 ./rust/oracle/... ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward   PASS
rtk proxy go vet (same packages)   PASS
rtk proxy gofmt -l rust/oracle     no files
rtk git diff --check               clean
```

Repeated runs against the golden files: filtering, client, querylog, stats and runtime 12 times (3 x `-count=4`, `TZ=Asia/Jakarta`), dnsforward `-count=6`. Fuzz targets and benchmarks were not run.
