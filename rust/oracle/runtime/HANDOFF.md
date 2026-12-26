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
