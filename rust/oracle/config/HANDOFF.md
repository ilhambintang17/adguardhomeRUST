# Config oracle audit handoff

## Status

Go baseline verification only. No Rust config crate exists in this worktree, so this audit does not claim Rust parity or scope 4 completion. The existing protocol and migration expectations are in [`../../spec/config.md`](../../spec/config.md); oracle operations are implemented in `main.go`, `inspect.go`, and `extra.go`.

## Go package audit

Commands were run from the repository root with an isolated temporary directory at `rust/target/oracle-config-audit-tmp`; it was removed after the commands.

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/oracle-config-audit-tmp go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/config       0.640s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmigrate   0.257s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmgr       0.006s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghnet          0.008s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghtls          0.357s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghuser         0.226s
ok   github.com/AdguardTeam/AdGuardHome/internal/home            0.859s
```

```text
rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/oracle-config-audit-tmp go vet ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
exit status: 0; no diagnostics
```


## Go test to oracle/spec coverage

| Go test area | Existing oracle/spec representation | Audit boundary |
|---|---|---|
| `rust/oracle/config`: `TestMigrations`, `TestDirectMigrationsTo35` | `migrate` op; fixtures `v1..v35`; direct `v1..v34 -> 35`; [`../../spec/config.md`](../../spec/config.md) transition table | Go oracle tests pass. These are golden Go checks, not Rust checks. |
| `rust/oracle/config`: `TestUnchangedBody`, `TestRejectedMigration` | `migrate` op, byte-preserving current-schema input and unknown schema error | Rust comparison is still pending. |
| `rust/oracle/config`: `TestConfigHelpers` | `addr_port`, `subnet`, `ignore`, `ciphers`, `login`, and `validate` ops | Current fixed inputs are only a subset of each upstream package's unit cases. |
| `rust/oracle/config`: `TestBootstrapSessionsAndTLSReload` | `bootstrap`, `sessions`, `tls_reload` ops | Covers valid/bad bootstrap, session create/find/delete/reopen, and successful certificate reload; it does not establish full invalid-certificate parity. |
| `internal/configmigrate` | All package tests ran, including `TestMigrateConfig_Migrate`, `TestMigrateConfig_Migrate_v29`, `TestMigrateConfig_Migrate_v35NoChange`, `TestUpgradeSchema*`, and `TestAddQUICPort`; migration fixtures overlap `TestMigrations` | Additional unit-level edge cases are not individually represented by an oracle JSONL case yet. |
| `internal/configmgr` | `TestDoHConfig_Validate_routes` ran; oracle `validate` supports `configmgr` and `http` sections | No dedicated matching case for the route table test is present in `TestConfigHelpers`. |
| `internal/aghnet` | Oracle operations `addr_port`, `subnet`, `ignore`, and `bootstrap` cover the corresponding parsers/ignore matching; `TestParseAddrPort` and `TestIgnoreEngine_Has` ran | Interface discovery, gateway/broadcast, hosts container refresh/snapshot, host generation, address mutation, port checks, and upstream comment helpers are not represented by current oracle tests. The relevant Go tests did run. |
| `internal/aghtls` | `ciphers` and `tls_reload` oracle operations; `TestParseCiphers`, certificate validation, manager reload, and IP-address tests ran | Oracle reload uses generated valid certificates; error cases and all `DefaultManager` behavior need separate parity cases. |
| `internal/aghuser` | `sessions` op and `TestDefaultSessionStorage` | `TestDB` ran but is not represented as a distinct oracle operation/case. |
| `internal/home` | Whole package test suite ran, including `TestConfigFilePath`; the config spec requires startup load/write behavior | There is no oracle op for `home.Config` disk load/write or startup ordering. Other `home` tests are broader scope-12 HTTP/auth tests, not scope-4 parity evidence. |

Linux-target exceptions: the current host does not run build-tagged Darwin, FreeBSD, or OpenBSD tests (`TestIfaceHasStaticIP` variants and Darwin `TestIfaceSetStaticIP`). They were not in the executed test set. No Rust tests, Rust fuzzing, aarch64 check, or cross-platform Go test run was performed in this audit.
