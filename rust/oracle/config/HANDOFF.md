# Config oracle handoff

## Status

- This branch contains Go oracle and spec work only. No Rust config crate or Rust parity is claimed.
- The five requested partial rows are now mapped with fixed tests: schema 5→6 client variants, schema 8→9 TLD present/absent, all 16 QUIC port inputs, ordinary valid-but-untrusted TLS fixture status, and initial/update TLS HasIPAddrs states.
- Added `aghnet_local` cases for GatewayIP, broadcast, local TCP/UDP CheckPort, IsAddrInUse, NetInterface JSON, all fake-interface `IfaceIPAddrs`/`IfaceDNSIPAddrs` cases, GenerateHostname, IPMut, and IsCommentOrEmpty.
- Added `hosts_local` cases for NewHostsContainer, refresh snapshots, and file/directory path selection with MapFS. `TestHostsContainer_PathsToPatterns` remains partial because the exact glob strings come from private `pathsToPatterns`; the oracle checks their observable file-selection behavior through the public container API.
- Interface enumeration (`TestInterfaceByIP`, `TestCollectAllIfacesAddrs`) and Linux `TestHasStaticIP` remain blocked as oracle fixtures: Go tests require package-private injectable seams (`netInterfaceAddrs`, `rootDirFS`) or host-specific interface/file state. `home.configFilePath` remains uncallable because it is unexported and has no exported `home` caller in this oracle boundary.
- `GO-TEST-MAP.md` and `rust/spec/config.md` now record these boundaries. The Go tests below pass; they do not prove Rust parity, migration cross-read/write, fuzz, or release completion.

## Go verification

All commands ran from the worktree root with isolated `TMPDIR=$PWD/rust/target/config-oracle-gap-20261227`; the temporary directory was removed after checks.

```text
rtk env TMPDIR=$PWD/rust/target/config-oracle-gap-20261227 go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/config       1.697s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmigrate   0.147s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmgr       0.004s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghnet          0.009s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghtls          0.569s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghuser         0.232s
ok   github.com/AdguardTeam/AdGuardHome/internal/home            0.960s
```

```text
rtk env TMPDIR=$PWD/rust/target/config-oracle-gap-20261227 go vet ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
exit status: 0; no diagnostics
```

`rtk gofmt -d` on all changed Go files produced no output. `rtk git diff --check` passed. No Cargo, Rust build, or fuzz command ran.
