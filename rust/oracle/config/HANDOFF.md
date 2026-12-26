# Config oracle handoff

## Status

- This worktree contains Go oracle and spec work only. There is no Rust config crate here; no Rust parity or scope 4 completion is claimed.
- `GO-TEST-MAP.md` has 66 mapping rows for in-scope tests, partial cases, uncovered cases, and explicit scope exclusions.
- Direct-to-35 coverage now uses fixtures `v1..v35` (current schema 0..34) and compares the full YAML payload against the same body migrated one transition at a time. Random migration-5 bcrypt hashes are compared only after both verify against fixture plaintext.
- Added fixed Go-oracle cases for schema-5 invalid client IP/MAC types, malformed YAML, higher/lower target versions, DoH routes, bad TLS cert/key, a valid no-IP-SAN cert pair, user DB lookup/auth/order/duplicate, and expired session lookup. Go’s lower-target input returns `unknown current schema version 5` because that is the actual `validateVersion` branch order.
- Added `LegacyNoEtcHosts=false` v34→v35 coverage matching `TestMigrateConfig_Migrate_v35NoChange`; the expected YAML changes only `schema_version`.
- `home.configFilePath` remains unrepresented: the function is unexported and no exported `home` API invokes it for the oracle. It is documented as blocked by the allowed edit boundary; its behavior was not reimplemented.

## Go commands

Commands ran from the worktree root with isolated TMPDIR `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/config-oracle-wip-20261227`; the directory was removed afterward.

```text
rtk env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/config-oracle-wip-20261227 go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
ok   github.com/AdguardTeam/AdGuardHome/rust/oracle/config       1.738s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmigrate   0.137s
ok   github.com/AdguardTeam/AdGuardHome/internal/configmgr       0.005s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghnet          0.009s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghtls          0.474s
ok   github.com/AdguardTeam/AdGuardHome/internal/aghuser         0.237s
ok   github.com/AdguardTeam/AdGuardHome/internal/home            0.888s
```

```text
rtk env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/config-oracle-wip-20261227 go vet ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home
exit status: 0; no diagnostics
```

`rtk git diff --check` passed. `gofmt` ran on the changed Go oracle files.

## Remaining proof gaps

- `GO-TEST-MAP.md` marks interface enumeration, gateway/broadcast, hosts snapshots, address mutation, and `home.ConfigFilePath` as uncovered/blocked. The Go package tests passed but do not supply Rust parity evidence.
- The Go oracle’s session operation covers Go bbolt reopen and expiration lookup. Rust cross-read/write of `sessions.db` is still untested.
- `internal/home` HTTP, auth, profile, and CLI cases are listed as scope 12, not scope 4. Darwin/FreeBSD/OpenBSD interface tests are not run on this Linux host and are outside the prompt’s first-release targets.
- No Rust tests, fuzzing, aarch64 check, cross-platform Go test, config disk load/write parity, or benchmark ran in this Go-only task.
