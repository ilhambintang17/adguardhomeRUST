# Scope 4 Go test map

This map records Go test names and the available Go-oracle coverage in this
worktree. `mapped` means a fixed oracle test exercises the named behavior;
`partial` means the operation exists but not all upstream cases are represented;
`uncovered` means no matching oracle case exists; `not applicable` gives the
scope reason for excluding a test. This is Go-oracle evidence only, not Rust
parity evidence.

## `internal/configmigrate` and `rust/oracle/config`

| Go test | Oracle case | Status and note |
|---|---|---|
| `configmigrate.TestMigrateConfig_Migrate` (`v1..v35`) | `main_test.TestMigrations` (`v1..v35`) | mapped: compares each fixture’s full YAML output; covers transitions 0→1 through 34→35. v5 verifies the generated bcrypt hash against fixture plaintext. |
| `configmigrate.TestMigrateConfig_Migrate_v29` | `main_test.TestMigrations/29` | mapped: applies the same path and userfilters substitutions before structured YAML comparison. |
| `configmigrate.TestMigrateConfig_Migrate_v35NoChange` | `main_test.TestSchema35WithoutLegacyNoEtcHosts` | mapped: reads the Go v35 input fixture, uses `LegacyNoEtcHosts=false`, and compares the full YAML after only the schema version changes. |
| `configmigrate.TestUpgradeSchema1to2` | `TestMigrations/2` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema2to3` | `TestMigrations/3` | mapped by the transition fixture, including bootstrap DNS list conversion. |
| `configmigrate.TestUpgradeSchema5to6` | `TestMigrations/6`, `TestMigrationErrorCases/schema_5_to_6_*` | partial: the fixture exercises one client with both IP and MAC, and fixed errors cover invalid IP/MAC types; the `no_clients`, IP-only, and MAC-only variants are absent. |
| `configmigrate.TestUpgradeSchema7to8` | `TestMigrations/8` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema8to9` | `TestMigrations/9` | partial: the fixture covers `autohost_tld` being present; the absent-field case that leaves the value unset is not fixed in the oracle. |
| `configmigrate.TestAddQUICPort` | `TestMigrations/10` | partial: the fixture exercises `quic://8.8.8.8`; the other inputs from the 16-case table (existing ports, IPv6 forms, hostnames/endpoints, comments, blank, domain tags, and non-QUIC) are not fixed. |
| `configmigrate.TestUpgradeSchema9to10` | `TestMigrations/10` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema10to11` | `TestMigrations/11` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema11to12` | `TestMigrations/12` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema12to13` | `TestMigrations/13` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema13to14` | `TestMigrations/14` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema14to15` | `TestMigrations/15` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema15to16` | `TestMigrations/16` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema16to17` | `TestMigrations/17` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema17to18` | `TestMigrations/18` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema18to19` | `TestMigrations/19` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema19to20` | `TestMigrations/20` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema20to21` | `TestMigrations/21` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema21to22` | `TestMigrations/22` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema22to23` | `TestMigrations/23` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema23to24` | `TestMigrations/24` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema24to25` | `TestMigrations/25` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema25to26` | `TestMigrations/26` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema26to27` | `TestMigrations/27` | mapped by the transition fixture. |
| `configmigrate.TestUpgradeSchema27to28` | `TestMigrations/28` | mapped by the transition fixture. |
| `main_test.TestDirectMigrationsTo35` | `fixture_v1_to_v35` through `fixture_v35_to_v35` | mapped: direct migration payload is compared structurally with the same input migrated one step at a time; generated bcrypt hashes are verified and normalized before comparison. Fixture v35 starts at current schema 34. |
| `main_test.TestRejectedMigration` | `unknown current schema 36` | partial: covers the current-version-above-target error. |
| `main_test.TestUnchangedBody` | current schema 35 byte-preservation probe | oracle-only contract check; the Go migration test named `v35NoChange` actually tests schema 34→35 with the legacy no-etc-hosts option disabled. |
| `main_test.TestMigrationErrorCases` | invalid YAML, invalid schema-5 client types, unknown target, lower target | mapped: malformed YAML keeps the caller’s body; the lower-target input follows Go’s actual `unknown current schema version 5` branch because `validateVersion` checks `current > target` first. |

## `internal/configmgr`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestDoHConfig_Validate_routes` | `TestDoHRouteValidationOracle` (`doh` section) | mapped: valid routes, empty route, malformed wildcard, duplicate, and conflict. |

## `internal/aghnet`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestParseAddrPort` | `TestConfigHelpers` / `addr_port` | partial: two valid inputs and one malformed URL; remaining upstream table cases are not fixed here. |
| `TestIgnoreEngine_Has` | `TestConfigHelpers` / `ignore` | partial: one case-insensitive domain rule and two hosts; the full matcher table is not represented. |
| `TestGatewayIP` | — | uncovered: interface gateway discovery has no oracle operation. |
| `TestInterfaceByIP` | — | uncovered: interface lookup has no oracle operation. |
| `TestBroadcastFromIPNet` | — | uncovered: broadcast calculation has no oracle operation. |
| `TestCheckPort` | — | uncovered: local port availability has no oracle operation. |
| `TestCollectAllIfacesAddrs` | — | uncovered: host interface enumeration has no deterministic stub operation. |
| `TestIsAddrInUse` | — | uncovered: socket state depends on the local host and has no oracle case. |
| `TestNetInterface_MarshalJSON` | — | uncovered: interface JSON representation has no oracle case. |
| `TestIfaceIPAddrs` | — | uncovered: interface address enumeration has no oracle case. |
| `TestIfaceDNSIPAddrs` | — | uncovered: DNS interface address enumeration has no oracle case. |
| `TestNewHostsContainer` | — | uncovered: hosts container construction has no oracle operation. |
| `TestHostsContainer_refresh` | — | uncovered: filesystem refresh/snapshot behavior has no oracle operation. |
| `TestHostsContainer_PathsToPatterns` | — | uncovered: path-to-pattern conversion has no oracle case. |
| `TestGenerateHostName` | — | uncovered: host-name generation has no oracle case. |
| `TestIPMut` | — | uncovered: address mutation has no oracle case. |
| `TestIsCommentOrEmpty` | — | uncovered: upstream-line comment handling has no oracle case. |
| Linux `TestHasStaticIP` | — | uncovered: Linux interface status has no oracle case. |
| Darwin `TestIfaceHasStaticIP`, `TestIfaceSetStaticIP`; FreeBSD/OpenBSD `TestIfaceHasStaticIP` | — | not applicable to the first release: `PROMPT.md` excludes macOS and BSD builds. |

## `internal/aghtls`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestParseCiphers` | `TestConfigHelpers` / `ciphers` | mapped: nil, empty, one, several, and unknown cipher cases. |
| `TestValidateCertificates` | `TestTLSValidationOracle` / `tls_validate` | partial: malformed certificate/key and a generated trusted no-IP chain are covered; the ordinary valid-but-untrusted fixture case and its key type, subject/issuer, validity dates, and `ValidChain=false` assertions are absent. |
| `TestDefaultManager_reload` | `TestBootstrapSessionsAndTLSReload` / `tls_reload` | mapped: certificate reload changes serial number. |
| `TestDefaultManager_HasIPAddrs` | `TestBootstrapSessionsAndTLSReload` / `tls_reload` | partial: the oracle covers a no-IP certificate reloaded to one with an IP SAN; it omits the initial IP-certificate case and the IP-to-no-IP update. |

## `internal/aghuser`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestDB` | `TestUserDBOracle` / `user_db` | mapped: create, duplicate login, UUID/login lookup, password authentication, and sorted `All`. |
| `TestDefaultSessionStorage` | `TestBootstrapSessionsAndTLSReload` / `sessions` | partial: Go bbolt bytes are reopened; create/find/delete and expiration are covered. No Rust cross-read/write proof exists in this Go-only worktree. |

## `internal/home`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestConfigFilePath` | — | blocked by the edit boundary: `configFilePath` is unexported and has no exported `home` API that the oracle can call. Do not duplicate its logic in the oracle. |
| `TestAuth_UsersList`, `TestWeb_HandleGetProfile`, `TestWeb_HandlePutProfile` | — | not applicable to scope 4: HTTP/auth/profile behavior belongs to scope 12. |
| `TestParseVerbose`, `TestParseConfigFilename`, `TestParseWorkDir`, `TestParseBindAddr`, `TestParseLogfile`, `TestParsePidfile`, `TestParseCheckConfig`, `TestParseDisableUpdate`, `TestParsePerformUpdate`, `TestParseService`, `TestParseGLInet`, `TestParseUnknown`, `TestOptsToArgs`, `TestFilterNoOpOpts` | — | not applicable to scope 4: CLI parsing is scope 12. |
| `TestAuthMiddlewareGLiNet`, `TestAuthMiddlewareDefault`, `TestAuthMiddlewareDefault_public`, `TestAuth_ServeHTTP_firstRun`, `TestAuth_ServeHTTP_auth`, `TestAuth_ServeHTTP_logout`, `TestRealIP`, `TestAuthRateLimiter_Cleanup`, `TestAuthRateLimiter_Check`, `TestAuthRateLimiter_Inc`, `TestAuthRateLimiter_Remove` | — | not applicable to scope 4: HTTP authentication and middleware are scope 12. |
| `TestClientsContainer_HandleAddClient`, `TestClientsContainer_HandleDelClient`, `TestClientsContainer_HandleUpdateClient`, `TestClientsContainer_HandleSearchClient` | — | not applicable to scope 4: client API handlers are scope 12. |
| `TestMobileConfigHandler_HandleMobileConfigDoH`, `TestMobileConfigHandler_HandleMobileConfigDoT` | — | not applicable to scope 4: mobile configuration HTTP routes are scope 12. |
| `TestLimitRequestBody`, `TestCustomUserAgentTransport_RoundTrip`, `TestWebAPI_wrapMux` | — | not applicable to scope 4: HTTP middleware/client plumbing is scope 12. |
| `TestWebAPI_HandleTLSConfigure`, `TestWebAPI_HandleTLSConfigure_busyPort`, `TestWebAPI_HandleTLSStatus`, `TestWebAPI_ValidateTLSSettings`, `TestWebAPI_HandleTLSValidate` | — | not applicable to scope 4: HTTP TLS routes are scope 12; certificate parsing itself is mapped under `internal/aghtls`. |

`TestMain` functions in `internal/aghnet` and `internal/home` are test setup,
not behavior cases. Linux test execution does not run the build-tagged
Darwin/FreeBSD/OpenBSD test files. No Rust parity, cross-platform Go run,
network/interface stub coverage, or `home.Config` disk-load/write test is
claimed here.
