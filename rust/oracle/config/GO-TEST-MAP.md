# Scope 4 Go test map

This map records Go test names and the available Go-oracle coverage in this
worktree. `mapped` means a fixed oracle test exercises the named behavior;
`partial` means the operation exists but not all upstream cases are represented;
`uncovered` means no matching oracle case exists; `not applicable` gives the
scope reason for excluding a test. The `Oracle case` column names tests in
`rust/oracle/config`; Rust integration test names are called out in the notes.
This is Go-oracle mapping, not Rust parity evidence.

## `internal/configmigrate` and `rust/oracle/config`

| Go test | Oracle case | Status and note |
|---|---|---|
| `configmigrate.TestMigrateConfig_Migrate` (`v1..v35`) | Go oracle `main_test.TestMigrations` (`v1..v35`); Rust `tests/oracle.rs::upstream_fixtures` | mapped: Go loops targets 1..35 and compares each `vN/input.yml` to `vN/output.yml`. Rust loads both input and output for all 35 fixtures and calls the differential for targets 0..36. `v1/input` supplies schema 0 for 0→1; each `vN/output` supplies schema N for N→N+1 (N=1..34), covering all 35 adjacent steps. Some inputs span multiple versions (for example v31 starts at schema 29), but the prior fixture output still covers each skipped adjacent step. v5 verifies the generated bcrypt hash against fixture plaintext. |
| `configmigrate.TestMigrateConfig_Migrate` (v1/v2 legacy-file cleanup) | Go oracle `main_test.TestMigrations/1`, `/2`; Rust `tests/oracle.rs::legacy_files_removed_by_v1_and_v2` | mapped: Go seeds both legacy files for every fixture; target 1 leaves only `Corefile` and target 2 leaves only `dnsfilter.txt`. The Rust fixed case asserts those states and an additional schema 0→2 case asserts both files are removed. The Go oracle response carries `remaining_legacy_files`; that additional 0→2 case is not a distinct upstream Go table row. |
| `configmigrate.TestMigrateConfig_Migrate_v29` | `main_test.TestMigrations/29` | mapped: applies the same path and userfilters substitutions before structured YAML comparison. |
| `configmigrate.TestMigrateConfig_Migrate_v35NoChange` | `main_test.TestSchema35WithoutLegacyNoEtcHosts` | mapped: reads the Go v35 input fixture, uses `LegacyNoEtcHosts=false`, and compares the full YAML after only the schema version changes. |
| `configmigrate.TestUpgradeSchema1to2` | `TestUpstreamMigrationCases/v2/*` | mapped: the upstream disk config; migrated YAML compared byte for byte. |
| `configmigrate.TestUpgradeSchema2to3` | `TestUpstreamMigrationCases/v3/*` | mapped: the upstream disk config including the bootstrap list; bytes compared. |
| `configmigrate.TestUpgradeSchema5to6` | `TestUpstreamMigrationCases/v6/*`, `TestSchema5To6ClientCasesOracle` | mapped: all six subcases, including both invalid types with exact error text. |
| `configmigrate.TestUpgradeSchema7to8` | `TestUpstreamMigrationCases/v8/*` | mapped: bytes compared. |
| `configmigrate.TestUpgradeSchema8to9` | `TestUpstreamMigrationCases/v9/*`, `TestSchema8To9TLDOracle` | mapped: TLD present and absent. |
| `configmigrate.TestAddQUICPort` | `TestAddQUICPortOracle` | mapped: all 16 upstream inputs, through the 9 to 10 migration. |
| `configmigrate.TestUpgradeSchema9to10` | `TestUpstreamMigrationCases/v10/*` | mapped: success, both bad upstream types, no DNS, bad DNS; exact errors. |
| `configmigrate.TestUpgradeSchema10to11` | `TestUpstreamMigrationCases/v11/*` | mapped: with and without rlimit. |
| `configmigrate.TestUpgradeSchema11to12` | `TestUpstreamMigrationCases/v12/*` | mapped: success, float error, no DNS, bad DNS, no field (default). |
| `configmigrate.TestUpgradeSchema12to13` | `TestUpstreamMigrationCases/v13/*` | mapped: all three subcases. |
| `configmigrate.TestUpgradeSchema13to14` | `TestUpstreamMigrationCases/v14/*` | mapped: all three subcases. |
| `configmigrate.TestUpgradeSchema14to15` | `TestUpstreamMigrationCases/v15/*` | mapped: basic and default values. |
| `configmigrate.TestUpgradeSchema15to16` | `TestUpstreamMigrationCases/v16/*` | mapped: basic, default values, disabled statistics. |
| `configmigrate.TestUpgradeSchema16to17` | `TestUpstreamMigrationCases/v17/*` | mapped: false, default, true. |
| `configmigrate.TestUpgradeSchema17to18` | `TestUpstreamMigrationCases/v18/*` | mapped: default, enabled, disabled. |
| `configmigrate.TestUpgradeSchema18to19` | `TestUpstreamMigrationCases/v19/*` | mapped: no clients, default, enabled, disabled. |
| `configmigrate.TestUpgradeSchema19to20` | `TestUpstreamMigrationCases/v20/*` | mapped: one day, zero, float error, no section, bad section, no field. |
| `configmigrate.TestUpgradeSchema20to21` | `TestUpstreamMigrationCases/v21/*` | mapped: both subcases. |
| `configmigrate.TestUpgradeSchema21to22` | `TestUpstreamMigrationCases/v22/*` | mapped: all three subcases. |
| `configmigrate.TestUpgradeSchema22to23` | `TestUpstreamMigrationCases/v23/*` | mapped: empty, IPv4, IPv6. |
| `configmigrate.TestUpgradeSchema23to24` | `TestUpstreamMigrationCases/v24/*` | mapped: empty, success, invalid type with exact error. See note below. |
| `configmigrate.TestUpgradeSchema24to25` | `TestUpstreamMigrationCases/v25/*` | mapped: empty, enabled, disabled, invalid type with exact error. See note below. |
| `configmigrate.TestUpgradeSchema25to26` | `TestUpstreamMigrationCases/v26/*` | mapped: empty and full filtering move. |
| `configmigrate.TestUpgradeSchema26to27` | `TestUpstreamMigrationCases/v27/*` | mapped: empty, single dot, mixed. |
| `configmigrate.TestUpgradeSchema27to28` | `TestUpstreamMigrationCases/v28/*` | mapped: empty, load balance, parallel, parallel+fastest, fastest address. |
| `main_test.TestDirectMigrationsTo35` | Go oracle `main_test.TestDirectMigrationsTo35`; Rust `tests/oracle.rs::upstream_fixtures` | mapped: Go compares each fixture's direct migration to schema 35 with its stepwise migration; Rust independently compares each target's direct result against the Go oracle for input and output fixtures. Generated bcrypt hashes are verified and normalized before comparison. Fixture v35 starts at current schema 34. |
| `main_test.TestRejectedMigration` | `unknown current schema 36` | partial: covers the current-version-above-target error. |
| `main_test.TestUnchangedBody` | current schema 35 byte-preservation probe | oracle-only contract check; the Go migration test named `v35NoChange` actually tests schema 34→35 with the legacy no-etc-hosts option disabled. |
| `main_test.TestMigrationErrorCases` | invalid YAML, invalid schema-5 client types, unknown target, lower target | mapped: malformed YAML keeps the caller’s body; the lower-target input follows Go’s actual `unknown current schema version 5` branch because `validateVersion` checks `current > target` first. |

Upstream also asserts the partly mutated map left behind by a failed migration.
The exported `Migrator.Migrate` returns the original body on error, so that
state cannot be observed; the error cases check the exact wrapped error only.

## `internal/configmgr`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestDoHConfig_Validate_routes` | `TestDoHRouteValidationOracle` (`doh` section) | mapped: valid routes, empty route, malformed wildcard, duplicate, and conflict. |

## `internal/aghnet`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestParseAddrPort` | `TestAddrPortUpstreamCases` | mapped: all eight upstream inputs with exact results and errors (port -5, bad IP, bad URL, empty). |
| `TestIgnoreEngine_Has` | `TestIgnoreEngineUpstreamCases` | mapped: wildcard, plain and `\|.^` rules against all four upstream hosts, plus disabled engine. |
| `TestGatewayIP` | `TestAghnetLocalOracle` / `aghnet_local.gateway` | mapped: fixed command stubs cover v4/v6 success, invalid output, command error, and nonzero exit. |
| `TestInterfaceByIP` | — | blocked: calls `net.Interfaces` and each host interface's `Addrs`; Go has no injectable interface-enumeration seam, so output depends on the current host and is not a stable oracle fixture. |
| `TestBroadcastFromIPNet` | `TestAghnetLocalOracle` / `aghnet_local.broadcast` | mapped: all six upstream prefixes and resulting addresses are asserted. |
| `TestCheckPort` | `TestAghnetLocalOracle` / `aghnet_local.check_port` | mapped: TCP and UDP sockets bind to loopback port 0; busy checks use those high ephemeral ports, plus invalid network and available port 0. |
| `TestCollectAllIfacesAddrs` | — | blocked: the Go test replaces package-private `netInterfaceAddrs`; the external oracle cannot access that seam, and calling the public function against the real host would produce machine-specific addresses. |
| `TestIsAddrInUse` | `TestAghnetLocalOracle` / `aghnet_local.is_addr_in_use` | mapped: a second TCP bind to a held loopback ephemeral port returns address-in-use; a fixed unrelated error returns false. |
| `TestNetInterface_MarshalJSON` | `TestAghnetLocalOracle` / `aghnet_local.net_interface_json` | mapped: fixed interface values assert the full encoded JSON including hardware address, flags, IPs, name, and MTU. |
| `TestIfaceIPAddrs` | `TestAghnetLocalOracle` / `aghnet_local.iface_ip_addrs` | mapped: all ten upstream fake-interface cases cover IPv4/IPv6, errors, bad protocol, IPAddr/IPNet, mixed families, and non-IP addresses. |
| `TestIfaceDNSIPAddrs` | `TestAghnetLocalOracle` / `aghnet_local.iface_dns_ip_addrs` | mapped: all ten fake-interface cases cover IPv4/IPv6, delayed address availability, errors, empty results, and multiple results with zero backoff. |
| `TestNewHostsContainer` | `TestHostsLocalOracle` / `hosts_local.new_container` | mapped: one file, no paths, missing path, partly missing paths, directory, watcher Add error, nil filesystem and nil watcher panics; watched paths are listed in call order. |
| `TestHostsContainer_refresh` | `TestHostsLocalOracle` / `hosts_local.refresh`, `.order` | mapped: initial load and three changes; every record is dumped with names and addresses in storage order. |
| `TestHostsContainer_PathsToPatterns` | `TestHostsLocalOracle` / `hosts_local.path_patterns` | partial: six path cases plus the bad-stat case exercise observable file/directory selection through `NewHostsContainer`; the exact internal glob strings are not exposed because `pathsToPatterns` is unexported and outside the allowed edit boundary. |
| `TestGenerateHostName` | `TestAghnetLocalOracle` / `aghnet_local.hostname` | mapped: fixed IPv4, expanded IPv6, mapped IPv4, and invalid-address panic cases. |
| `TestIPMut` | `TestAghnetLocalOracle` / `aghnet_local.ip_mut` | mapped: nil mutation preserves all three inputs and a fixed mutator zeroes cloned addresses. |
| `TestIsCommentOrEmpty` | `TestAghnetLocalOracle` / `aghnet_local.is_comment_or_empty` | mapped: empty, comment, and ordinary line cases. |
| Linux `TestHasStaticIP` | — | blocked: test injects package-private `rootDirFS` to supply `/etc/dhcpcd.conf` and `/etc/network/interfaces`; the external oracle cannot replace it, and reading the host files is not deterministic. |
| Darwin `TestIfaceHasStaticIP`, `TestIfaceSetStaticIP`; FreeBSD/OpenBSD `TestIfaceHasStaticIP` | — | not applicable to the first release: `PROMPT.md` excludes macOS and BSD builds. |

## `internal/aghtls`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestParseCiphers` | `TestConfigHelpers` / `ciphers` | mapped: nil, empty, one, several, and unknown cipher cases. |
| `TestValidateCertificates` | `TestTLSValidationOracle`, `TestTLSServerNameAndPairOracle` | mapped: malformed input, untrusted fixture, trusted no-IP chain, matching and mismatched server name, mismatched certificate/key pair. |
| `TestDefaultManager_reload` | `TestBootstrapSessionsAndTLSReload` / `tls_reload` | mapped: certificate reload changes serial number. |
| `TestDefaultManager_HasIPAddrs` | `TestBootstrapSessionsAndTLSReload` / `tls_reload` | mapped: the two reload pairs assert both initial states (no IP and IP SAN) and both update directions (no-IP→IP and IP→no-IP). |

## `internal/aghuser`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestDB` | `TestUserDBOracle` / `user_db` | mapped: create, duplicate login, UUID/login lookup, password authentication, and sorted `All`. |
| `TestDefaultSessionStorage` | `TestBootstrapSessionsAndTLSReload`, `TestSessionLoadPruningOracle` | partial: create/find/delete/reopen, expiry at find, and load-time pruning of expired, unknown-user and corrupt records under a controlled clock. No Rust cross-read/write proof. |

## `internal/home`

| Go test | Oracle case | Status and note |
|---|---|---|
| `TestConfigFilePath` | — | blocked by the edit boundary: `configFilePath` is unexported, and no exported API directly exposes its return value. Do not duplicate its logic in the oracle. |
| `TestAuth_UsersList`, `TestWeb_HandleGetProfile`, `TestWeb_HandlePutProfile` | — | not applicable to scope 4: HTTP/auth/profile behavior belongs to scope 12. |
| `TestParseVerbose`, `TestParseConfigFilename`, `TestParseWorkDir`, `TestParseBindAddr`, `TestParseLogfile`, `TestParsePidfile`, `TestParseCheckConfig`, `TestParseDisableUpdate`, `TestParsePerformUpdate`, `TestParseService`, `TestParseGLInet`, `TestParseUnknown`, `TestOptsToArgs`, `TestFilterNoOpOpts` | — | not applicable to scope 4: CLI parsing is scope 12. |
| `TestAuthMiddlewareGLiNet`, `TestAuthMiddlewareDefault`, `TestAuthMiddlewareDefault_public`, `TestAuth_ServeHTTP_firstRun`, `TestAuth_ServeHTTP_auth`, `TestAuth_ServeHTTP_logout`, `TestRealIP`, `TestAuthRateLimiter_Cleanup`, `TestAuthRateLimiter_Check`, `TestAuthRateLimiter_Inc`, `TestAuthRateLimiter_Remove` | — | not applicable to scope 4: HTTP authentication and middleware are scope 12. |
| `TestClientsContainer_HandleAddClient`, `TestClientsContainer_HandleDelClient`, `TestClientsContainer_HandleUpdateClient`, `TestClientsContainer_HandleSearchClient` | — | not applicable to scope 4: client API handlers are scope 12. |
| `TestMobileConfigHandler_HandleMobileConfigDoH`, `TestMobileConfigHandler_HandleMobileConfigDoT` | — | not applicable to scope 4: mobile configuration HTTP routes are scope 12. |
| `TestLimitRequestBody`, `TestCustomUserAgentTransport_RoundTrip`, `TestWebAPI_wrapMux` | — | not applicable to scope 4: HTTP middleware/client plumbing is scope 12. |
| `TestWebAPI_HandleTLSConfigure`, `TestWebAPI_HandleTLSConfigure_busyPort`, `TestWebAPI_HandleTLSStatus`, `TestWebAPI_ValidateTLSSettings`, `TestWebAPI_HandleTLSValidate` | — | not applicable to scope 4: HTTP TLS routes are scope 12; certificate parsing itself is mapped under `internal/aghtls`. |

`TestMain` functions in `internal/aghnet` and `internal/home` are test setup,
not behavior cases. Linux test execution does not run the build-tagged
Darwin/FreeBSD/OpenBSD test files. No Rust parity, cross-platform Go run, or
network/interface stub coverage is claimed here.

## Home configuration load and rewrite

There is no upstream unit test. `TestHomeConfigOracle` runs `home.Main` in a
child process on loopback ports and compares the rewritten file byte for byte
with `testdata/home_config.yaml`.
