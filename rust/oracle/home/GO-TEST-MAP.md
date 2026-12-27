# Scope 12 Go test map: home routes and application

This is a Go-source inventory for Scope 12. It is not proof of Rust parity.
`rust/oracle/home/` contains live profile, auth/session, client, and DNS admin
Go oracles, plus safe browsing, parental, and rewrite routes. The `agh-home` crate and all Rust route comparisons remain absent.

Production `internal/home` installs routes on the shared application mux. The
profile, auth, and client overlay oracles construct local installed-mode muxes
with the real route registrar and middleware; the DNS admin oracle uses the
real DNS server registrar on a local mux without starting the server. None
calls `home.run` or proves integration with the shared application mux. Other
module tests listed below often call a handler directly and therefore do not
cover app composition, first-run state, or the embedded frontend. Existing
subsystem oracle cases are linked as module-level evidence only.

Status labels:

- **NO RUST HOME ORACLE**: no Scope 12 route result has been compared.
- **MODULE PARTIAL**: an existing Rust subsystem oracle covers some handler or
  state behavior, but not the `agh-home` route/wrapper contract.
- **GO TEST PARTIAL**: the named Go test asserts only the stated portion.
- **UNTESTED IN GO**: no direct test for that route behavior was found in the
  listed Go package; do not invent an expected response.
- **BLOCKED SIDE EFFECT**: do not call the real host/network/updater path.
- **GO ORACLE PASS**: the input ran against the live Go handler/mux and the
  test passed; this is Go-side evidence only.

## Group 1 — auth, session, install, profile, mobileconfig

| Routes | Existing Go tests | Existing Rust evidence | Gaps / boundaries |
|---|---|---|---|
| `POST /control/login`, `GET /control/logout` | `internal/home/authhttp_internal_test.go::TestAuth_ServeHTTP_firstRun`, `::TestAuth_ServeHTTP_auth`, `::TestAuth_ServeHTTP_logout`, `::TestAuthMiddlewareDefault`, `::TestAuthMiddlewareDefault_public`; `internal/home/authglinet_internal_test.go::TestAuthMiddlewareGLiNet`; `internal/home/auth_internal_test.go::TestAuth_UsersList`; `internal/home/authratelimiter_internal_test.go::TestAuthRateLimiter_Cleanup`, `::TestAuthRateLimiter_Check`, `::TestAuthRateLimiter_Inc`, `::TestAuthRateLimiter_Remove` | **GO ORACLE PASS** for nine `auth_cases.jsonl` inputs; NO RUST HOME ORACLE | The live overlay covers login success, bad password, malformed JSON, Basic Auth, session cookie, logout, and use of a revoked cookie. It uses in-memory user/session fakes and records the actual cookie/header/body plus session counts. It does not reopen persistent sessions or exercise rate-limit thresholds. The direct-mux `GET /control/login` method mismatch has no exact Go route test and remains untested. The no-cookie and malformed-cookie logout inputs are intercepted by auth middleware (401), so `handleLogout`'s direct no-cookie redirect and invalid-token branch remain untested. `TestAuth_ServeHTTP_auth//control/status` fails at baseline (expected 200, actual 500); see evidence below. |
| `GET /control/install/get_addresses`, `POST /control/install/check_config`, `POST /control/install/configure`, `/install.html` | `internal/home/authhttp_internal_test.go::TestAuth_ServeHTTP_firstRun` subtests `get_addresses`, `check_config`, `configure`; the root/install/mobileconfig rows in the same test assert first-run redirect behavior | NO RUST HOME ORACLE | The three endpoint cases mostly assert status for minimal requests; no successful configure/rollback matrix. `get_addresses` reads real interface inventory; check/configure can run `autofix`, set a static IP, bind DNS/web ports, start modules, create users, and write config. Keep those effects blocked. |
| `GET /control/profile`, `PUT /control/profile/update` | `internal/home/profilehttp_internal_test.go::TestWeb_HandleGetProfile`, `::TestWeb_HandlePutProfile`; auth wrapper cases in `TestAuth_ServeHTTP_auth` and `TestAuth_ServeHTTP_logout` | **GO ORACLE PASS**, `profile_cases.jsonl` and `profile_overlay.go.overlay`; still NO RUST HOME ORACLE | The live oracle calls a locally constructed installed-mode mux with `webMw` and auth middleware, records raw headers/body/config state, and reads the recording `ConfigModifier` snapshot from a test-owned temp file per case. Userless GET, protected unauthenticated GET, successful PUT, no-op PUT, method/content-type/body/language/theme validation are included. It does not compare Rust or exercise the shared application mux. |
| `/apple/doh.mobileconfig`, `/apple/dot.mobileconfig` | `internal/home/mobileconfig_internal_test.go::TestMobileConfigHandler_HandleMobileConfigDoH`, `::TestMobileConfigHandler_HandleMobileConfigDoT`; first-run redirect cases in `TestAuth_ServeHTTP_firstRun` | NO RUST HOME ORACLE | Existing tests target handler payloads; no application wrapper/mux comparison. Check generated UUID/payload identifiers before choosing deterministic comparison; do not normalize without source-backed justification. |

Cross-cutting Go tests: `internal/home/middlewares_internal_test.go::TestLimitRequestBody`, `internal/home/authhttp_internal_test.go::TestRealIP`. These do not prove the whole request path.

## Group 2 — DNS, filtering, client, access, rewrite, blocked services

| Route set | Existing Go tests | Existing Rust evidence | Gaps / boundaries |
|---|---|---|---|
| DNS: `GET /control/dns_info`; `POST /control/dns_config`; `POST /control/test_upstream_dns`; `POST /control/protection`; `GET /control/access/list`; `POST /control/access/set`; `POST /control/cache_clear` | `internal/dnsforward/http_internal_test.go::TestDNSForwardHTTP_handleGetConfig`, `::TestDNSForwardHTTP_handleSetConfig`, `::TestServer_HandleSetConfig_upstreamFile`, `::TestServer_HandleSetConfig_deletedUpstreamFile`, `::TestServer_HandleSetConfig_emptyUpstreamFile`, `::TestServer_HandleTestUpstreamDNS` | **GO ORACLE PASS** for 11 live cases in `dns_admin_cases.jsonl`; still NO RUST HOME ORACLE | The custom overlay mirrors the Go `all_right`, `blocked_response_ttl` and `upstream_dns_bad` cases and reads the live config after a write. It also exercises source-backed protection/access handlers, for which no direct Go HTTP test is listed. It registers the real DNS handlers on a local mux through `Server.Prepare`, leaves UDP/TCP listen lists empty, and never calls `Server.Start`; this is not the shared application mux or home wrapper. `TestDNSForwardHTTP_handleGetConfig`, `TestDNSForwardHTTP_handleSetConfig`, upstream-file tests, and `TestServer_HandleTestUpstreamDNS` are mapping references and are not selected because those test bodies call `Server.Start`. `POST /control/test_upstream_dns` remains blocked/uncovered because it performs upstream checks; cache clear remains uncovered because it mutates proxy/client caches. No socket, external network request, or cache clear is performed. |
| Clients: `GET /control/clients`, `POST /control/clients/add`, `/delete`, `/update`, `/search` | `internal/home/clientshttp_internal_test.go::TestClientsContainer_HandleAddClient`, `::TestClientsContainer_HandleDelClient`, `::TestClientsContainer_HandleUpdateClient`, `::TestClientsContainer_HandleSearchClient` | **GO ORACLE PASS** for 18 live POST inputs in `client_cases.jsonl`; `rust/oracle/client/GO-TEST-MAP.md` remains module-level storage/address evidence; NO RUST HOME ORACLE | The overlay covers the four direct Go test groups through a locally constructed installed-mode mux, records live status/headers/body, `ConfigModifier` call count and test-owned config snapshot, and checks persistent client counts. It does not exercise the shared application mux. No direct Go `GET /control/clients` handler test was found, and the overlay does not invoke it because `handleGetClients` calls `Storage.UpdateDHCP`. The fixture uses `client.EmptyDHCP`, nil hosts/ARP sources, and no storage `Start`; no host discovery or DHCP refresh runs. |
| Filtering lists/settings: `/control/filtering/{status,config,add_url,remove_url,set_url,refresh,set_rules,check_host}` | `internal/filtering/http_internal_test.go::TestDNSFilter_handleFilteringSetURL`, `::TestDNSFilter_handleSettings`, `::TestDNSFilter_HandleCheckHost` | `rust/oracle/filtering/GO-TEST-MAP.md` marks the named handler tests **SCOPE 12**. Module parser/runtime oracle does not cover route wrappers. | No Rust home route oracle. Add/remove/refresh/URL load must use a local 127.0.0.1 stub. The remaining route methods need exact Go route cases before claiming behavior. |
| Safe browsing, parental, Safe Search: `/control/safebrowsing*`, `/control/parental*`, `/control/safesearch/*` | `internal/filtering/http_internal_test.go::TestDNSFilter_handleSafeBrowsingStatus`, `::TestDNSFilter_handleParentalStatus` | filtering map lists those tests as **SCOPE 12**; existing filter oracle covers selected engine outcomes only | **GO ORACLE PASS** for 14 safe browsing and parental cases in `filtering_routes_cases.jsonl`; NO RUST HOME ORACLE. Safe Search routes and malformed-JSON settings bodies are not covered. |
| Rewrite: `/control/rewrite/list`, `/settings`, `/add`, `/delete`, `/settings/update`, `/update` | `internal/filtering/rewritehttp_test.go::TestDNSFilter_HandleRewriteHTTP`, `::TestDNSFilter_HandleRewriteHTTP_errors`, `::TestDNSFilter_HandleRewriteSettings` | filtering map lists all three as **SCOPE 12** | **GO ORACLE PASS** for 14 rewrite cases in `filtering_routes_cases.jsonl`; NO RUST HOME ORACLE. Preserve JSON/error text and state transition; no source or fixture mutation. |
| Blocked services: `/control/blocked_services/all`, `/get`, `/update` | No direct HTTP handler test found in `internal/filtering` | filtering module oracle covers filtering outcomes, not blocked-service HTTP | UNTESTED IN GO for these HTTP responses; inspect exact handler source before porting and do not manufacture goldens. |

## Group 3 — querylog, stats, DHCP, TLS, status, update

| Route set | Existing Go tests | Existing Rust evidence | Gaps / boundaries |
|---|---|---|---|
| Querylog: `GET /control/querylog`, `POST /control/querylog_clear`, `GET /control/querylog/config`, `PUT /control/querylog/config/update` | `internal/querylog/http_internal_test.go::TestQuerylog_HandleQueryLog_reasonSearchCriterion`, `::TestQuerylog_ParseSearchParams_pagination` | `rust/oracle/querylog/GO-TEST-MAP.md` has module-level search/pagination and file-scan cases; no home mux | MODULE PARTIAL. No home route comparison for clear/config/auth/wrappers. Querylog persistence must be in a temp directory with fixed entries and time. |
| Stats: `GET /control/stats`, `POST /control/stats_reset`, `GET /control/stats/config`, `PUT /control/stats/config/update` | `internal/stats/http_internal_test.go::TestHandleStatsConfig`, `::TestStatsCtx_handleStats` | `rust/oracle/stats/GO-TEST-MAP.md` maps stats/reset to module oracle and marks config as **SCOPE 12** | MODULE PARTIAL. App route and auth not covered; test invalid `recent`, reset, and config bounds without sharing a live DB. |
| DHCP: `GET /control/dhcp/status`, `/interfaces`; POST `set_config`, `find_active_dhcp`, `add_static_lease`, `remove_static_lease`, `update_static_lease`, `reset`, `reset_leases` | `internal/dhcpd/http_unix_internal_test.go::TestServer_handleDHCPStatus`, `::TestServer_HandleUpdateStaticLease`, `::TestServer_HandleUpdateStaticLease_validation`; Windows `internal/dhcpd/http_windows_internal_test.go::TestServer_notImplemented` | `rust/oracle/dhcp/GO-TEST-MAP.md` has HTTP static-lease route cases and status is partial; this is module-level | MODULE PARTIAL. No home mux/auth oracle. `interfaces` depends on real host inventory; `find_active_dhcp` probes; reset/config can change live service state. Do not exercise those host paths. |
| TLS: `GET /control/tls/status`, `POST /control/tls/configure`, `POST /control/tls/validate` | `internal/home/web_internal_test.go::TestWebAPI_HandleTLSConfigure`, `::TestWebAPI_HandleTLSConfigure_busyPort`, `::TestWebAPI_HandleTLSStatus`, `::TestWebAPI_ValidateTLSSettings`, `::TestWebAPI_HandleTLSValidate` | No Scope 12 oracle | Tests cover handler/config validation, not app auth/wrappers. Use the existing test certificate fixtures and loopback high ports; no privileged or host listener. |
| Status and version: `GET /control/status`, `/control/version.json` | `internal/home/authhttp_internal_test.go::TestAuth_ServeHTTP_firstRun` redirect rows; `::TestAuth_ServeHTTP_auth` status/version auth-status rows | No Scope 12 oracle | GO TEST PARTIAL: `TestAuth_ServeHTTP_auth` passes profile, profile-update, and version rows, but all three status row requests (unauthenticated, Basic Auth, cookie) return 500 instead of the asserted 200 in both overlay and no-overlay runs. No fixed status/version payload oracle. Version response can call the updater/network unless disabled or stubbed. |
| Update: `POST /control/update` | `TestAuth_ServeHTTP_firstRun` only tests first-run redirect for the path. No direct update handler test found. | No Scope 12 oracle; ADR-007 specifies updater disabled in Rust | BLOCKED SIDE EFFECT. Do not send this request to the Go binary or invoke an updater. Rust must test the disabled endpoint with an internal fake/no-op boundary and record that Go response parity is not directly tested. |

## Group 4 — main, CLI, signals, log, frontend

| Behavior | Existing Go tests | Existing Rust evidence | Gaps / boundaries |
|---|---|---|---|
| CLI parse and argument conversion | `internal/home/options_internal_test.go::TestParseVerbose`, `::TestParseConfigFilename`, `::TestParseWorkDir`, `::TestParseBindAddr`, `::TestParseLogfile`, `::TestParsePidfile`, `::TestParseCheckConfig`, `::TestParseDisableUpdate`, `::TestParsePerformUpdate`, `::TestParseService`, `::TestParseGLInet`, `::TestParseUnknown`, `::TestOptsToArgs`; `internal/home/optionsdeprecated_internal_test.go::TestFilterNoOpOpts` | No `agh-home` oracle | Parser cases can be deterministic; service commands, update execution, and startup against machine ports are out of bounds. |
| Main/service lifecycle, signals, reload, logging | `internal/home/home_internal_test.go::TestMain` is package test setup, not an app lifecycle test. No direct signal/service lifecycle test was found in `internal/home`. | No Scope 12 oracle | UNTESTED IN GO for end-to-end lifecycle, SIGHUP reload, shutdown, and output behavior. Keep signals inside test-owned channels; never signal host services. |
| Mux and transport wrapper | `internal/home/doh_internal_test.go::TestWebAPI_wrapMux`; `internal/home/middlewares_internal_test.go::TestLimitRequestBody`; `internal/home/httpclient_internal_test.go::TestCustomUserAgentTransport_RoundTrip` | No Scope 12 oracle | These are component tests, not full route registration or middleware composition. |
| Embedded frontend/static files | `main.go` embeds `build`; no Go test for full embedded artifact contents or browser workflow was found under `internal/home`. | No Scope 12 oracle | Keep `client_v2/` unchanged. Future smoke test may request the existing embedded index/assets; full E2E remains a Scope 13 gate. |

## Implemented Go oracle: profile routes

`profile_oracle.go` builds an overlay mapping a virtual test file into
`internal/home`; no file under `internal/` is edited. The overlay test reads
`profile_cases.jsonl` and emits one `AGH_HOME_PROFILE_ORACLE<TAB>JSON` line per
input with method/path/request body, Go status, response headers/body, config
before/after, modifier call count, and the recorded temp config snapshot. The
input file contains requests only; there is no synthetic body/header golden.
The test asserts statuses already covered by Go tests and checks that only the
first valid config change invokes `ConfigModifier.Apply`. The temporary JSON
file records the two profile fields; it does not test Go YAML serialization or
the production config writer.

| Input case | Go status | Additional observed behavior |
|---|---:|---|
| `get_userless_initial` | 200 | Raw userless profile JSON and headers captured. |
| `put_basic` | 200 | Config changes from empty language/theme to `en`/`auto`; modifier writes one temp snapshot. |
| `get_after_put` | 200 | GET returns updated language/theme. |
| `put_unchanged` | 200 | No second modifier call. |
| `put_invalid_method` | 405 | Exact Go method error, headers, and body emitted. |
| `put_invalid_content_type`, `put_empty_body` | 415 | Exact Go error responses emitted; config unchanged. |
| `put_invalid_language`, `put_invalid_theme`, `put_null_theme`, `put_empty_theme` | 400 | Exact Go error responses emitted; config unchanged. |
| `get_protected_without_session` | 401 | Auth wrapper denies configured-user route without a session. |

Executed from the repository root with a fresh writable temporary directory:

```sh
set -eu
tmpdir=$(mktemp -d /tmp/agh-home-profile-s1os-XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT
GOCACHE="$tmpdir/gocache" TMPDIR="$tmpdir" rtk go run ./rust/oracle/home/profile_oracle.go
```

The runner invokes only `TestHomeProfileOracle`,
`TestWeb_HandleGetProfile`, and `TestWeb_HandlePutProfile` in
`./internal/home`, with `-count=1 -v -overlay <temporary overlay>`. Result:
PASS; the two upstream tests and the 12-input oracle passed. The actual run used
an isolated `/tmp/agh-home-profile-s1os-*` directory and removed it afterwards.

Not covered by the profile cases: first-run install, mobileconfig, and any Rust
comparison. Authenticated profile GET, login, and logout have separate Go cases
below; no Rust route comparison exists yet.

## Implemented Go oracle: auth and sessions

The auth cases use the same temporary Go overlay and a locally constructed installed-mode mux
plus the real default auth middleware. `auth_cases.jsonl` contains requests
only. The test uses a bcrypt-backed dummy user, an in-memory user DB, and an
in-memory session store; it does not open a session database or bind a socket.
The login token and cookie expiry are generated by Go and printed as observed
  output, never stored as expected values. Cases that reuse a cookie take it from
the actual preceding response.

| Input case | Go status | Additional observed behavior |
|---|---:|---|
| `login_success` | 200 | `OK\n`; actual `agh_session` cookie has `Path=/`, HttpOnly, SameSite=Lax, future expiry; sessions 0→1. |
| `profile_with_session`, `profile_with_basic_auth` | 200 | `/control/profile` returns the authenticated username; session count remains 1. |
| `login_bad_password` | 403 | `invalid username or password\n`; session count unchanged. |
| `login_malformed_json` | 400 | Actual JSON decode error body captured; session count unchanged. |
| `logout_without_auth`, `logout_malformed_cookie` | 401 | Auth middleware rejects before `handleLogout`; session count unchanged. |
| `logout_with_session` | 302 | `Location: /login.html`; actual cookie is cleared with an expired timestamp; session count 1→0. |
| `profile_after_logout` | 401 | Reusing the original cookie does not restore the deleted session. |

The custom `TestHomeAuthOracle` passed all nine inputs. A historical targeted
overlay run also passed `TestAuthMiddlewareDefault`,
`TestAuthMiddlewareDefault_public`, `TestAuth_ServeHTTP_logout`, and both
profile tests. That earlier runner included `TestAuth_ServeHTTP_auth` and exited
1 because its three `/control/status` requests expect 200 and get 500. A
separate no-overlay run found the same failure. The current runner excludes
only that known failing top-level test from its focused selection; it remains
in the Go test suite and its baseline failure remains recorded here. This is
not evidence that the status behavior is covered by the overlay.

Not covered by these auth cases: persistent session storage/reopen, rate-limit
thresholds and Retry-After, GL.iNet auth, first-run login/install setup,
`handleLogout`'s direct no-cookie redirect or malformed-token response, and any
Rust comparison. The two direct logout branches are bypassed because configured
users make the auth middleware reject those requests first.

Historical baseline diagnostic, run without the overlay in a fresh Go cache:

```sh
set -eu
tmpdir=$(mktemp -d /tmp/agh-home-auth-baseline-s1os-XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT
GOCACHE="$tmpdir/gocache" TMPDIR="$tmpdir" rtk proxy go test -count=1 -v -run '^TestAuth_ServeHTTP_auth$' ./internal/home
```

Result: exit 1, `TestAuth_ServeHTTP_auth//control/status` expected 200, actual
500; the other three named route rows passed. The overlay runner command and
its selected tests are recorded in `rust/HANDOFF.md`.

## Implemented Go oracle: client routes

`profile_oracle.go` overlays the virtual test file into `internal/home` and
selects the four existing client handler tests plus `TestHomeClientsOracle`.
The custom test runs each request through a local installed-mode `ServeMux`,
`aghhttp.DefaultRegistrar`, `webMw`, and the real auth middleware. The case file
contains requests only; response headers and bodies come from the live Go
handlers. Each group gets fresh in-memory client storage and a temporary config
snapshot. A recording `ConfigModifier` calls `clients.WriteDiskConfig` and
writes a test-only JSON view of `configmgr.ClientsConfig`; this does not claim
Go YAML writer parity.

| Input IDs | Upstream Go test/subtests | Cases |
|---|---|---|
| `add_one`, `add_two`, `add_duplicate_client`, `add_empty_client_id` | `TestClientsContainer_HandleAddClient/{add_one,add_two,duplicate_client,empty_client_id}` | Four POST add requests; capture status, headers, body, apply count, names, and config snapshots. |
| `delete_remove_one`, `delete_duplicate_client`, `delete_empty_client_name`, `delete_remove_two` | `TestClientsContainer_HandleDelClient/{remove_one,duplicate_client,empty_client_name,remove_two}` | Four POST delete requests with two seeded clients; capture the same observations. |
| `update_one`, `update_empty_name`, `update_client_not_found`, `update_empty_client_id`, `update_no_ids` | `TestClientsContainer_HandleUpdateClient/{update_one,empty_name,client_not_found,empty_client_id,no_ids}` | Five POST update requests with one seeded client; capture the same observations. |
| `search_single`, `search_multiple`, `search_runtime`, `search_blocked_access`, `search_non_existing_client` | `TestClientsContainer_HandleSearchClient/{single,multiple,runtime,blocked_access,non_existing_client}` | Five POST search requests with two persistent clients, one synthetic runtime address, and one blocked IP; `ConfigModifier` is not called. |

The custom test asserts every one of the 18 case IDs appears exactly once,
maps each ID to its exact upstream test/subtest, and checks the upstream
status, apply-call count, and persistent-client count. The fixture uses
`client.EmptyDHCP`, nil hosts and ARP sources, and never calls `Storage.Start`.
The GET route has no direct Go handler test and remains untested; invoking it
would call `Storage.UpdateDHCP`, so it is intentionally absent from this
request-only oracle. The local mux also does not prove shared application mux
integration.

## Implemented Go oracle: DNS admin routes

`profile_oracle.go` overlays `dns_admin_overlay.go.overlay` into
`internal/dnsforward`. The test constructs a `Server` with the existing
`createTestServer` helper, empty UDP/TCP listen address slices, a local
`aghhttp.DefaultRegistrar`, and a recording `ConfigModifier`. `Server.Prepare`
registers the actual `/control/dns_info`, `/control/dns_config`,
`/control/protection`, and `/control/access/*` handlers on an in-process mux.
The test never calls `Server.Start`, opens a socket, or performs an upstream
request. It records live response status/headers/body and reads a temporary
JSON state snapshot after every request. That snapshot uses
`Server.WriteDiskConfig` plus the filtering and access state; it is test-only
JSON, not Go YAML writer parity.

| Input IDs | Go basis | Status | Cases |
|---|---|---:|---|
| `dns_get_initial` | `TestDNSForwardHTTP_handleGetConfig/all_right` | 200 | GET the actual registered handler and capture initial config. |
| `dns_set_blocked_response_ttl`, `dns_get_after_set` | `TestDNSForwardHTTP_handleSetConfig/blocked_response_ttl`, including its existing get-config readback | 200, 200 | Change the non-restart blocked response TTL, then read the resulting config. |
| `dns_bad_upstream` | `TestDNSForwardHTTP_handleSetConfig/upstream_dns_bad` | 400 | Invalid upstream syntax returns the live validation error without applying config. Parsing fails before any network operation. |
| `protection_disable`, `protection_bad_duration`, `protection_enable` | Source-backed `internal/dnsforward/http.go::handleSetProtection` | 200, 400, 200 | Toggle protection with zero duration; a positive duration while enabled is rejected without changing state. |
| `access_list_initial`, `access_set`, `access_list_after_set`, `access_set_overlap` | Source-backed `internal/dnsforward/access.go::handleAccessList` and `::handleAccessSet` | 200, 200, 200, 400 | Read, set, read back, and reject intersecting allow/deny lists; each response and applied state comes from Go. |

The existing DNS config Go tests are not selected: their bodies call
`Server.Start`, even though their test config currently has empty listeners.
The custom overlay directly exercises the same real handler symbols without
starting the service. `TestServer_HandleTestUpstreamDNS` and
`POST /control/test_upstream_dns` stay blocked/uncovered because that handler
checks upstreams. `POST /control/cache_clear` stays uncovered because it clears
runtime caches. The source-backed protection/access cases have no existing Go
route-test twin, so they add live Go observations without claiming an existing
test covers those shapes.

The focused runner selects exactly these top-level Go tests:

```text
TestHomeProfileOracle
TestHomeAuthOracle
TestHomeClientsOracle
TestDNSAdminOracle
TestWeb_HandleGetProfile
TestWeb_HandlePutProfile
TestAuthMiddlewareDefault
TestAuthMiddlewareDefault_public
TestAuth_ServeHTTP_logout
TestClientsContainer_HandleAddClient
TestClientsContainer_HandleDelClient
TestClientsContainer_HandleUpdateClient
TestClientsContainer_HandleSearchClient
```

It intentionally omits `TestAuth_ServeHTTP_auth` because the existing Go test
has three known `/control/status` baseline failures described above. The test
and its assertions remain unchanged in Go source.

## Implemented Go oracle: safe browsing, parental, rewrite routes

`filtering_routes_overlay.go.overlay` is a virtual test file in
`internal/filtering`. Each of the 28 `filtering_routes_cases.jsonl` rows gets a
fresh, never-started `DNSFilter` whose real handlers are registered through
`aghhttp.DefaultRegistrar` with an identity wrapper (no method check, gzip, or
auth). It asserts exact-once IDs, the Go source mapping, each status, the last
response body, the `ConfigModifier` call count, and the resulting flags and
rewrite list. The runner also runs `TestDNSFilter_handleSettings`,
`_handleSafeBrowsingStatus`, `_handleParentalStatus`, `_HandleRewriteHTTP`,
`_HandleRewriteHTTP_errors`, and `_HandleRewriteSettings`; the two
`_HandleRewriteHTTP*` tests use a loopback `httptest` server.

## Oracle-first queue

1. Add a Go oracle only after the coordinator defines the app harness boundary.
   Prefer direct deterministic handlers and a constructed mux; do not start the
   full daemon or make host requests.
2. Continue auth/profile and route registration. Capture exact Go status,
   headers, body bytes, cookies, and state changes. Keep first-run and
   installed-mode requests distinct.
3. Port module HTTP cases that are already live in the Go tests, while retaining
   the linked module oracles as independent behavior checks.
4. Add no golden for any **UNTESTED IN GO** or **BLOCKED SIDE EFFECT** row.
   Either add a safe, source-backed Go test first or leave the row visibly open.
5. Before calling Scope 12 complete, resolve every row here and update
   `rust/REPORT.md` with actual commands and results; docs alone are not proof.
