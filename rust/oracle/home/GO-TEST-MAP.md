# Scope 12 Go test map: home routes and application

This is a Go-source inventory for Scope 12. It is not proof of Rust parity.
`rust/oracle/home/` now contains live profile and auth/session Go oracles. The
`agh-home` crate and all Rust route comparisons remain absent.

`internal/home` installs routes on a shared mux. The module tests listed below
often call a handler directly and therefore do not cover the application mux,
auth middleware, first-run state, or embedded frontend. Existing subsystem
oracle cases are linked as module-level evidence only.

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
| `GET /control/profile`, `PUT /control/profile/update` | `internal/home/profilehttp_internal_test.go::TestWeb_HandleGetProfile`, `::TestWeb_HandlePutProfile`; auth wrapper cases in `TestAuth_ServeHTTP_auth` and `TestAuth_ServeHTTP_logout` | **GO ORACLE PASS**, `profile_cases.jsonl` and `profile_overlay.go.overlay`; still NO RUST HOME ORACLE | The live oracle calls the installed-mode mux with `webMw` and auth middleware, records raw headers/body/config state, and writes the handler update through a recording `ConfigModifier` to a test-owned temp file. Userless GET, protected unauthenticated GET, successful PUT, no-op PUT, method/content-type/body/language/theme validation are included. It does not compare Rust. |
| `/apple/doh.mobileconfig`, `/apple/dot.mobileconfig` | `internal/home/mobileconfig_internal_test.go::TestMobileConfigHandler_HandleMobileConfigDoH`, `::TestMobileConfigHandler_HandleMobileConfigDoT`; first-run redirect cases in `TestAuth_ServeHTTP_firstRun` | NO RUST HOME ORACLE | Existing tests target handler payloads; no application wrapper/mux comparison. Check generated UUID/payload identifiers before choosing deterministic comparison; do not normalize without source-backed justification. |

Cross-cutting Go tests: `internal/home/middlewares_internal_test.go::TestLimitRequestBody`, `internal/home/authhttp_internal_test.go::TestRealIP`. These do not prove the whole request path.

## Group 2 — DNS, filtering, client, access, rewrite, blocked services

| Route set | Existing Go tests | Existing Rust evidence | Gaps / boundaries |
|---|---|---|---|
| DNS: `GET /control/dns_info`; `POST /control/dns_config`; `POST /control/test_upstream_dns`; `POST /control/protection`; `GET /control/access/list`; `POST /control/access/set`; `POST /control/cache_clear` | `internal/dnsforward/http_internal_test.go::TestDNSForwardHTTP_handleGetConfig`, `::TestDNSForwardHTTP_handleSetConfig`, `::TestServer_HandleSetConfig_upstreamFile`, `::TestServer_HandleSetConfig_deletedUpstreamFile`, `::TestServer_HandleSetConfig_emptyUpstreamFile`, `::TestServer_HandleTestUpstreamDNS` | `rust/oracle/dnsforward/GO-TEST-MAP.md` marks these tests **SCOPE 12**; current DNS-forward request oracle is not app-route evidence | No Rust home route oracle. These Go tests cover direct handler/config behavior, not the shared app mux/auth. Use temporary upstream files and a local DNS stub. Access list/set, protection, and cache-clear HTTP error/response bodies remain untested unless a direct Go case is added. |
| Clients: `GET /control/clients`, `POST /control/clients/add`, `/delete`, `/update`, `/search` | `internal/home/clientshttp_internal_test.go::TestClientsContainer_HandleAddClient`, `::TestClientsContainer_HandleDelClient`, `::TestClientsContainer_HandleUpdateClient`, `::TestClientsContainer_HandleSearchClient` | `rust/oracle/client/GO-TEST-MAP.md` covers storage and address processing, not home HTTP routes | No direct Go `GET /control/clients` handler test was found; no Rust route oracle. Persistent client changes need temp storage and fake DHCP/address sources; do not read live ARP/interface data. |
| Filtering lists/settings: `/control/filtering/{status,config,add_url,remove_url,set_url,refresh,set_rules,check_host}` | `internal/filtering/http_internal_test.go::TestDNSFilter_handleFilteringSetURL`, `::TestDNSFilter_handleSettings`, `::TestDNSFilter_HandleCheckHost` | `rust/oracle/filtering/GO-TEST-MAP.md` marks the named handler tests **SCOPE 12**. Module parser/runtime oracle does not cover route wrappers. | No Rust home route oracle. Add/remove/refresh/URL load must use a local 127.0.0.1 stub. The remaining route methods need exact Go route cases before claiming behavior. |
| Safe browsing, parental, Safe Search: `/control/safebrowsing*`, `/control/parental*`, `/control/safesearch/*` | `internal/filtering/http_internal_test.go::TestDNSFilter_handleSafeBrowsingStatus`, `::TestDNSFilter_handleParentalStatus` | filtering map lists those tests as **SCOPE 12**; existing filter oracle covers selected engine outcomes only | No route-level Rust evidence. Settings mutations, enable/disable response shapes, Safe Search settings, and invalid-body cases are not shown by the two named tests. |
| Rewrite: `/control/rewrite/list`, `/settings`, `/add`, `/delete`, `/settings/update`, `/update` | `internal/filtering/rewritehttp_test.go::TestDNSFilter_HandleRewriteHTTP`, `::TestDNSFilter_HandleRewriteHTTP_errors`, `::TestDNSFilter_HandleRewriteSettings` | filtering map lists all three as **SCOPE 12** | No route-level Rust evidence. Preserve JSON/error text and state transition; no source or fixture mutation. |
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

The auth cases use the same temporary Go overlay and the installed-mode mux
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

The custom `TestHomeAuthOracle` passed all nine inputs. In the targeted overlay
run, `TestAuthMiddlewareDefault`, `TestAuthMiddlewareDefault_public`,
`TestAuth_ServeHTTP_logout`, and both profile tests passed as well. The complete
runner exits 1 only because `TestAuth_ServeHTTP_auth//control/status` has the
same failure without the overlay: its three status requests expect 200 and get
500, while the profile, profile-update, and version subtests pass. This is
existing Go baseline evidence, not an auth-oracle mismatch.

Not covered by these auth cases: persistent session storage/reopen, rate-limit
thresholds and Retry-After, GL.iNet auth, first-run login/install setup,
`handleLogout`'s direct no-cookie redirect or malformed-token response, and any
Rust comparison. The two direct logout branches are bypassed because configured
users make the auth middleware reject those requests first.

Exact baseline diagnostic, run without the overlay in a fresh Go cache:

```sh
set -eu
tmpdir=$(mktemp -d /tmp/agh-home-auth-baseline-s1os-XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT
GOCACHE="$tmpdir/gocache" TMPDIR="$tmpdir" rtk proxy go test -count=1 -v -run '^TestAuth_ServeHTTP_auth$' ./internal/home
```

Result: exit 1, `TestAuth_ServeHTTP_auth//control/status` expected 200, actual
500; the other three named route rows passed. The overlay runner command and
its full result are recorded in `rust/HANDOFF.md`.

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
