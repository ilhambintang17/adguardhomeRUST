# Scope 12 · Web API and application shell

This document plans `agh-home` and its admin HTTP surface. It is an ownership
and evidence map, not an implementation or PASS claim. The source of truth for
the complete route inventory is [`FEATURES.md`](../FEATURES.md). It lists 73
HTTP route IDs; its app-case counts predate the three records added below and
must be regenerated. None of these additions is a PASS claim.

Keep the scope boundary clear:

- This scope owns startup, the shared HTTP server and middleware, route wiring,
  CLI, signals, log setup, embedded frontend serving, and admin HTTP behavior.
- [`runtime.md`](runtime.md) owns the internals of filtering, clients,
  querylog, stats, DHCP runtime, and the nine-step DNS request pipeline. This
  document only maps their admin routes and the integration around them.
- [`config.md`](config.md) owns config parsing, migration, TLS primitives,
  networks, users, and sessions storage. `agh-home` wires those contracts into
  startup and route state; it must not invent another config schema.
- Do not edit `client_v2/`. Build its existing frontend and embed
  `client_v2/build/static` in the Rust binary.
- Follow the Linux x86_64 release boundary and the AArch64 `cargo check` gate
  from [`PROMPT.md`](../../../PROMPT.md); `internal/next`, scripts, Windows, macOS, and BSD are out of
  scope.

## Startup and route wiring

Go `home.Main` owns the whole application lifecycle. It parses legacy and
current CLI options, configures logging, loads and migrates config, starts
hosts/client/DNS/DHCP modules, constructs the shared mux and registrar, then
starts HTTP/TLS and handles signals. `webAPI.initHandlers` has two distinct
states: first run exposes install routes and `install.html`; configured runs
register control routes. Service packages register handlers through
`aghhttp.Registrar` so the same authentication/method wrapper applies to those
routes. Preserve this split and the startup order.

```mermaid
flowchart LR
    CLI[CLI and main] --> Config[agh-config load and migration]
    Config --> Services[DNS, filter, clients, querylog, stats, DHCP]
    Services --> Registrar[shared route registrar and middleware]
    Registrar --> Mux[HTTP and HTTPS mux]
    Mux --> API[admin API]
    Mux --> Static[embedded client_v2/build/static]
    Signals[signals and shutdown] --> Services
    Signals --> Mux
```

The Go route wrappers are part of the contract: method patterns, first-run
redirects, authentication, GL.iNet mode, trusted-proxy handling, HTTPS
redirects, gzip, headers, cookie attributes, error status and body must match.
Testing a handler directly does not prove its registered path or wrapper.

## Module and route ownership

The four route groups below follow the Scope 12 assignment. W4 owns the crate
shell and shared router before the route modules are split out, preventing
parallel edits to `lib.rs`, `main.rs`, and the mux contract.

| Owner | Rust module responsibility | Go source and dependency seam |
|---|---|---|
| W1 | `auth`, `sessions`, `install`, `profile`, `mobileconfig` | `internal/home/{auth,authhttp,controlinstall,profilehttp,mobileconfig}.go`; depends on config/user/session/TLS contracts, with session persistence from `agh-bbolt`. |
| W2 | `clients`, `dns`, `access`, `filtering`, `rewrites`, `blocked_services` | `internal/home/clientshttp.go`, `internal/dnsforward/http.go`, `internal/filtering/{http,rewritehttp,safesearchhttp,blocked}.go`; depends on client, DNS forwarding, filtering, URL filter, config and DHCP-facing interfaces. |
| W3 | `querylog`, `stats`, `dhcp`, `tls`, `status`, `update` | `internal/{querylog,stats,dhcpd}/http*.go` and `internal/home/{control,controlupdate}.go`; depends on querylog, stats, DHCP, TLS/net, system and config APIs. The updater route remains present but update installation stays disabled. |
| W4 | `lib.rs`/`main.rs`, application builder, CLI, signal handling, logging, embedded frontend and shared HTTP/HTTPS lifecycle | `main.go`, `internal/home/{home,web,signal,options,config}.go`, `internal/aghhttp/registrar.go`, frontend build output. W4 connects W1–W3 to one state graph and one mux. |

### W1 · install, identity, profile, and mobile configuration (11 routes)

| Go route | Owner and integration behavior |
|---|---|
| `POST /control/login`, `GET /control/logout` | `authhttp.go`; bcrypt users, session creation/deletion, rate limit and exact cookies/redirects. |
| `GET /control/profile`, `PUT /control/profile/update` | `control.go`, `profilehttp.go`; profile/config changes persist and survive reload. |
| `GET /control/install/get_addresses`, `ANY /control/install/check_config`, `ANY /control/install/configure` | `controlinstall.go`; first-run only, local interface/config validation and complete transition to configured state. |
| `ANY /apple/doh.mobileconfig`, `ANY /apple/dot.mobileconfig` | `mobileconfig.go`; public post-install downloads use the active TLS/config state. |
| `ANY /`, `ANY /install.html` | `web.go`; serve embedded frontend, apply install redirect/guard and static asset behavior. |

`ANY` reflects registration through Go's general mux pattern, not permission to
ignore the observed method behavior. Record the actual Go status, headers and
body for each method tested.

### W2 · DNS, clients, filtering and access (39 routes)

| Route family | Go route inventory | Owner behavior |
|---|---|---|
| DNS/access (7) | `GET /control/dns_info`; `POST /control/dns_config`, `/control/test_upstream_dns`, `/control/protection`, `/control/access/set`, `/control/cache_clear`; `GET /control/access/list` | `internal/dnsforward/http.go`; JSON defaults/nulls, validation, upstream test, access list and cache effects. DNS pipeline semantics stay in `runtime.md`. |
| Clients (5) | `GET /control/clients`; `POST /control/clients/add`, `/control/clients/delete`, `/control/clients/update`, `/control/clients/search` | `internal/home/clientshttp.go`; persistent and runtime client views, validation, conflict errors, DHCP/WHOIS-derived fields, and config persistence. |
| Safe browsing and parental (8) | `PUT /control/safebrowsing`, `POST /control/safebrowsing/enable`, `/control/safebrowsing/disable`, `GET /control/safebrowsing/status`; same four shapes under `/control/parental` | `internal/filtering/http.go`; explicit settings and legacy enable/disable routes must agree with status and config state. |
| Safe search (2) | `GET /control/safesearch/status`; `PUT /control/safesearch/settings` | `internal/filtering/safesearchhttp.go`; global and per-client settings retain Go JSON shape. |
| Rewrites (6) | `GET /control/rewrite/list`, `/control/rewrite/settings`; `POST /control/rewrite/add`, `/control/rewrite/delete`; `PUT /control/rewrite/settings/update`, `/control/rewrite/update` | `internal/filtering/rewritehttp.go`; CRUD, invalid target/input, nullable enabled value and persisted config. |
| Blocked services (3) | `GET /control/blocked_services/all`, `/control/blocked_services/get`; `PUT /control/blocked_services/update` | `internal/filtering/blocked.go` plus HTTP registration in `http.go`; global/client service groups and schedules. |
| Filtering (8) | `GET /control/filtering/status`, `/control/filtering/check_host`; `POST /control/filtering/config`, `/control/filtering/add_url`, `/control/filtering/remove_url`, `/control/filtering/set_url`, `/control/filtering/refresh`, `/control/filtering/set_rules` | `internal/filtering/http.go`; filter changes use local HTTP stubs/fixtures and prove resulting state, persistence and reload. `check_host` is an admin route; do not count runtime `filter_check` alone as route evidence. |

### W3 · querylog, stats, DHCP, TLS, status and update (23 routes)

| Route family | Go route inventory | Owner behavior |
|---|---|---|
| Querylog (4) | `GET /control/querylog`, `/control/querylog/config`; `POST /control/querylog_clear`; `PUT /control/querylog/config/update` | `internal/querylog/http.go`; `TestQuerylog_HandleQueryLog_reasonSearchCriterion`, `TestQuerylog_ParseSearchParams_pagination`, plus `agh-querylog` oracle route cases. Home still must prove shared auth/method middleware and app-level config persistence. |
| Stats (4) | `GET /control/stats`, `/control/stats/config`; `POST /control/stats_reset`; `PUT /control/stats/config/update` | `internal/stats/http.go`; `TestHandleStatsConfig`, `TestStatsCtx_handleStats`, plus `agh-stats` oracle route cases. Home still must prove shared auth/method middleware and app-level config persistence. |
| DHCP (9) | `GET /control/dhcp/status`, `/control/dhcp/interfaces`; `POST /control/dhcp/set_config`, `/control/dhcp/find_active_dhcp`, `/control/dhcp/add_static_lease`, `/control/dhcp/remove_static_lease`, `/control/dhcp/update_static_lease`, `/control/dhcp/reset`, `/control/dhcp/reset_leases` | `internal/dhcpd/http_unix.go` and `http_windows.go`; keep Unix behavior and the Go Windows not-implemented response distinct. Network interaction must use the isolated namespace or deterministic stubs required by the DHCP spec. |
| TLS/status/update (6) | `GET /control/tls/status`, `/control/status`; `ANY /control/version.json`; `POST /control/tls/configure`, `/control/tls/validate`, `/control/update` | `internal/home/{control,controlupdate}.go`; TLS validation/config/status and service status are active. `/control/update` stays available but returns disabled/no install action per [`PROMPT.md`](../../../PROMPT.md); never invoke a real updater. |

## Dependency readiness at root `bd713217`

The current workspace has supporting crate directories for `agh-base`,
`agh-bbolt`, `agh-client`, `agh-config`, `agh-dnscrypt`, `agh-dnsmsg`,
`agh-dnsproxy`, `agh-json`, `agh-net`, `agh-os`, `agh-querylog`, `agh-slice`,
`agh-stats`, `agh-sys`, `agh-urlfilter`, and `agh-user`. A directory is not
evidence that its API or scope is integrated; check its current HANDOFF and the
merged branch before wiring it.

These required crates are absent from the workspace at this root commit:

- `agh-home` — Scope 12 itself; create it only when the implementation wave is
  assigned. It owns the process and HTTP composition layer.
- `agh-filtering` — Scope 7; needed by W2's filtering, rewrite, service and
  filtering-status routes.
- `agh-dhcp` — Scope 6; needed by W3's DHCP routes and W2's live client/DNS
  integrations.
- `agh-dnsforward` — Scope 10; needed by W2 DNS/access routes and by the
  application request path.

The route modules must depend on those public crate APIs rather than copying Go
package state into `agh-home`. Querylog/stats/client/config/net/user/system
crate directories exist, but their final reviewed integration status must be
checked at the time of the Scope 12 wave. DNSCrypt and encrypted transports also
remain dependent on Scope 5 evidence. Do not resolve missing crates by creating
parallel worktrees or writing crate source from this preparation branch.

## Oracle and test plan by route group

Use the existing ordered [`app-cases/http`](../app-cases/http/) corpus as the
end-to-end Go-vs-Rust oracle. The generated route ledger in `FEATURES.md`
assigns app-case counts to each of 73 route IDs; those counts mean cases are
present, not that they pass. Keep each recorded case unchanged. For each route
group, compare status, headers, exact body, auth behavior, method rejection,
redirect/cookie behavior and state effects. For stateful requests, compare the
written config/session/database state as well as the immediate response.

| Route group | Existing Go tests to port or preserve | Oracle cases still required |
|---|---|---|
| W1 install/auth/profile/mobileconfig/static | `internal/home/{authhttp_internal_test.go,authglinet_internal_test.go,authratelimiter_internal_test.go,auth_internal_test.go,profilehttp_internal_test.go,mobileconfig_internal_test.go,doh_internal_test.go}`; `TestAuthMiddlewareDefault`, `TestAuthMiddlewareDefault_public`, `TestAuthMiddlewareGLiNet`, `TestAuth_ServeHTTP_firstRun`, `TestAuth_ServeHTTP_auth`, `TestAuth_ServeHTTP_logout`, `TestAuth_UsersList`, all `TestAuthRateLimiter_*`, both `TestWeb_Handle*Profile`, both `TestMobileConfigHandler_*`, `TestWebAPI_wrapMux`. | Run auth and install differential tools (`authdiff.py`, `installdiff.py`) against the built Rust binary. `1158-install-configure-post-install` checks the configured-state 404 only; it does not prove first-run configuration, config write, restart, or re-registration. `installdiff.py` remains required. |
| W2 DNS/access/clients/filtering | `internal/dnsforward/http_internal_test.go` (`TestDNSForwardHTTP_handleGetConfig`, `TestDNSForwardHTTP_handleSetConfig`, upstream-file cases, `TestServer_HandleTestUpstreamDNS`); `internal/home/clientshttp_internal_test.go` (`TestClientsContainer_HandleAddClient`, `HandleDelClient`, `HandleUpdateClient`, `HandleSearchClient`); `internal/filtering/http_internal_test.go` (`TestDNSFilter_handleFilteringSetURL`, `handleSettings`, `handleSafeBrowsingStatus`, `handleParentalStatus`, `HandleCheckHost`); `internal/filtering/rewritehttp_test.go` (`TestDNSFilter_HandleRewriteHTTP`, `_errors`, `HandleRewriteSettings`). | Preserve app-cases for each route, including malformed JSON/types, missing targets, null vs empty fields, no-auth and wrong-method cases. Assert add/update/remove/refresh effects with local rule-list stubs; exercise the registered `/control/filtering/check_host` route in addition to the direct-handler Go test. Keep `dnsforward_script` and `filter_check` algorithm proof in `runtime.md`, separate from API proof. |
| W3 querylog/stats/DHCP/TLS/status/update | `internal/querylog/http_internal_test.go` (`TestQuerylog_HandleQueryLog_reasonSearchCriterion`, `TestQuerylog_ParseSearchParams_pagination`); `internal/stats/http_internal_test.go` (`TestHandleStatsConfig`, `TestStatsCtx_handleStats`); `internal/dhcpd/http_unix_internal_test.go` (`TestServer_handleDHCPStatus`, `TestServer_HandleUpdateStaticLease`, validation) and Windows `TestServer_notImplemented`; `internal/home/web_internal_test.go` (`TestWebAPI_HandleTLSConfigure`, busy-port, status, validation, TLS validate). The three new direct Go route tests are listed in [`oracle/home/GO-TEST-MAP.md`](../oracle/home/GO-TEST-MAP.md). | `1156-dhcp-interfaces` expects `{}` only in a loopback-only network namespace; it must not become a host-interface golden. `1157-update-disabled` expects the 400 disabled response; the pending direct Go oracle checks for update/restart side effects. Do not regenerate that case by posting to the Go application binary. |
| W4 application shell and CLI | `internal/home/options_internal_test.go` (`TestParse*`, `TestOptsToArgs`), `optionsdeprecated_internal_test.go::TestFilterNoOpOpts`, startup/config oracle, `doh_internal_test.go::TestWebAPI_wrapMux`, signal lifecycle coverage where injectable. | Exercise CLI precedence, `--check-config`, service flags, shutdown/reload signals, log target/format and embedded asset fallback with deterministic temp paths. Run `rust-anything app replay . --build <binary>` at 100%; run Playwright `client_v2/tests/e2e` against Rust without editing `client_v2/`. Verify the built binary runs without Go, Node or files from `Adguardhome/`. |

The three route gaps from the previous map now have configured-state app-case
records, but those records are not all sufficient route proof:

1. `GET /control/dhcp/interfaces`: `1156-dhcp-interfaces` expects `{}` only
   in a loopback-only network namespace. Never freeze host interface output.
2. `POST /control/update`: `1157-update-disabled` expects status 400 and
   `update request isn't allowed now`. The direct Go oracle is intended to
   check the config bytes and working directory remain unchanged. Never
   contact the update service, install a release, or invoke `Updater.Update`.
3. `ANY /control/install/configure`: `1158-install-configure-post-install`
   checks the post-install 404 only. First-run validation has a separate Go
   oracle test; the route stays unproven until a case covers full config write,
   restart, and control-route re-registration. `installdiff.py` remains open.

`rust/FEATURES.md` has not been regenerated after adding these cases. Run
`python3 rust/tools/features.py` after the oracle cases are reviewed; app-case
presence alone is not PASS evidence.

The route table in `FEATURES.md` remains the exhaustive checklist. Every one of
its 73 rows needs a passing route-level case; app replay alone does not replace
the Go test-to-Rust test map. The admin HTTP tests currently listed as `SCOPE
12` in `rust/oracle/dnsforward/GO-TEST-MAP.md` and
`rust/oracle/filtering/GO-TEST-MAP.md` must be reassigned to this scope's map,
not counted as Scope 7 or 10 runtime coverage. Likewise the runtime oracle's
`querylog_script`, `stats_script`, and `dnsforward_script` do not prove the
admin route wrappers.

## Scope 12 completion evidence to collect

Scope 12 is not complete until the merged binary has all route and CLI feature
rows covered, every in-scope Go test has a Rust counterpart or a named reason,
all route app-cases replay with 0 differences, `authdiff.py` and `installdiff.py`
have 0 differences, and the Playwright E2E suite passes without a `client_v2/`
change. Also record the shared workspace `fmt`, `clippy -D warnings`, `test`,
`cargo deny`, `cargo audit`, AArch64 check, standalone-binary check, and full
`rust-anything gate` evidence in `REPORT.md`. Do not label the scope PASS from
static mapping or Go-only tests.
