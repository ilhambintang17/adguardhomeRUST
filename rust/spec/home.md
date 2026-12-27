# Scope 12: Home dan HTTP API

Status: persiapan kontrak dan oracle Go route-level untuk profile, auth/sesi,
client, DNS/admin, safe browsing, parental, dan rewrite. Belum ada crate `agh-home` atau pembandingan rute Rust. Dokumen ini
tidak menyatakan paritas Rust.

## Susunan aplikasi dan mode rute

`main.go` menanam direktori `build` ke binary melalui `embed.FS`, lalu memanggil
`home.Main`. `internal/home/home.go::run` membuat satu mux dan registrar HTTP,
kemudian memberikan registrar yang sama kepada DNS, filtering, querylog, stats,
client, dan DHCP. Implementasi Rust harus mempertahankan komposisi tersebut di
`agh-home`; crate subsistem yang sudah ada belum membuktikan mux, middleware,
auth, atau perilaku first-run aplikasi.

`internal/home/web.go::initHandlers` membedakan dua keadaan:

- First run: `/` dan `/install.html` memakai frontend dan hanya endpoint install
  yang didaftarkan. Permintaan untuk kontrol yang belum tersedia diarahkan ke
  halaman install oleh middleware.
- Setelah install: halaman frontend dan control handlers didaftarkan. Modul
  runtime mendaftarkan endpoint mereka melalui registrar yang sama.

Route masuk melalui `webMw` serta wrapper registrar. Oracle `profile`, `auth`,
dan `client` saat ini membangun mux installed-mode lokal dengan registrar,
middleware, dan handler Go yang sebenarnya. Oracle DNS/admin mendaftarkan
handler DNS Go yang sebenarnya pada mux lokal melalui `Server.Prepare`. Semua
oracle lokal itu belum melewati mux aplikasi bersama dari `home.run`. Urutan
dan hasil `preInstallHandler`, `postInstallHandler`, autentikasi, pemeriksaan
metode, Content-Type, dan gzip adalah kontrak API. Route module yang diuji
langsung belum membuktikan hasil setelah wrapper dan mux aplikasi dipasang.

## Kelompok kerja dan route yang terdaftar Go

Metode dan path di bawah berasal dari registrasi aktual di `internal/home`,
`internal/dnsforward`, `internal/filtering`, `internal/querylog`,
`internal/stats`, dan `internal/dhcpd`. `/control/version.json` serta route
mobileconfig dipasang dengan `mux.Handle(path, ...)`, tanpa pembatas metode di
pola mux; jangan menganggap GET atau POST sebagai satu-satunya metode kecuali
tes atau implementasi handler membuktikannya.

### 1. Auth, sesi, install, profile, mobileconfig

| Metode dan path | Sumber Go | Catatan kontrak |
|---|---|---|
| `POST /control/login` | `internal/home/authhttp.go` | Login publik; JSON nama/password; sesi dan cookie dikelola auth. |
| `GET /control/logout` | `internal/home/authhttp.go` | Mengakhiri sesi dan mengarahkan respons sesuai handler Go. |
| `GET /control/install/get_addresses` | `internal/home/controlinstall.go` | Respons memuat versi, port web/DNS, dan interface host. |
| `POST /control/install/check_config` | `internal/home/controlinstall.go` | JSON web/DNS IP dan port, bahasa, `autofix`, serta `set_static_ip`; validasi dapat mencoba mengubah interface. |
| `POST /control/install/configure` | `internal/home/controlinstall.go` | Mengubah konfigurasi, membuat user, memulai modul, menulis file konfigurasi, dan mendaftarkan control routes. |
| `GET /control/profile` | `internal/home/profilehttp.go` | Profil pengguna; termasuk keadaan userless dan autentikasi. |
| `PUT /control/profile/update` | `internal/home/profilehttp.go` | JSON bahasa dan tema; validasi metode, tipe konten, body, bahasa, dan enum tema. |
| `/apple/doh.mobileconfig` | `internal/home/mobileconfig.go` | Profil konfigurasi DNS-over-HTTPS dalam plist. |
| `/apple/dot.mobileconfig` | `internal/home/mobileconfig.go` | Profil konfigurasi DNS-over-TLS dalam plist. |
| `/install.html` dan `/` | `internal/home/web.go` | Frontend tertanam; `/install.html` didaftarkan khusus saat first run. |

`authhttp.go::isPublicResource` mencantumkan login, install, mobileconfig,
frontend asset/login/forgot-password sebagai resource publik. Jangan menyimpulkan
bahwa handler control tersedia saat first run: route table
`TestAuth_ServeHTTP_firstRun` membuktikan perilaku redirect pada keadaan itu.

### 2. DNS, filtering, client, access, rewrite, blocked services

**DNS/admin (`internal/dnsforward/http.go`):**

| Metode dan path |
|---|
| `GET /control/dns_info` |
| `POST /control/dns_config` |
| `POST /control/test_upstream_dns` |
| `POST /control/protection` |
| `GET /control/access/list` |
| `POST /control/access/set` |
| `POST /control/cache_clear` |

`rust/oracle/home/dns_admin_cases.jsonl` contains request-only cases for DNS
config read/write, invalid upstream syntax, protection changes, and access-list
read/write/validation. The overlay creates a prepared DNS server with empty
UDP/TCP listen addresses, registers its real handlers on an in-process mux,
and never calls `Server.Start`. It records live Go responses and a
test-owned JSON snapshot written by a recording `ConfigModifier`. The existing
`TestDNSForwardHTTP_handleGetConfig` and
`TestDNSForwardHTTP_handleSetConfig` bodies call `Server.Start`, so they are
mapping references but are not selected in this no-socket run. Protection and
access cases are source-backed because no direct Go HTTP tests were found for
them. Upstream-check and cache-clear routes remain untested: upstream checks
perform network work, and cache clear mutates runtime caches.

**Clients (`internal/home/clientshttp.go`):** `GET /control/clients`, `POST
/control/clients/add`, `POST /control/clients/delete`, `POST
/control/clients/update`, `POST /control/clients/search`.

`rust/oracle/home/client_cases.jsonl` contains 18 request-only inputs mapped to
the existing `TestClientsContainer_HandleAddClient`,
`TestClientsContainer_HandleDelClient`,
`TestClientsContainer_HandleUpdateClient`, and
`TestClientsContainer_HandleSearchClient` subtests. The Go overlay sends them
through a local installed-mode mux and captures live responses, config-modifier
calls, persistent-client counts, and a test-owned config snapshot. It does not
exercise the shared application mux. There is no direct Go test for
`GET /control/clients`; that handler calls `Storage.UpdateDHCP`, so the oracle
does not invoke it. Its client storage uses `client.EmptyDHCP`, nil hosts/ARP
sources, and is never started.

**Filtering (`internal/filtering/http.go`):**

- Safe browsing: `PUT /control/safebrowsing`, `POST
  /control/safebrowsing/enable`, `POST /control/safebrowsing/disable`, `GET
  /control/safebrowsing/status`.
- Parental: `PUT /control/parental`, `POST /control/parental/enable`, `POST
  /control/parental/disable`, `GET /control/parental/status`.
- Safe Search: `GET /control/safesearch/status`, `PUT
  /control/safesearch/settings`.
- Rewrites: `GET /control/rewrite/list`, `GET /control/rewrite/settings`, `POST
  /control/rewrite/add`, `POST /control/rewrite/delete`, `PUT
  /control/rewrite/settings/update`, `PUT /control/rewrite/update`.
- Blocked services: `GET /control/blocked_services/all`, `GET
  /control/blocked_services/get`, `PUT /control/blocked_services/update`.
- Filter lists: `GET /control/filtering/status`, `POST
  /control/filtering/config`, `POST /control/filtering/add_url`, `POST
  /control/filtering/remove_url`, `POST /control/filtering/set_url`, `POST
  /control/filtering/refresh`, `POST /control/filtering/set_rules`, `GET
  /control/filtering/check_host`.

Inputs that download a list must use an in-process loopback stub bound to
`127.0.0.1` on an ephemeral port. Do not fetch a public list.

### 3. Querylog, stats, DHCP, TLS, status, update

**Querylog (`internal/querylog/http.go`):** `GET /control/querylog`, `POST
/control/querylog_clear`, `GET /control/querylog/config`, `PUT
/control/querylog/config/update`.

**Stats (`internal/stats/http.go`):** `GET /control/stats`, `POST
/control/stats_reset`, `GET /control/stats/config`, `PUT
/control/stats/config/update`.

**DHCP (`internal/dhcpd/http_unix.go`):** `GET /control/dhcp/status`, `GET
/control/dhcp/interfaces`, and `POST` to each of `/control/dhcp/set_config`,
`/control/dhcp/find_active_dhcp`, `/control/dhcp/add_static_lease`,
`/control/dhcp/remove_static_lease`, `/control/dhcp/update_static_lease`,
`/control/dhcp/reset`, and `/control/dhcp/reset_leases`. The Windows source
registers the same paths but returns its not-implemented response.

**TLS and app status (`internal/home/control.go`):** `GET
/control/tls/status`, `POST /control/tls/configure`, `POST
/control/tls/validate`, `GET /control/status`.

**Version/update (`internal/home/control.go`, `internal/home/controlupdate.go`):**
`/control/version.json` is registered by path without a method pattern. `POST
/control/update` requests updater execution. ADR-007 requires the Rust endpoint
to remain present while the updater is disabled; do not invoke the Go updater.

### 4. main, CLI, signals, log, frontend

There is no separate route for these. `main.go` embeds `build`; `home.Main`
parses options and starts the service; `home.go::run` wires the modules and
servers; `signal.go` reloads client ARP/TLS state on SIGHUP and shuts services
down on other signals; `log.go` and shared middleware affect responses/logging.
`web.go` serves the embedded frontend. `internal/next` is outside this scope.

## Cakupan oracle Go per route

"Ada" berarti minimal satu request ke handler Go asli. Itu bukan cakupan penuh
dan bukan paritas Rust. "Tidak" berarti belum ada kasus oracle.

| Route | Kasus oracle | File kasus |
|---|---|---|
| `POST /control/login`, `GET /control/logout` | Ada | `auth_cases.jsonl` |
| `GET /control/profile`, `PUT /control/profile/update` | Ada | `profile_cases.jsonl`, `auth_cases.jsonl` |
| `GET /control/dns_info`, `POST /control/dns_config`, `POST /control/protection` | Ada | `dns_admin_cases.jsonl` |
| `GET /control/access/list`, `POST /control/access/set` | Ada | `dns_admin_cases.jsonl` |
| `POST /control/clients/{add,delete,update,search}` | Ada | `client_cases.jsonl` |
| `PUT /control/safebrowsing`, `POST /control/safebrowsing/{enable,disable}`, `GET /control/safebrowsing/status` | Ada | `filtering_routes_cases.jsonl` |
| `PUT /control/parental`, `POST /control/parental/{enable,disable}`, `GET /control/parental/status` | Ada | `filtering_routes_cases.jsonl` |
| `GET /control/rewrite/{list,settings}`, `POST /control/rewrite/{add,delete}`, `PUT /control/rewrite/{update,settings/update}` | Ada | `filtering_routes_cases.jsonl` |
| `GET /control/clients`, `POST /control/test_upstream_dns`, `POST /control/cache_clear` | Tidak | - |
| `GET /control/safesearch/status`, `PUT /control/safesearch/settings` | Tidak | - |
| `/control/blocked_services/{all,get,update}` | Tidak | - |
| `/control/filtering/{status,config,add_url,remove_url,set_url,refresh,set_rules,check_host}` | Tidak | - |
| `/control/querylog`, `/control/querylog_clear`, `/control/querylog/config[/update]` | Tidak | - |
| `/control/stats`, `/control/stats_reset`, `/control/stats/config[/update]` | Tidak | - |
| `/control/dhcp/*` (9 route) | Tidak | - (kasus modul di `oracle/dhcp`) |
| `/control/tls/{status,configure,validate}` | Tidak | - |
| `GET /control/status`, `/control/version.json`, `POST /control/update` | Tidak | - |
| `/control/install/{get_addresses,check_config,configure}`, `/install.html`, `/` | Tidak | - |
| `/apple/{doh,dot}.mobileconfig` | Tidak | - |
| `GET`/`POST /dns-query[/{ClientID}]` (default `http.doh.routes`, dilayani sebelum auth) | Tidak | - |
| pprof (listener terpisah di `127.0.0.1`, `internal/home/web.go`) | Tidak | - |

Oracle DNS dan filtering memakai wrapper identitas: pemeriksaan metode, gzip,
dan autentikasi tidak teruji di sana.

## Pure request/response cases and test boundary

Start with deterministic handler semantics that can be exercised with in-memory
requests and temporary files:

- Login accepts the Go `loginJSON` fields (`name`, `password`); compare status,
  redirect, and session-cookie attributes. Use only dummy test credentials. The
  live Go auth oracle now covers successful login, bad password, malformed JSON,
  Basic Auth, a reused session cookie, logout, and rejection after logout using
  in-memory user/session fakes. It does not cover persistent session reopen or
  rate-limit thresholds. The direct-mux `GET /control/login` method mismatch is
  not covered by an exact Go route test and remains untested.
- Profile update uses the Go `profileJSON` fields (`language`, `theme`); the Go
  test fixes method, content-type, empty-body, invalid-language, and invalid
  theme responses.
- Querylog, stats, filtering, rewrite, clients, DNS config, and static DHCP
  handlers can be tested with fixed JSON bodies and temporary state. Preserve
  status, response bytes/JSON, headers, and the resulting state transition.
- Existing tests use `httptest` directly in places. The profile and auth
  oracles exercise the shared mux and wrappers; remaining subsystem route
  oracles must do the same because direct handler tests do not cover app
  registration or auth policy.
- Live Go-only profile and auth oracles are implemented in
  `rust/oracle/home/profile_oracle.go`. Their input rows are in
  `profile_cases.jsonl` and `auth_cases.jsonl`; overlay tests record actual Go
  status, headers, body, and observable state after `ServeMux` routing. Profile
  requests record config state and `ConfigModifier` calls. Auth requests record
  session counts and actual dynamic cookie values. They have no response
  goldens and prove no Rust behavior. The runner also includes existing auth
  middleware/logout and profile tests; the existing
  `TestAuth_ServeHTTP_auth//control/status` subtest fails in the no-overlay Go
  baseline (expected 200, actual 500), while its other route subtests pass.
- Keep times, session databases, filter inputs, and config files in test-owned
  temporary directories. If a response includes generated identifiers or
  timestamps, first identify the Go source of that value and make the input
  deterministic where possible; do not strip fields or normalize broad output.

The following operations are explicitly blocked from real host effects in an
oracle or app replay:

- No `POST /control/update`, updater fetch/install, or external version request.
- No interface configuration, `autofix`, `set_static_ip`, or dependency on the
  machine's real interface inventory for expected values.
- No DHCP discovery/probe, live interface enumeration as a compatibility
  golden, raw socket, or DHCP server start. Inject a fake where the Go API
  permits it; otherwise mark that behavior untested.
- No public DNS/list endpoint or external HTTP request. Upstream DNS and list
  fetches must be local stubs on `127.0.0.1` and high ephemeral ports.
- No service install/start against the host and no host signal delivery. Use
  temporary paths and test-owned signal channels if a pure unit boundary exists.
- Do not edit `client_v2/`. Frontend smoke checks may serve the already-built
  embedded artifact and assert route/static responses.

The profile oracle passed for userless GET, protected unauthenticated GET,
valid and unchanged PUT, wrong-method and request-validation errors. The auth
oracle passed nine request cases for login, session, Basic Auth, logout, and
stale-cookie rejection with in-memory user/session state. The focused runner
exits 0 and excludes `TestAuth_ServeHTTP_auth`, whose baseline status subtest
returns 500.
The rest of the route groups and all Rust comparisons are still open; see
`rust/oracle/home/GO-TEST-MAP.md` for exact case IDs and status evidence.

## Smallest implementation order

1. Establish a home-owned test harness with injected subsystem traits and a
   single loopback-only mux; first-run mode and installed mode must be separate.
2. Port test-first cases for auth/profile/mobileconfig and route registration.
3. Add DNS/filter/client routes using existing crate APIs and local stubs.
4. Add querylog/stats/DHCP/TLS/status with fake dependencies and explicit
   blocked side-effect cases.
5. Add CLI, shutdown/reload, logs, and embedded frontend smoke cases. Keep each
   Go test row in `rust/oracle/home/GO-TEST-MAP.md` marked partial until its
   response and observable state have matching Rust evidence.
