# agh-home (Scope 12) - WIP, stopped early at the coordinator's request

Nothing here has been compiled or tested.  `lib.rs` declares no module and the
`[[bin]]` section is left out, so that the drafts cannot break the workspace.

## Drafted

- `build.rs`: embeds `build/static` (or `AGH_FRONTEND_DIR`); empty table if absent.
- `http/mod.rs`: Request/Response/Handler, `http.Error`, `http.Redirect`.
- `http/url.rs`, `http/mux.rs` (Go 1.27 ServeMux: 307 redirects, 405/Allow).
- `http/files.rs` (FileServer over embed.FS, ranges, mime table).
- `http/gzip.rs` (NYTimes gziphandler, content sniffing), `http/cookie.rs`.
- `http/server.rs` (hyper, timeouts, graceful shutdown, restart after install).
- `aghhttp.rs` (ok, error_and_log, json).

Known to be wrong before the first build:
- `aghhttp.rs`: `agh_os::log::Attr` is a tuple `(&str, Value)`, there is no `Attr::new`.
- `server.rs` needs `web::Web::serve` and `web::body_limit`, not written yet.
- `files.rs`: a 404 under `/control/` must drop `Cache-Control` (Go `serveError`);
  add a flag on `Response` for the no-cache middleware.

## Not written

`web.rs`, `runtime.rs`, `auth/`, `api/`, `app.rs`, `main.rs`, the Go oracle,
tests, ADR-007 update routes, mobileconfig, `options.go`.

## Planned layout

- `web.rs`: `Web` = config (`Arc<RwLock<agh_config::Config>>`), auth, `RwLock<Mux>`,
  first-run flag, async control lock, `Arc<dyn Runtime>`.  Chain, outermost first:
  DoH hook, auth, log, body limit (64 KiB; 4 MiB for POST `/control/access/set`
  and `/control/filtering/set_rules`), no-cache for `/control/` and `/apple/`, mux.
  `register(method, path, h)` = postInstall(gzip(ensure(method, h))) on a
  path-only pattern; "/" = postInstall(gzip(files)).
- `runtime.rs`: trait `Runtime` (protection status, running, DHCP available,
  start modules, write disk config, DoH, shutdown) and trait `System` (port
  checks, interfaces, static IP, DNSStubListener) so tests never touch the machine.
  Later modules add one file each and call `Web::register`.
- `auth/`: rate limiter, default and GLiNet middleware over `agh-user`.
- `api/`: auth, install, profile, status, update, one file each.

Go sources: `internal/home/{web,auth,authhttp,authratelimiter,authglinet,
middlewares,control,controlinstall,profilehttp,home,signal}.go`, `internal/aghhttp`.
Go oracle to extend: `git show s1-os:rust/oracle/home/...` (commit 272a9ffd).

## Next commands

    git merge rust-rewrite
    # declare the modules in src/lib.rs, then:
    sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo check -p agh-home
