# agh-home (Scope 12) — active WIP

Branch: `s-sys`, originally at `e566d994`. Root is authoring this slice in the existing worktree.

## Current implementation

- `src/http/` is now declared and compiled as a library module. It contains the request/response types, Go-like URL and ServeMux helpers, embedded file serving, gzip and cookie helpers, and the Hyper server draft.
- `src/web.rs` now wires a catch-all embedded frontend through `Mux`, supports route registration, applies the 64 KiB request limit (4 MiB for POST `/control/access/set` and `/control/filtering/set_rules`), and applies cache headers on `/control/` and `/apple/` paths.
- `Response::clear_cache_control` models part of Go `net/http.serveError`. Missing-file, invalid-range, and encoded-slash FileServer errors mark this flag. A route-provided `Cache-Control` header is preserved. Independent review found Go `serveError` also clears `Content-Encoding`, `Etag`, and `Last-Modified`; the Rust response marker does not yet clear these fields.
- `src/aghhttp.rs` uses the actual `agh_os::log::Attr` tuple alias. `http_time` uses Jiff's current `Timestamp::strftime` API.
- The request converter copies at most the configured body limit into the Rust buffer. Hyper body-frame read errors are still treated as EOF and need an error-path model and test.

## Evidence on current source

- Go baseline: `rtk proxy env TMPDIR=/tmp go test -count=1 ./rust/oracle/home` — PASS, 2 test functions including missing-file, 416, and handler-override cases (0.005 s).
- Rust focused test: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test --manifest-path rust/crates/agh-home/Cargo.toml web::tests::file_server_error_clears_no_cache_header -- --exact --nocapture` — PASS, 1 test on the earlier draft. The source changed afterward to cover range errors and handler overrides, so this is not evidence for the current WIP. The test build emitted dead-code warnings because API modules do not exist yet.
- Current tests for 404, 416, and handler `Cache-Control` override have not run. No Rust encoded-slash regression test exists yet, although that path sets the current clear flag.
- `fmt`, Clippy, full crate `--all-targets`, workspace tests, AArch64, fuzz, and app replay have not run on this source.

## CodeGraph mapping and remaining Scope 12 work

Mapped Go flow: `internal/home/web.go:initHandlers` → `Web::new`/`Mux`/`Files` (partial); `wrapMux` and `wrapDoHRoutes` → not ported; `internal/home/middlewares.go:expectsLargerRequests`/`limitRequestBody` → `body_limit`/`server::convert`/`Request::BodyReader` (body-frame error behavior open); `noCacheHeaders` → `Web::serve` + `Response::clear_cache_control` (tested for missing/range errors, not full FileServer semantics); `internal/aghhttp` → `aghhttp.rs` (compile-level use only); cookie formatting → `http::cookie` (not fully tested).

Not written or not wired: DoH hook; auth and auth rate limiting; request logging; first-run/post-install and HTTPS redirect middleware; control/auth/install/profile/status/update route handlers; runtime/system traits; mobileconfig; application/config startup; signal handling; CLI flags; embedded frontend replay. Go test inventory and Rust cases are far from complete.

Relevant Go sources: `internal/home/{web,auth,authhttp,authratelimiter,authglinet,middlewares,control,controlinstall,profilehttp,home,signal}.go`, `internal/aghhttp`.

## Next work

1. Finish and test the `Response`/FileServer/cache behavior, including encoded-slash and range error cases and all four headers cleared by Go `serveError` (`Cache-Control`, `Content-Encoding`, `Etag`, `Last-Modified`).
2. Model Hyper request-body read errors instead of treating a frame error as EOF; add an oracle-backed regression.
3. Implement middleware and route registration in Go order: DoH → auth → log → body limit → no-cache → mux; route handlers wrap post-install/gzip/ensure as Go does.
4. Port the Go home/auth/install/profile/control/update/mobileconfig/runtime surface and add Go-backed cases before claiming parity.
5. Continue with crate fmt, Clippy `-D warnings`, `--all-targets`, workspace test, 600 s per-parser fuzz as applicable, and AArch64 check.

No project-level completion claim is made. Do not alter Go fixtures to make Rust pass.
