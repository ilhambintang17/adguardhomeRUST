# Scope 12 HTTP oracle map

| Go behavior | Go test/oracle | Rust mapping | State |
|---|---|---|---|
| `net/http.FileServer` clears `Cache-Control` on a 404 or unsatisfiable range after the outer no-cache middleware set it | `TestFileServerErrorClearsCacheControl` subtests in `http_test.go` | `Files::serve` marks missing-file and 416 responses with `Response::clear_cache_control`; `Web::serve` clears the header; Rust tests exist for 404 and 416 | Go oracle PASS (0.005 s); prior Rust 404 PASS was on an earlier draft; current WIP tests are unrun |
| Body limit defaults to 64 KiB and POST access/filtering exceptions use 4 MiB | `internal/home/middlewares.go:13-40` is the source baseline; no Go request-body oracle yet | `web::body_limit` and `http::server::convert`; unit test exists | Rust test not run; streaming/error parity remains partial |
| Shared cache headers apply to `/control/` and `/apple/`; a handler can override `Cache-Control` | `internal/home/middlewares.go:62-77` is the source baseline; `TestHandlerCanOverrideNoCacheHeader` | `Web::serve` only supplies absent defaults; Rust `handler_cache_control_overrides_shared_default` | Go oracle PASS (0.005 s); Rust test added, not run |
| `internal/aghhttp` status, user-agent, JSON and logging helpers | Go package source; no oracle test yet | `aghhttp.rs` | Not behavior-tested |

Unmapped Go tests and behaviors remain open. This map does not imply full Scope 12 parity.
