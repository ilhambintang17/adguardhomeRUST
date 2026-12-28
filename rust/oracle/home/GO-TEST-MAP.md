# Scope 12 HTTP route oracle

This package adds package-local Go tests through a temporary `go test -overlay`.
The tests exercise handlers in their original Go packages without changing
`internal/` sources. Run them in a loopback-only network namespace so the DHCP
interface result has a fixed, host-independent value. The tests and expected
outputs below are prepared but have not been executed yet.

The current Go tree has no direct handler test for these three route paths; the
named `TestScope12Oracle*` cases below fill that oracle gap. Existing DHCP
route-registration coverage in `rust/oracle/dhcp/main_test.go::TestHTTPRoutes`
checks that the interface route is registered, but does not call it.

| Route | Go test | Exact Go oracle and guard |
|---|---|---|
| `GET /control/dhcp/interfaces` | `TestScope12OracleDHCPInterfaces` (overlay package `dhcpd`) | Expected in `rootlesskit unshare -nm`: all visible interfaces are loopback; Go skips them and returns status 200 with `{}` JSON. The test fails if the namespace exposes any non-loopback interface. |
| `POST /control/update` | `TestScope12OracleUpdateDisabled` (overlay package `home`) | With a fresh updater and no available version, expected status is 400 and body is `update request isn't allowed now\n`; the test checks the configured directory and sentinel config bytes remain unchanged. The handler must return before `Updater.Update` or restart. |
| `ANY /control/install/configure` | `TestScope12OracleInstallConfigureValidation` (overlay package `home`) | In first-run state, POST `{}` with JSON content type is expected to return 400 `ports cannot be 0\n`; GET is expected to return 405 `only method POST is allowed\n`. Both requests should leave first-run state and config bind address unchanged. This is validation evidence only; full config write, restart, and post-install re-registration remain open. |

The app replay cases are in `rust/app-cases/http`. Their middleware-header
expectations are still pending replay verification. The interface case requires
the loopback-only namespace above. The update case's Go status/body expectation
comes from the handler source and package-local test; replay it against Rust
only, and never regenerate it by posting to the Go application binary. The
configure app case records the configured-state 404 only; it does not close the
first-run install transition. `installdiff.py` must still prove that complete
transition.

## Run

```sh
rootlesskit unshare -nm python3 rust/oracle/home/run.py
```

The runner creates and removes its overlay JSON under the system temporary
directory, then runs only the three `TestScope12Oracle*` tests. It does not
modify Go source or a Rust crate.
