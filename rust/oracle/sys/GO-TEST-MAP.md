# Scope 11 Go test map

This map records Go tests and the Rust tests that exercise their behavior. A
Rust test being present is not a fresh PASS claim: the dated integration and
fuzz evidence is listed below. Scope 11 ports Linux system-service behavior,
permission checking, and the disabled-updater response boundary.

Status meanings:

- **MATCH**: a corresponding Rust test covers the named behavior.
- **PARTIAL**: some cases or inputs are not represented.
- **ENVIRONMENT-BOUND**: test needs namespace or host facilities.
- **UNSUPPORTED**: platform is outside this Linux port.
- **NOT APPLICABLE**: behavior is deliberately inactive or unused by AdGuard's
  custom templates under ADR-007 / the recorded scope boundary.

| Go test or behavior | Rust evidence | Status | Evidence and remaining gap |
|---|---|---|---|
| `internal/aghos/os_internal_test.go::TestLargestLabeled` success, several, no matches, malformed rows, and ignored PIDs | `agh-os/tests/go.rs::largest_labeled` | MATCH | The four data cases and ignored-PID case are ported. |
| `TestLargestLabeled::scanner_fail` | `agh-os/tests/go.rs::largest_labeled_scanner_fail` | PARTIAL | Rust's byte-slice API checks an oversized line; Go injects a failing reader (`LimitReader` with limit zero). The failure mechanism differs. |
| `internal/aghos/filewalker_test.go::TestFileWalker_Walk` simple, chain, several, no matches, subdirectory | `agh-os/tests/go.rs::file_walker` | MATCH | The five walk outcomes are represented. |
| `TestFileWalker_Walk::pattern_malformed`, `bad_filename`, `itself_error` | `agh-os/tests/go.rs::file_walker_errors` | MATCH | Invalid glob patterns and callback errors are asserted. |
| `internal/aghos/filewalker_internal_test.go::TestWalkerFunc_CheckFile` non-existing path, ignored directory, open error | `agh-os/src/fs.rs::tests::check_file`; `agh-os/tests/go.rs::file_walker_errors` | PARTIAL | Rust checks missing paths, directories, a not-a-directory open error, and callback errors. It does not inject the Go test's arbitrary `errFSOpen` from `fs.FS::Open`. These `aghos` tests belong to `agh-os`, not `agh-sys`. |
| `internal/ossvc/defaultmanager_internal_test.go::TestManager_RunInitdCommand` | `agh-sys/tests/go.rs::run_initd_command` | MATCH | Init script command path and arguments are asserted. |
| `TestManager_Status` | `agh-sys/tests/go.rs::status` | PARTIAL | Not installed, command error, running, stopped, and restart-on-fail are covered. Go's `invalid_status` case cannot be represented by Rust's closed `Status` enum and is explicitly excluded. |
| `TestManager_Status_unixSystemV` | `agh-sys/tests/go.rs::status_unix_system_v` | MATCH | Init-script success/error fallback is represented. |
| `TestManager_Install`, `TestManager_Install_unixSystemV` | `agh-sys/tests/go.rs::install`; `agh-sys/tests/go.rs::sysv_service` | MATCH | Manager install errors and the System V registration wrapper are covered by separate tests. |
| `TestManager_Restart` | `agh-sys/tests/go.rs::restart` | MATCH | Both normal and System V init-script fallback cases are represented. |
| `TestManager_Stop` | `agh-sys/tests/go.rs::stop` | MATCH | Both normal and System V init-script fallback cases are represented. |
| `TestManager_Uninstall`, `TestManager_Uninstall_openWrt` | `agh-sys/tests/go.rs::uninstall` | MATCH | Stop-before-uninstall, failure handling, and OpenWrt disable command are represented. |
| `internal/ossvc/service_linux_internal_test.go::TestSysvService_Install`, `TestSysvService_Uninstall` | `agh-sys/tests/go.rs::sysv_service` | MATCH | `update-rc.d` success and failure paths are asserted with a fake runner. |
| `TestSystemdService_Status`, `TestSystemdService_Status_cmdError` | `agh-sys/tests/go.rs::systemd_service_status`; `systemd_service_status_command_error` | MATCH | State mapping, malformed output, and command failure are represented. |
| `internal/ossvc/config_test.go::TestConfigureServiceOptions` | No direct Rust test | NOT APPLICABLE | The tested `SvcInfo` option is not consumed by AdGuard's custom templates. Linux template settings are encoded directly in `agh-sys/src/ossvc/templates.rs`; the service oracle exercises rendered output. |
| `internal/ossvc/service_darwin_internal_test.go::TestDarwinService_Status`, `TestDarwinService_Status_notInstalled` | None | UNSUPPORTED | Darwin service management is outside the Linux-only crate. |
| `internal/ossvc/service_openbsd_internal_test.go::TestOpenbsdSystem`, `TestOpenbsdRunComService`, `TestOpenbsdRunComService_Status` | None | UNSUPPORTED | OpenBSD run-com/service behavior is outside the Linux-only crate. FreeBSD and Windows service files are also not ported. |
| Service install/uninstall/start/stop/restart/status and generated scripts across Linux init systems | `agh-sys/tests/service.rs::services_same_as_go`; direct cases in `agh-sys/tests/go.rs` | ENVIRONMENT-BOUND | Differential test invokes the Go oracle under `rootlesskit unshare -nm`; prior integrated workspace test passed using a temporary adapter to `unshare -Urnm`, with no skip flag. `tests/cases/svc.txt` has no fixed scenarios. Default differential fuzz duration is 4 seconds; no 600-second or one-hour service run is recorded. OpenWrt-generated scripts intentionally avoid shell metacharacters in random inputs because the scenario executes `enable` (`service.rs` around `random_svc`). |
| `internal/ossvc/manager_unix.go::getPIDFromFile` behavior (no direct Go test function) | `agh-sys/tests/oracle.rs::same_as_go` (`pidfile`); `agh-sys/tests/reload.rs::reload_signals`, `reload_send_errors`, `reload_without_pid_file` | MATCH | PID parsing and lookup are compared through the local Go oracle. Signal delivery uses a fake sink; no real SIGHUP is sent. |
| `internal/permcheck` (`Check`, `NeedsMigration`, `Migrate`; no Go `_test.go` file) | `agh-sys/tests/oracle.rs::same_as_go` (`perm`) | MATCH | The oracle invokes the actual Go functions and compares logs, migration decision, and resulting modes on generated local trees. Permission-denied chmod is exercised only using `/proc/self/status`; broader real permission failures remain environment-bound. |
| `internal/ossvc` `parseSystemctlShow` behavior (no direct Go test function) | `agh-sys/tests/oracle.rs::same_as_go` (`show`); `agh-sys/tests/go.rs::systemd_service_status` | MATCH | Fixed and generated `systemctl show` text is compared; malformed fields and state mapping have direct cases. |
| `internal/updater/check_test.go::TestUpdater_VersionInfo`, `TestUpdater_VersionInfo_others` | `agh-sys/tests/oracle.rs::same_as_go` (`version`); `agh-sys/src/updater.rs::VERSION_RESPONSE` | PARTIAL | The disabled `/control/version.json` response is compared. Version fetching, caching, platform download selection, and update availability are not implemented under ADR-007. |
| `internal/updater/updater_test.go::TestUpdater_Update`, `internal/updater/updater_internal_test.go::TestUpdater_internal` | None | NOT APPLICABLE | Download, archive extraction, backup, and binary replacement are disabled under ADR-007 because official releases remain Go binaries. |
| `/control/update` and `--update` disabled messages | Constants `UPDATE_NOT_ALLOWED` and `UPDATE_REFUSED`; no `agh-sys` oracle case | PARTIAL | The constants exist, but this crate has no consumer test for either response. Scope 12 must compare the HTTP response and CLI behavior against Go. |

## Recorded validation and open gates

- `rust/REPORT.md` records an integrated `cargo test --workspace` pass at
  `dd9f4b08`: 236 passed, 1 ignored, using a temporary PATH adapter from
  `rootlesskit unshare -nm` to `unshare -Urnm`, with no skip flag. This is
  historical integrated evidence, not a fresh run for this documentation
  change.
- The recorded 600-second command at `0b6aad94` was
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-os -p agh-sys
  --test oracle`. `agh-sys` reported 4 fixed cases, 602,262 generated cases,
  0 differences, 600.46 seconds. It exercises `perm`, `show`, `pidfile`, and
  `version`; it does **not** run the separate `services_same_as_go` target.
- The ordinary `services_same_as_go` duration is four seconds unless
  `AGH_FUZZ_SECS` is set; its `20` argument is batch size, not duration. A
  separate 600-second service campaign and the final one-hour-per-parser
  campaign remain unproven.
- This audit did not run Cargo. No current `agh-sys` evidence was found in the
  handoff/report for `cargo fmt --check`, clippy with `-D warnings`, or the
  aarch64 target. These gates remain to be verified.
