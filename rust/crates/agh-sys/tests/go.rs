//! The tests of `internal/ossvc`.

#![expect(
    clippy::unwrap_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

use std::sync::{Arc, Mutex};

use agh_base::{Error, Sentinel};
use agh_os::exec::{Command, CommandRunner, FakeRunner, Finished, RunFuture};
use agh_os::log::Logger;
use agh_sys::ossvc::{
    Action, ERR_NOT_INSTALLED, Manager, Service, ServiceConfig, ServiceSystem, Status,
    SystemdService, SysvService, UnitState,
};

const NAME: &str = "AdGuardHome";

/// Go's `assert.AnError`.
const AN_ERROR: Sentinel = Sentinel::new("assert.AnError general error for testing");

/// What a command of the Go tests does: it writes `body` and fails to start
/// with `err`.  All commands are recorded.
#[derive(Default)]
struct Cmd {
    body: &'static str,
    err: Option<&'static str>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl Cmd {
    fn new(body: &'static str, err: Option<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            body,
            err,
            calls: Mutex::default(),
        })
    }
}

impl CommandRunner for Cmd {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        let mut call = vec![cmd.path.clone()];
        call.extend(cmd.args.clone());
        self.calls.lock().unwrap().push(call);

        let result = self.err.map_or(Ok(()), |err| {
            let err = Error::msg(err);

            Err(Error::wrap(format!("starting: {err}"), err))
        });
        let done = Finished {
            result,
            stdout: self.body.into(),
            stderr: Vec::new(),
        };

        Box::pin(std::future::ready(done))
    }
}

type Res = Result<(), &'static str>;

/// A service whose methods do what the test says.  A method without an answer
/// fails the test.
#[derive(Clone, Default)]
struct Mock {
    install: Option<Res>,
    uninstall: Option<Res>,
    stop: Option<Res>,
    restart: Option<Res>,
    status: Option<Result<UnitState, Sentinel>>,
}

fn answer(res: Option<Res>) -> Result<(), Error> {
    res.unwrap().map_err(Error::msg)
}

impl Service for Mock {
    async fn install(&self) -> Result<(), Error> {
        answer(self.install)
    }

    async fn uninstall(&self) -> Result<(), Error> {
        answer(self.uninstall)
    }

    async fn start(&self) -> Result<(), Error> {
        answer(None)
    }

    async fn stop(&self) -> Result<(), Error> {
        answer(self.stop)
    }

    async fn restart(&self) -> Result<(), Error> {
        answer(self.restart)
    }

    async fn status(&self) -> Result<UnitState, Error> {
        self.status.unwrap().map_err(Error::from)
    }
}

impl ServiceSystem for Mock {
    type Service = Self;

    fn name(&self) -> &str {
        "testSystem"
    }

    fn service(&self, _: ServiceConfig) -> Result<Self, Error> {
        Ok(self.clone())
    }
}

fn manager(mock: Mock, cmd: Arc<Cmd>, is_openwrt: bool, is_unix_systemv: bool) -> Manager<Mock> {
    Manager::with_system(Logger::discard(), cmd, mock, is_openwrt, is_unix_systemv)
}

fn text(res: Result<(), Error>) -> String {
    res.map_or_else(|err| err.to_string(), |()| String::new())
}

fn install_action() -> Action {
    Action::Install(ServiceConfig {
        name: NAME.to_owned(),
        ..ServiceConfig::default()
    })
}

#[tokio::test]
async fn run_initd_command() {
    // The init script is what runs after a failed restart on System V.
    let cmd = Cmd::new("", None);
    let mock = Mock {
        restart: Some(Err("x")),
        ..Mock::default()
    };
    let m = manager(mock, cmd.clone(), false, true);
    let _ = m.perform(&Action::Restart(NAME.to_owned())).await;

    assert_eq!(
        *cmd.calls.lock().unwrap(),
        [["/etc/init.d/AdGuardHome", "restart"]]
    );
}

#[tokio::test]
async fn status() {
    let an_error = format!("getting service status: {AN_ERROR}");
    let cases = [
        (Err(ERR_NOT_INSTALLED), Ok(Status::NotInstalled)),
        (Err(AN_ERROR), Err(an_error.as_str())),
        (Ok(UnitState::Running), Ok(Status::Running)),
        (Ok(UnitState::Stopped), Ok(Status::Stopped)),
        (Ok(UnitState::RestartOnFail), Ok(Status::RestartOnFail)),
    ];
    for (status, want) in cases {
        let mock = Mock {
            status: Some(status),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", None), false, false);
        let got = m.status(NAME).await.map_err(|err| err.to_string());

        assert_eq!(got, want.map_err(str::to_owned));
    }
}

#[tokio::test]
async fn status_unix_system_v() {
    let cases = [(None, Status::Running), (Some("an error"), Status::Stopped)];
    for (err, want) in cases {
        let mock = Mock {
            status: Some(Err(AN_ERROR)),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", err), false, true);

        assert_eq!(m.status(NAME).await.unwrap(), want);
    }
}

#[tokio::test]
async fn install() {
    let cases = [
        (Ok(()), false, None, ""),
        (Err("boom"), false, None, "installing service: boom"),
        (Ok(()), true, None, ""),
        (Ok(()), true, Some("an error"), ""),
    ];
    for (res, is_unix_systemv, cmd_err, want) in cases {
        let mock = Mock {
            install: Some(res),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", cmd_err), false, is_unix_systemv);

        assert_eq!(text(m.perform(&install_action()).await), want);
    }
}

/// The cases of `TestManager_Restart` and `TestManager_Stop`.
const INITD_CASES: [(Res, bool, Option<&str>, &str); 4] = [
    (Ok(()), false, None, ""),
    (Err("boom"), false, None, "boom"),
    (Err("boom"), true, None, "boom"),
    (
        Err("boom"),
        true,
        Some("initd_test"),
        "boom (DOING via init.d: starting: initd_test; stderr peek: \"\"; stdout peek: \"\")",
    ),
];

#[tokio::test]
async fn restart() {
    for (res, is_unix_systemv, cmd_err, want) in INITD_CASES {
        let mock = Mock {
            restart: Some(res),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", cmd_err), false, is_unix_systemv);
        let got = m.perform(&Action::Restart(NAME.to_owned())).await;

        assert_eq!(text(got), want.replace("DOING", "restarting"));
    }
}

#[tokio::test]
async fn stop() {
    for (res, is_unix_systemv, cmd_err, want) in INITD_CASES {
        let mock = Mock {
            stop: Some(res),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", cmd_err), false, is_unix_systemv);
        let got = m.perform(&Action::Stop(NAME.to_owned())).await;

        assert_eq!(text(got), want.replace("DOING", "stopping"));
    }
}

#[tokio::test]
async fn uninstall() {
    let cases = [
        (Ok(()), Ok(()), false, None, ""),
        (
            Err("stop_test"),
            Err("boom"),
            false,
            None,
            "uninstalling service: boom",
        ),
        (
            Ok(()),
            Err("boom"),
            false,
            None,
            "uninstalling service: boom",
        ),
        (Ok(()), Ok(()), true, None, ""),
        (
            Ok(()),
            Ok(()),
            true,
            Some("boom"),
            "disabling service on openwrt: starting: boom; stderr peek: \"\"; stdout peek: \"\"",
        ),
    ];
    for (stop, uninstall, is_openwrt, cmd_err, want) in cases {
        let mock = Mock {
            stop: Some(stop),
            uninstall: Some(uninstall),
            ..Mock::default()
        };
        let m = manager(mock, Cmd::new("", cmd_err), is_openwrt, false);
        let got = m.perform(&Action::Uninstall(NAME.to_owned())).await;

        assert_eq!(text(got), want);
    }
}

#[tokio::test]
async fn sysv_service() {
    let peek = "starting: an error; stderr peek: \"\"; stdout peek: \"\"";
    let cases = [
        (Ok(()), None, ""),
        (Err("boom"), None, "boom"),
        (Ok(()), Some("an error"), peek),
    ];
    for (res, cmd_err, want) in cases {
        let service = SysvService {
            inner: Mock {
                install: Some(res),
                uninstall: Some(res),
                ..Mock::default()
            },
            runner: Cmd::new("", cmd_err),
            name: NAME.to_owned(),
        };

        assert_eq!(text(service.install().await), want);
        assert_eq!(text(service.uninstall().await), want);
    }
}

#[tokio::test]
async fn systemd_service_status() {
    let cases = [
        (
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
            Err("parsing command output: the service is not installed"),
        ),
        (
            "LoadState=loaded\nActiveState=active\nSubState=running\n",
            Ok(UnitState::Running),
        ),
        (
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n",
            Ok(UnitState::Stopped),
        ),
        (
            "LoadState=loaded\nActiveState=activating\nSubState=auto-restart\n",
            Ok(UnitState::RestartOnFail),
        ),
        (
            "LoadState=loaded\nActiveState=foo\nSubState=bar\n",
            Err(
                "parsing command output: unexpected state: LoadState=\"loaded\", \
                 ActiveState=\"foo\", SubState=\"bar\"",
            ),
        ),
        (
            "not_a_key_value_line\n",
            Err("parsing command output: unexpected line format: \"not_a_key_value_line\""),
        ),
    ];
    for (output, want) in cases {
        let service = SystemdService {
            inner: Mock::default(),
            runner: Cmd::new(output, None),
            unit_name: NAME.to_owned(),
        };
        let got = service.status().await.map_err(|err| err.to_string());

        assert_eq!(got, want.map_err(str::to_owned));
    }
}

#[tokio::test]
async fn systemd_service_status_command_error() {
    let service = SystemdService {
        inner: Mock::default(),
        runner: Arc::new(FakeRunner::for_all(agh_os::exec::FakeCommand {
            err: Some(AN_ERROR.into()),
            ..Default::default()
        })),
        unit_name: NAME.to_owned(),
    };
    let err = service.status().await.unwrap_err();

    // The fake of this workspace says "running" where the fake of Go says
    // "starting".
    assert_eq!(
        err.to_string(),
        format!("executing command: running: {AN_ERROR}")
    );
}
