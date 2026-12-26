use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use agh_base::strconv::atoi;
use agh_base::{Error, ResultExt as _};
use agh_os::errno::{ErrnoText, PathError};
use agh_os::exec::{CommandRunner, MAX_CMD_OUTPUT, run_with_peek};
use agh_os::log::{self, KEY_ERROR, Logger};

use super::service::{ERR_NOT_INSTALLED, Service, ServiceConfig, UnitState};
use super::system::{LinuxSystem, ServiceSystem};
use super::{Host, InitSystem, Status};

/// What [`Manager::perform`] does.
#[derive(Clone, Debug)]
pub enum Action {
    /// Registers the service.
    Install(ServiceConfig),
    /// Stops the service, if it runs, and starts it.
    Restart(String),
    /// Starts the service.
    Start(String),
    /// Stops the service.
    Stop(String),
    /// Removes the service.
    Uninstall(String),
}

impl Action {
    /// The name of the action.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Install(_) => "install",
            Self::Restart(_) => "restart",
            Self::Start(_) => "start",
            Self::Stop(_) => "stop",
            Self::Uninstall(_) => "uninstall",
        }
    }
}

/// Manages the services of the system.
pub struct Manager<S = LinuxSystem> {
    logger: Logger,
    runner: Arc<dyn CommandRunner>,
    system: S,
    is_openwrt: bool,
    is_unix_systemv: bool,
}

impl Manager<LinuxSystem> {
    /// Returns the manager for the machine that `host` describes.
    pub async fn new(logger: Logger, host: Host) -> Self {
        let runner = host.runner.clone();
        let system = LinuxSystem::choose(&logger, host).await;
        let is_openwrt = system.is_openwrt();
        let is_unix_systemv = system.kind() == InitSystem::SystemV;

        Self::with_system(logger, runner, system, is_openwrt, is_unix_systemv)
    }

    /// Makes a running service read its settings again by sending `SIGHUP` to
    /// it.
    pub async fn reload(&self, name: &str) -> Result<(), Error> {
        let pid_file = self.system.host().file(&format!("/var/run/{name}.pid"));
        let pid = reload_pid(
            &self.logger,
            &*self.runner,
            &pid_file,
            &format!("/var/run/{name}.pid"),
            name,
        )
        .await
        .context("getting pid from file")?;

        send_hup(pid).context(format_args!("sending sighup to process with pid {pid}"))
    }
}

/// Sends `SIGHUP` like Go's `os.Process.Signal`, also with its handling of
/// numbers that are no process.
fn send_hup(pid: i64) -> Result<(), Error> {
    match pid {
        -1 => return Err(Error::msg("os: process already released")),
        0 => return Err(Error::msg("os: process not initialized")),
        _ => {}
    }

    // The kernel takes the low 32 bits.
    let target = nix::unistd::Pid::from_raw(pid as i32);
    nix::sys::signal::kill(target, nix::sys::signal::Signal::SIGHUP).map_err(|err| {
        if err == nix::errno::Errno::ESRCH {
            Error::msg("os: process already finished")
        } else {
            Error::msg(format!("{}", ErrnoText(&io::Error::from(err))))
        }
    })
}

/// Returns the PID from the file of the service at `file`, which is shown as
/// `shown`.  Without the file it looks for a process called `name`.
pub async fn reload_pid(
    l: &Logger,
    runner: &dyn CommandRunner,
    file: &std::path::Path,
    shown: &str,
    name: &str,
) -> Result<i64, Error> {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let own = i64::from(std::process::id());

            return agh_os::os::pid_by_command(l, runner, name, &[own])
                .await
                .context("finding process");
        }
        Err(err) => {
            // Go reads a directory after opening it.
            let op = if err.kind() == io::ErrorKind::IsADirectory {
                "read"
            } else {
                "open"
            };
            let err = Error::from(PathError::new(op, PathBuf::from(shown), err));

            return Err(err).context("reading service pid file");
        }
    };

    let line = data.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = trim_space(line);

    atoi(line).map_err(Error::new).context(format_args!(
        "parsing pid from {}",
        agh_base::quote::quote(shown)
    ))
}

/// Go's `bytes.TrimSpace`.
fn trim_space(mut s: &[u8]) -> &[u8] {
    loop {
        let trimmed = s
            .utf8_chunks()
            .next()
            .and_then(|c| c.valid().chars().next())
            .filter(|c| c.is_whitespace());
        match trimmed {
            Some(c) => s = &s[c.len_utf8()..],
            None => break,
        }
    }

    loop {
        // The last character starts at most four bytes before the end.
        let last = (1..=s.len().min(4)).find_map(|n| {
            let c = std::str::from_utf8(&s[s.len() - n..])
                .ok()?
                .chars()
                .next()?;

            Some((c, n))
        });
        match last {
            Some((c, n)) if c.is_whitespace() => s = &s[..s.len() - n],
            _ => return s,
        }
    }
}

impl<S: ServiceSystem> Manager<S> {
    /// Returns a manager with its parts given.
    pub const fn with_system(
        logger: Logger,
        runner: Arc<dyn CommandRunner>,
        system: S,
        is_openwrt: bool,
        is_unix_systemv: bool,
    ) -> Self {
        Self {
            logger,
            runner,
            system,
            is_openwrt,
            is_unix_systemv,
        }
    }

    /// Performs the action.
    pub async fn perform(&self, action: &Action) -> Result<(), Error> {
        match action {
            Action::Install(conf) => self.install(conf).await,
            Action::Restart(name) => self.restart(name).await,
            Action::Start(name) => self.start(name).await,
            Action::Stop(name) => self.stop(name).await,
            Action::Uninstall(name) => self.uninstall(name).await,
        }?;

        log::debug!(
            self.logger,
            "performed service action",
            "action" => action.name(),
            "system" => self.system.name(),
        );

        Ok(())
    }

    fn named(&self, name: &str) -> Result<S::Service, Error> {
        let conf = ServiceConfig {
            name: name.to_owned(),
            ..ServiceConfig::default()
        };

        self.system.service(conf).context("creating service")
    }

    /// Returns the state of the service.
    pub async fn status(&self, name: &str) -> Result<Status, Error> {
        log::info!(self.logger, "getting service status", "name" => name);

        let res = self.named(name)?.status().await;
        let res = match res {
            Err(err) if self.is_unix_systemv => {
                log::debug!(self.logger, "got error from status request", KEY_ERROR => %err);

                // A failed init script means a stopped service.
                return Ok(match self.run_initd(name, "status").await {
                    Ok(()) => Status::Running,
                    Err(err) => {
                        log::debug!(self.logger, "got error from init.d command", KEY_ERROR => %err);

                        Status::Stopped
                    }
                });
            }
            res => res,
        };

        match res {
            Ok(UnitState::Running) => Ok(Status::Running),
            Ok(UnitState::Stopped) => Ok(Status::Stopped),
            Ok(UnitState::RestartOnFail) => Ok(Status::RestartOnFail),
            Err(err) if err.is(ERR_NOT_INSTALLED) => Ok(Status::NotInstalled),
            Err(err) => Err(err).context("getting service status"),
        }
    }

    async fn install(&self, conf: &ServiceConfig) -> Result<(), Error> {
        log::info!(self.logger, "installing service", "name" => conf.name.as_str());

        let s = self
            .system
            .service(conf.clone())
            .context("creating service")?;
        s.install().await.context("installing service")?;

        // Without this the service doesn't start at boot.
        if self.is_openwrt {
            self.run_initd(&conf.name, "enable")
                .await
                .context("enabling service on openwrt")?;
        }

        Ok(())
    }

    /// Tries the init script after a failure on System V.
    async fn or_initd(
        &self,
        res: Result<(), Error>,
        name: &str,
        action: &str,
        doing: &str,
    ) -> Result<(), Error> {
        match res {
            Err(err) if self.is_unix_systemv => match self.run_initd(name, action).await {
                // The error stays even if the script succeeds.
                Ok(()) => Err(err),
                Err(initd) => Err(Error::wrap_many(
                    format!("{err} ({doing} via init.d: {initd})"),
                    vec![err, initd],
                )),
            },
            res => res,
        }
    }

    async fn restart(&self, name: &str) -> Result<(), Error> {
        log::info!(self.logger, "restarting service", "name" => name);

        let res = self.named(name)?.restart().await;

        self.or_initd(res, name, "restart", "restarting").await
    }

    async fn start(&self, name: &str) -> Result<(), Error> {
        log::info!(self.logger, "starting service", "name" => name);

        let res = self.named(name)?.start().await;

        self.or_initd(res, name, "start", "starting").await
    }

    async fn stop(&self, name: &str) -> Result<(), Error> {
        log::info!(self.logger, "stopping service", "name" => name);

        let res = self.named(name)?.stop().await;

        self.or_initd(res, name, "stop", "stopping").await
    }

    async fn uninstall(&self, name: &str) -> Result<(), Error> {
        log::info!(self.logger, "uninstalling service", "name" => name);

        // This removes the links, so it has to come first.
        if self.is_openwrt {
            self.run_initd(name, "disable")
                .await
                .context("disabling service on openwrt")?;
        }

        let s = self.named(name)?;
        if let Err(err) = s.stop().await {
            log::debug!(self.logger, "stopping service", KEY_ERROR => %err);
        }

        s.uninstall().await.context("uninstalling service")
    }

    async fn run_initd(&self, name: &str, action: &str) -> Result<(), Error> {
        let path = format!("/etc/init.d/{name}");

        run_with_peek(&*self.runner, MAX_CMD_OUTPUT, &path, &[action]).await
    }
}
