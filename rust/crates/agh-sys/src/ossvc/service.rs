use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::future::Future;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use agh_base::quote::quote;
use agh_base::strconv::atoi;
use agh_base::{Error, ResultExt as _, Sentinel};
use agh_os::errno::{ErrnoText, PathError};
use agh_os::exec::{Command, CommandRunner, MAX_CMD_OUTPUT, exit_code, run_with_peek};
use regex::bytes::Regex;

use super::Host;
use super::system::{InitSystem, command_error};
use super::templates::{self, Data, Script};

/// The service is not installed.
pub const ERR_NOT_INSTALLED: Sentinel = Sentinel::new("the service is not installed");

/// The state of an installed service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitState {
    /// The service is running.
    Running,
    /// The service is stopped.
    Stopped,
    /// The service is restarting after a failed start.
    RestartOnFail,
}

/// The settings of a service.
#[derive(Clone, Debug, Default)]
pub struct ServiceConfig {
    /// The name of the service.
    pub name: String,
    /// The name that people see.
    pub display_name: String,
    /// What the service does.
    pub description: String,
    /// The directory the service starts in.
    pub working_directory: PathBuf,
    /// The arguments of the program.
    pub arguments: Vec<OsString>,
    /// The program.  `None` is the running one.
    pub executable: Option<PathBuf>,
}

/// A service of the system.
pub trait Service: Send + Sync {
    /// Registers the service.
    fn install(&self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Removes the service.
    fn uninstall(&self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Starts the service.
    fn start(&self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Stops the service.
    fn stop(&self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Stops and starts the service.
    fn restart(&self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Returns the state.  A missing service is [`ERR_NOT_INSTALLED`].
    fn status(&self) -> impl Future<Output = Result<UnitState, Error>> + Send;
}

/// The result of a command whose output is needed.
struct Output {
    code: i32,
    stdout: Vec<u8>,
    err: Option<Error>,
}

/// A service as `github.com/kardianos/service` handles it.
#[derive(Clone)]
pub struct InitService {
    kind: InitSystem,
    host: Host,
    conf: ServiceConfig,
}

impl InitService {
    pub(super) const fn new(kind: InitSystem, host: Host, conf: ServiceConfig) -> Self {
        Self { kind, host, conf }
    }

    async fn output(&self, path: &str, args: &[&str]) -> Output {
        let done = self
            .host
            .runner
            .run(&Command::new(path, args.iter().copied()))
            .await;
        let (code, err) = match done.result {
            Ok(()) => (0, None),
            Err(err) => (exit_code(&err).unwrap_or(0), Some(command_error(path, err))),
        };

        Output {
            code,
            stdout: done.stdout,
            err,
        }
    }

    /// Runs a command whose output isn't needed.
    async fn run(&self, path: &str, args: &[&str]) -> Result<(), Error> {
        let cmd = Command::new(path, args.iter().copied());
        let done = self.host.runner.run_to_exit(&cmd).await;

        done.result.map_err(|err| command_error(path, err))
    }

    fn unit_name(&self) -> String {
        format!("{}.service", self.conf.name)
    }

    /// The path of the file that describes the service.
    fn config_path(&self) -> String {
        match self.kind {
            InitSystem::Systemd => format!("/etc/systemd/system/{}", self.unit_name()),
            InitSystem::Upstart => format!("/etc/init/{}.conf", self.conf.name),
            _ => self.script_path(),
        }
    }

    fn script_path(&self) -> String {
        format!("/etc/init.d/{}", self.conf.name)
    }

    fn executable(&self) -> Result<PathBuf, Error> {
        match &self.conf.executable {
            Some(path) => {
                std::path::absolute(path).map_err(|err| Error::msg(format!("{}", ErrnoText(&err))))
            }
            None => {
                std::env::current_exe().map_err(|err| Error::msg(format!("{}", ErrnoText(&err))))
            }
        }
    }

    async fn systemd_has_output_file_support(&self) -> bool {
        static RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new("systemd ([0-9]+)").ok());

        let out = self.output("systemctl", &["--version"]).await;
        let version = out.err.is_none().then(|| {
            let group = RE.as_ref()?.captures(&out.stdout)?.get(1)?;

            atoi(group.as_bytes()).ok()
        });

        // An unknown version is assumed to be a new one.
        version.flatten().is_none_or(|v| v >= 236)
    }

    /// Whether the version of upstart is newer than `max`.  An unknown version
    /// is.
    async fn upstart_newer_than(&self, max: [i64; 3]) -> bool {
        static RE: LazyLock<Option<Regex>> =
            LazyLock::new(|| Regex::new(r"(?-u)initctl \(upstart (\d+.\d+.\d+)\)").ok());

        let out = self.output("/sbin/initctl", &["--version"]).await;
        if out.err.is_some() {
            return true;
        }

        let version = || {
            let group = RE.as_ref()?.captures(&out.stdout)?.get(1)?;
            let mut version = [0; 3];
            for (i, part) in group.as_bytes().split(|&b| b == b'.').enumerate() {
                *version.get_mut(i)? = atoi(part).ok()?;
            }

            Some(version)
        };

        version().is_none_or(|v| v > max)
    }

    /// Creates the file of the service and fills it.
    async fn write_script(&self, path: &str) -> Result<(), Error> {
        let file = self.host.file(path);
        let open_err = |err| Error::from(PathError::new("open", path, err));
        let mut f = if self.kind == InitSystem::Systemd {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o644)
                .open(&file)
                .map_err(open_err)?
        } else {
            File::create(&file).map_err(open_err)?
        };

        // OpenRC makes the file executable before it knows the program.
        if self.kind == InitSystem::OpenRc {
            chmod_script(&self.host, path)?;
        }

        let executable = self.executable()?;
        let mut data = Data {
            conf: &self.conf,
            executable: &executable,
            has_output_file_support: false,
            has_kill_stanza: false,
            has_set_uid_stanza: false,
        };
        let script = match self.kind {
            InitSystem::Systemd => {
                data.has_output_file_support = self.systemd_has_output_file_support().await;

                Script::Systemd
            }
            InitSystem::Upstart => {
                data.has_kill_stanza = self.upstart_newer_than([0, 6, 5]).await;
                data.has_set_uid_stanza = self.upstart_newer_than([1, 4, 0]).await;

                Script::Upstart
            }
            InitSystem::OpenRc => Script::OpenRc,
            InitSystem::Rcs => Script::Rcs,
            InitSystem::Procd | InitSystem::SystemV => {
                if agh_os::os::is_openwrt_at(&self.host.root) {
                    Script::OpenWrt
                } else {
                    Script::Sysv
                }
            }
        };

        f.write_all(&templates::render(script, &data))
            .map_err(|err| PathError::new("write", path, err).into())
    }

    fn symlink(&self, target: &str, link: &str) -> Result<(), Error> {
        symlink(target, self.host.file(link))
            .map_err(|err| Error::msg(format!("symlink {target} {link}: {}", ErrnoText(&err))))
    }

    fn remove(&self, path: &str) -> Result<(), Error> {
        let file = self.host.file(path);
        // Go's `os.Remove` also removes empty directories.
        let res = fs::remove_file(&file).or_else(|err| match fs::remove_dir(&file) {
            Ok(()) => Ok(()),
            Err(dir_err) if dir_err.kind() == io::ErrorKind::NotADirectory => Err(err),
            Err(dir_err) => Err(dir_err),
        });

        res.map_err(|err| PathError::new("remove", path, err).into())
    }
}

fn chmod_script(host: &Host, path: &str) -> Result<(), Error> {
    fs::set_permissions(host.file(path), Permissions::from_mode(0o755))
        .map_err(|err| PathError::new("chmod", path, err).into())
}

impl Service for InitService {
    async fn install(&self) -> Result<(), Error> {
        let path = self.config_path();
        if self.host.exists(&path) {
            return Err(Error::msg(if self.kind == InitSystem::Procd {
                format!("init already exists: {}", quote(&path))
            } else {
                format!("Init already exists: {path}")
            }));
        }

        self.write_script(&path).await?;

        let name = &self.conf.name;
        match self.kind {
            InitSystem::Systemd => {
                self.run("systemctl", &["enable", &self.unit_name()])
                    .await?;
                self.run("systemctl", &["daemon-reload"]).await
            }
            InitSystem::Upstart => Ok(()),
            InitSystem::OpenRc => self.run("rc-update", &["add", name]).await,
            InitSystem::Rcs => {
                chmod_script(&self.host, &path)?;
                self.symlink(&path, &format!("/etc/rc.d/S50{name}"))
            }
            InitSystem::Procd => {
                chmod_script(&self.host, &path)?;
                self.symlink(&path, &format!("/etc/rc.d/S50{name}"))?;
                self.symlink(&path, &format!("/etc/rc.d/K02{name}"))
            }
            InitSystem::SystemV => {
                chmod_script(&self.host, &path)?;
                // Missing directories of run levels are not an error.
                for level in ["2", "3", "4", "5"] {
                    let _ = self.symlink(&path, &format!("/etc/rc{level}.d/S50{name}"));
                }
                for level in ["0", "1", "6"] {
                    let _ = self.symlink(&path, &format!("/etc/rc{level}.d/K02{name}"));
                }

                Ok(())
            }
        }
    }

    async fn uninstall(&self) -> Result<(), Error> {
        let path = self.config_path();
        let name = &self.conf.name;
        match self.kind {
            InitSystem::Systemd => {
                self.run("systemctl", &["disable", &self.unit_name()])
                    .await?;
                self.remove(&path)?;
                self.run("systemctl", &["daemon-reload"]).await
            }
            InitSystem::OpenRc => {
                self.remove(&path)?;
                self.run("rc-update", &["delete", name]).await
            }
            InitSystem::Rcs => {
                self.remove(&path)?;
                self.remove(&format!("/etc/rc.d/S50{name}"))
            }
            InitSystem::Procd => {
                self.run(&self.script_path(), &["disable"]).await?;
                self.remove(&path)
            }
            InitSystem::Upstart | InitSystem::SystemV => self.remove(&path),
        }
    }

    async fn start(&self) -> Result<(), Error> {
        let name = &self.conf.name;
        match self.kind {
            InitSystem::Systemd => self.run("systemctl", &["start", &self.unit_name()]).await,
            InitSystem::Upstart => self.run("initctl", &["start", name]).await,
            InitSystem::OpenRc => self.run("rc-service", &[name, "start"]).await,
            InitSystem::Rcs | InitSystem::Procd => self.run(&self.script_path(), &["start"]).await,
            InitSystem::SystemV => self.run("service", &[name, "start"]).await,
        }
    }

    async fn stop(&self) -> Result<(), Error> {
        let name = &self.conf.name;
        match self.kind {
            InitSystem::Systemd => self.run("systemctl", &["stop", &self.unit_name()]).await,
            InitSystem::Upstart => self.run("initctl", &["stop", name]).await,
            InitSystem::OpenRc => self.run("rc-service", &[name, "stop"]).await,
            InitSystem::Rcs | InitSystem::Procd => self.run(&self.script_path(), &["stop"]).await,
            InitSystem::SystemV => self.run("service", &[name, "stop"]).await,
        }
    }

    async fn restart(&self) -> Result<(), Error> {
        match self.kind {
            InitSystem::Systemd => self.run("systemctl", &["restart", &self.unit_name()]).await,
            InitSystem::Upstart => self.run("initctl", &["restart", &self.conf.name]).await,
            InitSystem::OpenRc | InitSystem::Rcs | InitSystem::Procd | InitSystem::SystemV => {
                self.stop().await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
                self.start().await
            }
        }
    }

    async fn status(&self) -> Result<UnitState, Error> {
        let name = self.conf.name.as_str();
        let not_installed = || Error::from(ERR_NOT_INSTALLED);
        let by_prefix = |out: &[u8], running: &str, stopped: &str| {
            if out.starts_with(running.as_bytes()) {
                Ok(UnitState::Running)
            } else if out.starts_with(stopped.as_bytes()) {
                Ok(UnitState::Stopped)
            } else {
                Err(not_installed())
            }
        };

        match self.kind {
            // AdGuard Home always replaces this with `systemctl show`.
            InitSystem::Systemd => {
                SystemdService {
                    inner: self.clone(),
                    runner: self.host.runner.clone(),
                    unit_name: self.unit_name(),
                }
                .show()
                .await
            }
            InitSystem::Upstart => {
                let out = self.output("initctl", &["status", name]).await;
                if let Some(err) = out.err.filter(|_| out.code == 0) {
                    return Err(err);
                }

                by_prefix(
                    &out.stdout,
                    &format!("{name} start/running"),
                    &format!("{name} stop/waiting"),
                )
            }
            InitSystem::OpenRc => {
                let out = self.output("rc-service", &[name, "status"]).await;
                let Some(err) = out.err else {
                    return Ok(UnitState::Running);
                };
                if err.find::<agh_os::exec::ExitError>().is_none() {
                    return Err(err);
                }

                match out.code {
                    1 => Err(err),
                    2 => Err(not_installed()),
                    3 => Ok(UnitState::Stopped),
                    _ => Err(Error::msg(format!(
                        "unknown error: {} - {err}",
                        String::from_utf8_lossy(&out.stdout)
                    ))),
                }
            }
            InitSystem::Procd => {
                let out = self.output(&self.script_path(), &["status"]).await;
                if let Some(err) = out.err
                    && err.to_string() != "exit status 3"
                {
                    return Err(err);
                }

                by_prefix(&out.stdout, "running", "inactive")
            }
            InitSystem::Rcs => {
                let out = self.output(&self.script_path(), &["status"]).await;
                out.err.map_or(Ok(()), Err)?;

                by_prefix(&out.stdout, "Running", "Stopped")
            }
            InitSystem::SystemV => {
                let out = self.output("service", &[name, "status"]).await;
                out.err.map_or(Ok(()), Err)?;

                by_prefix(&out.stdout, "Running", "Stopped")
            }
        }
    }
}

/// A System V service that also registers itself with `update-rc.d`.
pub struct SysvService<S> {
    /// The plain service.
    pub inner: S,
    /// Runs `update-rc.d`.
    pub runner: Arc<dyn CommandRunner>,
    /// The name of the service.
    pub name: String,
}

impl<S: Service> SysvService<S> {
    async fn update_rc(&self, action: &str) -> Result<(), Error> {
        let args = [self.name.as_str(), action];

        run_with_peek(&*self.runner, MAX_CMD_OUTPUT, "update-rc.d", &args).await
    }
}

impl<S: Service> Service for SysvService<S> {
    async fn install(&self) -> Result<(), Error> {
        self.inner.install().await?;
        self.update_rc("defaults").await
    }

    async fn uninstall(&self) -> Result<(), Error> {
        self.inner.uninstall().await?;
        self.update_rc("remove").await
    }

    fn start(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.start()
    }

    fn stop(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.stop()
    }

    fn restart(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.restart()
    }

    fn status(&self) -> impl Future<Output = Result<UnitState, Error>> + Send {
        self.inner.status()
    }
}

/// A systemd service whose state is read from `systemctl show`.
pub struct SystemdService<S> {
    /// The plain service.
    pub inner: S,
    /// Runs `systemctl`.
    pub runner: Arc<dyn CommandRunner>,
    /// The name of the unit.
    pub unit_name: String,
}

impl<S: Sync> SystemdService<S> {
    async fn show(&self) -> Result<UnitState, Error> {
        let done = self
            .runner
            .run(&Command::new(
                "systemctl",
                ["show", self.unit_name.as_str()],
            ))
            .await;
        done.result.context("executing command")?;

        parse_systemctl_show(&done.stdout).context("parsing command output")
    }
}

impl<S: Service> Service for SystemdService<S> {
    fn install(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.install()
    }

    fn uninstall(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.uninstall()
    }

    fn start(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.start()
    }

    fn stop(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.stop()
    }

    fn restart(&self) -> impl Future<Output = Result<(), Error>> + Send {
        self.inner.restart()
    }

    fn status(&self) -> impl Future<Output = Result<UnitState, Error>> + Send {
        self.show()
    }
}

/// The longest line that Go's `bufio.Scanner` takes, with the line feed.
const MAX_LINE: usize = 64 * 1024;

/// Reads the output of `systemctl show`: lines of `name=value`.
pub fn parse_systemctl_show(output: &[u8]) -> Result<UnitState, Error> {
    let (mut load, mut active, mut sub): (&[u8], &[u8], &[u8]) = (b"", b"", b"");

    let mut rest = output;
    while !rest.is_empty() {
        let end = rest.iter().position(|&b| b == b'\n');
        if end.unwrap_or(rest.len()) >= MAX_LINE {
            return Err(Error::msg("bufio.Scanner: token too long"));
        }

        let line = &rest[..end.unwrap_or(rest.len())];
        rest = &rest[end.map_or(rest.len(), |i| i + 1)..];
        let line = line.strip_suffix(b"\r").unwrap_or(line);

        let Some(eq) = line.iter().position(|&b| b == b'=') else {
            return Err(Error::msg(format!(
                "unexpected line format: {}",
                quote(line)
            )));
        };
        let value = &line[eq + 1..];
        match &line[..eq] {
            b"LoadState" => load = value,
            b"ActiveState" => active = value,
            b"SubState" => sub = value,
            _ => {}
        }
    }

    if load == b"not-found" {
        Err(ERR_NOT_INSTALLED.into())
    } else if active == b"active" {
        Ok(UnitState::Running)
    } else if active == b"inactive" {
        Ok(UnitState::Stopped)
    } else if sub == b"auto-restart" {
        Ok(UnitState::RestartOnFail)
    } else {
        Err(Error::msg(format!(
            "unexpected state: LoadState={}, ActiveState={}, SubState={}",
            quote(load),
            quote(active),
            quote(sub),
        )))
    }
}

/// The service of a [`LinuxSystem`](super::LinuxSystem).
pub enum LinuxService {
    /// As the service library handles it.
    Plain(InitService),
    /// System V outside `OpenWrt`.
    Sysv(SysvService<InitService>),
    /// systemd.
    Systemd(SystemdService<InitService>),
}

macro_rules! delegate {
    ($($name:ident -> $ret:ty),*) => {
        $(
            async fn $name(&self) -> Result<$ret, Error> {
                match self {
                    Self::Plain(s) => s.$name().await,
                    Self::Sysv(s) => s.$name().await,
                    Self::Systemd(s) => s.$name().await,
                }
            }
        )*
    };
}

impl Service for LinuxService {
    delegate!(install -> (), uninstall -> (), start -> (), stop -> (), restart -> (), status -> UnitState);
}
