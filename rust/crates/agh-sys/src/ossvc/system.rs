use std::fs;
use std::sync::LazyLock;

use agh_base::Error;
use agh_base::quote::quote;
use agh_os::exec::Command;
use agh_os::log::{self, Logger};
use regex::bytes::Regex;

use super::Host;
use super::service::{
    InitService, LinuxService, Service, ServiceConfig, SystemdService, SysvService,
};

/// The init system of the machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitSystem {
    /// systemd.
    Systemd,
    /// Upstart.
    Upstart,
    /// `OpenRC`.
    OpenRc,
    /// An `rcS` script.
    Rcs,
    /// procd of `OpenWrt`.
    Procd,
    /// System V, which is also what is assumed when nothing else is found.
    SystemV,
}

impl InitSystem {
    /// The name in the log.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Systemd => "linux-systemd",
            Self::Upstart => "linux-upstart",
            Self::OpenRc => "linux-openrc",
            Self::Rcs => "linux-rcs",
            Self::Procd => "linux-procd",
            Self::SystemV => "unix-systemv",
        }
    }

    /// Finds the init system, in the order of the original.
    pub async fn detect(host: &Host) -> Self {
        if is_systemd(host) {
            Self::Systemd
        } else if is_upstart(host).await {
            Self::Upstart
        } else if is_openrc(host) {
            Self::OpenRc
        } else if is_rcs(host) {
            Self::Rcs
        } else if host.has_program("procd") {
            Self::Procd
        } else {
            Self::SystemV
        }
    }
}

fn is_systemd(host: &Host) -> bool {
    if host.has_program("rpm-ostree") || host.exists("/run/systemd/system") {
        return true;
    }

    host.has_program("systemctl")
        && fs::read(host.file("/proc/1/comm")).is_ok_and(|comm| {
            let is_space = |b: &u8| matches!(b, b' ' | b'\r' | b'\n');
            let start = comm.iter().position(|b| !is_space(b)).unwrap_or(comm.len());
            let end = comm.iter().rposition(|b| !is_space(b)).map_or(0, |i| i + 1);

            comm.get(start..end) == Some(b"systemd")
        })
}

async fn is_upstart(host: &Host) -> bool {
    if host.exists("/sbin/upstart-udev-bridge") {
        return true;
    }
    if !host.exists("/sbin/initctl") {
        return false;
    }

    let done = host
        .runner
        .run(&Command::new("/sbin/initctl", ["--version"]))
        .await;

    done.result.is_ok()
        && done
            .stdout
            .windows(b"initctl (upstart".len())
            .any(|w| w == b"initctl (upstart")
}

/// Reports whether `/etc/inittab` has a match.
fn inittab_matches(host: &Host, re: &Regex) -> bool {
    fs::read(host.file("/etc/inittab")).is_ok_and(|data| re.is_match(&data))
}

#[expect(clippy::unwrap_used, reason = "the pattern is constant")]
fn is_openrc(host: &Host) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("::sysinit:.*openrc.*sysinit").unwrap());

    host.has_program("openrc-init") || inittab_matches(host, &RE)
}

#[expect(clippy::unwrap_used, reason = "the pattern is constant")]
fn is_rcs(host: &Host) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new("::sysinit:.*rcS").unwrap());

    host.exists("/etc/init.d/rcS") && !host.has_program("service") && inittab_matches(host, &RE)
}

/// Makes the services of one kind of system.
pub trait ServiceSystem: Send + Sync {
    /// The service that it makes.
    type Service: Service;

    /// The name of the system.
    fn name(&self) -> &str;

    /// Returns the service with the given settings.
    fn service(&self, conf: ServiceConfig) -> Result<Self::Service, Error>;
}

/// The init system of a Linux machine with the changes that AdGuard Home makes
/// to the services of systemd and System V.
#[derive(Clone)]
pub struct LinuxSystem {
    host: Host,
    kind: InitSystem,
    is_openwrt: bool,
}

impl LinuxSystem {
    /// Finds the init system of `host`.
    pub async fn choose(l: &Logger, host: Host) -> Self {
        let kind = InitSystem::detect(&host).await;
        let is_openwrt = agh_os::os::is_openwrt_at(&host.root);
        match kind {
            // System V is also the answer when nothing is known, and OpenWrt
            // must not run update-rc.d.
            InitSystem::SystemV if !is_openwrt => {
                log::debug!(l, "using custom SysV system");
            }
            InitSystem::Systemd => log::debug!(l, "using custom systemd system"),
            _ => {
                log::debug!(l, "using default system", "system_description" => kind.name());
            }
        }

        Self {
            host,
            kind,
            is_openwrt,
        }
    }

    /// The init system.
    pub const fn kind(&self) -> InitSystem {
        self.kind
    }

    /// Reports whether this is `OpenWrt`.
    pub const fn is_openwrt(&self) -> bool {
        self.is_openwrt
    }

    /// What the system sees of the machine.
    pub const fn host(&self) -> &Host {
        &self.host
    }
}

impl ServiceSystem for LinuxSystem {
    type Service = LinuxService;

    fn name(&self) -> &str {
        self.kind.name()
    }

    fn service(&self, conf: ServiceConfig) -> Result<LinuxService, Error> {
        if conf.name.is_empty() {
            return Err(Error::msg("Config.Name field is required."));
        }

        let name = conf.name.clone();
        let inner = InitService::new(self.kind, self.host.clone(), conf);

        Ok(match self.kind {
            InitSystem::SystemV if !self.is_openwrt => LinuxService::Sysv(SysvService {
                inner,
                runner: self.host.runner.clone(),
                name,
            }),
            InitSystem::Systemd => LinuxService::Systemd(SystemdService {
                inner,
                runner: self.host.runner.clone(),
                unit_name: format!("{name}.service"),
            }),
            _ => LinuxService::Plain(inner),
        })
    }
}

/// The error of a command that could not be run, or of one that failed, in the
/// words of the service library.
pub(super) fn command_error(path: &str, err: Error) -> Error {
    if let Some(exit) = err.find::<agh_os::exec::ExitError>() {
        return Error::new(*exit);
    }

    let text = err.to_string();
    let text = text.strip_prefix("starting: ").unwrap_or(&text);

    Error::wrap(format!("{} failed: {text}", quote(path)), err.clone())
}
