//! Management of the system service: `internal/ossvc` together with the parts
//! of `github.com/kardianos/service` that it uses on Linux.

mod host;
mod manager;
mod service;
mod system;
mod templates;

pub use host::{Host, HostRunner, SendHup};
pub use manager::{Action, Manager, reload_pid};
pub use service::{
    ERR_NOT_INSTALLED, InitService, LinuxService, Service, ServiceConfig, SystemdService,
    SysvService, UnitState, parse_systemctl_show,
};
pub use system::{InitSystem, LinuxSystem, ServiceSystem};

/// The state of a service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// The service is not installed.
    NotInstalled,
    /// The service is stopped.
    Stopped,
    /// The service is running.
    Running,
    /// The service is restarting after a failed start.
    RestartOnFail,
}

impl Status {
    /// The name of the state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not installed",
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::RestartOnFail => "restart on fail",
        }
    }
}
