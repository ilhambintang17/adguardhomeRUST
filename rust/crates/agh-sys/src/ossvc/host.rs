use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;

use agh_base::quote::quote;
use agh_base::{Error, ResultExt as _, Sentinel};
use agh_os::errno::PathError;
use agh_os::exec::{
    Command, CommandRunner, ExitError, FakeRunner, Finished, RunFuture, SystemRunner,
};

/// The commands of the service manager.
pub trait HostRunner: CommandRunner {
    /// Runs a command whose output isn't needed, and returns when it exits, even
    /// if a process that it has left behind still holds its streams.
    fn run_to_exit<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        self.run(cmd)
    }
}

impl HostRunner for FakeRunner {}

impl HostRunner for SystemRunner {
    fn run_to_exit<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        Box::pin(async move {
            Finished {
                result: run_to_exit(cmd).await,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }
        })
    }
}

/// Like the `run` of the service library: the standard output is dropped, and
/// the pipe of the standard error stream is never read.
async fn run_to_exit(cmd: &Command) -> Result<(), Error> {
    let path = if cmd.path.contains('/') {
        PathBuf::from(&cmd.path)
    } else {
        let search_path = std::env::var_os("PATH").unwrap_or_default();

        find_program(&search_path, &cmd.path)
            .ok_or_else(|| {
                Error::from(Sentinel::new("executable file not found in $PATH"))
                    .context(format_args!("exec: {}", quote(&cmd.path)))
            })
            .context("starting")?
    };
    let mut child = tokio::process::Command::new(&path)
        .arg0(&cmd.path)
        .args(&cmd.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| Error::from(PathError::new("fork/exec", &path, err)))
        .context("starting")?;
    // Held until the exit, so that writing to it doesn't kill the command.
    let _stderr = child.stderr.take();
    let status = child
        .wait()
        .await
        .map_err(|err| Error::from(agh_os::errno::SystemError(err)))
        .context("running")?;

    exit_error(status).map_or(Ok(()), |err| Err(Error::new(err)).context("running"))
}

fn exit_error(status: ExitStatus) -> Option<ExitError> {
    if status.success() {
        return None;
    }

    Some(match status.signal() {
        Some(number) => ExitError::Signal {
            number,
            core_dumped: status.core_dumped(),
        },
        None => ExitError::Code(status.code().unwrap_or(-1)),
    })
}

/// `exec.LookPath`, which also refuses a program that is found relative to the
/// current directory.
fn find_program(search_path: &OsStr, name: &str) -> Option<PathBuf> {
    std::env::split_paths(search_path)
        .map(|dir| dir.join(name))
        .find(|path| {
            path.metadata()
                .is_ok_and(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
        })
        .filter(|path| path.is_absolute())
}

/// Sends `SIGHUP` to a process, with the meaning that `kill(2)` gives to zero
/// and negative numbers.
pub type SendHup = Arc<dyn Fn(i32) -> io::Result<()> + Send + Sync>;

/// What the service manager sees of the system.  Tests give it other files and
/// commands.
#[derive(Clone)]
pub struct Host {
    /// The directory that holds the files of the system, normally `/`.
    pub root: PathBuf,

    /// The directories of the programs, like `PATH`.
    pub search_path: OsString,

    /// Runs the commands.
    pub runner: Arc<dyn HostRunner>,

    /// Signals the processes.
    pub send_hup: SendHup,
}

impl Host {
    /// The machine that the program runs on.
    pub fn system() -> Self {
        Self {
            root: PathBuf::from("/"),
            search_path: std::env::var_os("PATH").unwrap_or_default(),
            runner: Arc::new(SystemRunner),
            send_hup: Arc::new(|pid| {
                let pid = nix::unistd::Pid::from_raw(pid);
                nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP)
                    .map_err(io::Error::from)
            }),
        }
    }

    /// Where the file with the absolute path `path` is.
    pub(super) fn file(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub(super) fn exists(&self, path: &str) -> bool {
        self.file(path).metadata().is_ok()
    }

    /// Reports whether `exec.LookPath` would find the program.
    pub(super) fn has_program(&self, name: &str) -> bool {
        find_program(&self.search_path, name).is_some()
    }
}
