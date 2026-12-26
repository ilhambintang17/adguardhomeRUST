//! Running of external commands.
//!
//! Code that runs commands takes a [`CommandRunner`], so that tests can use a
//! [`FakeRunner`] and never start real programs.

use std::fmt::{self, Display};
use std::future::Future;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};

use agh_base::quote::quote;
use agh_base::{Error, ResultExt as _, Sentinel};
use nix::unistd::{AccessFlags, eaccess};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};

use crate::errno::{PathError, SystemError};

/// The exit code of a process.
pub type ExitCode = i32;

/// The exit code for success.
pub const EXIT_SUCCESS: ExitCode = 0;

/// The exit code for a failure.
pub const EXIT_FAILURE: ExitCode = 1;

/// The exit code for bad command-line arguments.
pub const EXIT_ARGUMENT_ERROR: ExitCode = 2;

/// The limit that AdGuard Home sets for the output of most commands, in bytes.
pub const MAX_CMD_OUTPUT: usize = 64 * 1024;

const ERR_NOT_FOUND: Sentinel = Sentinel::new("executable file not found in $PATH");

const ERR_DOT: Sentinel =
    Sentinel::new("cannot run executable found relative to current directory");

/// A command to run.
#[derive(Clone, Debug, Default)]
pub struct Command {
    /// The name or the path of the program.
    pub path: String,

    /// The arguments, without the name of the program.
    pub args: Vec<String>,

    /// The data for the standard input.
    pub stdin: Vec<u8>,

    /// How many bytes to keep of the standard output and of the standard error
    /// stream each.  The rest is read and dropped.  `None` means all.
    pub max_output: Option<usize>,
}

impl Command {
    /// Creates a command with arguments and without any input.
    pub fn new<S: Into<String>>(
        path: impl Into<String>,
        args: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            path: path.into(),
            args: args.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }
}

/// The result of a command.
#[derive(Debug)]
pub struct Finished {
    /// The error if the command could not run or has failed.
    pub result: Result<(), Error>,

    /// The standard output, also of a failed command.
    pub stdout: Vec<u8>,

    /// The standard error stream, also of a failed command.
    pub stderr: Vec<u8>,
}

impl Finished {
    fn failed(err: Error) -> Self {
        Self {
            result: Err(err),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }
}

/// The future of a running command.  Dropping it kills the process.
pub type RunFuture<'a> = Pin<Box<dyn Future<Output = Finished> + Send + 'a>>;

/// Something that can run commands.
pub trait CommandRunner: Send + Sync {
    /// Runs the command and waits until it exits.
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a>;
}

/// Runs a command.  The error has the first `max_output` bytes of the output.
pub async fn run_with_peek(
    runner: &dyn CommandRunner,
    max_output: usize,
    path: &str,
    args: &[&str],
) -> Result<(), Error> {
    let mut cmd = Command::new(path, args.iter().copied());
    cmd.max_output = Some(max_output);
    let done = runner.run(&cmd).await;

    done.result.map_err(|err| {
        let text = format!(
            "{err}; stderr peek: {}; stdout peek: {}",
            quote(&done.stderr),
            quote(&done.stdout),
        );

        Error::wrap(text, err)
    })
}

/// The error about a process that has failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitError {
    /// The process has exited with this code.
    Code(ExitCode),

    /// The process was terminated by a signal.
    Signal {
        /// The number of the signal.
        number: i32,

        /// Whether there is a memory dump.
        core_dumped: bool,
    },
}

impl ExitError {
    fn from_status(status: ExitStatus) -> Option<Self> {
        if status.success() {
            return None;
        }

        Some(match status.signal() {
            Some(number) => Self::Signal {
                number,
                core_dumped: status.core_dumped(),
            },
            None => Self::Code(status.code().unwrap_or(-1)),
        })
    }
}

impl Display for ExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (number, core_dumped) = match *self {
            Self::Code(code) => return write!(f, "exit status {code}"),
            Self::Signal {
                number,
                core_dumped,
            } => (number, core_dumped),
        };

        let name = usize::try_from(number).ok().and_then(|i| SIGNALS.get(i));
        match name {
            Some(&"") | None => write!(f, "signal: signal {number}")?,
            Some(name) => write!(f, "signal: {name}")?,
        }

        if core_dumped {
            f.write_str(" (core dumped)")?;
        }

        Ok(())
    }
}

impl std::error::Error for ExitError {}

/// Returns the exit code if `err` is about a process that has failed.  It is -1
/// for a process that was terminated by a signal.
pub fn exit_code(err: &Error) -> Option<ExitCode> {
    err.find::<ExitError>().map(|err| match err {
        ExitError::Code(code) => *code,
        ExitError::Signal { .. } => -1,
    })
}

/// The runner that starts real processes.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        Box::pin(run(cmd))
    }
}

async fn run(cmd: &Command) -> Finished {
    if cmd.path.is_empty() {
        return Finished::failed(
            Error::from(agh_base::error::ERR_EMPTY_VALUE).context("constructing: conf.Path"),
        );
    }

    let mut child = match spawn(cmd).context("starting") {
        Ok(child) => child,
        Err(err) => return Finished::failed(err),
    };

    let max = cmd.max_output;
    let stdin = child.stdin.take();
    let write = async {
        if let Some(mut stdin) = stdin {
            // The program is free to exit without reading its input.
            let _ = stdin.write_all(&cmd.stdin).await;
        }
    };
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let ((), stdout, stderr, status) = tokio::join!(
        write,
        read_truncated(stdout, max),
        read_truncated(stderr, max),
        child.wait(),
    );

    let result = match status {
        Ok(status) => ExitError::from_status(status).map_or(Ok(()), |err| Err(Error::new(err))),
        Err(err) => Err(SystemError(err).into()),
    };

    Finished {
        result: result.context("running"),
        stdout,
        stderr,
    }
}

fn spawn(cmd: &Command) -> Result<tokio::process::Child, Error> {
    let path = if cmd.path.contains('/') {
        PathBuf::from(&cmd.path)
    } else {
        look_path(&cmd.path)
            .map_err(|err| Error::from(err).context(format_args!("exec: {}", quote(&cmd.path))))?
    };

    let stdin = if cmd.stdin.is_empty() {
        Stdio::null()
    } else {
        Stdio::piped()
    };

    tokio::process::Command::new(&path)
        .arg0(&cmd.path)
        .args(&cmd.args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| PathError::new("fork/exec", path, err).into())
}

/// Finds a program in the directories from the environment variable `PATH`.
fn look_path(name: &str) -> Result<PathBuf, Sentinel> {
    let dirs = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::split_paths(&dirs)
        .map(|dir| dir.join(name))
        .find(|path| is_executable(path))
        .ok_or(ERR_NOT_FOUND)?;

    if path.is_absolute() {
        Ok(path)
    } else {
        Err(ERR_DOT)
    }
}

fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| !m.is_dir()) && eaccess(path, AccessFlags::X_OK).is_ok()
}

/// Reads a stream to the end and keeps its beginning.
async fn read_truncated(stream: Option<impl AsyncRead + Unpin>, max: Option<usize>) -> Vec<u8> {
    let mut data = Vec::new();
    let Some(mut stream) = stream else {
        return data;
    };

    let max = max.unwrap_or(usize::MAX);
    let mut buf = [0; 4096];
    while let Ok(n @ 1..) = stream.read(&mut buf).await {
        let n = n.min(max - data.len());
        data.extend_from_slice(&buf[..n]);
    }

    data
}

/// A command that a [`FakeRunner`] knows.
#[derive(Clone, Debug, Default)]
pub struct FakeCommand {
    /// The program and the arguments, with spaces between them.
    pub cmd: String,

    /// The standard output.
    pub stdout: String,

    /// The exit code.
    pub code: ExitCode,

    /// The error to return instead of the exit code.
    pub err: Option<Error>,
}

/// A [`CommandRunner`] for tests, which starts nothing.
#[derive(Clone, Debug, Default)]
pub struct FakeRunner {
    commands: Vec<FakeCommand>,
    default: FakeCommand,
}

impl FakeRunner {
    /// Knows the given commands.  All others succeed without any output.
    pub fn new(commands: impl IntoIterator<Item = FakeCommand>) -> Self {
        Self {
            commands: commands.into_iter().collect(),
            default: FakeCommand::default(),
        }
    }

    /// Does the same for every command.
    pub fn for_all(cmd: FakeCommand) -> Self {
        Self {
            commands: Vec::new(),
            default: cmd,
        }
    }

    /// Does something else for the commands that it doesn't know.
    #[must_use]
    pub fn or_else(mut self, cmd: FakeCommand) -> Self {
        self.default = cmd;

        self
    }
}

impl CommandRunner for FakeRunner {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        let words = || {
            std::iter::once(&cmd.path)
                .chain(&cmd.args)
                .map(String::as_str)
        };
        let fake = self
            .commands
            .iter()
            .find(|fake| fake.cmd.split_whitespace().eq(words()))
            .unwrap_or(&self.default);

        let result = match (&fake.err, fake.code) {
            (Some(err), _) => Err(err.clone()),
            (None, EXIT_SUCCESS) => Ok(()),
            (None, code) => Err(Error::new(ExitError::Code(code))),
        };

        let mut stdout = fake.stdout.clone().into_bytes();
        stdout.truncate(cmd.max_output.unwrap_or(usize::MAX));

        let done = Finished {
            result: result.context("running"),
            stdout,
            stderr: Vec::new(),
        };

        Box::pin(std::future::ready(done))
    }
}

/// The names of the signals from Go's `syscall` package.
static SIGNALS: [&str; 32] = [
    "",
    "hangup",
    "interrupt",
    "quit",
    "illegal instruction",
    "trace/breakpoint trap",
    "aborted",
    "bus error",
    "floating point exception",
    "killed",
    "user defined signal 1",
    "segmentation fault",
    "user defined signal 2",
    "broken pipe",
    "alarm clock",
    "terminated",
    "stack fault",
    "child exited",
    "continued",
    "stopped (signal)",
    "stopped",
    "stopped (tty input)",
    "stopped (tty output)",
    "urgent I/O condition",
    "CPU time limit exceeded",
    "file size limit exceeded",
    "virtual timer expired",
    "profiling timer expired",
    "window changed",
    "I/O possible",
    "power failure",
    "bad system call",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of `ioutil.TruncatedWriter` in golibs.
    #[tokio::test]
    async fn truncated() {
        for (max, want) in [(1, "h"), (2, "he"), (10, "hello")] {
            let got = read_truncated(Some(&b"hello"[..]), Some(max)).await;
            assert_eq!(got, want.as_bytes());
        }
    }
}
