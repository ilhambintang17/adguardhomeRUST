//! Helpers for the operating system.

use std::path::Path;

use agh_base::error::ERR_UNSUPPORTED;
use agh_base::strconv::atoi;
use agh_base::{Error, ResultExt as _};
use nix::sys::resource::{Resource, setrlimit};
use nix::unistd::{Gid, Uid, setgid, setuid};

use crate::errno::SystemError;
use crate::exec::{Command, CommandRunner, exit_code};
use crate::fs::{ROOT_DIR, Walk, read_file, walk_files};
use crate::ioutil::{contains_ignore_case, fields, scan_lines, trim_space};
use crate::log::{self, Logger};

/// The name of the operating system, `runtime.GOOS`.
pub const GOOS: &str = "linux";

/// Returns the name that Go has for the processor architecture,
/// `runtime.GOARCH`.
pub const fn goarch() -> &'static str {
    match std::env::consts::ARCH.as_bytes() {
        b"x86_64" => "amd64",
        b"x86" => "386",
        b"aarch64" => "arm64",
        b"powerpc64" => {
            if cfg!(target_endian = "little") {
                "ppc64le"
            } else {
                "ppc64"
            }
        }
        _ => std::env::consts::ARCH,
    }
}

/// Returns the error about an operation that doesn't work on this system.
pub fn unsupported(op: &str) -> Error {
    Error::from(ERR_UNSUPPORTED).context(format_args!("{op}: not supported on {GOOS}"))
}

/// Sets the limit of open files.
pub fn set_rlimit(val: u64) -> Result<(), Error> {
    setrlimit(Resource::RLIMIT_NOFILE, val, val).map_err(|err| SystemError::from(err).into())
}

/// Reports whether the current user is root.
pub fn have_admin_rights() -> bool {
    Uid::current().is_root()
}

/// Checks whether the service may be started.  There is nothing to check on
/// Linux.
pub const fn pre_check_action_start() -> Result<(), Error> {
    Ok(())
}

/// Reports whether this is OpenWrt.
pub fn is_openwrt() -> bool {
    is_openwrt_at(Path::new(ROOT_DIR))
}

/// Like [`is_openwrt`], with another root directory.
pub fn is_openwrt_at(root: &Path) -> bool {
    let res = walk_files(root, &["etc/*release*"], |file| {
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|err| Error::from(SystemError(err)))?;

        Ok(if contains_ignore_case(&data, b"openwrt") {
            Walk::Stop
        } else {
            Walk::Continue(Vec::new())
        })
    });

    res.unwrap_or(false)
}

/// Returns the largest PID of the processes with the given name, except those in
/// `except`.  If there are none, returns an error.
pub async fn pid_by_command(
    l: &Logger,
    runner: &dyn CommandRunner,
    name: &str,
    except: &[i64],
) -> Result<i64, Error> {
    // Don't use the flag -C, since only the ps of Linux has it.
    let cmd = Command::new("ps", ["-A", "-o", "pid=", "-o", "comm="]);
    let args = agh_base::quote::join_slice(&cmd.args);
    log::debug!(l, "executing", "cmd" => &cmd.path, "args" => &args);

    let done = runner.run(&cmd).await;
    let (pid, count) = parse_ps_output(&done.stdout, name, except)?;
    match count {
        0 => return Err(Error::msg(format!("no {name} instances found"))),
        1 => {}
        _ => log::warn!(l, "instances found", "num" => count, "command" => name),
    }

    match done.result {
        Ok(()) => Ok(pid),
        Err(err) => Err(match exit_code(&err) {
            Some(code) => Error::msg(format!("ps finished with code {code}")),
            None => err.context("executing the command"),
        }),
    }
}

/// Finds the processes with the given name in the output of ps.  Returns the
/// largest PID and the number of processes.  Good lines look like these:
///
/// ```text
///  123 ./example-cmd
/// 1230 some/base/path/example-cmd
/// 3210 example-cmd
/// ```
pub fn parse_ps_output(data: &[u8], name: &str, except: &[i64]) -> Result<(i64, usize), Error> {
    let mut largest = 0;
    let mut count = 0;
    for line in scan_lines(data) {
        let line = line.context("scanning stdout")?;
        let fields = fields(line);
        let [pid, path] = fields[..] else {
            continue;
        };

        if base_name(path) != name.as_bytes() {
            continue;
        }

        if let Ok(pid) = atoi(pid)
            && pid >= 0
            && !except.contains(&pid)
        {
            count += 1;
            largest = largest.max(pid);
        }
    }

    Ok((largest, count))
}

/// Returns the last element of a path that isn't empty, `path.Base`.
fn base_name(path: &[u8]) -> &[u8] {
    let Some(last) = path.iter().rposition(|b| *b != b'/') else {
        return b"/";
    };

    let path = &path[..=last];
    let start = path.iter().rposition(|b| *b == b'/').map_or(0, |i| i + 1);

    &path[start..]
}

/// Sets the group of the process.
pub fn set_group(name: &str) -> Result<(), Error> {
    let gid = read_file("/etc/group")
        .and_then(|data| find_group(&data, name))
        .context("looking up group")?;
    let gid = u32::try_from(gid)
        .map_err(|_| nix::errno::Errno::EINVAL)
        .and_then(|gid| setgid(Gid::from_raw(gid)));

    gid.map_err(SystemError::from).context("setting gid")
}

/// Sets the user of the process.
pub fn set_user(name: &str) -> Result<(), Error> {
    let uid = read_file("/etc/passwd")
        .and_then(|data| find_user(&data, name))
        .context("looking up user")?;
    let uid = u32::try_from(uid)
        .map_err(|_| nix::errno::Errno::EINVAL)
        .and_then(|uid| setuid(Uid::from_raw(uid)));

    uid.map_err(SystemError::from).context("setting uid")
}

/// Finds the ID of a group in the data of `/etc/group`.
pub fn find_group(data: &[u8], name: &str) -> Result<i64, Error> {
    find_id(data, name, 4, &[2])
        .ok_or_else(|| Error::msg(format!("group: unknown group {name}")))
}

/// Finds the ID of a user in the data of `/etc/passwd`.
pub fn find_user(data: &[u8], name: &str) -> Result<i64, Error> {
    find_id(data, name, 7, &[2, 3]).ok_or_else(|| Error::msg(format!("user: unknown user {name}")))
}

/// Returns the number in the third column of the row with the given name.  Skips
/// rows with fewer columns than `min_columns` and those where one of the columns
/// from `numbers` isn't a number.
fn find_id(data: &[u8], name: &str, min_columns: usize, numbers: &[usize]) -> Option<i64> {
    // Rows that start with these characters refer to NIS.
    if name.is_empty() || name.starts_with(['+', '-']) {
        return None;
    }

    data.split(|b| *b == b'\n').find_map(|line| {
        let line = trim_space(line);
        if line.starts_with(b"#") {
            return None;
        }

        let columns: Vec<_> = line.split(|b| *b == b':').collect();
        if columns.len() < min_columns || columns[0] != name.as_bytes() {
            return None;
        }

        for i in numbers {
            atoi(columns[*i]).ok()?;
        }

        atoi(columns[2]).ok()
    })
}
