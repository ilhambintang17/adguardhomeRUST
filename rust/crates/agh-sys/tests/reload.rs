//! `Manager::reload` with a fake signal sink, and commands that leave processes
//! behind.  No process gets a signal.

#![expect(
    clippy::unwrap_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agh_os::exec::{Command, CommandRunner, FakeCommand, FakeRunner, RunFuture, SystemRunner};
use agh_os::log::Logger;
use agh_sys::ossvc::{Host, HostRunner, Manager};

fn root(name: &str) -> PathBuf {
    // The tests run at the same time.
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed);
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("var/run")).unwrap();

    root
}

/// Reloads with the given PID file, and returns the numbers that were signalled
/// and the error.  `errno` is what sending fails with.
async fn reload(pid_file: Option<&str>, ps: &str, errno: Option<i32>) -> (Vec<i32>, String) {
    let root = root("reload");
    if let Some(data) = pid_file {
        fs::write(root.join("var/run/AdGuardHome.pid"), data).unwrap();
    }

    let sent = Arc::new(Mutex::new(Vec::new()));
    let sink = sent.clone();
    let host = Host {
        root: root.clone(),
        search_path: Default::default(),
        runner: Arc::new(FakeRunner::for_all(FakeCommand {
            stdout: ps.to_owned(),
            ..FakeCommand::default()
        })),
        send_hup: Arc::new(move |pid| {
            sink.lock().unwrap().push(pid);

            errno.map_or(Ok(()), |n| Err(io::Error::from_raw_os_error(n)))
        }),
    };
    let manager = Manager::new(Logger::discard(), host).await;
    let res = manager.reload("AdGuardHome").await;
    fs::remove_dir_all(root).unwrap();

    let sent = sent.lock().unwrap().clone();

    (
        sent,
        res.map_or_else(|err| err.to_string(), |()| String::new()),
    )
}

#[tokio::test]
async fn reload_signals() {
    const SIGHUP: &str = "sending sighup to process with pid";
    let ok = String::new;

    let cases: [(&str, &[i32], String); 7] = [
        ("1234\nx", &[1234], ok()),
        ("-5", &[-5], ok()),
        // The low 32 bits are what the kernel takes.
        ("4294967295", &[-1], ok()),
        ("4294967296", &[0], ok()),
        (
            "-1",
            &[],
            format!("{SIGHUP} -1: os: process already released"),
        ),
        ("0", &[], format!("{SIGHUP} 0: os: process not initialized")),
        (
            "x",
            &[],
            "getting pid from file: parsing pid from \"/var/run/AdGuardHome.pid\": \
             strconv.Atoi: parsing \"x\": invalid syntax"
                .to_owned(),
        ),
    ];
    for (data, want_sent, want) in cases {
        let got = reload(Some(data), "", None).await;

        assert_eq!(got, (want_sent.to_vec(), want), "{data:?}");
    }
}

#[tokio::test]
async fn reload_send_errors() {
    // ESRCH and EPERM.
    for (errno, want) in [
        (3, "os: process already finished"),
        (1, "operation not permitted"),
    ] {
        let got = reload(Some("77"), "", Some(errno)).await;
        let want = format!("sending sighup to process with pid 77: {want}");

        assert_eq!(got, (vec![77], want));
    }
}

#[tokio::test]
async fn reload_without_pid_file() {
    let got = reload(None, "4321 AdGuardHome\n", None).await;

    assert_eq!(got, (vec![4321], String::new()));
}

/// Runs the init script of a fake root.  Only commands that don't need output
/// are expected.
struct Scripts(PathBuf);

impl CommandRunner for Scripts {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        panic!("the output of {} is not needed", cmd.path)
    }
}

impl HostRunner for Scripts {
    fn run_to_exit<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        let mut real = cmd.clone();
        real.path = format!("{}{}", self.0.display(), cmd.path);

        Box::pin(async move { SystemRunner.run_to_exit(&real).await })
    }
}

#[tokio::test]
async fn background_child_does_not_block() {
    let root = root("background");
    // procd is found by its program, and starts through the init script.
    for (path, text) in [
        ("bin/procd", "#!/bin/sh\n"),
        // The child keeps both streams open.
        ("etc/init.d/x", "#!/bin/sh\necho out\nsleep 5 &\nexit 0\n"),
        ("etc/init.d/y", "#!/bin/sh\nexit 3\n"),
    ] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let host = Host {
        root: root.clone(),
        search_path: root.join("bin").into_os_string(),
        runner: Arc::new(Scripts(root.clone())),
        send_hup: Arc::new(|pid| panic!("SIGHUP to {pid}")),
    };
    let manager = Manager::new(Logger::discard(), host).await;

    let start = Instant::now();
    let res = manager
        .perform(&agh_sys::ossvc::Action::Start("x".to_owned()))
        .await;
    assert!(res.is_ok(), "{res:?}");
    assert!(start.elapsed() < Duration::from_secs(3));

    let res = manager
        .perform(&agh_sys::ossvc::Action::Start("y".to_owned()))
        .await;
    assert_eq!(res.unwrap_err().to_string(), "exit status 3");

    fs::remove_dir_all(root).unwrap();
}
