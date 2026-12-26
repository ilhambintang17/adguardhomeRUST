//! Compares the service manager with the Go original.  The oracle runs in the
//! namespaces of `rootlesskit unshare -nm`, with empty file systems over
//! `/etc`, `/run`, and `/usr/sbin`; the port gets a directory as its root.  Both
//! run the same fake programs.
//!
//! `AGH_FUZZ_SECS` and `AGH_FUZZ_SEED` work like in `oracle.rs`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

mod common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::sync::{Arc, Mutex};

use agh_base::quote::quote;
use agh_base::{Error, ResultExt as _, Sentinel};
use agh_os::errno::PathError;
use agh_os::exec::{Command, CommandRunner, Finished, RunFuture, SystemRunner};
use agh_os::log::{Config, Level, Logger, Output, Timestamps};
use agh_sys::ossvc::{Action, Host, HostRunner, Manager, ServiceConfig};
use common::{Args, Op, Oracle, Outcome, Rng};

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);

        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs the programs of the fake root, and fails like Go for missing ones.
struct FakeSystem {
    root: PathBuf,
}

impl CommandRunner for FakeSystem {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        self.start(cmd, false)
    }
}

impl HostRunner for FakeSystem {
    fn run_to_exit<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        self.start(cmd, true)
    }
}

impl FakeSystem {
    fn start<'a>(&'a self, cmd: &'a Command, to_exit: bool) -> RunFuture<'a> {
        let file = if cmd.path.starts_with('/') {
            self.root.join(&cmd.path[1..])
        } else {
            self.root.join("run/fakebin").join(&cmd.path)
        };
        let mode = file.metadata().map(|m| m.permissions().mode());
        let failed = |err: Error| {
            let done = Finished {
                result: Err(err).context("starting"),
                stdout: Vec::new(),
                stderr: Vec::new(),
            };

            Box::pin(std::future::ready(done)) as RunFuture<'a>
        };
        let start_err = |errno| {
            let err = io::Error::from_raw_os_error(errno);

            Error::from(PathError::new("fork/exec", &cmd.path, err))
        };

        match mode {
            Ok(m) if m & 0o111 != 0 => {}
            _ if !cmd.path.starts_with('/') => {
                let err = Error::from(Sentinel::new("executable file not found in $PATH"));

                return failed(err.context(format_args!("exec: {}", quote(&cmd.path))));
            }
            Ok(_) => return failed(start_err(13)),
            Err(_) => return failed(start_err(2)),
        }

        let root = self.root.to_str().unwrap().to_owned();
        let mut real = cmd.clone();
        real.path = file.into_os_string().into_string().unwrap();

        Box::pin(async move {
            let done = if to_exit {
                SystemRunner.run_to_exit(&real).await
            } else {
                SystemRunner.run(&real).await
            };
            // `$0` of a script has the root in it.
            let unroot = |out: Vec<u8>| {
                String::from_utf8_lossy(&out)
                    .replace(&root, "")
                    .into_bytes()
            };

            Finished {
                // The interpreter of a script may be missing.
                result: done.result.map_err(|err| {
                    if err.to_string().starts_with("starting: ") {
                        Error::wrap(format!("starting: {}", start_err(2)), err)
                    } else {
                        err
                    }
                }),
                stdout: unroot(done.stdout),
                stderr: unroot(done.stderr),
            }
        })
    }
}

struct Reader<'a>(std::slice::Iter<'a, Vec<u8>>);

impl<'a> Reader<'a> {
    fn next(&mut self) -> &'a [u8] {
        self.0.next().unwrap()
    }

    fn text(&mut self) -> String {
        String::from_utf8(self.next().to_vec()).unwrap()
    }

    fn num(&mut self) -> usize {
        self.text().parse().unwrap()
    }

    /// Creates a file, or a directory for the mode 0.
    fn file(&mut self, root: &Path) {
        let path = root.join(self.text().trim_start_matches('/'));
        let mode = u32::from_str_radix(&self.text(), 8).unwrap();
        let content = self.text();
        if mode == 0 {
            fs::create_dir_all(path).unwrap();

            return;
        }

        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        let log = root.join("run/cmd.log");
        fs::write(&path, content.replace("@LOG@", log.to_str().unwrap())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn dump(root: &Path, path: &Path, out: &mut Vec<u8>) {
    let shown = Path::new("/").join(path.strip_prefix(root).unwrap());
    let shown = shown.display();
    let meta = fs::symlink_metadata(path).unwrap();
    if meta.is_symlink() {
        let target = fs::read_link(path).unwrap();
        writeln!(out, "link {shown} {}", target.display()).unwrap();
    } else if meta.is_dir() {
        writeln!(out, "dir {shown}").unwrap();
        let mut entries: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for entry in entries {
            dump(root, &entry, out);
        }
    } else {
        let log = root.join("run/cmd.log").into_os_string();
        let content = String::from_utf8(fs::read(path).unwrap())
            .unwrap()
            .replace(log.to_str().unwrap(), "/run/cmd.log");
        let mode = meta.permissions().mode() & 0o777;
        writeln!(out, "file {shown} {mode:o} {}", quote(content)).unwrap();
    }
}

/// Removes the numbers of the process and the thread from the lines.
fn without_numbers(log: &[u8]) -> Vec<u8> {
    log.split_inclusive(|&b| b == b'\n')
        .flat_map(|line| {
            let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
            let pid = digits(line);
            let rest = line[pid..].strip_prefix(b"#").map(|r| &r[digits(r)..]);

            rest.and_then(|r| r.strip_prefix(b" ")).unwrap_or(line)
        })
        .copied()
        .collect()
}

fn svc(a: &[Vec<u8>], oracle: &Path) -> Outcome {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("svc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for dir in ["etc", "run/fakebin", "proc/1"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("proc/1/comm"), fs::read("/proc/1/comm").unwrap()).unwrap();

    let mut r = Reader(a.iter());
    for _ in 0..r.num() {
        r.file(&root);
    }
    let name = r.text();
    let conf = ServiceConfig {
        name: name.clone(),
        display_name: r.text(),
        description: r.text(),
        working_directory: PathBuf::from(OsStr::from_bytes(r.next())),
        arguments: Vec::new(),
        executable: Some(oracle.to_owned()),
    };
    let arguments: Vec<OsString> = (0..r.num())
        .map(|_| OsString::from_vec(r.next().to_vec()))
        .collect();
    let conf = ServiceConfig { arguments, ..conf };

    let buf = Buffer::default();
    let logger = Logger::new(Config {
        level: Level::Debug,
        timestamps: Timestamps::None,
        output: Output::Writer(Box::new(buf.clone())),
        ..Config::default()
    })
    .unwrap();
    let host = Host {
        root: root.clone(),
        search_path: root.join("run/fakebin").into_os_string(),
        runner: Arc::new(FakeSystem { root: root.clone() }),
        // No scenario reloads.
        send_hup: Arc::new(|pid| panic!("SIGHUP to {pid}")),
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let manager = Manager::new(logger.clone(), host).await;
        for _ in 0..r.num() {
            let name = name.clone();
            let action = match r.text().as_str() {
                "file" => {
                    // The script that is about to be replaced is part of the
                    // result.
                    let path = String::from_utf8_lossy(r.0.as_slice()[0].as_slice())
                        .trim_start_matches('/')
                        .to_owned();
                    let old = fs::read(root.join(path)).unwrap_or_default();
                    let log = root.join("run/cmd.log");
                    let old = String::from_utf8_lossy(&old)
                        .replace(log.to_str().unwrap(), "/run/cmd.log");
                    r.file(&root);
                    logger.flush();
                    writeln!(buf.clone(), "script {}", quote(old)).unwrap();
                    writeln!(buf.clone(), "result ok").unwrap();

                    continue;
                }
                "status" => {
                    let res = manager.status(&name).await;
                    logger.flush();
                    let res = match res {
                        Ok(s) => s.as_str().to_owned(),
                        Err(err) => format!("err {err}"),
                    };
                    writeln!(buf.clone(), "result {res}").unwrap();

                    continue;
                }
                "install" => Action::Install(conf.clone()),
                "uninstall" => Action::Uninstall(name),
                "start" => Action::Start(name),
                "stop" => Action::Stop(name),
                "restart" => Action::Restart(name),
                other => panic!("unknown step {other}"),
            };
            let res = manager.perform(&action).await;
            logger.flush();
            let res = res.map_or_else(|err| format!("err {err}"), |()| "ok".to_owned());
            writeln!(buf.clone(), "result {res}").unwrap();
        }
    });
    logger.flush();

    let mut out = without_numbers(&buf.0.lock().unwrap());
    out.extend_from_slice(b"commands:\n");
    out.extend(fs::read(root.join("run/cmd.log")).unwrap_or_default());
    dump(&root, &root.join("etc"), &mut out);
    fs::remove_dir_all(&root).unwrap();

    Ok(String::from_utf8_lossy(&out).into_owned().into_bytes())
}

/// The scenario under construction.
#[derive(Default)]
struct Scenario {
    files: Vec<[String; 3]>,
}

impl Scenario {
    fn dir(&mut self, path: &str) {
        self.files
            .push([path.to_owned(), "0".to_owned(), String::new()]);
    }

    fn add(&mut self, path: &str, mode: &str, content: &str) {
        self.files
            .push([path.to_owned(), mode.to_owned(), content.to_owned()]);
    }
}

const SHOW: &[&str] = &[
    "LoadState=loaded\nActiveState=active\nSubState=running\n",
    "LoadState=loaded\nActiveState=inactive\nSubState=dead\n",
    "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
    "LoadState=loaded\nActiveState=activating\nSubState=auto-restart\n",
    "LoadState=loaded\nActiveState=failed\nSubState=failed\n",
    "garbage",
];

const VERSIONS: &[&str] = &[
    "systemd 255 (255.4)\n+PAM\n",
    "systemd 236\n",
    "systemd 235\n",
    "systemd 99999999999999999999\n",
    "nothing",
];

const UPSTART: &[&str] = &[
    "initctl (upstart 1.13.2)",
    "initctl (upstart 1.4.0)",
    "initctl (upstart 1.4.1)",
    "initctl (upstart 0.6.5)",
    "initctl (upstart 0.6.6)",
    "initctl (upstart 12345)",
    "initctl (upstart 1x2x3)",
    "initctl (upstart 2)",
    "other",
];

/// A program that writes its arguments to the log and answers some of them.
fn program(rng: &mut Rng, name: &str, answers: &[(&str, &[&str])]) -> String {
    let mut s = format!("#!/bin/sh\nprintf '%s\\n' \"{name} $*\" >> '@LOG@'\ncase \"$*\" in\n");
    for (args, outputs) in answers {
        let code = if rng.chance(4) { 1 + rng.below(3) } else { 0 };
        let out = rng.pick(outputs);
        s.push_str(&format!("'{args}') printf '%s' '{out}'; exit {code};;\n"));
    }
    let code = if rng.chance(5) { 1 + rng.below(3) } else { 0 };
    s.push_str(&format!("esac\nexit {code}\n"));

    s
}

fn word(rng: &mut Rng) -> String {
    const SEEDS: &[&str] = &[
        "AdGuard Home service",
        "-s",
        "run",
        "/opt/Ad Guard",
        "--work-dir",
        "a\"b",
        "",
    ];
    const TOKENS: &[&str] = &[
        " ",
        "\"",
        "'",
        "\\",
        "{{",
        "}}",
        "{{.Path}}",
        "$x",
        "%",
        "\n",
        "é",
        "/",
    ];
    let bytes = rng.mutate(SEEDS, TOKENS);

    String::from_utf8_lossy(&bytes).replace('\0', "")
}

fn random_svc(rng: &mut Rng) -> Option<Args> {
    let name = *[&"AdGuardHome", &"AdGuardHome", &"agh-2"][rng.below(3)];
    let script = format!("/etc/init.d/{name}");
    let mut s = Scenario::default();

    // What the system is chosen by.
    let mut programs: Vec<&str> = Vec::new();
    let kind = rng.below(7);
    match kind {
        0 => {
            if rng.chance(2) {
                s.dir("/run/systemd/system");
            } else {
                programs.push("systemctl");
            }
        }
        1 => {
            if rng.chance(2) {
                s.add("/sbin/upstart-udev-bridge", "755", "");
            }
            let initctl = program(rng, "sbin-initctl", &[("--version", UPSTART)]);
            s.add("/sbin/initctl", "755", &initctl);
        }
        2 => {
            if rng.chance(2) {
                programs.push("openrc-init");
            } else {
                s.add("/etc/inittab", "644", "::sysinit:/sbin/openrc sysinit\n");
            }
        }
        3 => {
            s.add("/etc/init.d/rcS", "755", "#!/bin/sh\n");
            let tab = *rng.pick(&[&"::sysinit:/etc/init.d/rcS\n", &"::sysinit:x\n"]);
            s.add("/etc/inittab", "644", tab);
        }
        4 => programs.push("procd"),
        _ => {}
    }
    if rng.chance(20) {
        programs.push(rng.pick(&["rpm-ostree", "systemctl", "procd", "openrc-init"]));
    }
    // On OpenWrt the generated script runs once, with "enable".  Its texts must
    // not be able to do anything there, on either side.  Without quotes and spaces
    // the whole `cmd=` line stays one assignment.
    let openwrt = rng.chance(3);
    let word = |rng: &mut Rng| {
        let mut w = word(rng);
        if openwrt {
            w.retain(|c| !" \t\n\r`$();&|<>\\\"'".contains(c));
        }

        w
    };
    if openwrt {
        s.add("/etc/openwrt_release", "644", "DISTRIB_ID='OpenWrt'\n");
    }

    for name in [
        "systemctl",
        "initctl",
        "rc-update",
        "rc-service",
        "service",
        "update-rc.d",
    ] {
        if rng.chance(10) {
            continue;
        }
        // These change the choice of the system.
        if name == "systemctl" && kind != 0 || name == "service" && kind == 3 {
            continue;
        }
        programs.push(name);
    }
    if kind == 0 && !rng.chance(8) {
        programs.push("systemctl");
    }

    let show = format!("show {name}.service");
    let status = format!("{name} status");
    let upstart = format!("status {name}");
    let running = format!("{name} start/running, process 1");
    let waiting = format!("{name} stop/waiting");
    for p in programs {
        let text = program(
            rng,
            p,
            &[
                (&show, SHOW),
                ("--version", VERSIONS),
                (&status, &["Running", "Stopped", "", "x Running"]),
                (&upstart, &[&running, &waiting, "unknown"]),
            ],
        );
        s.add(&format!("/run/fakebin/{p}"), "755", &text);
    }

    let dirs = [
        "/etc/systemd/system",
        "/etc/init.d",
        "/etc/init",
        "/etc/rc.d",
        "/etc/rc0.d",
        "/etc/rc1.d",
        "/etc/rc2.d",
        "/etc/rc3.d",
        "/etc/rc4.d",
        "/etc/rc5.d",
        "/etc/rc6.d",
    ];
    for dir in dirs {
        if !rng.chance(12) {
            s.dir(dir);
        }
    }

    let init_script = |rng: &mut Rng| {
        program(
            rng,
            "initd",
            &[(
                "status",
                &["running", "inactive", "Running", "Stopped", "", "other"],
            )],
        )
    };
    if rng.chance(4) {
        let mode = *rng.pick(&[&"755", &"755", &"644"]);
        let text = init_script(rng);
        s.add(&script, mode, &text);
    }
    if rng.chance(12) {
        s.add(&format!("/etc/systemd/system/{name}.service"), "644", "old");
    }
    if rng.chance(12) {
        s.add(&format!("/etc/init/{name}.conf"), "644", "old");
    }
    if rng.chance(12) {
        s.add(&format!("/etc/rc.d/S50{name}"), "644", "old");
    }

    let mut a: Args = vec![s.files.len().to_string().into()];
    a.extend(s.files.iter().flatten().map(|f| f.clone().into_bytes()));
    a.push(name.into());
    let display = word(rng);
    a.push(display.into());
    a.push(word(rng).into());
    let dir = if rng.chance(8) {
        String::new()
    } else {
        word(rng)
    };
    a.push(dir.into());
    let args = rng.below(4);
    a.push(args.to_string().into());
    for _ in 0..args {
        a.push(word(rng).into());
    }

    let mut steps: Vec<Vec<String>> = Vec::new();
    for _ in 0..1 + rng.below(6) {
        let step = *rng.pick(&[
            &"install",
            &"install",
            &"uninstall",
            &"start",
            &"stop",
            &"restart",
            &"status",
            &"status",
        ]);
        steps.push(vec![step.to_owned()]);
        // The script of the service is never run: a fake takes its place.
        if step == "install" {
            let text = init_script(rng);
            steps.push(vec![
                "file".to_owned(),
                script.clone(),
                "755".to_owned(),
                text,
            ]);
        }
    }
    a.push(steps.len().to_string().into());
    a.extend(steps.into_iter().flatten().map(String::into_bytes));

    Some(a)
}

#[test]
fn services_same_as_go() {
    if std::env::var_os("AGH_SKIP_NAMESPACE_TESTS").is_some() {
        // Printed past the capture of the test output.
        writeln!(
            io::stderr(),
            "SKIPPED services_same_as_go: AGH_SKIP_NAMESPACE_TESTS is set"
        )
        .unwrap();

        return;
    }

    let isolated = Process::new("rootlesskit")
        .args(["unshare", "-nm", "true"])
        .status()
        .is_ok_and(|s| s.success());
    assert!(
        isolated,
        "rootlesskit unshare -nm does not work here; set AGH_SKIP_NAMESPACE_TESTS=1 to skip"
    );

    let ops = [Op {
        name: "svc",
        run: svc,
        random: random_svc,
    }];
    common::compare(
        Oracle::start("sys", &["rootlesskit", "unshare", "-nm"]),
        include_str!("cases/svc.txt"),
        &ops,
        20,
    );
}
