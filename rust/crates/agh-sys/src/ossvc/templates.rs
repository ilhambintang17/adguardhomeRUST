//! The scripts of the services.  The files are copies of the Go templates, and
//! every action in them is replaced by its result.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::service::ServiceConfig;

/// The dependencies that AdGuard Home sets.
const DEPENDENCIES: [&str; 1] = ["After=syslog.target network-online.target"];

/// Where the logs of the service go.
const LOG_DIRECTORY: &str = "/var/log";

#[derive(Clone, Copy)]
pub(super) enum Script {
    Systemd,
    Sysv,
    OpenWrt,
    OpenRc,
    Rcs,
    Upstart,
}

pub(super) struct Data<'a> {
    pub conf: &'a ServiceConfig,
    pub executable: &'a Path,
    pub has_output_file_support: bool,
    pub has_kill_stanza: bool,
    pub has_set_uid_stanza: bool,
}

/// Fills the script.  User names, `ChRoot`, PID files, and reload signals are
/// never set, so their parts are empty.
pub(super) fn render(script: Script, d: &Data<'_>) -> Vec<u8> {
    let name = d.conf.name.as_bytes();
    let display = d.conf.display_name.as_bytes();
    let description = d.conf.description.as_bytes();
    let dir = d.conf.working_directory.as_os_str().as_bytes();
    let path = d.executable.as_os_str().as_bytes();
    let escaped_path = replace(path, b' ', br"\x20");
    let escaped_dir = replace(dir, b' ', br"\x20");

    let mut args = Vec::new();
    let mut plain_args = Vec::new();
    for arg in &d.conf.arguments {
        let arg = arg.as_bytes();
        args.extend_from_slice(b" \"");
        args.extend_from_slice(&replace(arg, b'"', b"\\\""));
        args.push(b'"');
        plain_args.extend_from_slice(arg);
        plain_args.push(b' ');
    }

    let when = |cond: bool, parts: &[&[u8]]| if cond { parts.concat() } else { Vec::new() };
    let has_dir = !dir.is_empty();

    let template: &str = match script {
        Script::Systemd => include_str!("templates/systemd.tmpl"),
        Script::Sysv => include_str!("templates/sysv.tmpl"),
        Script::OpenWrt => include_str!("templates/openwrt.tmpl"),
        Script::OpenRc => include_str!("templates/openrc.tmpl"),
        Script::Rcs => include_str!("templates/rcs.tmpl"),
        Script::Upstart => include_str!("templates/upstart.tmpl"),
    };

    let mut actions: Vec<(&str, Vec<u8>)> = vec![
        ("{{.Name}}", name.to_vec()),
        ("{{.DisplayName}}", display.to_vec()),
        ("{{.Description}}", description.to_vec()),
        ("{{.Path}}", path.to_vec()),
        ("{{.Path|cmdEscape}}", escaped_path.clone()),
        ("{{.LogDirectory}}", LOG_DIRECTORY.into()),
        ("{{range .Arguments}} {{.|cmd}}{{end}}", args),
    ];

    match script {
        Script::Systemd => actions.extend([
            (
                "{{range $i, $dep := .Dependencies}}\n{{$dep}} {{end}}",
                DEPENDENCIES
                    .iter()
                    .flat_map(|dep| format!("\n{dep} ").into_bytes())
                    .collect(),
            ),
            (
                "{{if .ChRoot}}RootDirectory={{.ChRoot|cmd}}{{end}}",
                Vec::new(),
            ),
            (
                "{{if .WorkingDirectory}}WorkingDirectory={{.WorkingDirectory|cmdEscape}}{{end}}",
                when(has_dir, &[b"WorkingDirectory=", &escaped_dir]),
            ),
            ("{{if .UserName}}User={{.UserName}}{{end}}", Vec::new()),
            (
                "{{if .ReloadSignal}}ExecReload=/bin/kill -{{.ReloadSignal}} \"$MAINPID\"{{end}}",
                Vec::new(),
            ),
            ("{{if .PIDFile}}PIDFile={{.PIDFile|cmd}}{{end}}", Vec::new()),
            (
                "{{if and .LogOutput .HasOutputFileSupport -}}\n\
                 StandardOutput=journal\nStandardError=journal\n{{- end}}",
                when(
                    d.has_output_file_support,
                    &[b"StandardOutput=journal\nStandardError=journal"],
                ),
            ),
            (
                "{{if gt .LimitNOFILE -1 }}LimitNOFILE={{.LimitNOFILE}}{{end}}",
                Vec::new(),
            ),
            (
                "{{if .Restart}}Restart={{.Restart}}{{end}}",
                b"Restart=always".to_vec(),
            ),
            (
                "{{if .SuccessExitStatus}}SuccessExitStatus={{.SuccessExitStatus}}{{end}}",
                Vec::new(),
            ),
        ]),
        Script::Sysv | Script::Rcs => actions.push((
            "{{if .WorkingDirectory}}cd '{{.WorkingDirectory}}'{{end}}",
            when(has_dir, &[b"cd '", dir, b"'"]),
        )),
        Script::OpenWrt => {}
        Script::OpenRc => actions.extend([
            (
                "\n{{- if .Arguments }}\ncommand_args=\"{{range .Arguments}}{{.}} {{end}}\"\n\
                 {{- end }}",
                when(
                    !d.conf.arguments.is_empty(),
                    &[b"\ncommand_args=\"", &plain_args, b"\""],
                ),
            ),
            (
                "{{range $k, $v := .EnvVars -}}\nexport {{$k}}={{$v}}\n{{end -}}\n\n\
                 {{- if .Dependencies }}\ndepend() {\n\
                 {{- range $i, $dep := .Dependencies}} \n{{\"\\t\"}}{{$dep}}{{end}}\n}\n\
                 {{- end}}",
                {
                    let mut res = b"\ndepend() {".to_vec();
                    for dep in DEPENDENCIES {
                        res.extend_from_slice(format!(" \n\t{dep}").as_bytes());
                    }
                    res.extend_from_slice(b"\n}");

                    res
                },
            ),
        ]),
        Script::Upstart => actions.extend([
            (
                "{{if .DisplayName}}description    \"{{.DisplayName}}\"{{end}}",
                when(!display.is_empty(), &[b"description    \"", display, b"\""]),
            ),
            (
                "{{if .HasKillStanza}}kill signal INT{{end}}",
                when(d.has_kill_stanza, &[b"kill signal INT"]),
            ),
            ("{{if .ChRoot}}chroot {{.ChRoot}}{{end}}", Vec::new()),
            (
                "{{if .WorkingDirectory}}chdir {{.WorkingDirectory}}{{end}}",
                when(has_dir, &[b"chdir ", dir]),
            ),
            (
                "{{if and .UserName .HasSetUIDStanza}}setuid {{.UserName}}{{end}}",
                Vec::new(),
            ),
            (
                "{{if .LogOutput}}\n\tstdout_log=\"{{.LogDirectory}}/{{.Name}}.out\"\n\
                 \tstderr_log=\"{{.LogDirectory}}/{{.Name}}.err\"\n\t{{end}}",
                [
                    b"\n\tstdout_log=\"/var/log/",
                    name,
                    b".out\"\n\tstderr_log=\"/var/log/",
                    name,
                    b".err\"\n\t",
                ]
                .concat(),
            ),
            (
                "{{if and .UserName (not .HasSetUIDStanza)}}sudo -E -u {{.UserName}} {{end}}",
                Vec::new(),
            ),
            (
                "{{if .LogOutput}} >> $stdout_log 2>> $stderr_log{{end}}",
                b" >> $stdout_log 2>> $stderr_log".to_vec(),
            ),
        ]),
    }

    expand(template, &actions)
}

fn replace(s: &[u8], from: u8, to: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(s.len());
    for &b in s {
        if b == from {
            res.extend_from_slice(to);
        } else {
            res.push(b);
        }
    }

    res
}

/// Replaces the actions in one pass, so that the values are never expanded.
fn expand(template: &str, actions: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut res = Vec::with_capacity(template.len());
    let mut rest = template.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let found = matches!(first, b'{' | b'\n')
            .then(|| actions.iter().find(|(a, _)| rest.starts_with(a.as_bytes())))
            .flatten();
        match found {
            Some((action, value)) => {
                res.extend_from_slice(value);
                rest = &rest[action.len()..];
            }
            None => {
                res.push(first);
                rest = tail;
            }
        }
    }

    res
}
