//! The logger.

use std::io::{self, Write};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use agh_base::bytestring::lossy;
use agh_base::duration::Duration;
use agh_os::log::{
    Attr, Config, Format, Level, Logger, Output, RotatingFile, RotationConfig, Syslog, Timestamps,
    Value,
};
use flate2::Crc;
use flate2::read::GzDecoder;
use std::io::Read as _;

use super::{TempDir, fixed_only, int, ok, text};
use crate::common::{Args, Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "log",
            run: |a| {
                let (l, buf) = new_logger(LEVELS[int(&a[0]) as usize], Format::AdGuard);
                log_all(l, &a[1..]);

                ok(without_numbers(&buf.text()))
            },
            random: |rng| {
                let mut args = vec![rng.pick(&["0", "1", "2"]).into()];
                args.extend(random_message(rng));

                Some(args)
            },
        },
        Op {
            name: "log_go",
            run: |a| {
                let (l, buf) = new_logger(Level::Trace, Format::GoDefault);
                log_all(l, a);

                ok(buf.text())
            },
            random: |rng| Some(random_message(rng)),
        },
        Op {
            name: "log_lines",
            run: |a| {
                let (l, buf) = new_logger(Level::Info, Format::AdGuard);
                l.log_lines(Level::Info, &lossy(&a[0]), &a[1]);
                drop(l);

                ok(buf.text())
            },
            random: |rng| {
                Some(vec![
                    rng.pick(TEXTS).into(),
                    rng.mutate(&["a\nb", "", "\n", "a\n\n"], &["\n", "\r", " ", "x"]),
                ])
            },
        },
        Op {
            name: "log_rotate",
            run: rotate,
            random: fixed_only,
        },
        Op {
            name: "syslog",
            run: syslog_op,
            random: |rng| {
                Some(vec![
                    rng.pick(&["AdGuardHome", "agh", "my-tag"]).into(),
                    rng.pick(TEXTS).into(),
                ])
            },
        },
    ]
}

const LEVELS: [Level; 5] = [
    Level::Trace,
    Level::Debug,
    Level::Info,
    Level::Warn,
    Level::Error,
];

const TEXTS: &[&str] = &[
    "",
    "a",
    "a b",
    "a=b",
    "\"",
    "é",
    "\u{7f}",
    "\\",
    "\n",
    "a\nb",
    "\t",
    "\u{a0}",
    "\u{200b}",
    "\u{fffd}",
    "\u{1f600}",
    "%",
    "[x]",
    "\u{ad}",
    "\u{0}",
    "::1",
    "x\n",
];

const KEYS: &[&str] = &[
    "a", "err", "prefix", "prefix", "level", "msg", "time", "source", "", "k v", "é", "k=", "\"",
];

fn random_message(rng: &mut Rng) -> Args {
    let mut args: Args = vec![
        rng.pick(&["0", "1", "2", "3", "4"]).into(),
        rng.pick(TEXTS).into(),
    ];
    for _ in 0..rng.below(6) {
        args.push(rng.pick(&["with", "and", "log", "log"]).into());
        args.push(rng.pick(KEYS).into());

        let (kind, value) = random_value(rng);
        args.push(kind.into());
        args.push(value);
    }

    args
}

fn random_value(rng: &mut Rng) -> (&'static str, Vec<u8>) {
    let num = |n: u64| n.to_string().into_bytes();
    match rng.below(9) {
        0 | 1 => (
            "str",
            if rng.chance(2) {
                rng.pick(TEXTS).into()
            } else {
                rng.text()
            },
        ),
        2 => ("bytes", rng.text()),
        3 => ("int", (rng.number() as i64).to_string().into()),
        4 => ("uint", num(rng.number() >> 1)),
        5 => {
            let f = match rng.below(3) {
                0 => f64::from_bits(rng.u64()),
                1 => rng.number() as f64,
                _ => rng.number() as f64 / 1000.0,
            };

            ("float", (f.to_bits() as i64).to_string().into())
        }
        6 => ("bool", rng.pick(&["true", "false"]).into()),
        7 => ("dur", (rng.number() as i64).to_string().into()),
        _ if rng.chance(3) => ("nil", vec![]),
        _ => ("err", rng.pick(TEXTS).into()),
    }
}

/// A writer that keeps everything.
#[derive(Clone, Default)]
pub struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    pub fn text(&self) -> String {
        lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns a logger without time.  Dropping it completes the buffer.
pub fn new_logger(level: Level, format: Format) -> (Logger, Buffer) {
    let buf = Buffer::default();
    let l = Logger::new(Config {
        level,
        format,
        timestamps: Timestamps::None,
        output: Output::Writer(Box::new(buf.clone())),
    });

    (l.unwrap(), buf)
}

/// Removes the process and task numbers from the lines.
pub fn without_numbers(log: &str) -> String {
    let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());

    log.split_inclusive('\n')
        .map(|line| match line.split_once(' ') {
            Some((nums, rest))
                if nums
                    .split_once('#')
                    .is_some_and(|(a, b)| is_number(a) && is_number(b)) =>
            {
                rest
            }
            _ => line,
        })
        .collect()
}

/// Creates derived loggers and logs a message.  See `logAll` in the oracle.
fn log_all(mut l: Logger, a: &[Vec<u8>]) {
    let texts: Vec<_> = a.iter().map(|a| lossy(a)).collect();
    let mut logger: Vec<Attr<'_>> = vec![];
    let mut record: Vec<Attr<'_>> = vec![];

    for (i, group) in a.iter().enumerate().skip(2).step_by(4) {
        let raw = &a[i + 3];
        let value = match text(&a[i + 2]) {
            "str" => Value::ByteStr(raw),
            "bytes" => Value::Bytes(raw),
            "int" => Value::Int(int(raw)),
            "uint" => Value::Uint(int(raw) as u64),
            "float" => Value::Float(f64::from_bits(int(raw) as u64)),
            "bool" => Value::Bool(raw == b"true"),
            "dur" => Value::Duration(Duration(int(raw))),
            "err" => Value::Display(&texts[i + 3]),
            "nil" => Value::Nil,
            kind => panic!("bad kind {kind}"),
        };
        let attr = (&*texts[i + 1], value);

        match text(group) {
            "with" => {
                l = l.with(&logger);
                logger = vec![attr];
            }
            "and" => logger.push(attr),
            "log" => record.push(attr),
            op => panic!("bad operation {op}"),
        }
    }

    let level = LEVELS[int(&a[0]) as usize];
    l.with(&logger).log(level, &texts[1], &record);
}

fn rotate(a: &[Vec<u8>]) -> Outcome {
    use std::fs::Permissions;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = TempDir::new();
    for file in text(&a[4]).split_whitespace() {
        let (name, size) = file.split_once(':').unwrap();
        let path = dir.0.join(name);
        std::fs::write(&path, vec![0; size.parse().unwrap()]).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    }

    let log_dir = if a[4].is_empty() {
        dir.0.join("sub.dir")
    } else {
        dir.0.clone()
    };
    let file = RotatingFile::new(RotationConfig {
        path: log_dir.join("agh.log"),
        max_size: int(&a[0]),
        max_age: int(&a[1]),
        max_backups: int(&a[2]),
        compress: a[3] == b"true",
        local_time: false,
    });
    let l = Logger::new(Config {
        timestamps: Timestamps::None,
        output: Output::File(file),
        ..Config::default()
    })
    .unwrap();

    for len in &a[5..] {
        l.log(Level::Info, &"x".repeat(int(len) as usize), &[]);
        l.flush();

        // The names of old files have milliseconds.
        std::thread::sleep(std::time::Duration::from_millis(2));
    }

    // The old files are cleaned up in the background.
    std::thread::sleep(std::time::Duration::from_millis(300));
    drop(l);

    let mut entries: Vec<_> = std::fs::read_dir(&log_dir)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);

    let lines: Vec<_> = entries
        .iter()
        .map(|e| {
            let meta = e.metadata().unwrap();
            let name = e.file_name().into_string().unwrap();
            let content = content_sum(&e.path());

            format!(
                "{} {} {content}",
                hide_time(&name),
                super::files::show_mode(meta.mode())
            )
        })
        .collect();

    ok(lines.join("\n"))
}

/// Returns the length and the checksum of the data in a file, after
/// decompression.  Compressed files of another compressor differ, their data
/// must not.
fn content_sum(path: &std::path::Path) -> String {
    let mut data = std::fs::read(path).unwrap();
    if path.extension().is_some_and(|ext| ext == "gz") {
        let mut plain = Vec::new();
        if GzDecoder::new(&*data).read_to_end(&mut plain).is_err() {
            return "not gzip".to_owned();
        }

        data = plain;
    }

    let mut crc = Crc::new();
    crc.update(&data);

    format!("{} {:08x}", data.len(), crc.sum())
}

/// Replaces the time in the name of a file from this run.
fn hide_time(name: &str) -> String {
    const LEN: usize = "2006-01-02T15-04-05.000".len();

    match name.strip_prefix("agh-") {
        Some(rest) if rest.len() > LEN && rest > "2025" => format!("agh-NOW{}", &rest[LEN..]),
        _ => name.to_owned(),
    }
}

fn syslog_op(a: &[Vec<u8>]) -> Outcome {
    let dir = TempDir::short();
    let sock_path = dir.0.join("log.sock");
    let sock = UnixDatagram::bind(&sock_path).unwrap();
    sock.set_read_timeout(Some(StdDuration::from_secs(1)))
        .unwrap();

    let tag = text(&a[0]);
    let sys = Syslog::connect_to(tag, [&sock_path]).unwrap();
    let l = Logger::new(Config {
        level: Level::Info,
        format: Format::AdGuard,
        timestamps: Timestamps::None,
        output: Output::Syslog(sys),
    })
    .unwrap();
    l.log(Level::Info, &lossy(&a[1]), &[]);
    drop(l);

    let mut buf = [0_u8; 4096];
    let n = sock.recv(&mut buf).unwrap();
    let pkt = lossy(&buf[..n]).into_owned();

    ok(mask_syslog_header(&pkt, tag))
}

fn mask_syslog_header(pkt: &str, tag: &str) -> String {
    // `<PRI>Mmm dd HH:MM:SS TAG[PID]: `
    let Some(gt) = pkt.find('>') else {
        return pkt.to_owned();
    };
    let rest = &pkt[gt + 1..];
    // time.Stamp is always 15 bytes: "Jan  2 15:04:05"
    let Some(after_stamp) = rest.get(15..).and_then(|s| s.strip_prefix(' ')) else {
        return pkt.to_owned();
    };
    let Some(after_tag) = after_stamp.strip_prefix(tag) else {
        return pkt.to_owned();
    };
    let Some(colon) = after_tag.find("]: ") else {
        return pkt.to_owned();
    };

    format!(
        "{}STAMP {tag}[PID]: {}",
        &pkt[..=gt],
        &after_tag[colon + 3..]
    )
}
