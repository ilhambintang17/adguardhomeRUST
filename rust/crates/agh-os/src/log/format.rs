//! The layout of the lines.

use std::cell::Cell;
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::SystemTime;

use agh_base::quote::Q;
use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::value::append_string;
use super::{Attr, Format, KEY_PREFIX, Level, Shared, Timestamps};

/// The largest buffer that a thread keeps for its next message.
const MAX_KEPT_BUFFER: usize = 4 * 1024;

thread_local! {
    /// The buffer for the lines of this thread.
    static BUFFER: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// The attributes of a logger, already formatted.
#[derive(Clone, Default)]
pub(super) struct LoggerAttrs {
    prefix: Vec<u8>,

    /// The attributes with spaces between them, but without the prefix.
    text: String,

    /// The number of attributes, including those that aren't in the text.
    count: usize,
}

impl LoggerAttrs {
    pub(super) fn with(&self, attrs: &[Attr<'_>], format: Format) -> Self {
        let mut res = self.clone();
        for (key, value) in attrs {
            if format == Format::AdGuard && *key == KEY_PREFIX {
                res.prefix.clear();
                value.append_raw_bytes(&mut res.prefix);
            } else {
                append_attr(&mut res.text, 0, (key, *value), format);
            }
        }

        res.count += attrs.len();

        res
    }
}

/// A message on its way to the output.
pub(super) struct Line<'a> {
    pub(super) shared: &'a Shared,
    pub(super) logger: &'a LoggerAttrs,

    /// Whether debug messages are enabled.
    pub(super) is_debug: bool,
}

impl Line<'_> {
    pub(super) fn write(&self, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        // Take the buffer, because formatting an attribute may log something.
        let mut out = BUFFER.take();
        out.clear();

        match self.shared.format {
            Format::AdGuard => self.append_adguard(&mut out, level, msg, attrs),
            Format::GoDefault => self.append_go_default(&mut out, level, msg, attrs),
        }

        self.shared.queue.push(&out, level >= Level::Error);

        if out.capacity() <= MAX_KEPT_BUFFER {
            BUFFER.set(out);
        }
    }

    fn append_adguard(&self, out: &mut Vec<u8>, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        let mut msg_prefix = Vec::new();
        for (_, value) in attrs.iter().filter(|(key, _)| *key == KEY_PREFIX) {
            msg_prefix.clear();
            value.append_raw_bytes(&mut msg_prefix);
        }

        let mut prefix = self.logger.prefix.as_slice();
        if prefix.is_empty() {
            prefix = &msg_prefix;
        } else if !msg_prefix.is_empty() && self.is_debug {
            self.append_header(out, "debug");
            let _ = writeln!(
                out,
                "legacy logger: got prefix {} in record for logger with prefix {}",
                Q(&msg_prefix),
                Q(prefix),
            );

            // The original writes this as a message of its own.
            self.shared.queue.push(out, false);
            out.clear();
        }

        let (name, note) = match level {
            Level::Trace => ("debug", "trace: "),
            Level::Debug => ("debug", ""),
            Level::Info => ("info", ""),
            Level::Warn => ("info", "warning: "),
            Level::Error => ("error", ""),
        };

        self.append_header(out, name);
        if !prefix.is_empty() {
            out.extend_from_slice(prefix);
            out.extend_from_slice(b": ");
        }

        out.extend_from_slice(note.as_bytes());
        out.extend_from_slice(msg.as_bytes());

        // The original counts all attributes here, even those that it doesn't
        // show, but only one prefix.
        let count = self.logger.count + attrs.len();
        if count > usize::from(!prefix.is_empty()) {
            out.push(b' ');
        }

        let mut attr_buf = String::new();
        attr_buf.push_str(&self.logger.text);
        for (key, value) in attrs {
            if *key != KEY_PREFIX {
                append_attr(&mut attr_buf, 0, (key, *value), Format::AdGuard);
            }
        }
        out.extend_from_slice(attr_buf.as_bytes());

        out.push(b'\n');
    }

    fn append_go_default(&self, out: &mut Vec<u8>, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        let mut line = String::new();
        self.append_time_str(&mut line);
        line.push_str(match level {
            Level::Trace => "DEBUG-4",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        });
        line.push(' ');
        line.push_str(msg);

        if !self.logger.text.is_empty() {
            line.push(' ');
            line.push_str(&self.logger.text);
        }

        for (key, value) in attrs {
            append_attr(&mut line, 0, (key, *value), Format::GoDefault);
        }

        if !line.ends_with('\n') {
            line.push('\n');
        }
        out.extend_from_slice(line.as_bytes());
    }

    /// Appends the part of the line that doesn't depend on the message.
    fn append_header(&self, out: &mut Vec<u8>, level: &str) {
        self.append_time(out);
        if self.is_debug {
            let _ = write!(out, "{}#{} ", self.shared.pid, task_number());
        }

        out.push(b'[');
        out.extend_from_slice(level.as_bytes());
        out.extend_from_slice(b"] ");
    }

    fn append_time(&self, out: &mut Vec<u8>) {
        if self.shared.timestamps != Timestamps::None {
            let mut s = String::new();
            append_time(
                &mut s,
                now(),
                &self.shared.zone,
                self.shared.timestamps == Timestamps::Micros,
            );
            out.extend_from_slice(s.as_bytes());
        }
    }

    fn append_time_str(&self, out: &mut String) {
        if self.shared.timestamps != Timestamps::None {
            append_time(
                out,
                now(),
                &self.shared.zone,
                self.shared.timestamps == Timestamps::Micros,
            );
        }
    }
}

/// Returns the line about messages that were dropped.
pub(super) fn drop_report(
    format: Format,
    timestamps: Timestamps,
    zone: &TimeZone,
    count: u64,
) -> Vec<u8> {
    let mut line = String::new();
    if timestamps != Timestamps::None {
        append_time(&mut line, now(), zone, timestamps == Timestamps::Micros);
    }

    let level = match format {
        Format::AdGuard => "[error]",
        Format::GoDefault => "ERROR",
    };
    let _ = writeln!(line, "{level} log: dropped {count} messages");

    line.into_bytes()
}

/// Appends an attribute, with a space before it if there is something in `out`
/// after `start`.
fn append_attr(out: &mut String, start: usize, (key, value): Attr<'_>, format: Format) {
    if key.is_empty() && matches!(value, super::Value::Nil) {
        return;
    }

    // The original removes the attributes with the names that slog reserves.
    if format == Format::AdGuard && matches!(key, "level" | "msg" | "source" | "time") {
        return;
    }

    if out.len() > start {
        out.push(' ');
    }

    append_string(out, key.as_bytes());
    out.push('=');
    value.append(out);
}

/// Appends the time in the format of Go's `log`, with a space after it.
fn append_time(out: &mut String, time: Timestamp, zone: &TimeZone, with_micros: bool) {
    let t = zone.to_offset(time).to_datetime(time);
    let _ = write!(
        out,
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
    );

    if with_micros {
        let _ = write!(out, ".{:06}", t.subsec_nanosecond() / 1000);
    }

    out.push(' ');
}

/// Returns the current time.
pub(super) fn now() -> Timestamp {
    Timestamp::try_from(SystemTime::now()).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Returns the number that takes the place of the number of the goroutine.
fn task_number() -> TaskNumber {
    TaskNumber(tokio::task::try_id())
}

struct TaskNumber(Option<tokio::task::Id>);

impl std::fmt::Display for TaskNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(id) => id.fmt(f),
            None => nix::unistd::gettid().fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time() {
        let zone = TimeZone::get("Asia/Jakarta").unwrap();
        let time = Timestamp::new(1_766_679_365, 708_013_999).unwrap();

        let mut out = String::new();
        append_time(&mut out, time, &zone, true);
        append_time(&mut out, time, &TimeZone::UTC, false);
        assert_eq!(out, "2025/12/25 23:16:05.708013 2025/12/25 16:16:05 ");
    }
}
