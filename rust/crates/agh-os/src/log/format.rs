//! The layout of the lines.

use std::cell::Cell;
use std::fmt::Write as _;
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
    static BUFFER: Cell<String> = const { Cell::new(String::new()) };
}

/// The attributes of a logger, already formatted.
#[derive(Clone, Default)]
pub(super) struct LoggerAttrs {
    prefix: String,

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
                value.append_raw(&mut res.prefix);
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

        self.shared.queue.push(out.as_bytes());

        if out.capacity() <= MAX_KEPT_BUFFER {
            BUFFER.set(out);
        }
    }

    fn append_adguard(&self, out: &mut String, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        let mut msg_prefix = String::new();
        for (_, value) in attrs.iter().filter(|(key, _)| *key == KEY_PREFIX) {
            msg_prefix.clear();
            value.append_raw(&mut msg_prefix);
        }

        let mut prefix = self.logger.prefix.as_str();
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
            self.shared.queue.push(out.as_bytes());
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
            out.push_str(prefix);
            out.push_str(": ");
        }

        out.push_str(note);
        out.push_str(msg);

        // The original counts all attributes here, even those that it doesn't
        // show, but only one prefix.
        let count = self.logger.count + attrs.len();
        if count > usize::from(!prefix.is_empty()) {
            out.push(' ');
        }

        let start = out.len();
        out.push_str(&self.logger.text);
        for (key, value) in attrs {
            if *key != KEY_PREFIX {
                append_attr(out, start, (key, *value), Format::AdGuard);
            }
        }

        out.push('\n');
    }

    fn append_go_default(&self, out: &mut String, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        self.append_time(out);
        out.push_str(match level {
            Level::Trace => "DEBUG-4",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        });
        out.push(' ');
        out.push_str(msg);

        if !self.logger.text.is_empty() {
            out.push(' ');
            out.push_str(&self.logger.text);
        }

        for (key, value) in attrs {
            append_attr(out, 0, (key, *value), Format::GoDefault);
        }

        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    /// Appends the part of the line that doesn't depend on the message.
    fn append_header(&self, out: &mut String, level: &str) {
        self.append_time(out);
        if self.is_debug {
            let _ = write!(out, "{}#{} ", self.shared.pid, task_number());
        }

        out.push('[');
        out.push_str(level);
        out.push_str("] ");
    }

    fn append_time(&self, out: &mut String) {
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
