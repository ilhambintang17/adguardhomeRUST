//! The logger, with the text format of `golibs/logutil/slogutil`.
//!
//! ```text
//! 2026/12/25 23:16:05.708013 [info] dnsproxy: starting listener proto=udp
//! 2026/12/25 23:16:05.708013 4242#17 [debug] dnsproxy: got answer elapsed=1.2ms
//! ```
//!
//! The second line shows the process and goroutine numbers that the original
//! adds when debug messages are enabled.  The Rust version has the number of the
//! tokio task there, or that of the thread outside of tasks.
//!
//! Use the macros [`trace!`], [`debug!`], [`info!`], [`warn!`], and [`error!`].
//! They compare the level first, and only then evaluate the message and the
//! attributes, so a disabled message costs one comparison:
//!
//! ```
//! use agh_os::log::{self, KEY_ERROR, Logger};
//!
//! # let addr = "127.0.0.1:53";
//! # let err = std::io::Error::other("no such host");
//! # let base = Logger::discard();
//! let l = base.with_prefix("dnsproxy");
//! log::debug!(l, "exchanging", "addr" => addr, "attempt" => 1, KEY_ERROR => %err);
//! ```
//!
//! A `%` before a value shows it with [`Display`](std::fmt::Display).  Without
//! it, the value goes through [`Value::from`].
//!
//! # Writing
//!
//! A separate thread writes the lines, so a slow disk or terminal doesn't stop
//! the async runtime.  The original writes each line before it goes on, and only
//! the goroutine that logs waits for a blocked output.  A thread here serves many
//! tasks, so:
//!
//! - A message of [`Level::Error`] is written before the call returns.  In a
//!   runtime the call waits for at most 100 ms.
//! - When [`MAX_QUEUED`] bytes are waiting, a thread outside of a runtime waits.
//!   A task drops its message, and the number of dropped messages is logged.
//! - Messages below [`Level::Error`] that are still queued are lost if the
//!   process is killed, aborts, or runs out of memory.
//!
//! The program must hold a [`FlushGuard`], which writes the queue out at the end
//! of `main` and on a panic, even if some task still has a clone of the logger.
//! [`std::process::exit`] runs no destructors, so call [`Logger::exit`] instead.

mod format;
mod rotate;
mod syslog;
mod value;
mod writer;
mod zone;

use std::io;
use std::sync::{Arc, Weak};

pub use rotate::{RotatingFile, RotationConfig};
pub use syslog::Syslog;
pub use value::{Attr, Value};
pub use writer::MAX_QUEUED;
pub use zone::local_time_zone;

pub use crate::{
    __log as log, __log_debug as debug, __log_error as error, __log_info as info,
    __log_trace as trace, __log_warn as warn,
};

use format::{Line, LoggerAttrs};
use writer::{EXIT_WAIT, Queue};

/// The key of the attribute with an error.
pub const KEY_ERROR: &str = "err";

/// The key of the attribute that the log format puts before the message.
pub const KEY_PREFIX: &str = "prefix";

/// The prefix of the messages of the DNS proxy.
pub const PREFIX_DNS_PROXY: &str = "dnsproxy";

/// The key of the attribute with the name of a client.
pub const KEY_CLIENT_NAME: &str = "client_name";

/// The key of the attribute with the type of an upstream, see [`UpstreamType`].
pub const KEY_UPSTREAM_TYPE: &str = "upstream_type";

/// What an upstream is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamType {
    /// Resolves the addresses of other upstreams.
    Bootstrap,
    /// Belongs to one client.
    Custom,
    /// Is used when the main ones fail.
    Fallback,
    /// Resolves PTR records of local addresses.
    Local,
    /// Is used for all other queries.
    Main,
    /// Is used by safe browsing and parental control.
    Service,
    /// Is only checked, not used.
    Test,
}

impl UpstreamType {
    /// The value of the log attribute.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Custom => "custom",
            Self::Fallback => "fallback",
            Self::Local => "local",
            Self::Main => "main",
            Self::Service => "service",
            Self::Test => "test",
        }
    }
}

/// The importance of a message.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Level {
    /// Details of the work with single packets.
    Trace,
    /// Everything that helps to find a problem.
    Debug,
    /// Normal events.
    Info,
    /// Problems that don't stop anything.
    Warn,
    /// Failures.
    Error,
}

/// The layout of the lines.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Format {
    /// The normal format, with the level in square brackets.
    #[default]
    AdGuard,

    /// The format of Go's `slog.Default`, which AdGuard Home uses until it has
    /// read the logging settings.
    GoDefault,
}

/// The time at the beginning of each line.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Timestamps {
    /// No time.
    None,

    /// Local time with seconds.
    Seconds,

    /// Local time with microseconds.
    #[default]
    Micros,
}

/// Where the lines go.
#[derive(Default)]
pub enum Output {
    /// The standard error stream.  This is where AdGuard Home writes its log by
    /// default.
    #[default]
    Stderr,

    /// A file that is replaced when it grows too large.
    File(RotatingFile),

    /// The system log.
    Syslog(Syslog),

    /// Anything else, one call of `write_all` for each message.
    Writer(Box<dyn io::Write + Send>),
}

/// The settings of a [`Logger`].
pub struct Config {
    /// The lowest level that is logged.
    pub level: Level,

    /// The layout of the lines.
    pub format: Format,

    /// The time at the beginning of each line.
    pub timestamps: Timestamps,

    /// Where the lines go.
    pub output: Output,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            level: Level::Info,
            format: Format::default(),
            timestamps: Timestamps::default(),
            output: Output::default(),
        }
    }
}

/// Writes messages with a prefix and attributes.  Cloning it is cheap, and
/// clones share the output.
#[derive(Clone)]
pub struct Logger {
    /// The lowest enabled level as a number, or [`DISABLED`].  It is here and not
    /// behind the pointer to make the check of a disabled level cheap.
    min_level: u8,

    inner: Option<Arc<Inner>>,
}

/// The value of [`Logger::min_level`] that is above all levels.
const DISABLED: u8 = Level::Error as u8 + 1;

struct Inner {
    shared: Arc<Shared>,
    attrs: LoggerAttrs,
}

/// The part that is common to all loggers with the same output.
struct Shared {
    queue: Queue,
    format: Format,
    timestamps: Timestamps,
    zone: jiff::tz::TimeZone,
    pid: u32,
}

impl Logger {
    /// Creates a logger and starts its writing thread.
    pub fn new(conf: Config) -> io::Result<Self> {
        let zone = local_time_zone();
        let report = {
            let (format, timestamps, zone) = (conf.format, conf.timestamps, zone.clone());

            Box::new(move |count| format::drop_report(format, timestamps, &zone, count))
        };
        let shared = Shared {
            queue: Queue::new(conf.output, report)?,
            format: conf.format,
            timestamps: conf.timestamps,
            zone,
            pid: std::process::id(),
        };

        Ok(Self {
            min_level: conf.level as u8,
            inner: Some(Arc::new(Inner {
                shared: Arc::new(shared),
                attrs: LoggerAttrs::default(),
            })),
        })
    }

    /// Returns a logger that writes nothing.
    pub const fn discard() -> Self {
        Self {
            min_level: DISABLED,
            inner: None,
        }
    }

    /// Reports whether messages of this level are written.
    #[inline]
    pub fn enabled(&self, level: Level) -> bool {
        level as u8 >= self.min_level
    }

    /// Returns a logger that adds the attributes to each message.
    #[must_use]
    pub fn with(&self, attrs: &[Attr<'_>]) -> Self {
        let inner = self.inner.as_ref().map(|inner| {
            Arc::new(Inner {
                shared: Arc::clone(&inner.shared),
                attrs: inner.attrs.with(attrs, inner.shared.format),
            })
        });

        Self {
            min_level: self.min_level,
            inner,
        }
    }

    /// Returns a logger that puts `prefix` before each message.
    #[must_use]
    pub fn with_prefix(&self, prefix: &str) -> Self {
        self.with(&[(KEY_PREFIX, Value::Str(prefix))])
    }

    /// Returns a logger for the messages about upstreams of the given type.
    #[must_use]
    pub fn for_upstream(&self, typ: UpstreamType) -> Self {
        self.with(&[
            (KEY_PREFIX, Value::Str(PREFIX_DNS_PROXY)),
            (KEY_UPSTREAM_TYPE, Value::Str(typ.as_str())),
        ])
    }

    /// Writes a message.  Prefer the macros, which don't evaluate the arguments
    /// if the level is disabled.
    pub fn log(&self, level: Level, msg: &str, attrs: &[Attr<'_>]) {
        if !self.enabled(level) {
            return;
        }

        let Some(inner) = &self.inner else {
            return;
        };

        let line = Line {
            shared: &inner.shared,
            logger: &inner.attrs,
            is_debug: self.enabled(Level::Debug),
        };

        line.write(level, msg, attrs);
    }

    /// Writes each line of `text` as a separate message, including empty ones.
    pub fn log_lines(&self, level: Level, msg: &str, text: impl AsRef<[u8]>) {
        if !self.enabled(level) {
            return;
        }

        for (i, line) in text.as_ref().split(|&b| b == b'\n').enumerate() {
            self.log(
                level,
                msg,
                &[
                    ("line_num", Value::from(i + 1)),
                    ("line", Value::ByteStr(line)),
                ],
            );
        }
    }

    /// Waits until everything that has been logged is written.
    pub fn flush(&self) {
        if let Some(inner) = &self.inner {
            inner.shared.queue.flush(None);
        }
    }

    /// Returns a guard that writes the queue out when it is dropped, and also
    /// installs a panic hook that does the same.  `main` should hold it.
    #[must_use]
    pub fn flush_guard(&self) -> FlushGuard {
        let shared = self.inner.as_ref().map(|inner| Arc::clone(&inner.shared));
        if let Some(shared) = &shared {
            flush_on_panic(Arc::downgrade(shared));
        }

        FlushGuard(shared)
    }

    /// Writes out the log and exits the process.  Doesn't wait for an output
    /// that is blocked for more than five seconds.
    pub fn exit(&self, code: crate::exec::ExitCode) -> ! {
        if let Some(inner) = &self.inner {
            inner.shared.queue.flush(Some(EXIT_WAIT));
        }

        std::process::exit(code)
    }
}

/// Writes the queue of a logger out when it is dropped, see
/// [`Logger::flush_guard`].
#[must_use]
pub struct FlushGuard(Option<Arc<Shared>>);

impl Drop for FlushGuard {
    fn drop(&mut self) {
        if let Some(shared) = &self.0 {
            shared.queue.flush(Some(EXIT_WAIT));
        }
    }
}

/// Writes the queue out before the panic is reported.
fn flush_on_panic(shared: Weak<Shared>) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // The writing thread can't wait for itself.
        if std::thread::current().name() != Some(writer::THREAD_NAME)
            && let Some(shared) = shared.upgrade()
        {
            shared.queue.flush(Some(EXIT_WAIT));
        }

        previous(info);
    }));
}

/// Writes a message with the given level.  See the [module](self)
/// documentation.
#[doc(hidden)]
#[macro_export]
macro_rules! __log {
    ($logger:expr, $level:expr, $msg:expr $(, $($attrs:tt)*)?) => {{
        let logger: &$crate::log::Logger = &$logger;
        let level = $level;
        if logger.enabled(level) {
            $crate::__log_attrs!(logger, level, $msg, [] $($($attrs)*)?);
        }
    }};
}

/// Turns the attributes of a message into a slice, one after the other.
#[doc(hidden)]
#[macro_export]
macro_rules! __log_attrs {
    ($l:ident, $lvl:ident, $msg:expr, [$($done:tt)*]) => {
        $l.log($lvl, ::core::convert::AsRef::<str>::as_ref(&$msg), &[$($done)*])
    };
    ($l:ident, $lvl:ident, $msg:expr, [$($done:tt)*] $k:expr => % $v:expr $(, $($rest:tt)*)?) => {
        $crate::__log_attrs!(
            $l, $lvl, $msg, [$($done)* ($k, $crate::log::Value::Display(&$v)),] $($($rest)*)?
        )
    };
    ($l:ident, $lvl:ident, $msg:expr, [$($done:tt)*] $k:expr => $v:expr $(, $($rest:tt)*)?) => {
        $crate::__log_attrs!(
            $l, $lvl, $msg, [$($done)* ($k, $crate::log::Value::from($v)),] $($($rest)*)?
        )
    };
}

/// Writes a message with [`Level::Trace`](crate::log::Level::Trace).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_trace {
    ($logger:expr, $($args:tt)*) => {
        $crate::__log!($logger, $crate::log::Level::Trace, $($args)*)
    };
}

/// Writes a message with [`Level::Debug`](crate::log::Level::Debug).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_debug {
    ($logger:expr, $($args:tt)*) => {
        $crate::__log!($logger, $crate::log::Level::Debug, $($args)*)
    };
}

/// Writes a message with [`Level::Info`](crate::log::Level::Info).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_info {
    ($logger:expr, $($args:tt)*) => {
        $crate::__log!($logger, $crate::log::Level::Info, $($args)*)
    };
}

/// Writes a message with [`Level::Warn`](crate::log::Level::Warn).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_warn {
    ($logger:expr, $($args:tt)*) => {
        $crate::__log!($logger, $crate::log::Level::Warn, $($args)*)
    };
}

/// Writes a message with [`Level::Error`](crate::log::Level::Error).
#[doc(hidden)]
#[macro_export]
macro_rules! __log_error {
    ($logger:expr, $($args:tt)*) => {
        $crate::__log!($logger, $crate::log::Level::Error, $($args)*)
    };
}
