//! Time zones, found in the same way and with the same errors as in Go.

use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use agh_base::{Error, Sentinel};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{TimeZone, TimeZoneDatabase};

/// Folders with the time zone database.
const SOURCES: [&str; 4] = [
    "/usr/share/zoneinfo/",
    "/usr/share/lib/zoneinfo/",
    "/usr/lib/locale/TZ/",
    "/etc/zoneinfo",
];

const ERR_BAD_NAME: Sentinel = Sentinel::new("time: invalid location name");
const ERR_BAD_DATA: Sentinel = Sentinel::new("malformed time zone information");

/// A time zone, which is `time.Location` in Go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    name: Arc<str>,
    tz: TimeZone,
}

impl Default for Location {
    fn default() -> Self {
        Self::utc()
    }
}

impl Location {
    /// Returns UTC.
    pub fn utc() -> Self {
        Self {
            name: "UTC".into(),
            tz: TimeZone::UTC,
        }
    }

    /// Returns the time zone of the system.  It is read once.
    pub fn local() -> Self {
        static LOCAL: OnceLock<Location> = OnceLock::new();

        LOCAL.get_or_init(Self::find_local).clone()
    }

    fn find_local() -> Self {
        let tz = std::env::var_os("TZ").map(|tz| tz.to_string_lossy().into_owned());
        let found = match tz.as_deref().map(|tz| tz.strip_prefix(':').unwrap_or(tz)) {
            None => load_from(["/etc"], "localtime").map(|l| l.renamed("Local")),
            Some(tz) if tz.starts_with('/') => {
                let name = if tz == "/etc/localtime" { "Local" } else { tz };

                load_from([""], tz).map(|l| l.renamed(name))
            }
            Some("" | "UTC") => return Self::utc(),
            Some(tz) => load_from(SOURCES, tz),
        };

        found.unwrap_or_default()
    }

    /// Finds a time zone by its name, like `time.LoadLocation`.  The database
    /// of the system comes first, and then the one in this program.
    pub fn load(name: &str) -> Result<Self, Error> {
        match name {
            "" | "UTC" => return Ok(Self::utc()),
            "Local" => return Ok(Self::local()),
            _ if name.contains("..") || name.starts_with(['/', '\\']) => {
                return Err(ERR_BAD_NAME.into());
            }
            _ => {}
        }

        let env = std::env::var("ZONEINFO").unwrap_or_default();
        let mut first_err = None;
        if !env.is_empty() {
            match std::fs::read(Path::new(&format!("{env}/{name}"))) {
                Ok(data) => {
                    if let Some(tz) = parse(name, &data) {
                        return Ok(Self {
                            name: name.into(),
                            tz,
                        });
                    }
                    // Go's time.LoadLocation shadows `err` inside the parse `if`
                    // block, leaving `firstErr` nil on malformed ZONEINFO data.
                }
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    first_err = Some(Error::msg(errno_text(&err)));
                }
                Err(_) => {}
            }
        }

        load_from(SOURCES, name).map_err(|err| first_err.unwrap_or(err))
    }

    /// Returns the name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the wall clock at the given time.
    pub fn at(&self, t: Timestamp) -> DateTime {
        self.tz.to_datetime(t)
    }

    /// Returns the seconds to the east of UTC at the given Unix time.  Times
    /// that are too far away have the offset of the closest supported time.
    pub fn offset(&self, unix: i64) -> i32 {
        let t = Timestamp::from_second(unix).unwrap_or(if unix < 0 {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        });

        self.tz.to_offset(t).seconds()
    }

    fn renamed(self, name: &str) -> Self {
        Self {
            name: name.into(),
            ..self
        }
    }
}

/// Loads a time zone from the first folder that has it.  When there is none,
/// the error is the first one that isn't about a missing file.
fn load_from<'a>(dirs: impl IntoIterator<Item = &'a str>, name: &str) -> Result<Location, Error> {
    let mut first_err = None;
    for dir in dirs {
        let data = match std::fs::read(Path::new(&format!("{dir}/{name}"))) {
            Ok(data) => data,
            Err(err) => {
                if err.kind() != io::ErrorKind::NotFound {
                    first_err.get_or_insert_with(|| Error::msg(errno_text(&err)));
                }

                continue;
            }
        };

        match parse(name, &data) {
            Some(tz) => {
                return Ok(Location {
                    name: name.into(),
                    tz,
                });
            }
            None => _ = first_err.get_or_insert_with(|| ERR_BAD_DATA.into()),
        }
    }

    // The lookup in this database ignores the case, unlike the one in Go.
    let bundled = TimeZoneDatabase::bundled().get(name).ok();
    if let Some(tz) = bundled.filter(|tz| tz.iana_name() == Some(name)) {
        return Ok(Location {
            name: name.into(),
            tz,
        });
    }

    Err(first_err.unwrap_or_else(|| Error::msg(format!("unknown time zone {name}"))))
}

/// Parses a file of the time zone database.
fn parse(name: &str, data: &[u8]) -> Option<TimeZone> {
    // Go doesn't know version 4.
    data.get(4).filter(|v| matches!(v, 0 | b'2' | b'3'))?;

    TimeZone::tzif(name, data).ok()
}

/// Returns the text of Go's `syscall.Errno` for errors that a name can cause.
fn errno_text(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::IsADirectory => "is a directory".to_owned(),
        io::ErrorKind::NotADirectory => "not a directory".to_owned(),
        io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        io::ErrorKind::InvalidFilename => "file name too long".to_owned(),
        // The name has a zero byte.
        io::ErrorKind::InvalidInput => "invalid argument".to_owned(),
        _ => err.to_string(),
    }
}
