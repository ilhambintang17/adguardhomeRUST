//! Time zones, found in the same way and with the same errors as in Go.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read as _};
use std::sync::{Arc, OnceLock};

use agh_base::{Error, Sentinel};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

/// Folders with the time zone database.
const SOURCES: [&str; 4] = [
    "/usr/share/zoneinfo/",
    "/usr/share/lib/zoneinfo/",
    "/usr/lib/locale/TZ/",
    "/etc/zoneinfo",
];

/// The database in the program, which is the one of `time/tzdata` in Go.
const EMBEDDED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/zoneinfo.zip"));

/// Largest file that Go reads from a folder of the database.
const MAX_FILE_SIZE: u64 = 10 << 20;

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
            match read_source(&env, name) {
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
                Err(err) => first_err = err,
            }
        }

        load_from(SOURCES, name).map_err(|err| first_err.unwrap_or(err))
    }

    /// Finds a time zone in the database of the program only.
    #[doc(hidden)]
    pub fn load_embedded(name: &str) -> Option<Self> {
        let data = zip_entry(EMBEDDED, name).ok()?;

        parse(name, data).map(|tz| Self {
            name: name.into(),
            tz,
        })
    }

    /// Returns the database of the program.
    #[doc(hidden)]
    pub fn embedded_database() -> &'static [u8] {
        EMBEDDED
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

    /// Returns the text that Go has for an error of the system.  Go makes its
    /// table from the C library with a lower-case first letter.
    #[doc(hidden)]
    pub fn errno_text(err: &io::Error) -> String {
        let Some(code) = err.raw_os_error() else {
            // The name has a zero byte.
            return "invalid argument".to_owned();
        };
        // Numbers that aren't in the table of Go.
        if matches!(code, 41 | 58) || code > 132 {
            return format!("errno {code}");
        }
        let mut s = err.to_string();
        s.truncate(s.len() - format!(" (os error {code})").len());
        let mut chars = s.chars();
        if chars.next().is_some_and(char::is_uppercase)
            && chars.next().is_some_and(char::is_lowercase)
        {
            s[..1].make_ascii_lowercase();
        }

        s
    }

    fn renamed(self, name: &str) -> Self {
        Self {
            name: name.into(),
            ..self
        }
    }
}

/// Loads a time zone from the first source that has it, and then from the
/// database in the program.  When there is none, the error is the first one
/// that isn't about a missing file.
fn load_from<'a>(dirs: impl IntoIterator<Item = &'a str>, name: &str) -> Result<Location, Error> {
    let mut first_err = None;
    let found = dirs
        .into_iter()
        .map(|dir| read_source(dir, name))
        .chain(std::iter::once_with(|| {
            zip_entry(EMBEDDED, name)
                .map(Cow::Borrowed)
                .map_err(|_| None)
        }));
    for data in found {
        let err = match data {
            Ok(data) => match parse(name, &data) {
                Some(tz) => {
                    return Ok(Location {
                        name: name.into(),
                        tz,
                    });
                }
                None => Some(ERR_BAD_DATA.into()),
            },
            Err(err) => err,
        };
        first_err = first_err.or(err);
    }

    Err(first_err.unwrap_or_else(|| Error::msg(format!("unknown time zone {name}"))))
}

/// Reads the data of a time zone from a folder or an uncompressed zip file.
/// The error is `None` when there is no such zone.
fn read_source(source: &str, name: &str) -> Result<Cow<'static, [u8]>, Option<Error>> {
    let is_zip = source.len() > 4 && source.ends_with(".zip");
    let path = match source {
        _ if is_zip => source.to_owned(),
        "" => name.to_owned(),
        _ => format!("{source}/{name}"),
    };

    let os_error = |err: io::Error| {
        (err.kind() != io::ErrorKind::NotFound).then(|| Error::msg(Location::errno_text(&err)))
    };
    let file = File::open(&path).map_err(os_error)?;
    let mut data = Vec::new();
    if is_zip {
        let mut file = file;
        file.read_to_end(&mut data)
            .map_err(|_| Some(ZipError::Corrupt.text(source, name)))?;

        return match zip_entry(&data, name) {
            Ok(entry) => Ok(entry.to_vec().into()),
            Err(ZipError::Missing) => Err(None),
            Err(err) => Err(Some(err.text(source, name))),
        };
    }

    file.take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(os_error)?;
    if data.len() as u64 > MAX_FILE_SIZE {
        return Err(Some(Error::msg(format!("time: file {path} is too large"))));
    }

    Ok(data.into())
}

/// Reason why a zip file gave no data.
enum ZipError {
    Corrupt,
    Compressed,
    Missing,
}

impl ZipError {
    fn text(&self, zip: &str, name: &str) -> Error {
        Error::msg(match self {
            Self::Compressed => format!("unsupported compression for {name} in {zip}"),
            Self::Corrupt | Self::Missing => format!("corrupt zip file {zip}"),
        })
    }
}

/// Returns a file of an uncompressed zip file, reading it like Go does.
fn zip_entry<'a>(zip: &'a [u8], name: &str) -> Result<&'a [u8], ZipError> {
    /// Returns the little-endian number of `N` bytes at `at`, or 0.
    fn get<const N: usize>(b: &[u8], at: usize) -> usize {
        b.get(at..at + N).map_or(0, |b| {
            b.iter().rev().fold(0, |n, &b| n << 8 | usize::from(b))
        })
    }
    let part = |start: usize, len: usize| {
        start
            .checked_add(len)
            .and_then(|end| zip.get(start..end))
            .ok_or(ZipError::Corrupt)
    };

    let end = zip.len().checked_sub(22).ok_or(ZipError::Corrupt)?;
    let end = part(end, 22)?;
    if get::<4>(end, 0) != 0x0605_4b50 {
        return Err(ZipError::Corrupt);
    }

    let mut dir = part(get::<4>(end, 16), get::<4>(end, 12))?;
    for _ in 0..get::<2>(end, 10) {
        if get::<4>(dir, 0) != 0x0201_4b50 {
            break;
        }

        let method = get::<2>(dir, 10);
        let size = get::<4>(dir, 24);
        let name_len = get::<2>(dir, 28);
        let skip = 46 + name_len + get::<2>(dir, 30) + get::<2>(dir, 32);
        let off = get::<4>(dir, 42);
        let found = dir.get(46..46 + name_len).ok_or(ZipError::Corrupt)?;
        dir = dir.get(skip..).unwrap_or_default();
        if found != name.as_bytes() {
            continue;
        }
        if method != 0 {
            return Err(ZipError::Compressed);
        }

        let header = part(off, 30 + name_len)?;
        if get::<4>(header, 0) != 0x0403_4b50
            || get::<2>(header, 8) != method
            || get::<2>(header, 26) != name_len
            || header[30..] != *name.as_bytes()
        {
            return Err(ZipError::Corrupt);
        }

        return part(off + 30 + name_len + get::<2>(header, 28), size);
    }

    Err(ZipError::Missing)
}

/// Parses a file of the time zone database.
fn parse(name: &str, data: &[u8]) -> Option<TimeZone> {
    // Go doesn't know version 4.
    data.get(4).filter(|v| matches!(v, 0 | b'2' | b'3'))?;

    TimeZone::tzif(name, data).ok()
}
