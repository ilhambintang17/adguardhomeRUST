//! A log file with rotation, a port of `lumberjack`.

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, chown};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use flate2::Compression;
use flate2::write::GzEncoder;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use parking_lot::Mutex;

use super::format::now;
use super::zone::local_time_zone;

/// The number of bytes in a megabyte of [`RotationConfig::max_size`].
const MEGABYTE: i64 = 1024 * 1024;

/// The value of [`RotationConfig::max_size`] that zero stands for.
const DEFAULT_MAX_SIZE: i64 = 100;

const COMPRESS_SUFFIX: &[u8] = b".gz";

const SECONDS_PER_DAY: i64 = 24 * 60 * 60;

/// The settings of a [`RotatingFile`].
#[derive(Clone, Debug, Default)]
pub struct RotationConfig {
    /// The path to the current file.  The old ones are in the same directory and
    /// have the time of the rotation in their names.
    pub path: PathBuf,

    /// The size in megabytes that a file must not exceed.  Zero means 100.
    pub max_size: i64,

    /// The number of days after which old files are deleted.  Zero means that
    /// the age doesn't matter.
    pub max_age: i64,

    /// The number of old files to keep.  Zero means all of them.
    pub max_backups: i64,

    /// Whether to compress old files with gzip.
    pub compress: bool,

    /// Whether the names of old files contain local time and not UTC.
    pub local_time: bool,
}

/// A log file that is renamed and started anew when it would grow too large.
/// It is opened on the first write.
pub struct RotatingFile {
    conf: Arc<RotationConfig>,
    current: Option<File>,
    size: i64,
    cleaner: Arc<Mutex<CleanerState>>,
}

/// The state of the thread that deletes and compresses old files.
#[derive(Clone, Copy, Eq, PartialEq)]
enum CleanerState {
    Idle,
    Running,

    /// The thread is running and has to start over after that.
    RunningAgain,
}

impl RotatingFile {
    /// Prepares a log file.  Errors only show up when something is written.
    pub fn new(conf: RotationConfig) -> Self {
        Self {
            conf: Arc::new(conf),
            current: None,
            size: 0,
            cleaner: Arc::new(Mutex::new(CleanerState::Idle)),
        }
    }

    /// Writes a message, which always ends up in one file as a whole.
    pub(super) fn write_message(&mut self, msg: &[u8]) -> io::Result<()> {
        let len = msg.len() as i64;
        let max = self.conf.max_bytes();
        if len > max {
            return Err(io::Error::other(format!(
                "write length {len} exceeds maximum file size {max}",
            )));
        }

        if self.current.is_none() {
            self.open(len)?;
        }

        if self.size + len > max {
            self.rotate()?;
        }

        if let Some(file) = &mut self.current {
            file.write_all(msg)?;
            self.size += len;
        }

        Ok(())
    }

    /// Opens the existing file if there is room in it, or starts a new one.
    fn open(&mut self, len: i64) -> io::Result<()> {
        self.clean_up();

        let size = match fs::metadata(&self.conf.path) {
            Ok(meta) => meta.len() as i64,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return self.open_new(),
            Err(err) => return Err(err),
        };

        if size + len >= self.conf.max_bytes() {
            return self.rotate();
        }

        let Ok(file) = OpenOptions::new().append(true).open(&self.conf.path) else {
            return self.open_new();
        };

        self.current = Some(file);
        self.size = size;

        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.current = None;
        self.open_new()?;
        self.clean_up();

        Ok(())
    }

    /// Renames the existing file, if any, and starts a new one.
    fn open_new(&mut self) -> io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(self.conf.dir())?;

        let path = &self.conf.path;
        let mut mode = 0o600;
        if let Ok(meta) = fs::metadata(path) {
            mode = meta.mode() & 0o7777;
            fs::rename(path, self.conf.backup_path(now()))?;
            create_with_owner(path, &meta)?;
        }

        self.current = Some(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(mode)
                .open(path)?,
        );
        self.size = 0;

        Ok(())
    }

    /// Deletes and compresses old files in another thread, since that takes a
    /// while for large files.
    fn clean_up(&self) {
        if self.conf.max_backups == 0 && self.conf.max_age == 0 && !self.conf.compress {
            return;
        }

        let mut state = self.cleaner.lock();
        if *state != CleanerState::Idle {
            *state = CleanerState::RunningAgain;

            return;
        }

        let conf = Arc::clone(&self.conf);
        let cleaner = Arc::clone(&self.cleaner);
        let thread = thread::Builder::new()
            .name("log-cleaner".to_owned())
            .spawn(move || {
                loop {
                    // The next rotation tries again.
                    let _ = conf.clean_up(now());

                    let mut state = cleaner.lock();
                    if *state == CleanerState::Running {
                        *state = CleanerState::Idle;

                        return;
                    }

                    *state = CleanerState::Running;
                }
            });

        if thread.is_ok() {
            *state = CleanerState::Running;
        }
    }
}

/// An old log file.
struct Backup {
    name: Vec<u8>,
    time: Timestamp,
}

impl RotationConfig {
    fn max_bytes(&self) -> i64 {
        let megabytes = match self.max_size {
            0 => DEFAULT_MAX_SIZE,
            n => n,
        };

        megabytes.saturating_mul(MEGABYTE)
    }

    fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        }
    }

    /// Returns the parts of a file name that are before and after the time.
    fn name_parts(&self) -> (Vec<u8>, &[u8]) {
        let name = self.path.file_name().unwrap_or_default().as_bytes();
        let dot = name.iter().rposition(|b| *b == b'.').unwrap_or(name.len());
        let (stem, ext) = name.split_at(dot);

        ([stem, b"-"].concat(), ext)
    }

    fn backup_path(&self, time: Timestamp) -> PathBuf {
        let zone = if self.local_time {
            local_time_zone()
        } else {
            TimeZone::UTC
        };

        let (mut name, ext) = self.name_parts();
        name.extend_from_slice(
            format_backup_time(zone.to_offset(time).to_datetime(time)).as_bytes(),
        );
        name.extend_from_slice(ext);

        self.dir().join(OsString::from_vec(name))
    }

    /// Returns the old files, from the newest one.
    fn backups(&self) -> io::Result<Vec<Backup>> {
        let (prefix, ext) = self.name_parts();
        let mut res = Vec::new();
        for entry in fs::read_dir(self.dir())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                continue;
            }

            let name = entry.file_name().into_vec();
            let Some(rest) = name.strip_prefix(&*prefix) else {
                continue;
            };

            let time = |rest: &[u8]| parse_backup_time(rest.strip_suffix(ext)?);
            let time = time(rest).or_else(|| time(rest.strip_suffix(COMPRESS_SUFFIX)?));
            if let Some(time) = time {
                res.push(Backup { name, time });
            }
        }

        res.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.name.cmp(&b.name)));

        Ok(res)
    }

    /// Deletes and compresses old files.
    fn clean_up(&self, now: Timestamp) -> io::Result<()> {
        let mut keep = self.backups()?;
        let mut remove = Vec::new();

        // A file and its compressed version count as one.
        if self.max_backups > 0 && self.max_backups < keep.len() as i64 {
            let mut names = std::collections::HashSet::new();
            keep = keep
                .into_iter()
                .filter_map(|file| {
                    let name = file.name.strip_suffix(COMPRESS_SUFFIX);
                    names.insert(name.unwrap_or(&file.name).to_vec());
                    if names.len() as i64 <= self.max_backups {
                        return Some(file);
                    }

                    remove.push(file);

                    None
                })
                .collect();
        }

        if self.max_age > 0 {
            let max_age = SignedDuration::from_secs(self.max_age.saturating_mul(SECONDS_PER_DAY));
            let is_old = |file: &mut Backup| now.duration_since(file.time) > max_age;
            remove.extend(keep.extract_if(.., is_old));
        }

        let mut res = Ok(());
        for file in remove {
            res = res.and(fs::remove_file(
                self.dir().join(OsString::from_vec(file.name)),
            ));
        }

        if self.compress {
            for file in keep {
                if !file.name.ends_with(COMPRESS_SUFFIX) {
                    let path = self.dir().join(OsString::from_vec(file.name));
                    res = res.and(compress(&path));
                }
            }
        }

        res
    }
}

/// Replaces a file with its compressed version.
fn compress(path: &Path) -> io::Result<()> {
    let mut src = File::open(path)?;
    let meta = src.metadata()?;

    let mut dst_path = path.to_owned().into_os_string();
    dst_path.push(".gz");
    let dst_path = PathBuf::from(dst_path);

    create_with_owner(&dst_path, &meta)?;

    let mut write = || {
        let dst = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&dst_path)?;
        let mut gz = GzEncoder::new(dst, Compression::default());
        io::copy(&mut src, &mut gz)?;
        gz.finish()?;

        fs::remove_file(path)
    };

    write().inspect_err(|_| {
        // The original is still there, so nothing is lost.
        let _ = fs::remove_file(&dst_path);
    })
}

/// Creates an empty file with the owner and permissions from `meta`.
fn create_with_owner(path: &Path, meta: &Metadata) -> io::Result<()> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(meta.mode() & 0o7777)
        .open(path)?;

    chown(path, Some(meta.uid()), Some(meta.gid()))
}

/// Formats the time in the name of an old file.
fn format_backup_time(t: DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}-{:02}-{:02}.{:03}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond(),
    )
}

/// Parses the time from the name of an old file.  Like the original, it takes
/// the time as UTC even if the name contains local time.
fn parse_backup_time(s: &[u8]) -> Option<Timestamp> {
    let text = std::str::from_utf8(s).ok()?;
    let (date, time) = text.split_once('T')?;

    // Go also accepts an hour of one digit and a comma.
    let (hour, time) = time.split_once('-')?;
    let hour = match hour.len() {
        1 | 2 => number(hour)?,
        _ => return None,
    };

    let d = date.as_bytes();
    let t = time.as_bytes();
    let is_date = d.len() == 10 && d[4] == b'-' && d[7] == b'-';
    let is_time = t.len() == 9 && t[2] == b'-' && matches!(t[5], b'.' | b',');
    if !is_date || !is_time {
        return None;
    }

    let date = jiff::civil::Date::new(
        number(date.get(..4)?)?,
        number(date.get(5..7)?)?.try_into().ok()?,
        number(date.get(8..)?)?.try_into().ok()?,
    );
    let time = jiff::civil::Time::new(
        hour.try_into().ok()?,
        number(time.get(..2)?)?.try_into().ok()?,
        number(time.get(3..5)?)?.try_into().ok()?,
        i32::from(number(time.get(6..)?)?) * 1_000_000,
    );

    let time = DateTime::from_parts(date.ok()?, time.ok()?);

    TimeZone::UTC.to_timestamp(time).ok()
}

/// Parses a decimal number without a sign.
fn number(s: &str) -> Option<i16> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}
