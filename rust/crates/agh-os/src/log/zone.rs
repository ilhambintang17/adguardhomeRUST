//! The local time zone, found like Go does it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use jiff::tz::TimeZone;

/// The directories where time zone files may be.
const ZONE_DIRS: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/usr/lib/locale/TZ",
    "/etc/zoneinfo",
];

/// Returns the local time zone from the environment variable `TZ` or, if it is
/// not set, from `/etc/localtime`.  If there is no such time zone, it's UTC.
///
/// Unlike libc, Go doesn't support rules like `EST5EDT,M3.2.0,M11.1.0` in `TZ`,
/// and neither does this function.
pub fn local_time_zone() -> TimeZone {
    find_zone(std::env::var_os("TZ").as_deref()).unwrap_or(TimeZone::UTC)
}

fn find_zone(tz: Option<&OsStr>) -> Option<TimeZone> {
    let Some(tz) = tz else {
        return read_zone(Path::new("/etc/localtime"));
    };

    let name = tz.as_bytes();
    let name = OsStr::from_bytes(name.strip_prefix(b":").unwrap_or(name));
    if name.is_empty() {
        return None;
    }

    let path = Path::new(name);
    if path.is_absolute() {
        return read_zone(path);
    }

    // Go refuses names that leave the directory.
    if name.as_bytes().split(|b| *b == b'/').any(|p| p == b"..") {
        return None;
    }

    ZONE_DIRS
        .iter()
        .find_map(|dir| read_zone(&Path::new(dir).join(path)))
        .or_else(|| TimeZone::get(name.to_str()?).ok())
}

fn read_zone(path: &Path) -> Option<TimeZone> {
    let data = std::fs::read(path).ok()?;
    let name = path.to_string_lossy();

    TimeZone::tzif(&name, &data).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find() {
        let utc = |tz: &str| find_zone(Some(OsStr::new(tz))).is_none();

        assert!(utc(""));
        assert!(utc(":"));
        assert!(utc("WIB-7"));
        assert!(utc("../../../etc/localtime"));
        assert!(utc("/nonexistent"));

        let zone = find_zone(Some(OsStr::new(":Asia/Jakarta"))).unwrap();
        assert_eq!(
            zone.to_offset(jiff::Timestamp::UNIX_EPOCH).seconds(),
            7 * 3600
        );
    }
}
