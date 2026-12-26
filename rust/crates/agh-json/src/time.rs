//! Points in time with an offset, in the format of RFC 3339.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::encode::{Encode, OmitEmpty};
use crate::error::Error;
use crate::location::Location;
use crate::reader::{Decode, Reader};

const LAYOUT: &str = "2006-01-02T15:04:05Z07:00";

const NSEC_PER_SEC: i64 = 1_000_000_000;

const DAY: i64 = 24 * 60 * 60;

/// Seconds from the year 1 to the Unix epoch.
const ZERO_TIME: i64 = -62_135_596_800;

/// A time with the offset of its time zone, which is `time.Time`.
///
/// The offset is a part of the JSON form, so two values with different offsets
/// aren't equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub unix: i64,
    pub nanos: u32,
    /// Seconds to the east of UTC.
    pub offset: i32,
}

/// The zero time of Go, which is the start of the year 1.
impl Default for Time {
    fn default() -> Self {
        Self {
            unix: ZERO_TIME,
            nanos: 0,
            offset: 0,
        }
    }
}

impl Time {
    /// Returns `t` with the offset that the location has at that time.
    pub fn new(t: SystemTime, loc: &Location) -> Self {
        let (unix, nanos) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs().cast_signed(), d.subsec_nanos()),
            Err(err) => {
                let d = err.duration();
                let secs = -d.as_secs().cast_signed();
                match d.subsec_nanos() {
                    0 => (secs, 0),
                    n => (secs - 1, 1_000_000_000 - n),
                }
            }
        };

        Self {
            unix,
            nanos,
            offset: loc.offset(unix),
        }
    }

    /// Returns the time in UTC.
    pub fn from_unix_nanos(nanos: i64) -> Self {
        Self {
            unix: nanos.div_euclid(NSEC_PER_SEC),
            nanos: nanos.rem_euclid(NSEC_PER_SEC) as u32,
            offset: 0,
        }
    }

    /// Returns the nanoseconds since the Unix epoch.  Like in Go, the result is
    /// only right for the years from 1678 to 2262.
    pub fn unix_nanos(&self) -> i64 {
        self.unix
            .wrapping_mul(NSEC_PER_SEC)
            .wrapping_add(self.nanos.into())
    }

    /// Returns true if this is the zero time, regardless of the offset.
    pub fn is_zero(&self) -> bool {
        self.unix == ZERO_TIME && self.nanos == 0
    }

    /// Parses text like `time.Parse` with the layout `time.RFC3339`, which
    /// also accepts some forms that RFC 3339 doesn't have.
    pub fn parse_rfc3339(s: &[u8]) -> Result<Self, agh_base::Error> {
        let fail = |elem: &str, rest: &[u8]| {
            agh_base::Error::msg(format!(
                "parsing time {} as {}: cannot parse {} as {}",
                quote(s),
                quote(LAYOUT.as_bytes()),
                quote(rest),
                quote(elem.as_bytes()),
            ))
        };
        let reject =
            |what: &str| agh_base::Error::msg(format!("parsing time {}: {what}", quote(s)));

        let (year, mut rest) = match s {
            [a, b, c, d, rest @ ..] if [a, b, c, d].iter().all(|b| b.is_ascii_digit()) => {
                (i64::from(two(*a, *b)) * 100 + i64::from(two(*c, *d)), rest)
            }
            _ => return Err(fail("2006", s)),
        };

        // Every part has the text before it, its form in the layout, its name,
        // and its limits.
        let mut parts = [0; 5];
        for (n, (prefix, elem, name, min, max)) in parts.iter_mut().zip([
            (b'-', "01", "month", 1, 12),
            (b'-', "02", "", 0, 99),
            (b'T', "15", "hour", 0, 23),
            (b':', "04", "minute", 0, 59),
            (b':', "05", "second", 0, 59),
        ]) {
            let part = rest
                .strip_prefix(&[prefix])
                .ok_or_else(|| fail(&char::from(prefix).to_string(), rest))?;
            (*n, rest) = match *part {
                [a, b, ref rest @ ..] if a.is_ascii_digit() && b.is_ascii_digit() => {
                    (two(a, b), rest)
                }
                [a, ref rest @ ..] if a.is_ascii_digit() && elem == "15" => {
                    (u32::from(a - b'0'), rest)
                }
                _ => return Err(fail(elem, part)),
            };
            if !(min..=max).contains(n) {
                return Err(reject(&format!("{name} out of range")));
            }
        }
        let [month, day, hour, minute, second] = parts;

        let mut nanos = 0;
        if let [b'.' | b',', digits @ ..] = rest {
            let len = digits.iter().take_while(|b| b.is_ascii_digit()).count();
            if len > 0 {
                nanos = (0..9).fold(0, |n, i| {
                    n * 10 + digits[..len].get(i).map_or(0, |b| u32::from(b - b'0'))
                });
                rest = &digits[len..];
            }
        }

        let offset;
        (offset, rest) = match *rest {
            [b'Z', ref rest @ ..] => (0, rest),
            [sign, h1, h2, b':', m1, m2, ref after @ ..] => {
                let digits =
                    |a: u8, b: u8| (a.is_ascii_digit() && b.is_ascii_digit()).then(|| two(a, b));
                let hours = digits(h1, h2);
                let minutes = hours.and_then(|_| digits(m1, m2));
                // Offsets of 24 hours and 60 minutes are allowed.
                if minutes.is_some_and(|m| m > 60) {
                    return Err(reject("time zone offset minute out of range"));
                } else if hours.is_some_and(|h| h > 24) {
                    return Err(reject("time zone offset hour out of range"));
                }

                let secs = hours
                    .zip(minutes)
                    .map(|(h, m)| ((h * 60 + m) * 60).cast_signed());
                match (sign, secs) {
                    (b'+', Some(n)) => (n, after),
                    (b'-', Some(n)) => (-n, after),
                    _ => return Err(fail("Z07:00", rest)),
                }
            }
            _ => return Err(fail("Z07:00", rest)),
        };
        if !rest.is_empty() {
            return Err(reject(&format!("extra text: {}", quote(rest))));
        }
        if day < 1 || day > days_in(year, month) {
            return Err(reject("day out of range"));
        }

        let time = (hour * 60 + minute) * 60 + second;

        Ok(Self {
            unix: days_from_civil(year, month, day) * DAY + i64::from(time) - i64::from(offset),
            nanos,
            offset,
        })
    }

    /// Formats the time like the layout `time.RFC3339Nano`.
    pub fn to_rfc3339_nano(&self) -> String {
        let local = self.unix.saturating_add(self.offset.into());
        let (year, month, day) = civil_from_days(local.div_euclid(DAY));
        let time = local.rem_euclid(DAY);

        let sign = if year < 0 { "-" } else { "" };
        let mut s = format!(
            "{sign}{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
            year.unsigned_abs(),
            time / 3600,
            time / 60 % 60,
            time % 60,
        );
        if self.nanos != 0 {
            s += format!(".{:09}", self.nanos).trim_end_matches('0');
        }
        if self.offset == 0 {
            s.push('Z');
        } else {
            let minutes = self.offset / 60;
            s.push(if minutes < 0 { '-' } else { '+' });
            let minutes = minutes.unsigned_abs();
            s += &format!("{:02}:{:02}", minutes / 60, minutes % 60);
        }

        s
    }
}

impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.to_rfc3339_nano())
    }
}

/// Returns the number with these two decimal digits.
fn two(a: u8, b: u8) -> u32 {
    u32::from(a - b'0') * 10 + u32::from(b - b'0')
}

/// Quotes text like the package `time`, which escapes all bytes that aren't
/// ASCII.
fn quote(s: &[u8]) -> String {
    let mut out = String::from('"');
    for &b in s {
        match b {
            b'"' | b'\\' => out.extend(['\\', char::from(b)]),
            b' '..0x80 => out.push(char::from(b)),
            _ => out += &format!("\\x{b:02x}"),
        }
    }
    out.push('"');

    out
}

fn days_in(year: i64, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Number of days in 400 years.
const DAYS_PER_ERA: i64 = 146_097;

/// Number of days from the 1st of March of the year 0 to the Unix epoch.
const EPOCH_DAY: i64 = 719_468;

/// Returns the number of days since the Unix epoch.  Years start in March
/// here, so that the leap day is the last one.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year = year.rem_euclid(400);
    let day_of_year = (153 * ((i64::from(month) + 9) % 12) + 2) / 5 + i64::from(day) - 1;

    era * DAYS_PER_ERA + year * 365 + year / 4 - year / 100 + day_of_year - EPOCH_DAY
}

/// Returns the year, month, and day.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + EPOCH_DAY;
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    let year = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year + year / 4 - year / 100);
    let m = (5 * day_of_year + 2) / 153;
    let month = if m < 10 { m + 3 } else { m - 9 };
    let year = days.div_euclid(DAYS_PER_ERA) * 400 + year + i64::from(month <= 2);

    (year, month, day_of_year - (153 * m + 2) / 5 + 1)
}

go_type!(Time = "time"."Time");

impl Decode for Time {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.text::<Self>().map(|s| Self::parse_rfc3339(s.as_bytes())) {
            Some(Ok(t)) => *self = t,
            Some(Err(err)) => r.fail(err),
            None => {}
        }
    }
}

impl Encode for Time {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let s = self.to_rfc3339_nano();
        let reason = if s.as_bytes()[4] != b'-' {
            "year outside of range [0,9999]"
        } else if self.offset.abs() >= 24 * 60 * 60 {
            "timezone hour outside of range [0,23]"
        } else {
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');

            return Ok(());
        };

        Err(Error::Marshal(
            format!("json: error calling MarshalJSON for type *time.Time: {reason}").into(),
        ))
    }
}

/// Go never leaves structs out.
impl OmitEmpty for Time {
    fn is_empty_value(&self) -> bool {
        false
    }
}
