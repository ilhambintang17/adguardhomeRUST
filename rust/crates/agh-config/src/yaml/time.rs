//! Timestamps of the YAML resolver and their `RFC3339Nano` form.

use agh_json::location::Location;

/// A point in time with the offset it was written with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Timestamp {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
    /// Seconds east of UTC.
    offset: i32,
    /// Written with a numeric offset, not with `Z` or without a zone.
    numeric: bool,
}

struct Scan<'a>(&'a [u8]);

impl Scan<'_> {
    /// Reads `min` to `max` digits.
    fn number(&mut self, min: usize, max: usize) -> Option<u32> {
        let len = self
            .0
            .iter()
            .take(max)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if len < min {
            return None;
        }
        let (digits, rest) = self.0.split_at(len);
        self.0 = rest;

        Some(digits.iter().fold(0, |n, &d| n * 10 + u32::from(d - b'0')))
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        self.0 = self.0.strip_prefix(&[c])?;

        Some(())
    }
}

fn days_in(year: u32, month: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Timestamp {
    /// Parses `s` with the layouts of the resolver.
    pub(crate) fn parse_yaml(s: &str) -> Option<Self> {
        let mut p = Scan(s.as_bytes());
        let year = p.number(4, 4)?;
        p.eat(b'-')?;
        let month = p.number(1, 2)?;
        p.eat(b'-')?;
        let day = p.number(1, 2)?;
        if !(1..=12).contains(&month) || day == 0 || day > days_in(year, month) {
            return None;
        }

        let mut t = Self {
            year,
            month,
            day,
            hour: 0,
            minute: 0,
            second: 0,
            nanos: 0,
            offset: 0,
            numeric: false,
        };
        let Some(&sep) = p.0.first() else {
            return Some(t);
        };
        let zoned = match sep {
            b'T' | b't' => {
                p.0 = p.0.get(1..)?;
                true
            }
            b' ' => {
                // A space of a Go layout matches any number of spaces.
                while p.eat(b' ').is_some() {}
                false
            }
            _ => return None,
        };
        t.hour = p.number(1, 2)?;
        p.eat(b':')?;
        t.minute = p.number(1, 2)?;
        p.eat(b':')?;
        t.second = p.number(1, 2)?;
        if t.hour > 23 || t.minute > 59 || t.second > 59 {
            return None;
        }
        if let [b'.' | b',', d, ..] = p.0
            && d.is_ascii_digit()
        {
            p.0 = p.0.get(1..)?;
            let mut scale = 100_000_000;
            while let [d @ b'0'..=b'9', rest @ ..] = p.0 {
                t.nanos += u32::from(d - b'0') * scale;
                scale /= 10;
                p.0 = rest;
            }
        }
        if zoned && p.eat(b'Z').is_none() {
            let sign = match p.0.first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            p.0 = p.0.get(1..)?;
            let hours = p.number(2, 2)?;
            p.eat(b':')?;
            let minutes = p.number(2, 2)?;
            if hours > 24 || minutes > 60 {
                return None;
            }
            t.offset = sign * i32::try_from(hours * 3600 + minutes * 60).ok()?;
            t.numeric = true;
        }

        p.0.is_empty().then_some(t)
    }

    /// Formats like `t.Format(time.RFC3339Nano)`.
    pub fn to_rfc3339_nano(self) -> String {
        let Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos,
            offset,
            numeric: _,
        } = self;
        let mut s = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
        if nanos != 0 {
            let frac = format!(".{nanos:09}");
            s.push_str(frac.trim_end_matches('0'));
        }
        if offset == 0 {
            s.push('Z');
        } else {
            let sign = if offset < 0 { '-' } else { '+' };
            let minutes = offset.unsigned_abs() / 60;
            s.push_str(&format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60));
        }

        s
    }

    /// What equal `time.Time` keys of a Go map share: the instant and the
    /// pointer to the location that `time.Parse` gives it.  `None` is a
    /// location of its own, which makes the time equal to no other one.
    pub(crate) fn go_key(self) -> Option<String> {
        let at = self.unix();
        if !self.numeric {
            return Some(format!("utc {at:?}"));
        }
        if self.offset == Location::local().offset(at.0) {
            return Some(format!("local {at:?}"));
        }
        // `time.FixedZone` shares the unnamed zones of whole hours.
        let cached = self.offset % 3600 == 0 && (-12..=14).contains(&(self.offset / 3600));

        cached.then(|| format!("fixed {} {at:?}", self.offset))
    }

    /// The time as `%#v` prints it, `Time.GoString`.
    pub(crate) fn go_syntax(self) -> String {
        const MONTHS: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        let location = if !self.numeric {
            "time.UTC"
        } else if self.offset == Location::local().offset(self.unix().0) {
            "time.Local"
        } else {
            "time.Location(\"\")"
        };
        let month = MONTHS
            .get(self.month.saturating_sub(1) as usize)
            .unwrap_or(&"");

        format!(
            "time.Date({}, time.{month}, {}, {}, {}, {}, {}, {location})",
            self.year, self.day, self.hour, self.minute, self.second, self.nanos
        )
    }

    /// Returns the seconds since the Unix epoch and the nanoseconds.
    pub fn unix(self) -> (i64, u32) {
        let (y, m) = (i64::from(self.year), i64::from(self.month));
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        let secs = days * 86_400 + i64::from(self.hour * 3600 + self.minute * 60 + self.second)
            - i64::from(self.offset);

        (secs, self.nanos)
    }
}
