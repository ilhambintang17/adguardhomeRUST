//! Durations as Go writes and reads them.
//!
//! [`Duration`] is `time.Duration`: a signed number of nanoseconds that may
//! overflow silently in arithmetic, as in Go.  [`DayDuration`] is
//! `timeutil.Duration` of golibs, the form used in the configuration file.

use std::fmt::{self, Display};
use std::ops::{Add, Div, Mul, Neg, Sub};

use crate::bytestring::runes;
use crate::error::{ERR_EMPTY_VALUE, Error, ResultExt, Sentinel};
use crate::strconv::parse_float;

/// `time.Duration`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(pub i64);

impl Duration {
    /// No time.
    pub const ZERO: Self = Self(0);
    /// One nanosecond.
    pub const NANOSECOND: Self = Self(1);
    /// One microsecond.
    pub const MICROSECOND: Self = Self(1_000);
    /// One millisecond.
    pub const MILLISECOND: Self = Self(1_000_000);
    /// One second.
    pub const SECOND: Self = Self(1_000_000_000);
    /// One minute.
    pub const MINUTE: Self = Self(60 * Self::SECOND.0);
    /// One hour.
    pub const HOUR: Self = Self(60 * Self::MINUTE.0);
    /// 24 hours, `timeutil.Day`.
    pub const DAY: Self = Self(24 * Self::HOUR.0);

    /// Whole nanoseconds.
    pub const fn nanoseconds(self) -> i64 {
        self.0
    }

    /// Whole microseconds, rounded towards zero.
    pub const fn microseconds(self) -> i64 {
        self.0 / 1_000
    }

    /// Whole milliseconds, rounded towards zero.
    pub const fn milliseconds(self) -> i64 {
        self.0 / 1_000_000
    }

    /// Seconds, with the rounding of Go's `Seconds`.
    pub fn seconds(self) -> f64 {
        self.in_unit(Self::SECOND)
    }

    /// Minutes, with the rounding of Go's `Minutes`.
    pub fn minutes(self) -> f64 {
        self.in_unit(Self::MINUTE)
    }

    /// Hours, with the rounding of Go's `Hours`.
    pub fn hours(self) -> f64 {
        self.in_unit(Self::HOUR)
    }

    fn in_unit(self, unit: Self) -> f64 {
        (self.0 / unit.0) as f64 + (self.0 % unit.0) as f64 / unit.0 as f64
    }

    /// Rounds towards zero to a multiple of `unit`.
    #[must_use]
    pub const fn truncate(self, unit: Self) -> Self {
        if unit.0 <= 0 {
            return self;
        }

        Self(self.0 - self.0 % unit.0)
    }

    /// Converts to an unsigned duration.  A negative duration is zero, which is
    /// how Go's timers treat it.
    pub fn to_std(self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.0.try_into().unwrap_or(0))
    }

    /// Parses the text like `time.ParseDuration`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();

        parse(s).map_err(|fail| {
            Error::msg(match fail {
                Fail::Invalid => format!("time: invalid duration {}", quote(s)),
                Fail::NoUnit => format!("time: missing unit in duration {}", quote(s)),
                Fail::BadUnit(u) => {
                    format!("time: unknown unit {} in duration {}", quote(u), quote(s))
                }
            })
        })
    }
}

impl From<std::time::Duration> for Duration {
    /// Durations of over 292 years become the longest one.
    fn from(d: std::time::Duration) -> Self {
        Self(d.as_nanos().try_into().unwrap_or(i64::MAX))
    }
}

impl Add for Duration {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self(self.0.wrapping_add(other.0))
    }
}

impl Sub for Duration {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self(self.0.wrapping_sub(other.0))
    }
}

impl Neg for Duration {
    type Output = Self;

    fn neg(self) -> Self {
        Self(self.0.wrapping_neg())
    }
}

impl Mul<i64> for Duration {
    type Output = Self;

    fn mul(self, n: i64) -> Self {
        Self(self.0.wrapping_mul(n))
    }
}

impl Div<i64> for Duration {
    type Output = Self;

    fn div(self, n: i64) -> Self {
        Self(self.0.wrapping_div(n))
    }
}

impl Display for Duration {
    /// `1h0m0.5s`, like `time.Duration.String`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0.unsigned_abs();
        if n == 0 {
            return f.pad("0s");
        }

        let mut out = String::with_capacity(32);
        if self.0 < 0 {
            out.push('-');
        }
        if n < 1_000 {
            push_fraction(&mut out, n, 0, "ns");
        } else if n < 1_000_000 {
            push_fraction(&mut out, n, 3, "µs");
        } else if n < 1_000_000_000 {
            push_fraction(&mut out, n, 6, "ms");
        } else {
            let secs = n / 1_000_000_000;
            if secs >= 3_600 {
                out.push_str(&(secs / 3_600).to_string());
                out.push('h');
            }
            if secs >= 60 {
                out.push_str(&(secs / 60 % 60).to_string());
                out.push('m');
            }
            push_fraction(&mut out, n % 60_000_000_000, 9, "s");
        }

        f.pad(&out)
    }
}

/// Writes `n / 10^digits` without trailing zeros.
fn push_fraction(out: &mut String, n: u64, digits: usize, unit: &str) {
    let scale = 10_u64.pow(digits as u32);
    out.push_str(&(n / scale).to_string());
    if !n.is_multiple_of(scale) {
        let frac = format!("{:0digits$}", n % scale);
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push_str(unit);
}

enum Fail<'a> {
    Invalid,
    NoUnit,
    BadUnit(&'a [u8]),
}

fn parse(orig: &[u8]) -> Result<Duration, Fail<'_>> {
    const LIMIT: u64 = 1 << 63;

    let (neg, mut s) = match orig {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, orig),
    };
    if s == b"0" {
        return Ok(Duration(0));
    } else if s.is_empty() {
        return Err(Fail::Invalid);
    }

    let mut total = 0_u64;
    while !s.is_empty() {
        let int_len = digits_len(s);
        let int = parse_leading_int(&s[..int_len]).ok_or(Fail::Invalid)?;
        s = &s[int_len..];

        let (mut frac, mut scale, mut frac_len) = (0, 1.0, 0);
        if let [b'.', rest @ ..] = s {
            frac_len = digits_len(rest);
            (frac, scale) = parse_leading_fraction(&rest[..frac_len]);
            s = &rest[frac_len..];
        }
        if int_len == 0 && frac_len == 0 {
            return Err(Fail::Invalid);
        }

        let unit_len = s
            .iter()
            .position(|c| *c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        let (unit_text, rest) = s.split_at(unit_len);
        s = rest;
        let unit: u64 = match unit_text {
            b"" => return Err(Fail::NoUnit),
            b"ns" => 1,
            // The micro sign U+00B5 and the Greek letter mu U+03BC.
            b"us" | b"\xc2\xb5s" | b"\xce\xbcs" => 1_000,
            b"ms" => 1_000_000,
            b"s" => 1_000_000_000,
            b"m" => 60_000_000_000,
            b"h" => 3_600_000_000_000,
            _ => return Err(Fail::BadUnit(unit_text)),
        };

        if int > LIMIT / unit {
            return Err(Fail::Invalid);
        }
        let mut n = int * unit;
        if frac > 0 {
            n += (frac as f64 * (unit as f64 / scale)) as u64;
        }
        // Go does not see that the sum of two largest values is zero.
        total = total.wrapping_add(n);
        if n > LIMIT || total > LIMIT {
            return Err(Fail::Invalid);
        }
    }

    if neg {
        return Ok(Duration((total as i64).wrapping_neg()));
    }

    i64::try_from(total)
        .map(Duration)
        .map_err(|_| Fail::Invalid)
}

fn digits_len(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}

fn parse_leading_int(digits: &[u8]) -> Option<u64> {
    digits.iter().try_fold(0_u64, |n, c| {
        n.checked_mul(10)?
            .checked_add(u64::from(c - b'0'))
            .filter(|&n| n <= 1 << 63)
    })
}

/// Returns the digits that fit as an integer, and the power of ten to divide it
/// by.
fn parse_leading_fraction(digits: &[u8]) -> (u64, f64) {
    let mut n = 0_u64;
    let mut scale = 1.0;
    for c in digits {
        if n > ((1 << 63) - 1) / 10 {
            break;
        }
        let next = n * 10 + u64::from(c - b'0');
        if next > 1 << 63 {
            break;
        }
        n = next;
        scale *= 10.0;
    }

    (n, scale)
}

/// Quotes like package `time`, which escapes everything outside of printable
/// ASCII byte by byte, but leaves U+007F as it is.
fn quote(s: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::from("\"");
    for &b in s {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b.into());
            }
            b' '..=0x7f => out.push(b.into()),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');

    out
}

/// The text is not a duration, `timeutil.ErrInvalidDuration`.
pub const ERR_INVALID_DURATION: Sentinel = Sentinel::new("invalid duration");

/// `timeutil.Duration`: a duration that knows days and that leaves out trailing
/// zero minutes and seconds: `1d12h` instead of `36h0m0s`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DayDuration(pub Duration);

impl From<Duration> for DayDuration {
    fn from(d: Duration) -> Self {
        Self(d)
    }
}

impl From<DayDuration> for Duration {
    fn from(d: DayDuration) -> Self {
        d.0
    }
}

impl Display for DayDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        let abs = d.0.wrapping_abs();
        let days = abs / Duration::DAY.0;
        if days == 0 {
            return f.pad(&cut_zeros(d));
        }

        let sign = if d.0 < 0 { "-" } else { "" };
        let rest = Duration(abs.wrapping_sub(days.wrapping_mul(Duration::DAY.0)));
        if rest.0 == 0 {
            f.pad(&format!("{sign}{days}d"))
        } else {
            f.pad(&format!("{sign}{days}d{}", cut_zeros(rest)))
        }
    }
}

fn cut_zeros(d: Duration) -> String {
    let mut s = d.to_string();
    let secs = d.0 / Duration::SECOND.0;
    if secs != 0 && d.0 % Duration::SECOND.0 == 0 && secs % 60 == 0 {
        let tail = if secs % 3_600 != 0 { "0s" } else { "0m0s" };
        s.truncate(s.len() - tail.len());
    }

    s
}

impl DayDuration {
    /// Parses text such as `1.5d` or `-1d12h`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let (neg, s) = match s.as_ref() {
            [] => return Err(Error::from(ERR_EMPTY_VALUE).context("parsing duration")),
            [b'+' | b'-'] => {
                return Err(Error::wrap(
                    "parsing duration: invalid duration: empty input after sign",
                    ERR_INVALID_DURATION,
                ));
            }
            [sign @ (b'+' | b'-'), rest @ ..] => (*sign == b'-', rest),
            s => (false, s),
        };
        if s == b"0" {
            return Ok(Self::default());
        }

        // Take the days out, and leave the rest to the standard parser.
        let mut days = 0_i64;
        let mut common = String::new();
        let mut number = String::new();
        for c in runes(s) {
            match c {
                '0'..='9' | '.' => number.push(c),
                'd' => {
                    let n = parse_float(&number)
                        .context("parsing duration unit: parsing days number")?;
                    days = days.wrapping_add(float_to_int(n * Duration::DAY.0 as f64));
                    number.clear();
                }
                'h' | 'm' | 'n' | 's' | 'u' | 'µ' | 'μ' => {
                    common.push_str(&number);
                    common.push(c);
                    number.clear();
                }
                _ => return Err(invalid_unit()),
            }
        }
        if !number.is_empty() {
            return Err(invalid_unit());
        }

        let mut d = Duration(days);
        if !common.is_empty() {
            d = d + Duration::parse(&common).context("parsing common duration units")?;
        }

        Ok(Self(if neg { -d } else { d }))
    }
}

fn invalid_unit() -> Error {
    Error::from(ERR_INVALID_DURATION).context("parsing duration unit")
}

/// Converts like Go on amd64, where every value out of range becomes the
/// smallest integer.
fn float_to_int(f: f64) -> i64 {
    // 2^63 is the first value out of range.
    if (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        f as i64
    } else {
        i64::MIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = Duration::SECOND.0;
    const M: i64 = 60 * S;
    const H: i64 = 60 * M;
    const D: i64 = 24 * H;
    const MS: i64 = S / 1000;

    #[test]
    fn day_duration_string() {
        for (want, d) in [
            ("1s", S),
            ("1m", M),
            ("1h", H),
            ("1m1s", M + S),
            ("1h1m", H + M),
            ("1h0m1s", H + S),
            ("1ms", MS),
            ("1h0m0.001s", H + MS),
            ("1.001s", S + MS),
            ("1m1.001s", M + S + MS),
            ("0s", 0),
            ("10d15h", 10 * D + 15 * H),
            ("-10d", -10 * D),
        ] {
            assert_eq!(DayDuration(Duration(d)).to_string(), want);
        }
    }

    #[test]
    fn day_duration_parse() {
        for (input, want) in [
            ("1d", D),
            ("1.5d", 36 * H),
            ("1.5d0.5d5m1.5d12h5s", 96 * H + 5 * M + 5 * S),
            ("10h2d15h", 3 * D + H),
            ("1m1m1m1m1m1d1h", D + H + 5 * M),
            ("1μs1µs", 2_000),
            ("+1.5d", 36 * H),
            ("-1.5d", -36 * H),
            ("0", 0),
            ("-0", 0),
            ("1ms1h1m1s1ms", H + M + S + 2 * MS),
            ("61s", M + S),
        ] {
            assert_eq!(DayDuration::parse(input).unwrap().0.0, want, "{input}");
        }

        for (input, want) in [
            (
                "snsnm",
                r#"parsing common duration units: time: invalid duration "snsnm""#,
            ),
            ("1p", "parsing duration unit: invalid duration"),
            ("", "parsing duration: empty value"),
            (
                "+",
                "parsing duration: invalid duration: empty input after sign",
            ),
        ] {
            assert_eq!(DayDuration::parse(input).unwrap_err().to_string(), want);
        }
    }

    #[test]
    fn go_duration() {
        for (want, d) in [
            ("1ns", 1),
            ("1.1µs", 1_100),
            ("2.2ms", 2_200_000),
            ("3.3s", 3_300_000_000),
            ("4m5.001s", 245_001_000_000),
            ("5h6m7.001s", 18_367_001_000_000),
            ("2562047h47m16.854775807s", i64::MAX),
            ("-2562047h47m16.854775808s", i64::MIN),
        ] {
            assert_eq!(Duration(d).to_string(), want);
            assert_eq!(Duration::parse(want).unwrap().0, d);
        }

        for (input, want) in [
            ("", r#"time: invalid duration """#),
            ("3", r#"time: missing unit in duration "3""#),
            ("1d", r#"time: unknown unit "d" in duration "1d""#),
            (
                "1é\"",
                r#"time: unknown unit "\xc3\xa9\"" in duration "1\xc3\xa9\"""#,
            ),
        ] {
            assert_eq!(Duration::parse(input).unwrap_err().to_string(), want);
        }
    }

    #[test]
    fn units() {
        assert_eq!(Duration(1_500_000_000).seconds(), 1.5);
        assert_eq!(Duration::DAY.hours(), 24.0);
        assert_eq!(Duration(-1_999_999).milliseconds(), -1);
        assert_eq!(Duration(-5).to_std(), std::time::Duration::ZERO);
        assert_eq!(Duration(M + 5).truncate(Duration::MINUTE).0, M);
    }
}
