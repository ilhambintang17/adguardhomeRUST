//! Number parsing and formatting like Go's `strconv`.
//!
//! Go returns the closest value together with a range error.  No caller in the
//! original uses that value, so a range error here is only an error.

use std::fmt::{self, Display};

use crate::bytestring::ByteString;
use crate::error::{Error, Sentinel};
use crate::quote::quote;

/// The text does not have the right syntax, `strconv.ErrSyntax`.
pub const ERR_SYNTAX: Sentinel = Sentinel::new("invalid syntax");
/// The value does not fit into the type, `strconv.ErrRange`.
pub const ERR_RANGE: Sentinel = Sentinel::new("value out of range");

/// Why a conversion failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumErrorKind {
    /// See [`ERR_SYNTAX`].
    Syntax,
    /// See [`ERR_RANGE`].
    Range,
    /// The base is not 0 or 2 to 36.
    Base(u32),
    /// The bit size is above 64.
    BitSize(u32),
}

impl Display for NumErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str(ERR_SYNTAX.text()),
            Self::Range => f.write_str(ERR_RANGE.text()),
            Self::Base(b) => write!(f, "invalid base {b}"),
            Self::BitSize(b) => write!(f, "invalid bit size {b}"),
        }
    }
}

/// A failed conversion, `*strconv.NumError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumError {
    /// The name of the Go function.
    pub func: &'static str,
    /// The input.
    pub num: ByteString,
    /// The reason.
    pub kind: NumErrorKind,
}

impl NumError {
    fn new(func: &'static str, num: &[u8], kind: NumErrorKind) -> Self {
        Self {
            func,
            num: num.into(),
            kind,
        }
    }
}

impl Display for NumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "strconv.{}: parsing {}: {}",
            self.func,
            quote(&self.num),
            self.kind
        )
    }
}

impl std::error::Error for NumError {}

impl From<NumError> for Error {
    fn from(e: NumError) -> Self {
        let source = match e.kind {
            NumErrorKind::Syntax => ERR_SYNTAX.into(),
            NumErrorKind::Range => ERR_RANGE.into(),
            NumErrorKind::Base(_) | NumErrorKind::BitSize(_) => Self::msg(e.kind.to_string()),
        };

        Self::new_wrapping(e, source)
    }
}

/// `strconv.ParseUint`.  A `bit_size` of 0 is 64.
pub fn parse_uint(s: impl AsRef<[u8]>, base: u32, bit_size: u32) -> Result<u64, NumError> {
    let s = s.as_ref();

    parse_uint_kind(s, base, bit_size).map_err(|kind| NumError::new("ParseUint", s, kind))
}

fn parse_uint_kind(s0: &[u8], base: u32, bit_size: u32) -> Result<u64, NumErrorKind> {
    use NumErrorKind::{Base, BitSize, Range, Syntax};

    if s0.is_empty() {
        return Err(Syntax);
    }

    let (real_base, digits) = match base {
        2..=36 => (base, s0),
        0 if s0[0] != b'0' => (10, s0),
        0 => match s0.get(1).map(u8::to_ascii_lowercase) {
            Some(b'b') if s0.len() >= 3 => (2, &s0[2..]),
            Some(b'o') if s0.len() >= 3 => (8, &s0[2..]),
            Some(b'x') if s0.len() >= 3 => (16, &s0[2..]),
            _ => (8, &s0[1..]),
        },
        _ => return Err(Base(base)),
    };

    let max = match bit_size {
        0 | 64 => u64::MAX,
        1..64 => (1 << bit_size) - 1,
        _ => return Err(BitSize(bit_size)),
    };

    let mut underscores = false;
    let mut n = 0_u64;
    for &c in digits {
        if c == b'_' && base == 0 {
            underscores = true;

            continue;
        }

        let d = char::from(c).to_digit(real_base).ok_or(Syntax)?;
        n = n
            .checked_mul(real_base.into())
            .and_then(|n| n.checked_add(d.into()))
            .filter(|&n| n <= max)
            .ok_or(Range)?;
    }

    if underscores && !underscore_ok(s0) {
        return Err(Syntax);
    }

    Ok(n)
}

/// Checks that underscores only separate digits.
fn underscore_ok(s: &[u8]) -> bool {
    let s = s.strip_prefix(b"-").or(s.strip_prefix(b"+")).unwrap_or(s);

    let mut hex = false;
    // The last thing seen: a digit or base prefix, an underscore, or other.
    let mut saw = b'^';
    let mut digits = s;
    if let [b'0', p, rest @ ..] = s
        && matches!(p.to_ascii_lowercase(), b'b' | b'o' | b'x')
    {
        hex = p.eq_ignore_ascii_case(&b'x');
        saw = b'0';
        digits = rest;
    }

    for c in digits {
        if c.is_ascii_digit() || hex && c.is_ascii_hexdigit() {
            saw = b'0';
        } else if *c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
    }

    saw != b'_'
}

/// `strconv.ParseInt`.  A `bit_size` of 0 is 64.
pub fn parse_int(s: impl AsRef<[u8]>, base: u32, bit_size: u32) -> Result<i64, NumError> {
    let s = s.as_ref();

    parse_int_kind(s, base, bit_size).map_err(|kind| NumError::new("ParseInt", s, kind))
}

/// `strconv.Atoi`.
pub fn atoi(s: impl AsRef<[u8]>) -> Result<i64, NumError> {
    let s = s.as_ref();

    parse_int_kind(s, 10, 64).map_err(|kind| NumError::new("Atoi", s, kind))
}

fn parse_int_kind(s: &[u8], base: u32, bit_size: u32) -> Result<i64, NumErrorKind> {
    let (neg, digits) = match s {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, s),
    };

    let n = i128::from(parse_uint_kind(digits, base, bit_size)?);
    let n = if neg { -n } else { n };

    let bits = if bit_size == 0 { 64 } else { bit_size };
    let limit = 1_i128 << (bits - 1);

    i64::try_from(n)
        .ok()
        .filter(|_| -limit <= n && n < limit)
        .ok_or(NumErrorKind::Range)
}

/// `strconv.ParseBool`.
pub fn parse_bool(s: impl AsRef<[u8]>) -> Result<bool, NumError> {
    match s.as_ref() {
        b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True" => Ok(true),
        b"0" | b"f" | b"F" | b"false" | b"FALSE" | b"False" => Ok(false),
        s => Err(NumError::new("ParseBool", s, NumErrorKind::Syntax)),
    }
}

/// `strconv.ParseFloat` with a bit size of 64.
pub fn parse_float(s: impl AsRef<[u8]>) -> Result<f64, NumError> {
    let s = s.as_ref();

    parse_float_kind(s, |s| s.parse::<f64>().ok(), 52, 11)
        .map_err(|kind| NumError::new("ParseFloat", s, kind))
}

/// `strconv.ParseFloat` with a bit size of 32.
pub fn parse_float32(s: impl AsRef<[u8]>) -> Result<f64, NumError> {
    let s = s.as_ref();

    parse_float_kind(s, |s| s.parse::<f32>().ok().map(f64::from), 23, 8)
        .map_err(|kind| NumError::new("ParseFloat", s, kind))
}

fn parse_float_kind(
    s: &[u8],
    decimal: fn(&str) -> Option<f64>,
    mant_bits: u32,
    exp_bits: u32,
) -> Result<f64, NumErrorKind> {
    use NumErrorKind::{Range, Syntax};

    let (sign, digits) = match s {
        [b'-', rest @ ..] => (-1.0, rest),
        [b'+', rest @ ..] => (1.0, rest),
        _ => (1.0, s),
    };

    if digits.eq_ignore_ascii_case(b"inf") || digits.eq_ignore_ascii_case(b"infinity") {
        return Ok(sign * f64::INFINITY);
    } else if s.eq_ignore_ascii_case(b"nan") {
        return Ok(f64::NAN);
    }

    if s.contains(&b'_') && !underscore_ok(s) {
        return Err(Syntax);
    }

    let n = match digits {
        [b'0', b'x' | b'X', hex @ ..] => parse_hex_float(hex, mant_bits, exp_bits)?,
        // Leaves out the names of special values, which Rust also accepts.
        _ if digits
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-' | b'_')) =>
        {
            let text: String = digits
                .iter()
                .filter(|&&c| c != b'_')
                .map(|&c| char::from(c))
                .collect();
            if text.starts_with(['+', '-']) {
                return Err(Syntax);
            }

            let n = decimal(&text).ok_or(Syntax)?;
            cut_exponent(&text)
                .map_or(Some(n), |t| decimal(&t))
                .ok_or(Syntax)?
        }
        _ => return Err(Syntax),
    };

    if n.is_infinite() {
        return Err(Range);
    }

    Ok(sign * n)
}

/// Go stops counting a decimal exponent at 10000, which changes the value of a
/// number with a long mantissa.  Rewrites a valid unsigned number with a long
/// exponent or mantissa into one that means what Go reads, or returns `None` if
/// there is no need.
fn cut_exponent(text: &str) -> Option<String> {
    let e = text.find(['e', 'E'])?;
    let (mantissa, exp) = (&text[..e], &text[e + 1..]);
    let (sign, exp) = match exp.as_bytes() {
        [b'-', ..] => (-1, &exp[1..]),
        [b'+', ..] => (1, &exp[1..]),
        _ => (1, exp),
    };
    if exp.len() < 5 && mantissa.len() < 10_000 {
        return None;
    }

    let exp = exp.bytes().fold(0_i64, |e, c| {
        if e < 10_000 {
            e * 10 + i64::from(c - b'0')
        } else {
            e
        }
    });
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{int}{frac}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Some("0".to_owned());
    }
    // The place of the dot before the first significant digit.
    let point = int.len() as i64 - (digits.len() - significant.len()) as i64 + sign * exp;

    // Far beyond the range of floats, but small enough for the parser of Rust.
    Some(format!("0.{significant}e{}", point.clamp(-10_000, 10_000)))
}

/// Parses a hexadecimal floating-point number without the sign and the prefix.
fn parse_hex_float(s: &[u8], mant_bits: u32, exp_bits: u32) -> Result<f64, NumErrorKind> {
    use NumErrorKind::Syntax;

    const MAX_MANT_DIGITS: u32 = 16;

    let mut chars = s.iter().copied().filter(|&c| c != b'_').peekable();

    let (mut saw_dot, mut saw_digits, mut truncated) = (false, false, false);
    let (mut mant, mut mant_digits) = (0_u64, 0);
    // The number of digits, and the number of them before the dot.
    let (mut digits, mut dot_pos) = (0_i64, 0_i64);
    while let Some(c) = chars.next_if(|c| *c == b'.' || c.is_ascii_hexdigit()) {
        let Some(d) = char::from(c).to_digit(16) else {
            if saw_dot {
                return Err(Syntax);
            }
            saw_dot = true;
            dot_pos = digits;

            continue;
        };

        saw_digits = true;
        if d == 0 && digits == 0 {
            dot_pos -= 1;

            continue;
        }

        digits += 1;
        if mant_digits < MAX_MANT_DIGITS {
            mant = mant << 4 | u64::from(d);
            mant_digits += 1;
        } else if d != 0 {
            truncated = true;
        }
    }
    if !saw_digits {
        return Err(Syntax);
    } else if !saw_dot {
        dot_pos = digits;
    }

    // The exponent is required.
    chars
        .next_if(|c| c.eq_ignore_ascii_case(&b'p'))
        .ok_or(Syntax)?;
    let neg = chars.next_if(|c| matches!(c, b'+' | b'-')) == Some(b'-');
    let mut exp = 0_i64;
    chars.peek().ok_or(Syntax)?;
    for c in chars {
        let d = char::from(c).to_digit(10).ok_or(Syntax)?;
        // The exact value does not matter once it is large.
        if exp < 10_000 {
            exp = exp * 10 + i64::from(d);
        }
    }
    if neg {
        exp = -exp;
    }
    if mant == 0 {
        return Ok(0.0);
    }
    exp += (dot_pos - i64::from(mant_digits)) * 4;

    Ok(round_hex(mant, exp, truncated, mant_bits, exp_bits))
}

/// Rounds `mant * 2^exp` to the nearest float with the given layout, ties to
/// even.
fn round_hex(mut mant: u64, mut exp: i64, truncated: bool, mant_bits: u32, exp_bits: u32) -> f64 {
    let bias = -(1_i64 << (exp_bits - 1)) + 1;
    let max_exp = (1_i64 << exp_bits) + bias - 2;
    let min_exp = bias + 1;
    exp += i64::from(mant_bits);

    // Keep two bits more than the mantissa: the lower one is set if any bit
    // below was.
    while mant >> (mant_bits + 2) == 0 {
        mant <<= 1;
        exp -= 1;
    }
    if truncated {
        mant |= 1;
    }
    while mant >> (1 + mant_bits + 2) != 0 || mant > 1 && exp < min_exp - 2 {
        mant = mant >> 1 | mant & 1;
        exp += 1;
    }

    let round = mant & 3 | mant >> 2 & 1;
    mant >>= 2;
    exp += 2;
    if round == 3 {
        mant += 1;
        if mant == 1 << (1 + mant_bits) {
            mant >>= 1;
            exp += 1;
        }
    }

    if exp > max_exp {
        return f64::INFINITY;
    }

    // Both factors are exact, and so is the product: the mantissa has already
    // been shortened for subnormal results.
    let mut n = mant as f64;
    let mut exp = exp - i64::from(mant_bits);
    while exp < 0 {
        let step = exp.max(-512);
        n *= 2_f64.powi(step as i32);
        exp -= step;
    }

    n * 2_f64.powi(exp as i32)
}

/// The shortest digits that give back `f`, in the form `1.25e-7`.
///
/// If two such numbers are equally close, Go takes the even one and Rust the
/// upper one.
fn shortest(f: f64) -> String {
    let short = format!("{f:e}");
    let digits = short
        .bytes()
        .take_while(|&c| c != b'e')
        .filter(u8::is_ascii_digit)
        .count();
    let even = format!("{f:.*e}", digits - 1);

    if even.parse() == Ok(f) { even } else { short }
}

/// Formats like `strconv.FormatFloat(f, 'f', -1, 64)`: the shortest decimal
/// without an exponent.
pub fn format_float(f: f64) -> String {
    if let Some(s) = special(f) {
        return s.to_owned();
    }

    let e = shortest(f);
    let (mantissa, exp) = split_exp(&e);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mantissa),
    };
    let digits = mantissa.replace('.', "");
    let Ok(int_len) = usize::try_from(exp + 1) else {
        return format!(
            "{sign}0.{}{digits}",
            "0".repeat(exp.unsigned_abs() as usize - 1)
        );
    };

    match digits.split_at_checked(int_len) {
        None | Some((_, "")) => format!("{sign}{digits:0<int_len$}"),
        Some(("", frac)) => format!("{sign}0.{frac}"),
        Some((int, frac)) => format!("{sign}{int}.{frac}"),
    }
}

fn split_exp(e: &str) -> (&str, i32) {
    let (mantissa, exp) = e.split_once('e').unwrap_or((e, "0"));

    (mantissa, exp.parse().unwrap_or(0))
}

/// Formats like `strconv.FormatFloat(f, 'f', prec, 64)`.
pub fn format_float_prec(f: f64, prec: usize) -> String {
    special(f).map_or_else(|| format!("{f:.prec$}"), str::to_owned)
}

fn special(f: f64) -> Option<&'static str> {
    if f.is_nan() {
        Some("NaN")
    } else if f == f64::INFINITY {
        Some("+Inf")
    } else if f == f64::NEG_INFINITY {
        Some("-Inf")
    } else {
        None
    }
}

/// Shows a number like `%v` does: `1e+06`, `0.5`.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub struct Float(pub f64);

impl Display for Float {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = special(self.0) {
            return f.write_str(s);
        }

        let e = shortest(self.0);
        let (mantissa, exp) = split_exp(&e);
        if (-4..6).contains(&exp) {
            return f.write_str(&format_float(self.0));
        }
        let sign = if exp < 0 { '-' } else { '+' };

        write!(f, "{mantissa}e{sign}{:02}", exp.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors() {
        assert_eq!(
            parse_uint("x", 10, 16).unwrap_err().to_string(),
            r#"strconv.ParseUint: parsing "x": invalid syntax"#
        );
        assert_eq!(
            parse_uint("65536", 10, 16).unwrap_err().to_string(),
            r#"strconv.ParseUint: parsing "65536": value out of range"#
        );
        assert_eq!(
            parse_uint("1", 37, 0).unwrap_err().to_string(),
            r#"strconv.ParseUint: parsing "1": invalid base 37"#
        );
        assert_eq!(
            atoi(b"\xff").unwrap_err().to_string(),
            r#"strconv.Atoi: parsing "\xff": invalid syntax"#
        );

        let e = Error::from(atoi("").unwrap_err()).context("reading");
        assert!(e.is(ERR_SYNTAX) && !e.is(ERR_RANGE));
        assert_eq!(e.find::<NumError>().unwrap().func, "Atoi");
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("-128", 10, 8), Ok(-128));
        assert!(parse_int("128", 10, 8).is_err());
        assert_eq!(parse_int("-9223372036854775808", 10, 64), Ok(i64::MIN));
        assert_eq!(parse_uint("0x_1F", 0, 0), Ok(31));
        assert!(parse_uint("1_0", 10, 0).is_err());
        assert!(parse_uint("+1", 10, 0).is_err());
    }

    #[test]
    fn long_mantissa_and_exponent() {
        let number = |zeros, exp| format!("0.{}1e{exp}", "0".repeat(zeros));

        // Go stops counting the exponent at 10000.
        assert_eq!(parse_float(number(100_000, 100_001)), Ok(0.0));
        assert_eq!(parse_float32(number(100_000, 100_001)), Ok(0.0));
        assert_eq!(parse_float(number(9_990, 9_991)), Ok(1.0));
        assert_eq!(parse_float(number(70_000, 70_001)), Ok(1.0));
    }

    #[test]
    fn floats() {
        assert_eq!(parse_float("1_23.50_0_0e+1_2"), Ok(1.235e14));
        assert_eq!(parse_float("0x1p-2"), Ok(0.25));
        assert_eq!(parse_float("0x1.fffffffffffff8p0"), Ok(2.0));
        assert_eq!(parse_float("0x1p-1074"), Ok(5e-324));
        assert_eq!(parse_float("-.5"), Ok(-0.5));
        assert!(parse_float("+nan").is_err());
        assert_eq!(
            parse_float("1e400").unwrap_err().to_string(),
            r#"strconv.ParseFloat: parsing "1e400": value out of range"#
        );
        assert_eq!(Float(1e6).to_string(), "1e+06");
        assert_eq!(Float(123_456.0).to_string(), "123456");
        assert_eq!(Float(0.000_01).to_string(), "1e-05");
        assert_eq!(Float(0.0001).to_string(), "0.0001");
        assert_eq!(format_float(1e6), "1000000");
        assert_eq!(format_float_prec(0.5, 3), "0.500");
    }
}
