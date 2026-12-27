//! How the types of the configuration file are decoded and encoded.

use agh_base::duration::DayDuration;
use agh_base::netip::{Addr, AddrPort, Prefix};
use agh_base::netutil;
use agh_base::{ByteString, Error};
use agh_json::schedule::{DayRange, Weekly};

use crate::yaml::time::Timestamp;
use crate::yaml::{Construction, Constructor, Out, Resolved, Target};

/// The encoding of a value, which is what the Go representer makes of it.
pub(crate) trait ToOut {
    fn to_out(&self) -> Out;

    /// The zero value for `omitempty`.
    fn is_empty_value(&self) -> bool {
        false
    }
}

impl ToOut for String {
    fn to_out(&self) -> Out {
        Out::str(self)
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl ToOut for ByteString {
    fn to_out(&self) -> Out {
        Out::str(self.as_bytes())
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl ToOut for bool {
    fn to_out(&self) -> Out {
        Out::bool(*self)
    }

    fn is_empty_value(&self) -> bool {
        !self
    }
}

macro_rules! ints {
    ($($t:ty),*) => {$(
        impl ToOut for $t {
            fn to_out(&self) -> Out {
                Out::int(*self)
            }
        }
    )*};
}
ints!(u16, u32, u64, i64);

impl<T: ToOut> ToOut for Vec<T> {
    fn to_out(&self) -> Out {
        Out::Seq(self.iter().map(ToOut::to_out).collect())
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl<T: ToOut> ToOut for Option<T> {
    fn to_out(&self) -> Out {
        self.as_ref().map_or_else(Out::null, ToOut::to_out)
    }
}

impl<T: ToOut> ToOut for Box<T> {
    fn to_out(&self) -> Out {
        (**self).to_out()
    }
}

/// Types that are written and read through `MarshalText`.
macro_rules! text {
    ($t:ty = $name:literal, |$v:ident| $out:expr, $parse:expr) => {
        impl ToOut for $t {
            fn to_out(&self) -> Out {
                let $v = self;

                Out::str($out)
            }
        }

        impl Target for $t {
            fn type_name(&self) -> String {
                $name.to_owned()
            }

            fn is_text(&self) -> bool {
                true
            }

            fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
                // The netip types keep nothing of the old value on errors.
                let parse: fn(&[u8]) -> Result<Self, Error> = $parse;
                match parse(text) {
                    Ok(v) => {
                        *self = v;

                        Ok(())
                    }
                    Err(e) => {
                        *self = Self::default();

                        Err(e)
                    }
                }
            }
        }
    };
}

text!(Addr = "netip.Addr", |v| v.to_text(), |b| Addr::from_text(b));
text!(AddrPort = "netip.AddrPort", |v| v.to_text(), |b| {
    AddrPort::from_text(b)
});
text!(Prefix = "netip.Prefix", |v| v.to_text(), |b| {
    Prefix::from_text(b)
});

impl ToOut for netutil::Prefix {
    fn to_out(&self) -> Out {
        Out::str(self.0.to_text())
    }
}

/// `netutil.Prefix`, which also reads single addresses.
impl Target for netutil::Prefix {
    fn type_name(&self) -> String {
        "netutil.Prefix".to_owned()
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        match Self::from_text(text) {
            Ok(v) => {
                *self = v;

                Ok(())
            }
            Err(e) => {
                // Only the parsing of a prefix resets the value.
                if text.contains(&b'/') {
                    self.0 = Prefix::default();
                }

                Err(e)
            }
        }
    }
}

impl ToOut for DayDuration {
    fn to_out(&self) -> Out {
        Out::str(self.to_string())
    }
}

impl Target for DayDuration {
    fn type_name(&self) -> String {
        "timeutil.Duration".to_owned()
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        *self = Self::parse(text)?;

        Ok(())
    }
}

/// How the upstream servers are queried, `proxy.UpstreamMode`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamMode(pub ByteString);

impl UpstreamMode {
    pub const LOAD_BALANCE: &str = "load_balance";
    pub const PARALLEL: &str = "parallel";
    pub const FASTEST_ADDR: &str = "fastest_addr";
}

impl ToOut for UpstreamMode {
    fn to_out(&self) -> Out {
        Out::str(self.0.as_bytes())
    }
}

impl Target for UpstreamMode {
    fn type_name(&self) -> String {
        "proxy.UpstreamMode".to_owned()
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        let modes = [Self::LOAD_BALANCE, Self::PARALLEL, Self::FASTEST_ADDR];
        let Some(mode) = modes.into_iter().find(|m| m.as_bytes() == text) else {
            return Err(Error::msg(format!(
                "invalid upstream mode {}, supported: {}, {}, {}",
                agh_base::quote::quote(text),
                agh_base::quote::quote(modes[0]),
                agh_base::quote::quote(modes[1]),
                agh_base::quote::quote(modes[2]),
            )));
        };
        self.0 = ByteString::from(mode);

        Ok(())
    }
}

/// A number of bytes, `datasize.ByteSize`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

const UNITS: [(&str, u32); 6] = [
    ("EB", 60),
    ("PB", 50),
    ("TB", 40),
    ("GB", 30),
    ("MB", 20),
    ("KB", 10),
];

impl std::fmt::Display for ByteSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.0;
        if n == 0 {
            return f.write_str("0B");
        }
        match UNITS.iter().find(|(_, shift)| n.is_multiple_of(1 << shift)) {
            Some((unit, shift)) => write!(f, "{}{unit}", n >> shift),
            None => write!(f, "{n}B"),
        }
    }
}

impl ByteSize {
    /// `ByteSize.UnmarshalText`.  The second value is the one Go leaves in the
    /// destination after an error.
    pub fn parse(text: &[u8]) -> Result<Self, (Error, Self)> {
        let fail = |reason: &str, value: u64| {
            let e = format!(
                "strconv.UnmarshalText: parsing {}: {reason}",
                agh_base::quote::quote(text)
            );

            (Error::msg(e), Self(value))
        };
        let overflow = || fail("value out of range", u64::MAX);
        let syntax = || fail("invalid syntax", 0);

        let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
        let (number, unit) = text.split_at_checked(digits).ok_or_else(syntax)?;
        let mut val: u64 = 0;
        for &d in number {
            val = val
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                .ok_or_else(overflow)?;
        }
        if digits == 0 && !text.is_empty() {
            return Err(syntax());
        }

        let unit = String::from_utf8_lossy(unit);
        let unit = unit.trim();
        if matches!(unit, "Kb" | "Mb" | "Gb" | "Tb" | "Pb" | "Eb") {
            return Err(fail(
                "unit with capital unit prefix and lower case unit (b) - bits, not bytes ",
                0,
            ));
        }
        let shift = match unit.to_lowercase().as_str() {
            "" | "b" | "byte" => 0,
            "k" | "kb" | "kilo" | "kilobyte" | "kilobytes" => 10,
            "m" | "mb" | "mega" | "megabyte" | "megabytes" => 20,
            "g" | "gb" | "giga" | "gigabyte" | "gigabytes" => 30,
            "t" | "tb" | "tera" | "terabyte" | "terabytes" => 40,
            "p" | "pb" | "peta" | "petabyte" | "petabytes" => 50,
            "e" | "eb" => 60,
            _ => return Err(syntax()),
        };
        if val > u64::MAX >> shift {
            return Err(overflow());
        }

        Ok(Self(val << shift))
    }
}

impl ToOut for ByteSize {
    fn to_out(&self) -> Out {
        Out::str(self.to_string())
    }
}

impl Target for ByteSize {
    fn type_name(&self) -> String {
        "datasize.ByteSize".to_owned()
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        match Self::parse(text) {
            Ok(v) => {
                *self = v;

                Ok(())
            }
            Err((e, v)) => {
                *self = v;

                Err(e)
            }
        }
    }
}

/// A unique identifier, `uuid.UUID`.  The zero value means none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uid(pub [u8; 16]);

impl std::fmt::Display for Uid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }

        Ok(())
    }
}

impl Uid {
    /// `uuid.UUID.UnmarshalText`.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let mut b = text;
        match text.len() {
            45 => b = b.strip_prefix(b"urn:uuid:").unwrap_or(b),
            38 => {
                b = b.strip_prefix(b"{").unwrap_or(b);
                b = b.strip_suffix(b"}").unwrap_or(b);
            }
            _ => {}
        }
        let hex: Vec<u8> = if text.len() == 32 {
            b.to_vec()
        } else {
            if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b.get(i) != Some(&b'-')) {
                return None;
            }
            b.iter()
                .enumerate()
                .filter(|(i, _)| !matches!(i, 8 | 13 | 18 | 23))
                .map(|(_, &c)| c)
                .collect()
        };
        let digit = |c: u8| char::from(c).to_digit(16);
        let mut out = [0; 16];
        for (o, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
            let (&hi, &lo) = (pair.first()?, pair.get(1)?);
            *o = u8::try_from(digit(hi)? * 16 + digit(lo)?).ok()?;
        }

        Some(Self(out))
    }

    /// Returns a new time-ordered identifier, `uuid.NewV7`.
    pub fn new_v7() -> std::io::Result<Self> {
        use std::io::Read as _;

        let mut u = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut u)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let millis = u64::try_from(now.as_millis()).unwrap_or_default();
        let frac = u64::from(now.subsec_nanos() % 1_000_000) * 4096 / 1_000_000;
        for (o, b) in u.iter_mut().zip(millis.to_be_bytes().into_iter().skip(2)) {
            *o = b;
        }
        let [hi, lo] = u16::try_from(frac).unwrap_or_default().to_be_bytes();
        u[6] = 0x70 | (hi & 0x0f);
        u[7] = lo;
        u[8] = (u[8] & 0x3f) | 0x80;

        Ok(Self(u))
    }
}

impl ToOut for Uid {
    fn to_out(&self) -> Out {
        Out::str(self.to_string())
    }
}

impl Target for Uid {
    fn type_name(&self) -> String {
        "rulelist.UID".to_owned()
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        *self = Self::parse(text).ok_or_else(|| Error::msg("invalid uuid"))?;

        Ok(())
    }
}

impl ToOut for Timestamp {
    fn to_out(&self) -> Out {
        Out::from(&crate::yaml::Value::Time(*self))
    }
}

/// `time.Time`.
impl Target for Option<Timestamp> {
    fn type_name(&self) -> String {
        "time.Time".to_owned()
    }

    fn null(&mut self) -> bool {
        *self = None;

        true
    }

    fn is_text(&self) -> bool {
        true
    }

    fn unmarshal_text(&mut self, text: &[u8]) -> Result<(), Error> {
        agh_json::Time::parse_rfc3339(text)?;
        *self = std::str::from_utf8(text)
            .ok()
            .and_then(Timestamp::parse_yaml);

        Ok(())
    }

    fn scalar(
        &mut self,
        c: &mut Constructor<'_>,
        id: usize,
        tag: &str,
        value: crate::yaml::Resolved,
    ) -> Construction {
        match value {
            crate::yaml::Resolved::Time(t) => {
                *self = Some(t);

                Ok(true)
            }
            _ => Ok(c.tag_error(id, tag, "time.Time")),
        }
    }
}

/// Days of a schedule in the configuration file.
#[derive(Default)]
struct DayConfig {
    start: DayDuration,
    end: DayDuration,
}

#[derive(Default)]
struct WeeklyConfig {
    time_zone: ByteString,
    days: [DayConfig; 7],
}

/// Keys of the days from Sunday.
const DAY_KEYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

impl Target for DayConfig {
    fn type_name(&self) -> String {
        "schedule.dayConfigYAML".to_owned()
    }

    fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        c.structure(id, "schedule.dayConfigYAML", |c, name, v| {
            match name {
                "start" => c.construct(v, &mut self.start)?,
                "end" => c.construct(v, &mut self.end)?,
                _ => return Ok(false),
            };

            Ok(true)
        })
    }
}

impl Target for WeeklyConfig {
    fn type_name(&self) -> String {
        "schedule.weeklyConfigYAML".to_owned()
    }

    fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        c.structure(id, "schedule.weeklyConfigYAML", |c, name, v| {
            if name == "time_zone" {
                c.construct(v, &mut self.time_zone)?;
            } else if let Some(day) = DAY_KEYS.iter().position(|&k| k == name)
                && let Some(day) = self.days.get_mut(day)
            {
                c.construct(v, day)?;
            } else {
                return Ok(false);
            }

            Ok(true)
        })
    }
}

impl Target for Weekly {
    fn type_name(&self) -> String {
        "schedule.Weekly".to_owned()
    }

    /// `Weekly.UnmarshalYAML`.
    fn prepare(&mut self, c: &mut Constructor<'_>, id: usize) -> Option<Construction> {
        Some(unmarshal_weekly(self, c, id))
    }
}

fn unmarshal_weekly(out: &mut Weekly, c: &mut Constructor<'_>, id: usize) -> Construction {
    let mut conf = WeeklyConfig::default();
    let before = c.error_count();
    c.construct(id, &mut conf)?;
    if c.error_count() != before {
        return Ok(false);
    }
    let days = conf.days.map(|d| DayRange {
        start: d.start.0,
        end: d.end.0,
    });
    let time_zone = conf.time_zone.to_str_lossy();
    match Weekly::from_config(&time_zone, days) {
        Ok(w) => {
            *out = w;

            Ok(true)
        }
        Err(e) => {
            c.error(id, e.to_string());

            Ok(false)
        }
    }
}

impl ToOut for Weekly {
    fn to_out(&self) -> Out {
        let mut fields = vec![(Out::str("time_zone"), Out::str(self.time_zone()))];
        for (key, day) in DAY_KEYS.iter().zip(self.days()) {
            if *day == DayRange::default() {
                continue;
            }
            let range = Out::fields([
                ("start", DayDuration(day.start).to_out()),
                ("end", DayDuration(day.end).to_out()),
            ]);
            fields.push((Out::str(key), range));
        }

        Out::Map(fields)
    }
}

/// Target implementations of the primitive types.
mod primitives {
    use agh_base::ByteString;

    use super::{Construction, Constructor, Target};
    use crate::yaml::Resolved;

    impl Target for String {
        fn type_name(&self) -> String {
            "string".to_owned()
        }

        fn is_string(&self) -> bool {
            true
        }

        fn scalar(
            &mut self,
            c: &mut Constructor<'_>,
            id: usize,
            tag: &str,
            value: Resolved,
        ) -> Construction {
            match value {
                // Whatever the tag says, a string is taken as it is.  Go keeps
                // any bytes in it, which a `String` can't, and changing them
                // would damage the file.
                Resolved::Str(data) => {
                    *self = String::from_utf8(data)
                        .map_err(|_| c.fatal(id, "string is not valid UTF-8"))?;
                }
                _ if matches!(tag, "!!int" | "!!bool" | "!!float" | "!!timestamp") => {
                    c.node(id)?.value.clone_into(self);
                }
                _ => return Ok(c.tag_error(id, tag, "string")),
            }

            Ok(true)
        }
    }

    impl Target for ByteString {
        fn type_name(&self) -> String {
            "string".to_owned()
        }

        fn is_string(&self) -> bool {
            true
        }

        fn scalar(
            &mut self,
            c: &mut Constructor<'_>,
            id: usize,
            tag: &str,
            value: Resolved,
        ) -> Construction {
            match value {
                Resolved::Str(data) => *self = ByteString::from(data),
                _ if matches!(tag, "!!int" | "!!bool" | "!!float" | "!!timestamp") => {
                    *self = ByteString::from(c.node(id)?.value.as_bytes());
                }
                _ => return Ok(c.tag_error(id, tag, "string")),
            }

            Ok(true)
        }
    }

    impl Target for bool {
        fn type_name(&self) -> String {
            "bool".to_owned()
        }

        fn scalar(
            &mut self,
            c: &mut Constructor<'_>,
            id: usize,
            tag: &str,
            value: Resolved,
        ) -> Construction {
            match (tag, value) {
                ("!!bool", Resolved::Bool(b)) => *self = b,
                ("!!str", _) => {
                    *self = match c.node(id)?.value.as_str() {
                        "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => true,
                        "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => false,
                        _ => return Ok(c.tag_error(id, tag, "bool")),
                    };
                }
                ("!!merge", _) => return Ok(false),
                _ => return Ok(c.tag_error(id, tag, "bool")),
            }

            Ok(true)
        }
    }

    /// The value as an integer, if it is one without a fraction.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::float_cmp,
        reason = "the comparison checks that nothing is lost"
    )]
    fn integer(value: &Resolved) -> Option<i128> {
        match *value {
            Resolved::Int(i) => Some(i.into()),
            Resolved::Uint(u) => Some(u.into()),
            // The bounds of Go include the value after the largest one, which
            // fits no type.
            Resolved::Float(f) if f.abs() <= 1.9e19 && (f as i128) as f64 == f => Some(f as i128),
            _ => None,
        }
    }

    pub(super) fn integer_scalar<T: Copy + TryFrom<i128>>(
        out: &mut T,
        c: &mut Constructor<'_>,
        id: usize,
        tag: &str,
        value: &Resolved,
        name: &str,
    ) -> Construction {
        if tag == "!!merge" {
            return Ok(false);
        }
        let number = matches!(tag, "!!int" | "!!float")
            .then(|| integer(value))
            .flatten()
            .and_then(|n| T::try_from(n).ok());
        match number {
            Some(n) => *out = n,
            None => return Ok(c.tag_error(id, tag, name)),
        }

        Ok(true)
    }

    macro_rules! integers {
        ($($t:ty = $name:literal),*) => {$(
            impl Target for $t {
                fn type_name(&self) -> String {
                    $name.to_owned()
                }

                fn scalar(
                    &mut self,
                    c: &mut Constructor<'_>,
                    id: usize,
                    tag: &str,
                    value: Resolved,
                ) -> Construction {
                    integer_scalar(self, c, id, tag, &value, $name)
                }
            }
        )*};
    }
    integers!(u16 = "uint16", u32 = "uint32", u64 = "uint64", i64 = "int");
}

/// An unsigned integer of another Go type, which the errors name.
pub(crate) struct Named<'a>(pub &'a mut u64, pub &'static str);

impl Target for Named<'_> {
    fn type_name(&self) -> String {
        self.1.to_owned()
    }

    fn null(&mut self) -> bool {
        self.0.null()
    }

    fn scalar(
        &mut self,
        c: &mut Constructor<'_>,
        id: usize,
        tag: &str,
        value: Resolved,
    ) -> Construction {
        let mut n = *self.0;
        let good = primitives::integer_scalar(&mut n, c, id, tag, &value, self.1)?;
        *self.0 = n;

        Ok(good)
    }
}

impl<T: Target + Default> Target for Vec<T> {
    fn type_name(&self) -> String {
        format!("[]{}", T::default().type_name())
    }

    fn null(&mut self) -> bool {
        self.clear();

        true
    }

    fn sequence(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        let items = c.items(id)?;
        let mut out = Self::with_capacity(items.len());
        for &item in items {
            let mut v = T::default();
            if c.construct(item, &mut v)? {
                out.push(v);
            }
        }
        *self = out;

        Ok(true)
    }
}

/// A pointer.
impl<T: Target + Default> Target for Option<Box<T>> {
    fn type_name(&self) -> String {
        format!("*{}", T::default().type_name())
    }

    fn null(&mut self) -> bool {
        *self = None;

        true
    }

    fn prepare(&mut self, c: &mut Constructor<'_>, id: usize) -> Option<Construction> {
        let inner: &mut T = self.get_or_insert_default();

        Some(
            inner
                .prepare(c, id)
                .unwrap_or_else(|| c.construct_value(id, inner)),
        )
    }
}
