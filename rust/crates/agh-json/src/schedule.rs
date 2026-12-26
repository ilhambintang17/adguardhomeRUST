//! Weekly schedules, which is `internal/schedule`.

use std::time::SystemTime;

use agh_base::ResultExt as _;
use agh_base::duration::Duration;
use jiff::Timestamp;

use crate::encode::Encode;
use crate::error::Error;
use crate::json_struct;
use crate::location::Location;
use crate::msec::JsonDuration;
use crate::reader::{Decode, Reader, unmarshal};

/// Highest end of a day range.
const MAX_DAY_RANGE: Duration = Duration::DAY;

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// An interval within a day.  Both ends are offsets from the start of the day,
/// and the end isn't a part of the interval.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayRange {
    pub start: Duration,
    pub end: Duration,
}

impl DayRange {
    /// Checks the limits of the range.
    fn validate_limits(self) -> Result<(), agh_base::Error> {
        let Self { start, end } = self;

        Err(agh_base::Error::msg(if self == Self::default() {
            return Ok(());
        } else if start < Duration::ZERO {
            format!("start {start} is negative")
        } else if end < Duration::ZERO {
            format!("end {end} is negative")
        } else if start >= end {
            format!("start {start} is greater or equal to end {end}")
        } else if start >= MAX_DAY_RANGE {
            format!("start {start} is greater or equal to {MAX_DAY_RANGE}")
        } else if end > MAX_DAY_RANGE {
            format!("end {end} is greater than {MAX_DAY_RANGE}")
        } else {
            return Ok(());
        }))
    }

    /// Checks the limits and the precision of the range.
    fn validate(self) -> Result<(), agh_base::Error> {
        self.validate_limits()?;

        for (name, d) in [("start", self.start), ("end", self.end)] {
            if d.truncate(Duration::MINUTE) != d {
                return Err(agh_base::Error::msg(format!(
                    "{name} {d} isn't rounded to minutes"
                )));
            }
        }

        Ok(())
    }

    fn contains(self, offset: Duration) -> bool {
        self.start <= offset && offset < self.end
    }
}

/// A schedule for one week with one range for each day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Weekly {
    location: Location,
    /// Ranges of the days from Sunday.
    days: [DayRange; 7],
}

impl Weekly {
    /// Returns a schedule without any ranges in the local time zone.
    pub fn empty() -> Self {
        Self {
            location: Location::local(),
            ..Self::default()
        }
    }

    /// Returns a schedule of the complete week in the local time zone.
    pub fn full() -> Self {
        Self {
            location: Location::local(),
            days: [DayRange {
                start: Duration::ZERO,
                end: MAX_DAY_RANGE,
            }; 7],
        }
    }

    /// Checks the values of a configuration file or an API request.  `days`
    /// start from Sunday.
    pub fn from_config(time_zone: &str, days: [DayRange; 7]) -> Result<Self, agh_base::Error> {
        let location = Location::load(time_zone)?;
        for (r, weekday) in days.iter().zip(WEEKDAYS) {
            r.validate()
                .context("bad day range")
                .with_context(|| format!("weekday {weekday}"))?;
        }

        Ok(Self { location, days })
    }

    /// Returns the name of the time zone.
    pub fn time_zone(&self) -> &str {
        self.location.name()
    }

    /// Returns the ranges of the days from Sunday.
    pub fn days(&self) -> &[DayRange; 7] {
        &self.days
    }

    /// Returns true if `t` is within the range of its day in the time zone of
    /// the schedule.
    pub fn contains(&self, t: SystemTime) -> bool {
        // Years after 9999 have no schedule.
        Timestamp::try_from(t).is_ok_and(|t| self.contains_timestamp(t))
    }

    fn contains_timestamp(&self, t: Timestamp) -> bool {
        let t = self.location.at(t);
        let day = usize::from(t.weekday().to_sunday_zero_offset().unsigned_abs());
        let offset = Duration::HOUR * i64::from(t.hour())
            + Duration::MINUTE * i64::from(t.minute())
            + Duration::SECOND * i64::from(t.second())
            + Duration(i64::from(t.subsec_nanosecond()));

        self.days[day].contains(offset)
    }
}

/// Form of [`Weekly`] in JSON.
#[derive(Default)]
struct WeeklyConfig {
    sunday: Option<DayConfig>,
    monday: Option<DayConfig>,
    tuesday: Option<DayConfig>,
    wednesday: Option<DayConfig>,
    thursday: Option<DayConfig>,
    friday: Option<DayConfig>,
    saturday: Option<DayConfig>,
    time_zone: String,
}

json_struct! {
    decode encode WeeklyConfig = "schedule"."weeklyConfigJSON" {
        sunday: "sun" omitempty,
        monday: "mon" omitempty,
        tuesday: "tue" omitempty,
        wednesday: "wed" omitempty,
        thursday: "thu" omitempty,
        friday: "fri" omitempty,
        saturday: "sat" omitempty,
        time_zone: "time_zone",
    }
}

/// Form of [`DayRange`] in JSON.
#[derive(Default)]
struct DayConfig {
    start: JsonDuration,
    end: JsonDuration,
}

json_struct! {
    decode encode DayConfig = "schedule"."dayConfigJSON" {
        start: "start",
        end: "end",
    }
}

go_type!(Weekly = "schedule"."Weekly");

impl Decode for Weekly {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.unmarshal_json(|raw| {
            let mut c = WeeklyConfig::default();
            unmarshal(raw, &mut c)?;

            let days = [
                c.sunday,
                c.monday,
                c.tuesday,
                c.wednesday,
                c.thursday,
                c.friday,
                c.saturday,
            ];
            *self = Self::from_config(
                &c.time_zone,
                days.map(|d| {
                    d.map_or_else(DayRange::default, |d| DayRange {
                        start: d.start.0,
                        end: d.end.0,
                    })
                }),
            )?;

            Ok::<_, Error>(())
        });
    }
}

impl Encode for Weekly {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let [
            sunday,
            monday,
            tuesday,
            wednesday,
            thursday,
            friday,
            saturday,
        ] = self.days.map(|r| {
            (r != DayRange::default()).then_some(DayConfig {
                start: JsonDuration(r.start),
                end: JsonDuration(r.end),
            })
        });

        WeeklyConfig {
            sunday,
            monday,
            tuesday,
            wednesday,
            thursday,
            friday,
            saturday,
            time_zone: self.time_zone().to_owned(),
        }
        .encode(out)
    }
}
