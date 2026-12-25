//! Times and durations in milliseconds, the convention of the HTTP API.

use agh_base::ResultExt as _;
use agh_base::duration::Duration;
use agh_base::strconv::{format_float, parse_float};

use crate::encode::{Encode, OmitEmpty};
use crate::error::Error;
use crate::reader::{Decode, Reader};
use crate::time::Time;

const NSEC_PER_MSEC: f64 = 1e6;

/// Parses a number of milliseconds and returns nanoseconds.
fn parse_msec(raw: &[u8]) -> Result<i64, agh_base::Error> {
    let nsec = parse_float(raw).context("parsing json time")? * NSEC_PER_MSEC;

    // The conversion on x86-64 has a single result for all numbers that don't
    // fit, while Rust uses the closest one.
    Ok(if (-(2f64.powi(63))..2f64.powi(63)).contains(&nsec) {
        nsec as i64
    } else {
        i64::MIN
    })
}

fn encode_msec(out: &mut Vec<u8>, nsec: i64) {
    out.extend_from_slice(format_float(nsec as f64 / NSEC_PER_MSEC).as_bytes());
}

/// A duration in milliseconds, which is `aghhttp.JSONDuration`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JsonDuration(pub Duration);

go_type!(JsonDuration = "aghhttp"."JSONDuration");

impl Decode for JsonDuration {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.unmarshal_json(|raw| {
            self.0 = Duration(parse_msec(raw)?);

            Ok::<_, agh_base::Error>(())
        });
    }
}

impl Encode for JsonDuration {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_msec(out, self.0.nanoseconds());

        Ok(())
    }
}

impl OmitEmpty for JsonDuration {
    fn is_empty_value(&self) -> bool {
        self.0 == Duration::ZERO
    }
}

/// A time in milliseconds since the Unix epoch, which is `aghhttp.JSONTime`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct JsonTime(pub Time);

go_type!(JsonTime = "aghhttp"."JSONTime");

impl Decode for JsonTime {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.unmarshal_json(|raw| {
            self.0 = Time::from_unix_nanos(parse_msec(raw)?);

            Ok::<_, agh_base::Error>(())
        });
    }
}

impl Encode for JsonTime {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_msec(out, self.0.unix_nanos());

        Ok(())
    }
}
