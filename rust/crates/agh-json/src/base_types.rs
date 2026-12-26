//! Conversions of the types of `agh-base`.

use agh_base::ByteString;
use agh_base::duration::Duration;
use agh_base::netip::{Addr, AddrPort, Prefix};

use crate::encode::{self, Encode, OmitEmpty, OmitZero};
use crate::error::Error;
use crate::reader::{Decode, Reader};

macro_rules! text_types {
    ($($t:ty = $pkg:literal . $name:literal, $parse:expr;)*) => {$(
        go_type!($t = $pkg . $name);

        impl Decode for $t {
            fn decode(&mut self, r: &mut Reader<'_>) {
                r.unmarshal_text::<Self, _>(|s| {
                    // Go stores the zero value when there is an error.
                    *self = Self::default();
                    *self = $parse(s)?;

                    Ok::<_, agh_base::Error>(())
                });
            }
        }

        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                encode::byte_string(out, self.to_text().as_ref());

                Ok(())
            }
        }
    )*};
}

text_types! {
    Addr = "netip"."Addr", Addr::from_text;
    AddrPort = "netip"."AddrPort", AddrPort::from_text;
    Prefix = "netip"."Prefix", Prefix::from_text;
}

impl OmitZero for Addr {
    fn is_zero_value(&self) -> bool {
        !self.is_valid()
    }
}

go_type!(Duration = "time"."Duration");

/// Number of nanoseconds.
impl Decode for Duration {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(n) = r.number::<Self, i64>() {
            self.0 = n;
        }
    }
}

impl Encode for Duration {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.0.encode(out)
    }
}

impl OmitEmpty for Duration {
    fn is_empty_value(&self) -> bool {
        self.0 == 0
    }
}

go_type!(ByteString = "string");

impl Decode for ByteString {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(s) = r.text::<Self>() {
            *self = s.into_owned().into();
        }
    }
}
