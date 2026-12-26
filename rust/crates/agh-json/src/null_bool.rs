//! A boolean that may be absent.

use agh_base::quote::quote;

use crate::encode::{Encode, OmitEmpty};
use crate::error::Error;
use crate::reader::{Decode, Reader};

/// A boolean that can also be `null`, which is `aghalg.NullBool`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NullBool {
    #[default]
    Null,
    True,
    False,
}

impl NullBool {
    /// Returns the value as text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::True => "true",
            Self::False => "false",
        }
    }

    /// Parses JSON text.  Empty text means `null`.
    pub fn from_json(b: &[u8]) -> Result<Self, agh_base::Error> {
        match b {
            b"" | b"null" => Ok(Self::Null),
            b"true" => Ok(Self::True),
            b"false" => Ok(Self::False),
            _ => Err(agh_base::Error::msg(format!(
                "unmarshaling json data into aghalg.NullBool: bad value {}",
                quote(b)
            ))),
        }
    }
}

impl std::fmt::Display for NullBool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

impl From<bool> for NullBool {
    fn from(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }
}

impl From<NullBool> for Option<bool> {
    fn from(b: NullBool) -> Self {
        match b {
            NullBool::Null => None,
            NullBool::True => Some(true),
            NullBool::False => Some(false),
        }
    }
}

go_type!(NullBool = "aghalg"."NullBool");

impl Decode for NullBool {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.unmarshal_json(|raw| {
            *self = Self::from_json(raw)?;

            Ok::<_, agh_base::Error>(())
        });
    }
}

impl Encode for NullBool {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(self.as_str().as_bytes());

        Ok(())
    }
}

/// Go sees the zero value of the underlying number here.
impl OmitEmpty for NullBool {
    fn is_empty_value(&self) -> bool {
        *self == Self::Null
    }
}
