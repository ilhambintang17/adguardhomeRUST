//! JSON values without a type.

use std::collections::BTreeMap;

use crate::encode::{self, Encode, OmitEmpty};
use crate::error::Error;
use crate::nilable::GoSlice;
use crate::reader::{Decode, GoType, Kind, Reader};

/// Any JSON value, which is `any` in Go.
///
/// Its nesting uses the stack, so decode only trusted data into it.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl GoType for Value {
    fn write_type(out: &mut String) {
        out.push_str("interface {}");
    }
}

impl Decode for Value {
    fn decode(&mut self, r: &mut Reader<'_>) {
        *self = match r.kind() {
            Kind::Null => {
                r.raw();

                Self::Null
            }
            Kind::Bool => Self::Bool(decoded(r)),
            Kind::Number => Self::Number(decoded(r)),
            Kind::String => Self::String(decoded(r)),
            Kind::Array => Self::Array(decoded::<GoSlice<Self>>(r).into_vec().unwrap_or_default()),
            Kind::Object => Self::Object(decoded(r)),
        };
    }
}

fn decoded<T: Decode + Default>(r: &mut Reader<'_>) -> T {
    let mut v = T::default();
    v.decode(r);

    v
}

impl Encode for Value {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Null => None::<bool>.encode(out),
            Self::Bool(b) => b.encode(out),
            Self::Number(n) => n.encode(out),
            Self::String(s) => s.encode(out),
            Self::Array(a) => encode::array(out, a),
            Self::Object(o) => o.encode(out),
        }
    }
}

impl OmitEmpty for Value {
    fn is_empty_value(&self) -> bool {
        matches!(self, Self::Null)
    }
}
