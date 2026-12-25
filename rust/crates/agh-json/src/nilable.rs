//! Slices and maps that may be nil.

use std::collections::BTreeMap;
use std::ops::Deref;

use crate::encode::{Encode, OmitEmpty};
use crate::error::Error;
use crate::reader::{Decode, GoType, Kind, Reader};

/// A Go slice or map, which may be nil.  A nil one is encoded as `null` and an
/// empty one as `[]` or `{}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Nilable<C>(pub Option<C>);

/// A Go slice.
pub type GoSlice<T> = Nilable<Vec<T>>;

/// A Go map with string keys.
pub type GoMap<V> = Nilable<BTreeMap<String, V>>;

impl<C> Nilable<C> {
    /// The nil value.
    pub const NIL: Self = Self(None);

    /// Returns true if the value is nil.
    pub fn is_nil(&self) -> bool {
        self.0.is_none()
    }
}

impl<T> Deref for Nilable<Vec<T>> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.0.as_deref().unwrap_or_default()
    }
}

impl<C> From<C> for Nilable<C> {
    fn from(c: C) -> Self {
        Self(Some(c))
    }
}

impl<C: GoType> GoType for Nilable<C> {
    fn write_type(out: &mut String) {
        C::write_type(out);
    }
}

/// A container that can be nil.
pub trait Container: Decode + Default {
    /// Kind of the JSON value that makes the container.
    const KIND: Kind;
}

impl<T: Decode + Default + 'static> Container for Vec<T> {
    const KIND: Kind = Kind::Array;
}

impl<V: Decode + Default> Container for BTreeMap<String, V> {
    const KIND: Kind = Kind::Object;
}

impl<C: Container> Decode for Nilable<C> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.kind() {
            Kind::Null => {
                r.raw();
                self.0 = None;
            }
            // A mismatch doesn't change the value.
            k if k == C::KIND => self.0.get_or_insert_default().decode(r),
            _ => r.mismatch::<Self>(),
        }
    }
}

impl<C: Encode> Encode for Nilable<C> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.0.encode(out)
    }
}

impl<C: OmitEmpty> OmitEmpty for Nilable<C> {
    fn is_empty_value(&self) -> bool {
        self.0.as_ref().is_none_or(OmitEmpty::is_empty_value)
    }
}
