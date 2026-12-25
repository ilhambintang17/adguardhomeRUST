//! Slices and maps that may be nil.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use crate::encode::{Encode, OmitEmpty};
use crate::error::Error;
use crate::reader::{Decode, GoType, Kind, Reader};

/// A Go map or container that may be nil.  A nil one is encoded as `null` and an
/// empty one as `{}` or `[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Nilable<C>(pub Option<C>);

/// A Go slice, which may be nil.  A nil one is encoded as `null` and an empty
/// one as `[]`.
///
/// Elements cut off by a shorter JSON array stay in the spare capacity and are
/// merged into when a later JSON array grows the slice again, matching Go.
pub struct GoSlice<T> {
    buf: Option<Vec<T>>,
    len: usize,
}

/// A Go map with string keys.
pub type GoMap<V> = Nilable<BTreeMap<String, V>>;

impl<T> GoSlice<T> {
    /// The nil slice.
    pub const NIL: Self = Self { buf: None, len: 0 };

    /// Returns true if the slice is nil.
    pub fn is_nil(&self) -> bool {
        self.buf.is_none()
    }

    /// Returns the visible elements, or `None` if nil.
    pub fn as_option(&self) -> Option<&[T]> {
        self.buf.as_deref().map(|v| &v[..self.len])
    }

    /// Returns the visible elements.  A nil slice returns an empty slice.
    pub fn as_slice(&self) -> &[T] {
        self
    }

    /// Returns the visible elements as a vector, or `None` if nil.
    pub fn into_vec(self) -> Option<Vec<T>> {
        self.buf.map(|mut v| {
            v.truncate(self.len);

            v
        })
    }
}

impl<T> Default for GoSlice<T> {
    fn default() -> Self {
        Self::NIL
    }
}

impl<T: Clone> Clone for GoSlice<T> {
    fn clone(&self) -> Self {
        Self {
            buf: self.buf.clone(),
            len: self.len,
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for GoSlice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("GoSlice").field(&self.as_option()).finish()
    }
}

impl<T: PartialEq> PartialEq for GoSlice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.as_option() == other.as_option()
    }
}

impl<T: Eq> Eq for GoSlice<T> {}

impl<T: Hash> Hash for GoSlice<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_option().hash(state);
    }
}

impl<T> Deref for GoSlice<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.as_option().unwrap_or_default()
    }
}

impl<T> From<Vec<T>> for GoSlice<T> {
    fn from(v: Vec<T>) -> Self {
        let len = v.len();

        Self { buf: Some(v), len }
    }
}

impl<T> From<Option<Vec<T>>> for GoSlice<T> {
    fn from(v: Option<Vec<T>>) -> Self {
        v.map_or(Self::NIL, Self::from)
    }
}

impl<T> FromIterator<T> for GoSlice<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::from(iter.into_iter().collect::<Vec<_>>())
    }
}

impl<'a, T> IntoIterator for &'a GoSlice<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T> IntoIterator for GoSlice<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().unwrap_or_default().into_iter()
    }
}

impl<T: GoType> GoType for GoSlice<T> {
    fn write_type(out: &mut String) {
        out.push_str("[]");
        T::write_type(out);
    }
}

impl<T: Decode + Default> Decode for GoSlice<T> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.kind() {
            Kind::Null => {
                r.raw();
                *self = Self::NIL;
            }
            Kind::Array => r.go_slice(&mut self.buf, &mut self.len),
            _ => r.mismatch::<Self>(),
        }
    }
}

impl<T: Encode> Encode for GoSlice<T> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.as_option().encode(out)
    }
}

impl<T: Encode> OmitEmpty for GoSlice<T> {
    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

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
