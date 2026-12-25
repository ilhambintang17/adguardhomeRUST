//! Decoding of standard types.

use std::collections::BTreeMap;

use crate::reader::{Decode, GoType, Kind, Reader};
use crate::structs::Names;

/// Implements [`GoType`] for a type of a Go package: `go_type!(Theme =
/// "configmgr"."Theme")`.
#[macro_export]
macro_rules! go_type {
    ($t:ty = $pkg:literal . $name:literal) => {
        impl $crate::GoType for $t {
            fn name() -> &'static str {
                $name
            }

            fn write_type(out: &mut String) {
                out.push_str(concat!($pkg, ".", $name));
            }
        }
    };
    // Built-in types and anonymous structs, whose name isn't used.
    ($t:ty = $full:literal) => {
        impl $crate::GoType for $t {
            fn write_type(out: &mut String) {
                out.push_str($full);
            }
        }
    };
}

macro_rules! decode_numbers {
    ($($t:ty = $go:literal),*) => {$(
        go_type!($t = $go);

        impl Decode for $t {
            fn decode(&mut self, r: &mut Reader<'_>) {
                if let Some(n) = r.number::<Self, $t>() {
                    *self = n;
                }
            }
        }
    )*};
}

// The original runs on 64-bit systems, where int and int64 differ only in name.
decode_numbers! {
    i8 = "int8", i16 = "int16", i32 = "int32", i64 = "int64", isize = "int",
    u8 = "uint8", u16 = "uint16", u32 = "uint32", u64 = "uint64", usize = "uint",
    f64 = "float64"
}

go_type!(bool = "bool");

impl Decode for bool {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.kind() {
            Kind::Null => _ = r.raw(),
            Kind::Bool => *self = r.raw() == b"true",
            _ => r.mismatch::<Self>(),
        }
    }
}

go_type!(String = "string");

impl Decode for String {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if let Some(s) = r.text::<Self>() {
            *self = s.into_owned();
        }
    }
}

impl<T: GoType> GoType for Box<T> {
    fn name() -> &'static str {
        T::name()
    }

    fn write_type(out: &mut String) {
        T::write_type(out);
    }
}

impl<T: Decode> Decode for Box<T> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        (**self).decode(r);
    }
}

impl<T: GoType> GoType for Option<T> {
    fn write_type(out: &mut String) {
        out.push('*');
        T::write_type(out);
    }
}

/// A Go pointer.  As in Go, a type error leaves a new zero value in it.
impl<T: Decode + Default> Decode for Option<T> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        if r.kind() == Kind::Null {
            r.raw();
            *self = None;
        } else {
            self.get_or_insert_default().decode(r);
        }
    }
}

impl<T: GoType> GoType for Vec<T> {
    fn write_type(out: &mut String) {
        out.push_str("[]");
        T::write_type(out);
    }
}

impl<T: Decode + Default + 'static> Decode for Vec<T> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.kind() {
            Kind::Null => {
                r.raw();
                self.clear();
            }
            Kind::Array => r.slice(self),
            _ => r.mismatch::<Self>(),
        }
    }
}

impl<V: GoType> GoType for BTreeMap<String, V> {
    fn write_type(out: &mut String) {
        out.push_str("map[string]");
        V::write_type(out);
    }
}

impl<V: Decode + Default> Decode for BTreeMap<String, V> {
    fn decode(&mut self, r: &mut Reader<'_>) {
        match r.kind() {
            Kind::Null => {
                r.raw();
                self.clear();
            }
            Kind::Object => r.members(|r, name| {
                let mut v = V::default();
                v.decode(r);
                self.insert(name.to_owned(), v);
            }),
            _ => r.mismatch::<Self>(),
        }
    }
}

/// Decoding of the members of a struct.  Use [`crate::json_struct!`].
pub trait DecodeFields {
    /// Names of all members.
    const NAMES: Names;

    /// Decodes the next value into the field `name` at the given level of
    /// embedding.  Returns false if there is none.
    fn decode_field(&mut self, name: &str, fold: bool, level: usize, r: &mut Reader<'_>) -> bool;
}

/// Decodes the next value into a struct.
pub fn decode_struct<T: GoType + DecodeFields>(v: &mut T, r: &mut Reader<'_>) {
    let levels = const { T::NAMES.levels() };
    match r.kind() {
        Kind::Null => _ = r.raw(),
        Kind::Object => r.members(|r, name| {
            // An exact match at any level wins over one that ignores case.
            let found = [false, true]
                .into_iter()
                .any(|fold| (0..levels).any(|level| v.decode_field(name, fold, level, r)));
            if !found {
                r.raw();
            }
        }),
        _ => r.mismatch::<T>(),
    }
}
