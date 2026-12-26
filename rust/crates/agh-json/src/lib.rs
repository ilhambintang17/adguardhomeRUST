//! JSON encoding and decoding with the behavior and messages of Go 1.27.
//!
//! The API of AdGuard Home returns the errors of `encoding/json` to its
//! clients, so [`Decoder`] and [`unmarshal`] produce the same texts.  Structs
//! are declared with [`json_struct!`].  Encoding writes directly to a buffer.
//!
//! The module [`schedule`] has the weekly schedules of blocked services, and
//! [`collections`] the containers of `internal/aghalg`.

// The other modules use its macro.
#[macro_use]
pub mod decode;

mod base_types;
pub mod collections;
pub mod encode;
mod error;
pub mod location;
mod msec;
mod nilable;
mod null_bool;
mod reader;
mod scan;
pub mod schedule;
mod stream;
#[doc(hidden)]
pub mod structs;
mod text;
mod time;
mod value;

pub use encode::{Base64, Encode, append, append_indent, append_line, marshal};
pub use error::Error;
pub use msec::{JsonDuration, JsonTime};
pub use nilable::{GoMap, GoSlice, Nilable};
pub use null_bool::NullBool;
pub use reader::{Decode, GoType, Kind, Reader, unmarshal};
pub use stream::{Decoder, Token};
pub use time::Time;
pub use value::Value;
