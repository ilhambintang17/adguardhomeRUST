//! The part of `go.yaml.in/yaml/v4` that AdGuard Home uses: `Unmarshal` with
//! its error texts and an `Encoder` with an indent of two spaces.
//!
//! Every stage is a port of the Go code, which differs from libyaml in what it
//! accepts and in the lines of its errors.

mod compose;
mod construct;
mod emit;
mod parser;
mod reader;
mod resolve;
mod scanner;
pub(crate) mod time;
mod value;

pub(crate) use construct::{Construction, Constructor, Target, unmarshal};
pub(crate) use emit::{Out, encode};
pub(crate) use resolve::Resolved;
pub(crate) use value::{RootMap, Value, type_name as value_type_name};

/// Longest nesting of collections that the decoder accepts.
pub(crate) const MAX_DEPTH: usize = 10_000;
