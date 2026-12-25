//! Errors with the texts of Go's `encoding/json`.

use std::{fmt, io, sync::Arc};

/// Error of decoding or encoding JSON.
///
/// The [`fmt::Display`] text is the text that Go prints, since the HTTP API
/// returns it to clients.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    /// `io.EOF`: the input holds no value.
    Eof,
    /// `io.ErrUnexpectedEOF`: the input ends inside of a value.
    UnexpectedEof,
    /// `*json.SyntaxError`.
    Syntax(Box<str>),
    /// `*json.UnmarshalTypeError`: the value doesn't fit the type.
    Type(Box<str>),
    /// `*json.UnsupportedValueError` or `*json.MarshalerError`.
    Marshal(Box<str>),
    /// Error of a type with its own decoding, returned without changes.
    Custom(agh_base::Error),
    /// Error of the underlying reader, returned without changes.
    Read(Arc<io::Error>),
}

impl Error {
    /// Returns true if the input ended before the start of a value, which is
    /// the comparison with `io.EOF` in Go.
    pub fn is_eof(&self) -> bool {
        matches!(self, Self::Eof)
    }

    pub(crate) fn syntax(msg: impl Into<Box<str>>) -> Self {
        Self::Syntax(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("EOF"),
            Self::UnexpectedEof => f.write_str("unexpected EOF"),
            Self::Syntax(s) | Self::Type(s) | Self::Marshal(s) => f.write_str(s),
            Self::Custom(err) => err.fmt(f),
            Self::Read(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Custom(err) => err.source(),
            Self::Read(err) => err.source(),
            _ => None,
        }
    }
}

impl From<agh_base::Error> for Error {
    fn from(err: agh_base::Error) -> Self {
        Self::Custom(err)
    }
}

impl From<Error> for agh_base::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Custom(err) => err,
            err => Self::new(err),
        }
    }
}
