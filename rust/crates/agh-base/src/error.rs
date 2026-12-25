//! Errors as chained text, like Go's.
//!
//! An [`Error`] holds the complete message and the errors it wraps.  Code that
//! only shows an error uses the text.  Code that has to know what happened asks
//! for a [`Sentinel`] with [`Error::is`] or for a typed error with
//! [`Error::find`], which look through the whole tree, like `errors.Is` and
//! `errors.As`.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt::{self, Display};
use std::sync::Arc;

use crate::quote::quote;

/// A constant error, like `errors.Error` from golibs.  Two sentinels are the
/// same error if they have the same text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sentinel(&'static str);

impl Sentinel {
    /// Makes a sentinel with the given message.
    pub const fn new(text: &'static str) -> Self {
        Self(text)
    }

    /// The message.
    pub const fn text(self) -> &'static str {
        self.0
    }
}

impl Display for Sentinel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.0)
    }
}

impl StdError for Sentinel {}

/// The value is not one of an enumeration.
pub const ERR_BAD_ENUM_VALUE: Sentinel = Sentinel::new("bad enum value");
/// A value that must be unique is there twice.
pub const ERR_DUPLICATED: Sentinel = Sentinel::new("duplicated value");
/// The value is present but empty.
pub const ERR_EMPTY_VALUE: Sentinel = Sentinel::new("empty value");
/// The value must be greater than or equal to zero.
pub const ERR_NEGATIVE: Sentinel = Sentinel::new("negative value");
/// A required value is absent.
pub const ERR_NO_VALUE: Sentinel = Sentinel::new("no value");
/// A value that must be empty is not.
pub const ERR_NOT_EMPTY: Sentinel = Sentinel::new("not empty");
/// The value differs from the required one.
pub const ERR_NOT_EQUAL: Sentinel = Sentinel::new("not equal to expected value");
/// The value must be greater than zero.
pub const ERR_NOT_POSITIVE: Sentinel = Sentinel::new("not positive");
/// The value is outside of a range of ordered values.
pub const ERR_OUT_OF_RANGE: Sentinel = Sentinel::new("out of range");
/// A value that must be absent is present.
pub const ERR_UNEXPECTED_VALUE: Sentinel = Sentinel::new("unexpected value");
/// The operation is not supported, `errors.ErrUnsupported`.
pub const ERR_UNSUPPORTED: Sentinel = Sentinel::new("unsupported operation");

/// An error message with the errors it wraps.  Cloning it is cheap.
#[derive(Clone)]
pub struct Error(Arc<Node>);

struct Node {
    text: Cow<'static, str>,
    payload: Payload,
    sources: Sources,
}

enum Payload {
    None,
    Sentinel(Sentinel),
    Typed(Box<dyn StdError + Send + Sync>),
}

enum Sources {
    None,
    One(Error),
    Many(Vec<Error>),
}

impl Error {
    fn from_parts(text: impl Into<Cow<'static, str>>, payload: Payload, sources: Sources) -> Self {
        Self(Arc::new(Node {
            text: text.into(),
            payload,
            sources,
        }))
    }

    /// An error with only a message.
    pub fn msg(text: impl Into<Cow<'static, str>>) -> Self {
        Self::from_parts(text, Payload::None, Sources::None)
    }

    /// Keeps a typed error, so that [`Error::find`] returns it later.
    pub fn new(e: impl StdError + Send + Sync + 'static) -> Self {
        Self::from_parts(e.to_string(), Payload::Typed(Box::new(e)), Sources::None)
    }

    /// Like [`Error::new`], for a typed error that wraps `source`.
    pub fn new_wrapping(e: impl StdError + Send + Sync + 'static, source: Self) -> Self {
        Self::from_parts(
            e.to_string(),
            Payload::Typed(Box::new(e)),
            Sources::One(source),
        )
    }

    /// Wraps `source` in an error with the complete message `text`, like
    /// `fmt.Errorf` with a `%w` anywhere in the format.
    pub fn wrap(text: impl Into<Cow<'static, str>>, source: impl Into<Self>) -> Self {
        Self::from_parts(text, Payload::None, Sources::One(source.into()))
    }

    /// Like [`Error::wrap`], for a format with several `%w`.
    pub fn wrap_many(text: impl Into<Cow<'static, str>>, sources: Vec<Self>) -> Self {
        Self::from_parts(text, Payload::None, Sources::Many(sources))
    }

    /// Wraps the error as `context: error`.
    #[must_use]
    pub fn context(self, context: impl Display) -> Self {
        Self::wrap(format!("{context}: {self}"), self)
    }

    /// Joins errors with newlines, like `errors.Join`.  Returns `None` if there
    /// are none.
    pub fn join(errs: impl IntoIterator<Item = Self>) -> Option<Self> {
        let errs: Vec<Self> = errs.into_iter().collect();
        if errs.is_empty() {
            return None;
        }

        let mut text = String::new();
        for (i, e) in errs.iter().enumerate() {
            if i > 0 {
                text.push('\n');
            }
            text.push_str(e.text());
        }

        Some(Self::wrap_many(text, errs))
    }

    /// The complete message.
    pub fn text(&self) -> &str {
        &self.0.text
    }

    /// Returns true if `target` is this error or an error it wraps.
    pub fn is(&self, target: Sentinel) -> bool {
        matches!(self.0.payload, Payload::Sentinel(s) if s == target)
            || self.sources().iter().any(|e| e.is(target))
    }

    /// Finds the first error of type `T`, the outer ones first.
    pub fn find<T: StdError + 'static>(&self) -> Option<&T> {
        if let Payload::Typed(e) = &self.0.payload
            && let Some(e) = e.downcast_ref::<T>()
        {
            return Some(e);
        }

        self.sources().iter().find_map(|e| e.find::<T>())
    }

    /// The single wrapped error, like `errors.Unwrap`.  A joined error has none.
    pub fn unwrap_one(&self) -> Option<&Self> {
        match &self.0.sources {
            Sources::One(e) => Some(e),
            Sources::None | Sources::Many(_) => None,
        }
    }

    /// The errors that this error wraps directly.
    pub fn sources(&self) -> &[Self] {
        match &self.0.sources {
            Sources::None => &[],
            Sources::One(e) => std::slice::from_ref(e),
            Sources::Many(v) => v,
        }
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.text())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({:?})", self.text())
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.unwrap_one().map(|e| e as _)
    }
}

impl From<Sentinel> for Error {
    fn from(s: Sentinel) -> Self {
        Self::from_parts(s.0, Payload::Sentinel(s), Sources::None)
    }
}

/// Adds context to the error of a result.
pub trait ResultExt<T> {
    /// Wraps the error as `context: error`.
    fn context(self, context: impl Display) -> Result<T, Error>;

    /// Like [`ResultExt::context`], for a context that is costly to make.
    fn with_context<D: Display>(self, context: impl FnOnce() -> D) -> Result<T, Error>;
}

impl<T, E: Into<Error>> ResultExt<T> for Result<T, E> {
    fn context(self, context: impl Display) -> Result<T, Error> {
        self.map_err(|e| e.into().context(context))
    }

    fn with_context<D: Display>(self, context: impl FnOnce() -> D) -> Result<T, Error> {
        self.map_err(|e| e.into().context(context()))
    }
}

/// Turns collected errors into a result, like returning `errors.Join(errs...)`.
pub fn join_all(errs: Vec<Error>) -> Result<(), Error> {
    Error::join(errs).map_or(Ok(()), Err)
}

/// Combines the result of a function with the one of its cleanup, like
/// `errors.WithDeferred`.  The error of the cleanup is only visible in the text
/// if there are two.
pub fn with_deferred<T>(
    returned: Result<T, Error>,
    deferred: Result<(), Error>,
) -> Result<T, Error> {
    match (returned, deferred) {
        (returned, Ok(())) => returned,
        (Ok(_), Err(d)) => Err(Error::wrap(format!("deferred: {d}"), d)),
        (Err(r), Err(d)) => Err(Error::wrap(
            format!(
                "returned: {}, deferred: {}",
                quote(r.text()),
                quote(d.text())
            ),
            r,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOT_FOUND: Sentinel = Sentinel::new("not found");
    const CLOSE: Sentinel = Sentinel::new("close fail");

    #[derive(Debug)]
    struct PathError(&'static str);

    impl Display for PathError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "open {}", self.0)
        }
    }

    impl StdError for PathError {}

    #[test]
    fn context_keeps_the_chain() {
        let res: Result<(), _> = Err(NOT_FOUND);
        let e = res.context("reading \"non-existing\"").unwrap_err();
        assert_eq!(e.to_string(), "reading \"non-existing\": not found");
        assert_eq!(e.unwrap_one().unwrap().to_string(), "not found");
        assert!(e.is(NOT_FOUND));
        assert!(e.is(Sentinel::new("not found")));
        assert!(!e.is(CLOSE));

        // A message with the text of a sentinel is not that sentinel.
        assert!(!Error::msg("not found").is(NOT_FOUND));
    }

    #[test]
    fn join() {
        assert!(Error::join([]).is_none());
        assert!(join_all(vec![]).is_ok());

        let e = Error::join([NOT_FOUND.into(), Error::from(CLOSE).context("x")]).unwrap();
        assert_eq!(e.to_string(), "not found\nx: close fail");
        assert!(e.is(NOT_FOUND) && e.is(CLOSE));
        assert!(e.unwrap_one().is_none());
    }

    #[test]
    fn find_typed() {
        let e = Error::new_wrapping(PathError("a"), NOT_FOUND.into()).context("outer");
        assert_eq!(e.to_string(), "outer: open a");
        assert_eq!(e.find::<PathError>().unwrap().0, "a");
        assert!(e.is(NOT_FOUND));
        assert!(e.find::<fmt::Error>().is_none());
    }

    #[test]
    fn deferred() {
        let ok = || Ok::<(), Error>(());
        let err = |s: Sentinel| Err::<(), Error>(s.into());

        assert!(with_deferred(ok(), ok()).is_ok());
        assert_eq!(
            with_deferred(err(NOT_FOUND), ok()).unwrap_err().text(),
            "not found"
        );

        let e = with_deferred(ok(), err(CLOSE)).unwrap_err();
        assert_eq!(e.text(), "deferred: close fail");
        assert!(e.is(CLOSE));

        let e = with_deferred(err(NOT_FOUND), err(CLOSE)).unwrap_err();
        assert_eq!(e.text(), r#"returned: "not found", deferred: "close fail""#);
        assert!(e.is(NOT_FOUND) && !e.is(CLOSE));
        assert_eq!(e.unwrap_one().unwrap().text(), "not found");
    }
}
