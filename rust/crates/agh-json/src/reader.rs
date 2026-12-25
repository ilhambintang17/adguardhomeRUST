//! Conversion of checked JSON text to typed values.

use std::any::Any;
use std::borrow::Cow;

use crate::error::Error;
use crate::scan::{self, is_space};
use crate::text::unquote;

/// The names that Go's `reflect` gives to the type.  They are a part of the
/// error messages.
pub trait GoType {
    /// Returns the name without the package, `reflect.Type.Name`.  Pointers,
    /// slices, maps, and anonymous structs have none.
    fn name() -> &'static str {
        ""
    }

    /// Appends the complete type, `reflect.Type.String`.
    fn write_type(out: &mut String);

    /// Returns the complete type.
    fn type_string() -> String {
        let mut s = String::new();
        Self::write_type(&mut s);

        s
    }
}

/// A value that can be decoded from JSON.
///
/// Decoding goes into an existing value and follows Go: `null` leaves scalars
/// and structs as they are, members of an object are merged into the struct,
/// and a type error doesn't stop the decoding of the rest.
pub trait Decode: GoType {
    /// Decodes the next value of `r`.  It must read exactly one value.  Errors
    /// go to [`Reader::fail`].
    fn decode(&mut self, r: &mut Reader<'_>);
}

/// Kind of a JSON value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Null,
    Bool,
    String,
    Number,
    Object,
    Array,
}

impl Kind {
    fn of(b: u8) -> Self {
        match b {
            b'n' => Self::Null,
            b't' | b'f' => Self::Bool,
            b'"' => Self::String,
            b'{' => Self::Object,
            b'[' => Self::Array,
            _ => Self::Number,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::String => "string",
            Self::Number => "number",
            Self::Object => "object",
            Self::Array => "array",
        }
    }
}

/// Rust type of a JSON number.
pub trait Number: Sized {
    /// Parses a valid JSON number.  Returns `None` if it's out of range or has
    /// a wrong form.
    fn parse(s: &str) -> Option<Self>;
}

macro_rules! integers {
    ($($t:ty),*) => {$(
        impl Number for $t {
            fn parse(s: &str) -> Option<Self> {
                s.parse().ok()
            }
        }
    )*};
}

integers!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

impl Number for f64 {
    fn parse(s: &str) -> Option<Self> {
        s.parse().ok().filter(|n: &Self| n.is_finite())
    }
}

/// Step from a container to one of its values.
enum Step<'a> {
    /// Quoted name of the member.
    Member(&'a [u8]),
    Index(usize),
}

/// Reads values from text that is known to be valid JSON.
pub struct Reader<'a> {
    src: &'a [u8],
    pos: usize,
    path: Vec<Step<'a>>,
    root: &'static str,
    err: Option<Error>,
    leftovers: Vec<Leftover>,
}

/// Elements that a shorter array has cut off a slice, in reverse order.
///
/// Go only lowers the length of the slice.  When the same object repeats the
/// member once more, the new elements are merged into the old ones.
struct Leftover {
    addr: usize,
    elems: Box<dyn Any>,
}

/// Decodes the valid JSON text `src` into `v`.
pub(crate) fn decode_valid<T: Decode>(src: &[u8], v: &mut T) -> Result<(), Error> {
    let mut r = Reader {
        src,
        pos: 0,
        path: Vec::new(),
        root: T::name(),
        err: None,
        leftovers: Vec::new(),
    };
    v.decode(&mut r);

    r.err.map_or(Ok(()), Err)
}

/// Decodes the only value of `data` into `v`, like `json.Unmarshal`.
pub fn unmarshal<T: Decode>(data: &[u8], v: &mut T) -> Result<(), Error> {
    check(data)?;

    decode_valid(data, v)
}

/// Checks that `data` is one JSON value.
pub(crate) fn check(data: &[u8]) -> Result<(), Error> {
    let mut s = scan::Slice(data);
    let res = scan::skip_space(&mut s, 0)
        .and_then(|(pos, _)| scan::value(&mut s, pos, scan::Outer::default()));
    let end = match res {
        Ok(end) => end,
        Err(scan::Fail::Eof) => return Err(Error::syntax("unexpected end of JSON input")),
        Err(scan::Fail::Syntax(msg)) => return Err(Error::syntax(msg)),
        Err(scan::Fail::Read(err)) => return Err(Error::Read(err.into())),
    };

    match data[end..].iter().position(|&b| !is_space(b)) {
        None => Ok(()),
        Some(i) => Err(Error::syntax(crate::text::invalid_char(
            &data[end + i..],
            "after top-level value",
        ))),
    }
}

impl<'a> Reader<'a> {
    fn byte(&self) -> u8 {
        self.src.get(self.pos).copied().unwrap_or_default()
    }

    /// Returns the kind of the next value.
    pub fn kind(&mut self) -> Kind {
        while is_space(self.byte()) {
            self.pos += 1;
        }

        Kind::of(self.byte())
    }

    /// Reads the next value and returns its text without surrounding spaces.
    pub fn raw(&mut self) -> &'a [u8] {
        let kind = self.kind();
        let start = self.pos;
        match kind {
            Kind::String => self.skip_string(),
            Kind::Object | Kind::Array => {
                let mut depth = 0usize;
                loop {
                    match self.byte() {
                        b'"' => {
                            self.skip_string();

                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => depth -= 1,
                        _ => {}
                    }

                    self.pos += 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            _ => {
                while matches!(self.byte(), b'a'..=b'z' | b'0'..=b'9' | b'E' | b'+' | b'-' | b'.') {
                    self.pos += 1;
                }
            }
        }

        &self.src[start..self.pos]
    }

    fn skip_string(&mut self) {
        self.pos += 1;
        loop {
            match self.byte() {
                b'"' => break,
                b'\\' => self.pos += 2,
                _ => self.pos += 1,
            }
        }
        self.pos += 1;
    }

    /// Reads the next value, which must be a string.
    pub fn string(&mut self) -> Cow<'a, str> {
        unquote(self.raw())
    }

    /// Calls `f` for each member of the next value, which must be an object.
    /// `f` must read the value of the member.
    pub fn members(&mut self, mut f: impl FnMut(&mut Self, &str)) {
        self.items(b'}', |r, _| {
            r.kind();
            let start = r.pos;
            r.skip_string();
            let quoted = &r.src[start..r.pos];
            // Skip to the colon and over it.
            r.kind();
            r.pos += 1;

            r.path.push(Step::Member(quoted));
            f(r, &unquote(quoted));
        });
    }

    /// Calls `f` for each element of the next value, which must be an array.
    /// `f` must read the element.
    pub fn elements(&mut self, mut f: impl FnMut(&mut Self, usize)) {
        self.items(b']', |r, i| {
            r.path.push(Step::Index(i));
            f(r, i);
        });
    }

    /// Goes over the items of a container.  `f` adds one step to the path.
    fn items(&mut self, close: u8, mut f: impl FnMut(&mut Self, usize)) {
        self.kind();
        self.pos += 1;
        for i in 0.. {
            self.kind();
            match self.byte() {
                b if b == close => break,
                b',' => self.pos += 1,
                _ => {}
            }

            f(self, i);
            self.path.pop();
        }
        self.pos += 1;
    }

    /// Records an error of a type with its own decoding.  Only the first error
    /// is returned to the caller of the decoder.
    pub fn fail(&mut self, err: impl Into<Error>) {
        if self.err.is_none() {
            self.err = Some(err.into());
        }
    }

    /// Reads the next value and records that it doesn't fit the type `T`.
    pub fn mismatch<T: GoType + ?Sized>(&mut self) {
        let kind = self.kind();
        self.raw();
        self.type_error::<T>(kind.describe(), "");
    }

    /// Like [`Self::mismatch`] with a reason.
    pub fn mismatch_reason<T: GoType + ?Sized>(&mut self, reason: &str) {
        let kind = self.kind();
        self.raw();
        self.type_error::<T>(kind.describe(), reason);
    }

    /// Reads the next value as a number for the type `T`.  Returns `None` if
    /// the old value stays: the new one is `null` or an error.
    pub fn number<T: GoType + ?Sized, N: Number>(&mut self) -> Option<N> {
        match self.kind() {
            Kind::Null => {
                self.raw();

                None
            }
            Kind::Number => {
                let raw = std::str::from_utf8(self.raw()).unwrap_or_default();
                let n = N::parse(raw);
                if n.is_none() {
                    self.type_error::<T>(&format!("number {raw}"), "");
                }

                n
            }
            _ => {
                self.mismatch::<T>();

                None
            }
        }
    }

    /// Reads the next value as a string for the type `T`.  Returns `None` if
    /// the old value stays: the new one is `null` or an error.
    pub fn text<T: GoType + ?Sized>(&mut self) -> Option<Cow<'a, str>> {
        match self.kind() {
            Kind::Null => {
                self.raw();

                None
            }
            Kind::String => Some(self.string()),
            _ => {
                self.mismatch::<T>();

                None
            }
        }
    }

    /// Reads the next value for a type with an `UnmarshalText` method, which
    /// is `f`.
    pub fn unmarshal_text<T: GoType + ?Sized, E: Into<Error>>(
        &mut self,
        f: impl FnOnce(&str) -> Result<(), E>,
    ) {
        match self.kind() {
            Kind::Null => {
                self.raw();
            }
            Kind::String => {
                if let Err(err) = f(&self.string()) {
                    self.fail(err);
                }
            }
            _ => self.mismatch_reason::<T>("JSON value must be string type"),
        }
    }

    /// Reads the next value for a type with an `UnmarshalJSON` method, which
    /// is `f`.  It also gets `null`.
    pub fn unmarshal_json<E: Into<Error>>(&mut self, f: impl FnOnce(&[u8]) -> Result<(), E>) {
        if let Err(err) = f(self.raw()) {
            self.fail(err);
        }
    }

    /// Records an `*json.UnmarshalTypeError` for the last read value.
    fn type_error<T: GoType + ?Sized>(&mut self, value: &str, reason: &str) {
        if self.err.is_some() {
            return;
        }

        let mut field = String::new();
        for (i, step) in self.path.iter().enumerate() {
            if i > 0 {
                field.push('.');
            }
            match step {
                Step::Member(quoted) => {
                    field += &unquote(quoted).replace('~', "~0").replace('/', "~1");
                }
                Step::Index(i) => field += &i.to_string(),
            }
        }

        let root = if self.path.is_empty() { "" } else { self.root };
        let mut msg = format!("json: cannot unmarshal {value} into ");
        if root.is_empty() && field.is_empty() {
            msg.push_str("Go value");
        } else {
            let last = field.rsplit('.').next().unwrap_or_default();
            if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit()) {
                msg.push_str("Go struct field ");
            }
            msg.push_str(root);
            msg.push('.');
            msg.push_str(&field);
        }
        msg.push_str(" of type ");
        T::write_type(&mut msg);
        if !reason.is_empty() {
            msg.push_str(": ");
            msg.push_str(reason);
        }

        self.err = Some(Error::Type(msg.into()));
    }

    /// Reads an array into the backing buffer of a [`crate::GoSlice`].  The
    /// next value must be an array.
    pub(crate) fn go_slice<T: Decode + Default>(
        &mut self,
        buf: &mut Option<Vec<T>>,
        len: &mut usize,
    ) {
        let v = buf.get_or_insert_with(Vec::new);
        let mut n = 0;
        self.elements(|r, i| {
            if i == v.len() {
                v.push(T::default());
            }
            v[i].decode(r);
            n = i + 1;
        });
        if n == 0 {
            *v = Vec::new();
        }
        *len = n;
    }

    /// Reads an array into `slice`.  The next value must be an array.
    pub(crate) fn slice<T: Decode + Default + 'static>(&mut self, slice: &mut Vec<T>) {
        let addr = std::ptr::from_ref(slice).addr();
        let mut spare: Vec<T> = Vec::new();
        if let Some(i) = self.leftovers.iter().position(|l| l.addr == addr) {
            // An empty slice has a new backing array.
            let old = self.leftovers.swap_remove(i).elems.downcast();
            spare = old.map_or_else(|_| Vec::new(), |old| *old);
            spare.truncate(if slice.is_empty() { 0 } else { spare.len() });
        }

        let mut len = 0;
        self.elements(|r, i| {
            if i == slice.len() {
                slice.push(spare.pop().unwrap_or_default());
            }
            slice[i].decode(r);
            len = i + 1;
        });

        if len > 0 && len < slice.len() {
            spare.extend(slice.drain(len..).rev());
        }
        slice.truncate(len);
        if len > 0 && !spare.is_empty() {
            self.leftovers.push(Leftover {
                addr,
                elems: Box::new(spare),
            });
        }
    }
}
