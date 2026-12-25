//! Validation helpers, golibs `validate`.

use std::cmp::Ordering;
use std::fmt::{self, Display};
use std::sync::Arc;

use crate::duration::{DayDuration, Duration};
use crate::error::{
    ERR_EMPTY_VALUE, ERR_NEGATIVE, ERR_NO_VALUE, ERR_NOT_EQUAL, ERR_NOT_POSITIVE, ERR_OUT_OF_RANGE,
    Error,
};
use crate::strconv::Float;

/// Configuration entities that can validate themselves, `validate.Interface`.
pub trait Validate {
    /// Returns an error if `self` is invalid without adding a field prefix.
    fn validate(&self) -> Result<(), Error>;
}

impl<T: Validate + ?Sized> Validate for &T {
    fn validate(&self) -> Result<(), Error> {
        (**self).validate()
    }
}

impl<T: Validate + ?Sized> Validate for &mut T {
    fn validate(&self) -> Result<(), Error> {
        (**self).validate()
    }
}

impl<T: Validate + ?Sized> Validate for Box<T> {
    fn validate(&self) -> Result<(), Error> {
        (**self).validate()
    }
}

impl<T: Validate + ?Sized> Validate for Arc<T> {
    fn validate(&self) -> Result<(), Error> {
        (**self).validate()
    }
}

/// Ordered values compatible with Go's `cmp.Ordered` (including `NaN < -Inf`).
pub trait Ordered {
    /// Compares like Go's `cmp.Compare`.
    fn go_cmp(&self, other: &Self) -> Ordering;
    /// Formats like Go's `%v`.
    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

/// Ordered values that have a Go zero value.
pub trait Zero: Ordered {
    /// Returns the zero value of `Self`.
    fn zero() -> Self;
}

struct GoFmt<'a, T: ?Sized>(&'a T);

impl<T: Ordered + ?Sized> Display for GoFmt<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt_go(f)
    }
}

macro_rules! impl_ord_zero {
    ($($t:ty => $z:expr),* $(,)?) => {
        $(
            impl Ordered for $t {
                fn go_cmp(&self, other: &Self) -> Ordering {
                    self.cmp(other)
                }

                fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    Display::fmt(self, f)
                }
            }

            impl Zero for $t {
                fn zero() -> Self {
                    $z
                }
            }
        )*
    };
}

impl_ord_zero! {
    i8 => 0, i16 => 0, i32 => 0, i64 => 0, i128 => 0, isize => 0,
    u8 => 0, u16 => 0, u32 => 0, u64 => 0, u128 => 0, usize => 0,
    Duration => Duration::ZERO,
    DayDuration => DayDuration(Duration::ZERO),
}

impl Ordered for f64 {
    fn go_cmp(&self, other: &Self) -> Ordering {
        match (self.is_nan(), other.is_nan()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.partial_cmp(other).unwrap_or(Ordering::Equal),
        }
    }

    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Float(*self).fmt(f)
    }
}

impl Zero for f64 {
    fn zero() -> Self {
        0.0
    }
}

impl Ordered for f32 {
    fn go_cmp(&self, other: &Self) -> Ordering {
        f64::from(*self).go_cmp(&f64::from(*other))
    }

    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Float(f64::from(*self)).fmt(f)
    }
}

impl Zero for f32 {
    fn zero() -> Self {
        0.0
    }
}

impl Ordered for Float {
    fn go_cmp(&self, other: &Self) -> Ordering {
        self.0.go_cmp(&other.0)
    }

    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt(f)
    }
}

impl Zero for Float {
    fn zero() -> Self {
        Self(0.0)
    }
}

impl Ordered for &str {
    fn go_cmp(&self, other: &Self) -> Ordering {
        (*self).cmp(*other)
    }

    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl Ordered for String {
    fn go_cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }

    fn fmt_go(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

/// Validates `v` and, if invalid, appends `name: err` to `errs`,
/// `validate.Append`.
pub fn append<T: Validate + ?Sized>(errs: &mut Vec<Error>, name: &str, v: &T) {
    if let Err(err) = v.validate() {
        errs.push(err.context(name));
    }
}

/// Validates each element in `values` and appends `name: at index i: err` to
/// `errs`, `validate.AppendSlice`.
pub fn append_slice<T: Validate>(errs: &mut Vec<Error>, name: &str, values: &[T]) {
    for (i, v) in values.iter().enumerate() {
        if let Err(err) = v.validate() {
            errs.push(err.context(format!("{name}: at index {i}")));
        }
    }
}

/// Validates each element in `values` and returns the joined errors,
/// `validate.Slice`.
pub fn slice<T: Validate>(name: &str, values: &[T]) -> Result<(), Error> {
    let mut errs = Vec::new();
    append_slice(&mut errs, name, values);

    crate::error::join_all(errs)
}

/// Returns an error if `got != want`, `validate.Equal`.
pub fn equal<T: PartialEq + Display>(name: &str, got: T, want: T) -> Result<(), Error> {
    if got != want {
        return Err(Error::wrap(
            format!("{name}: {ERR_NOT_EQUAL}: got {got}, want {want}"),
            ERR_NOT_EQUAL,
        ));
    }

    Ok(())
}

/// Returns an error if `v < min` or `v > max`, `validate.InRange`.
pub fn in_range<T: Ordered>(name: &str, v: T, min: T, max: T) -> Result<(), Error> {
    no_less_than_ref(name, &v, &min)?;
    no_greater_than_ref(name, &v, &max)
}

/// Returns an error if `v > max`, `validate.NoGreaterThan`.
pub fn no_greater_than<T: Ordered>(name: &str, v: T, max: T) -> Result<(), Error> {
    no_greater_than_ref(name, &v, &max)
}

fn no_greater_than_ref<T: Ordered>(name: &str, v: &T, max: &T) -> Result<(), Error> {
    if v.go_cmp(max) == Ordering::Greater {
        return Err(Error::wrap(
            format!(
                "{name}: {ERR_OUT_OF_RANGE}: must be no greater than {}, got {}",
                GoFmt(max),
                GoFmt(v),
            ),
            ERR_OUT_OF_RANGE,
        ));
    }

    Ok(())
}

/// Returns an error if `v < min`, `validate.NoLessThan`.
pub fn no_less_than<T: Ordered>(name: &str, v: T, min: T) -> Result<(), Error> {
    no_less_than_ref(name, &v, &min)
}

fn no_less_than_ref<T: Ordered>(name: &str, v: &T, min: &T) -> Result<(), Error> {
    if v.go_cmp(min) == Ordering::Less {
        return Err(Error::wrap(
            format!(
                "{name}: {ERR_OUT_OF_RANGE}: must be no less than {}, got {}",
                GoFmt(min),
                GoFmt(v),
            ),
            ERR_OUT_OF_RANGE,
        ));
    }

    Ok(())
}

/// Returns an error if `v` equals its default (zero) value, `validate.NotEmpty`.
pub fn not_empty<T: Default + PartialEq>(name: &str, v: T) -> Result<(), Error> {
    if v == T::default() {
        return Err(Error::from(ERR_EMPTY_VALUE).context(name));
    }

    Ok(())
}

/// Returns an error if `v` is `None` (`ERR_NO_VALUE`) or empty
/// (`ERR_EMPTY_VALUE`), `validate.NotEmptySlice`.
pub fn not_empty_slice<T>(name: &str, v: Option<&[T]>) -> Result<(), Error> {
    match v {
        None => Err(Error::from(ERR_NO_VALUE).context(name)),
        Some([]) => Err(Error::from(ERR_EMPTY_VALUE).context(name)),
        Some(_) => Ok(()),
    }
}

/// Returns an error if `v < 0` (including `NaN`), `validate.NotNegative`.
pub fn not_negative<T: Zero>(name: &str, v: T) -> Result<(), Error> {
    if v.go_cmp(&T::zero()) == Ordering::Less {
        return Err(Error::wrap(
            format!("{name}: {ERR_NEGATIVE}: {}", GoFmt(&v)),
            ERR_NEGATIVE,
        ));
    }

    Ok(())
}

/// Returns an error if `v` is `None`, covering both `validate.NotNil` and
/// `validate.NotNilInterface`.
pub fn not_nil<T: ?Sized>(name: &str, v: Option<&T>) -> Result<(), Error> {
    if v.is_none() {
        return Err(Error::from(ERR_NO_VALUE).context(name));
    }

    Ok(())
}

/// Returns an error if `v <= 0` (including `NaN`), `validate.Positive`.
pub fn positive<T: Zero>(name: &str, v: T) -> Result<(), Error> {
    if v.go_cmp(&T::zero()) != Ordering::Greater {
        return Err(Error::wrap(
            format!("{name}: {ERR_NOT_POSITIVE}: {}", GoFmt(&v)),
            ERR_NOT_POSITIVE,
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::join_all;

    struct Val(Option<Error>);

    impl Validate for Val {
        fn validate(&self) -> Result<(), Error> {
            match &self.0 {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
    }

    // From golibs/validate/validate_example_test.go.
    #[test]
    fn examples_like_go() {
        let mut errs = Vec::new();
        append(&mut errs, "first_value", &Val(None));
        append(
            &mut errs,
            "second_value",
            &Val(Some(Error::msg("test error"))),
        );
        assert_eq!(
            join_all(errs).unwrap_err().to_string(),
            "second_value: test error"
        );

        let values = [
            Val(None),
            Val(Some(Error::msg("test error 1"))),
            Val(Some(Error::msg("test error 2"))),
        ];
        assert_eq!(
            slice("values", &values).unwrap_err().to_string(),
            "values: at index 1: test error 1\nvalues: at index 2: test error 2"
        );

        let eq_err = equal("foo", "bar", "baz").unwrap_err();
        assert!(eq_err.is(ERR_NOT_EQUAL));
        assert_eq!(
            eq_err.to_string(),
            "foo: not equal to expected value: got bar, want baz"
        );
        assert!(equal("foo", "bar", "bar").is_ok());

        assert!(in_range("foo", 0, 0, 100).is_ok());
        assert!(in_range("foo", 100, 0, 100).is_ok());
        let hi = in_range("foo", 101, 0, 100).unwrap_err();
        assert!(hi.is(ERR_OUT_OF_RANGE));
        assert_eq!(
            hi.to_string(),
            "foo: out of range: must be no greater than 100, got 101"
        );
        let lo = in_range("foo", -1, 0, 100).unwrap_err();
        assert!(lo.is(ERR_OUT_OF_RANGE));
        assert_eq!(
            lo.to_string(),
            "foo: out of range: must be no less than 0, got -1"
        );

        assert!(not_negative("foo", 1).is_ok());
        assert!(not_negative("foo", 0).is_ok());
        let neg = not_negative("foo", -1).unwrap_err();
        assert!(neg.is(ERR_NEGATIVE));
        assert_eq!(neg.to_string(), "foo: negative value: -1");

        #[derive(Default, PartialEq)]
        struct Bar {
            field: i32,
        }
        assert!(not_empty("foo", "value").is_ok());
        let empty_str = not_empty("foo", "").unwrap_err();
        assert!(empty_str.is(ERR_EMPTY_VALUE));
        assert_eq!(empty_str.to_string(), "foo: empty value");
        assert!(not_empty("bar", Bar { field: 1 }).is_ok());
        assert!(
            not_empty("bar", Bar::default())
                .unwrap_err()
                .is(ERR_EMPTY_VALUE)
        );

        assert!(not_empty_slice("foo", Some(&[1][..])).is_ok());
        let nil_slice = not_empty_slice::<i32>("foo", None).unwrap_err();
        assert!(nil_slice.is(ERR_NO_VALUE));
        assert_eq!(nil_slice.to_string(), "foo: no value");
        let emp_slice = not_empty_slice::<i32>("foo", Some(&[])).unwrap_err();
        assert!(emp_slice.is(ERR_EMPTY_VALUE));
        assert_eq!(emp_slice.to_string(), "foo: empty value");

        assert!(not_nil("foo", Some(&1)).is_ok());
        let nil_err = not_nil::<i32>("foo", None).unwrap_err();
        assert!(nil_err.is(ERR_NO_VALUE));
        assert_eq!(nil_err.to_string(), "foo: no value");

        assert!(positive("foo", 1).is_ok());
        let pos_0 = positive("foo", 0).unwrap_err();
        assert!(pos_0.is(ERR_NOT_POSITIVE));
        assert_eq!(pos_0.to_string(), "foo: not positive: 0");
        assert_eq!(
            positive("foo", -1).unwrap_err().to_string(),
            "foo: not positive: -1"
        );

        // NaN semantics match Go cmp.Compare.
        assert_eq!(
            in_range("foo", f64::NAN, 0.0, 1.0).unwrap_err().to_string(),
            "foo: out of range: must be no less than 0, got NaN"
        );
        assert_eq!(
            not_negative("foo", f64::NAN).unwrap_err().to_string(),
            "foo: negative value: NaN"
        );
        assert_eq!(
            positive("foo", f64::NAN).unwrap_err().to_string(),
            "foo: not positive: NaN"
        );
        assert!(no_greater_than("foo", f64::NAN, 0.0).is_ok());
    }
}
