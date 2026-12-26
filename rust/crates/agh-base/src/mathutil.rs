//! Generic numeric helpers, golibs `mathutil`.

/// A numeric type supported by [`bool_to_number`].
pub trait Number: Copy {
    /// Zero in `Self`.
    const ZERO: Self;
    /// One in `Self`.
    const ONE: Self;
}

macro_rules! impl_number {
    ($($t:ty => ($z:expr, $o:expr)),* $(,)?) => {
        $(
            impl Number for $t {
                const ZERO: Self = $z;
                const ONE: Self = $o;
            }
        )*
    };
}

impl_number! {
    i8 => (0, 1),
    i16 => (0, 1),
    i32 => (0, 1),
    i64 => (0, 1),
    i128 => (0, 1),
    isize => (0, 1),
    u8 => (0, 1),
    u16 => (0, 1),
    u32 => (0, 1),
    u64 => (0, 1),
    u128 => (0, 1),
    usize => (0, 1),
    f32 => (0.0, 1.0),
    f64 => (0.0, 1.0),
}

/// Returns `1` if `cond` is true and `0` otherwise, `mathutil.BoolToNumber`.
pub fn bool_to_number<T: Number>(cond: bool) -> T {
    if cond { T::ONE } else { T::ZERO }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bool_to_number_like_go() {
        assert_eq!(bool_to_number::<i32>(true), 1);
        assert_eq!(bool_to_number::<i32>(false), 0);
        assert_eq!(bool_to_number::<usize>(true), 1);
        assert_eq!(bool_to_number::<f64>(true), 1.0);
        assert_eq!(bool_to_number::<f64>(false), 0.0);
    }
}
