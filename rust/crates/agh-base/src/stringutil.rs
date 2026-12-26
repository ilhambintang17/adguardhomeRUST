//! String utilities, golibs `stringutil`.

use crate::bytestring::{ByteString, decode_rune, rune_indices};
use crate::lower::{equal_fold, simple_fold};

/// Returns a copy of `s` (like `stringutil.CloneSliceOrEmpty`).
pub fn clone_slice_or_empty<T: Clone>(s: &[T]) -> Vec<T> {
    s.to_vec()
}

/// Reports whether `s` contains `substr`, ignoring letter case,
/// `stringutil.ContainsFold`.
///
/// Mirrors Go's `SimpleFold` behavior where the initial check only tests the
/// first fold of `substr`'s leading rune, and advances byte-by-byte like Go.
pub fn contains_fold(s: impl AsRef<[u8]>, substr: impl AsRef<[u8]>) -> bool {
    let mut s = s.as_ref();
    let substr = substr.as_ref();

    if s.len() < substr.len() {
        return false;
    }
    if s.len() == substr.len() {
        return equal_fold(s, substr);
    }

    let (first, _) = decode_rune(substr);
    let first_folded = simple_fold(first);

    while s.len() >= substr.len() {
        if equal_fold(&s[..substr.len()], substr) {
            return true;
        }

        let Some(i) = rune_indices(&s[1..])
            .find(|&(_, r)| r == first || r == first_folded)
            .map(|(i, _)| i)
        else {
            break;
        };

        s = &s[1 + i..];
    }

    false
}

/// Returns a copy of `items` excluding elements for which `pred` returns true,
/// `stringutil.FilterOut`.
pub fn filter_out<T: Clone>(items: &[T], mut pred: impl FnMut(&T) -> bool) -> Vec<T> {
    items.iter().filter(|x| !pred(x)).cloned().collect()
}

/// Matches Go's `unicode.IsSpace`.
const fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | ' '
            | '\u{0085}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Trims leading and trailing Unicode whitespace per Go's `strings.TrimSpace`.
pub fn trim_space(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Trims leading and trailing Unicode whitespace bytes per Go's `strings.TrimSpace`.
pub fn trim_space_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first < 0x80 {
            if matches!(first, b'\t'..=b'\r' | b' ') {
                s = &s[1..];
            } else {
                break;
            }
        } else {
            let (c, width) = decode_rune(s);
            if is_space(c) {
                s = &s[width..];
            } else {
                break;
            }
        }
    }

    while let Some(&last) = s.last() {
        if last < 0x80 {
            if matches!(last, b'\t'..=b'\r' | b' ') {
                s = &s[..s.len() - 1];
            } else {
                break;
            }
        } else {
            let Some((c, width)) = decode_last_valid_rune(s) else {
                break;
            };
            if is_space(c) {
                s = &s[..s.len() - width];
            } else {
                break;
            }
        }
    }

    s
}

fn decode_last_valid_rune(s: &[u8]) -> Option<(char, usize)> {
    let start = s
        .iter()
        .rposition(|&b| (b & 0xc0) != 0x80)
        .filter(|&i| s.len() - i <= 4)?;
    let tail = std::str::from_utf8(&s[start..]).ok()?;
    let c = tail.chars().next()?;

    Some((c, s.len() - start))
}

/// Splits `s` by `sep`, trims each segment with Go's `unicode.IsSpace`, and
/// skips empty results, `stringutil.SplitTrimmed`.
pub fn split_trimmed<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let s = trim_space(s);
    if s.is_empty() {
        return Vec::new();
    }

    if sep.is_empty() {
        return s
            .char_indices()
            .filter(|&(_, c)| !is_space(c))
            .map(|(i, c)| &s[i..i + c.len_utf8()])
            .collect();
    }

    s.split(sep)
        .map(trim_space)
        .filter(|part| !part.is_empty())
        .collect()
}

/// Byte-slice variant of [`split_trimmed`] for inputs that may contain non-UTF-8
/// bytes.
pub fn split_trimmed_bytes(s: &[u8], sep: &[u8]) -> Vec<ByteString> {
    let s = trim_space_bytes(s);
    if s.is_empty() {
        return Vec::new();
    }

    if sep.is_empty() {
        let mut out = Vec::new();
        let mut rest = s;
        while !rest.is_empty() {
            // An invalid byte stays as it is, not as U+FFFD.
            let (c, width) = decode_rune(rest);
            if !is_space(c) {
                out.push(ByteString::from(&rest[..width]));
            }
            rest = &rest[width..];
        }

        return out;
    }

    let mut out = Vec::new();
    let mut rest = s;
    loop {
        let (part, next) = match rest.windows(sep.len()).position(|w| w == sep) {
            Some(i) => (&rest[..i], Some(&rest[i + sep.len()..])),
            None => (rest, None),
        };
        let trimmed = trim_space_bytes(part);
        if !trimmed.is_empty() {
            out.push(ByteString::from(trimmed));
        }
        match next {
            Some(n) => rest = n,
            None => break,
        }
    }

    out
}

/// Appends all `strs` to `b`, `stringutil.WriteToBuilder`.
pub fn write_to_builder(b: &mut String, strs: impl IntoIterator<Item = impl AsRef<str>>) {
    for s in strs {
        b.push_str(s.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // From golibs/stringutil/stringutil_test.go: TestContainsFold.
    #[test]
    fn contains_fold_like_go() {
        for (s, sub, want) in [
            ("", "", true),
            ("a", "abc", false),
            ("abc", "abc", true),
            ("abc", "aBc", true),
            ("abc", "def", false),
            ("abcdedef", "def", true),
            ("abcded", "ghi", false),
            ("abcdedef", "dEf", true),
            ("abcded", "gHi", false),
            ("абвгдедеё", "дЕЁ", true),
            ("абвгдедеё", "жЗИ", false),
            ("1.2.3.4", "2.3.4", true),
            ("1.2.3.4", "2.3.5", false),
            // Imitated Go SimpleFold + byte-length slice bug:
            // 'k' -> '\u{212a}' (misses 'K'), 'K' -> 'k' (misses '\u{212a}'),
            // and s[..substr.len()] slices by byte length of substr.
            ("xKx", "k", false),
            ("xk\u{212a}x", "\u{212a}", true),
            ("x\u{212a}x", "k", false),
            ("x\u{212a}x", "\u{212a}", true),
            ("xSx", "s", false),
            ("x\u{017f}x", "s", false),
            ("x\u{017f}x", "\u{017f}", true),
        ] {
            assert_eq!(contains_fold(s, sub), want, "s={s:?} sub={sub:?}");
        }
    }

    // From golibs/stringutil/stringutil_example_test.go.
    #[test]
    fn helpers_like_go() {
        let empty: Vec<String> = vec![];
        assert!(clone_slice_or_empty(&empty).is_empty());
        assert_eq!(
            clone_slice_or_empty(&["a".to_owned(), "b".to_owned()]),
            ["a", "b"]
        );

        let filtered = filter_out(&["some text", "", "# comments"], |s| {
            s.is_empty() || s.starts_with('#')
        });
        assert_eq!(filtered, ["some text"]);

        assert_eq!(split_trimmed("", ","), Vec::<&str>::new());
        assert_eq!(split_trimmed("a, b  ,  , c", ","), ["a", "b", "c"]);
        assert_eq!(split_trimmed(" \u{0085} a \u{3000} , b ", ","), ["a", "b"]);
        assert_eq!(split_trimmed("a b", ""), ["a", "b"]);

        let mut b = String::new();
        write_to_builder(&mut b, ["a", "b", "c"]);
        assert_eq!(b, "abc");
    }
}
