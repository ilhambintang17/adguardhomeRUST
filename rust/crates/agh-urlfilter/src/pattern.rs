use std::borrow::Cow;
use std::sync::LazyLock;

use agh_base::lower::{equal_fold, to_lower_bytes};
use regex::RegexBuilder;
use regex::bytes::Regex;

/// The synthetic URL in urlfilter's DNS request preserves the hostname bytes.
const HTTP: &[u8] = b"http://";
const INLINE_HOST_CAPACITY: usize = 256;

pub(crate) struct HostUrl<'a> {
    data: UrlBytes,
    pub hostname: &'a [u8],
}

#[expect(
    clippy::large_enum_variant,
    reason = "keep the DNS-sized URL on the stack"
)]
enum UrlBytes {
    Inline {
        data: [u8; INLINE_HOST_CAPACITY + 7],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl<'a> HostUrl<'a> {
    pub(crate) fn new(hostname: &'a [u8]) -> Self {
        let len = HTTP.len() + hostname.len();
        let data = if hostname.len() <= INLINE_HOST_CAPACITY {
            let mut data = [0; INLINE_HOST_CAPACITY + 7];
            data[..HTTP.len()].copy_from_slice(HTTP);
            data[HTTP.len()..len].copy_from_slice(hostname);
            UrlBytes::Inline { data, len }
        } else {
            let mut data = Vec::with_capacity(len);
            data.extend_from_slice(HTTP);
            data.extend_from_slice(hostname);
            UrlBytes::Heap(data)
        };

        Self { data, hostname }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match &self.data {
            UrlBytes::Inline { data, len } => &data[..*len],
            UrlBytes::Heap(data) => data,
        }
    }
}

pub(crate) fn is_regex(pattern: &[u8]) -> bool {
    pattern.len() > 1 && pattern.first() == Some(&b'/') && pattern.last() == Some(&b'/')
}

pub(crate) fn shortcut(pattern: &[u8]) -> Cow<'_, [u8]> {
    let raw = if is_regex(pattern) {
        return Cow::Owned(regex_shortcut(&pattern[1..pattern.len() - 1]));
    } else {
        longest(pattern.split(|b| matches!(b, b'*' | b'^' | b'|')))
    };

    if raw.len() > 1 {
        to_lower_bytes(raw)
    } else {
        Cow::Borrowed(b"")
    }
}

fn longest<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> &'a [u8] {
    parts.into_iter().fold(
        b"",
        |old, new| if new.len() > old.len() { new } else { old },
    )
}

fn regex_shortcut(pattern: &[u8]) -> Vec<u8> {
    if pattern.contains(&b'?') {
        return Vec::new();
    }

    // These are the library's shortcut heuristics. They intentionally do not
    // parse the regexp or verify that a chosen substring is required by it.
    static BRACKETS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            r"(?-u)([^\\])\{.*[^\\]\}",
            r"(?-u)([^\\])\(.*[^\\]\)",
            r"(?-u)([^\\])\[.*[^\\]\]",
            r"(?-u)([^\\])\[a-zA-Z]",
        ]
        .iter()
        .filter_map(|pattern| Regex::new(pattern).ok())
        .collect()
    });
    static SEPARATORS: &[u8] = b"\\^$*+?.()|[]{}";

    let mut text = b"...".to_vec();
    text.extend_from_slice(pattern);
    for re in &*BRACKETS {
        text = re.replace_all(&text, b"${1}...".as_slice()).into_owned();
    }
    let raw = longest(text.split(|b| SEPARATORS.contains(b)));
    if raw.len() > 1 {
        to_lower_bytes(raw).into_owned()
    } else {
        Vec::new()
    }
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn normalize(pattern: &[u8]) -> Cow<'_, [u8]> {
    let Some(base) = pattern.strip_suffix(b"/*") else {
        return Cow::Borrowed(pattern);
    };

    let mut normalized = Vec::with_capacity(base.len() + 1);
    normalized.extend_from_slice(base);
    normalized.push(b'^');
    Cow::Owned(normalized)
}

pub(crate) fn target<'a>(pattern: &[u8], req: &'a HostUrl<'_>) -> &'a [u8] {
    if pattern.starts_with(b"||")
        || pattern.starts_with(b"http://")
        || pattern.starts_with(b"https://")
        || pattern.starts_with(b"://")
        || (pattern.len() >= 4 && pattern[0] == b'/' && pattern.last() == Some(&b'.'))
    {
        req.bytes()
    } else {
        req.hostname
    }
}

pub(crate) fn regexp_builder(pattern: &str) -> RegexBuilder {
    let mut builder = RegexBuilder::new(pattern);
    builder
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(128 * 1024)
        .nest_limit(1000);
    builder
}

pub(crate) fn matches_plain(pattern: &[u8], req: &HostUrl<'_>, case_sensitive: bool) -> bool {
    if pattern == b"^" || std::str::from_utf8(pattern).is_err() {
        return false;
    }
    if matches!(pattern, b"||" | b"|" | b"*" | b"") {
        return true;
    }

    let url = target(pattern, req);
    let end_anchor = pattern.last() == Some(&b'|');
    if let Some(body) = pattern.strip_prefix(b"||") {
        let body = body.strip_suffix(b"|").unwrap_or(body);
        return matches_domain(body, req.hostname, case_sensitive, end_anchor);
    }

    let start_anchor = pattern.first() == Some(&b'|');
    let body = pattern.strip_prefix(b"|").unwrap_or(pattern);
    let body = body.strip_suffix(b"|").unwrap_or(body);
    if start_anchor {
        return match_at(body, url, case_sensitive, end_anchor);
    }

    let mut rest = url;
    loop {
        if match_at(body, rest, case_sensitive, end_anchor) {
            return true;
        }
        let Some((_, step)) = rune(rest) else {
            return false;
        };
        rest = &rest[step..];
    }
}

fn matches_domain(pattern: &[u8], hostname: &[u8], case_sensitive: bool, end_anchor: bool) -> bool {
    if match_at(pattern, hostname, case_sensitive, end_anchor) {
        return true;
    }

    let mut rest = hostname;
    let mut prefix = false;
    while let Some((ch, width)) = rune(rest) {
        if ch == '.' && prefix && match_at(pattern, &rest[width..], case_sensitive, end_anchor) {
            return true;
        }
        if !url_prefix_char(ch, case_sensitive) {
            return false;
        }
        prefix = true;
        rest = &rest[width..];
    }

    false
}

/// Optimized `||literal.example^` matching after the byte shortcut check.
pub(crate) fn matches_ascii_domain(domain: &[u8], hostname: &[u8]) -> bool {
    let is_match = |rest: &[u8]| {
        // Once the exact lowercased shortcut is present, alternate occurrences
        // can still use Unicode case folding, as with the original regexp.
        rest.get(..domain.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(domain))
            && (rest.len() == domain.len() || separator_byte(rest[domain.len()]))
    };

    if !hostname.is_ascii() {
        let mut tail = hostname;
        let mut prefix = false;
        loop {
            if literal_domain_at(domain, tail) {
                return true;
            }
            let mut found = false;
            while let Some((ch, width)) = rune(tail) {
                if !url_prefix_char(ch, false) {
                    return false;
                }
                tail = &tail[width..];
                if ch == '.' && prefix {
                    found = true;
                    break;
                }
                prefix = true;
            }
            if !found {
                return false;
            }
        }
    }

    if is_match(hostname) {
        return true;
    }
    for (i, &b) in hostname.iter().enumerate() {
        if !url_prefix_char(char::from(b), false) {
            return false;
        }
        if b == b'.' && i != 0 && is_match(&hostname[i + 1..]) {
            return true;
        }
    }

    false
}

fn literal_domain_at(mut domain: &[u8], mut rest: &[u8]) -> bool {
    while let (Some((a, aw)), Some((b, bw))) = (rune(domain), rune(rest)) {
        if !same_char(a, b, false) {
            return false;
        }
        domain = &domain[aw..];
        rest = &rest[bw..];
    }

    domain.is_empty() && rune(rest).is_none_or(|(ch, _)| separator(ch, false))
}

fn match_at(pattern: &[u8], mut input: &[u8], case_sensitive: bool, end_anchor: bool) -> bool {
    let mut pattern = pattern;
    let mut star = None;

    loop {
        match pattern.first().copied() {
            None if !end_anchor || input.is_empty() => return true,
            Some(b'*') => {
                pattern = &pattern[1..];
                star = Some((pattern, input));
                continue;
            }
            Some(b'^') if input.is_empty() => {
                pattern = &pattern[1..];
                continue;
            }
            Some(b'^') if rune(input).is_some_and(|(ch, _)| separator(ch, case_sensitive)) => {
                if let Some((_, width)) = rune(input) {
                    input = &input[width..];
                    pattern = &pattern[1..];
                    continue;
                }
            }
            Some(b'^') => {}
            Some(_) => {
                if let (Some((a, aw)), Some((b, bw))) = (rune(pattern), rune(input))
                    && same_char(a, b, case_sensitive)
                {
                    pattern = &pattern[aw..];
                    input = &input[bw..];
                    continue;
                }
            }
            None => {}
        }

        let Some((star_pattern, star_input)) = star else {
            return false;
        };
        let Some((ch, width)) = rune(star_input) else {
            return false;
        };
        if ch == '\n' {
            return false;
        }
        pattern = star_pattern;
        input = &star_input[width..];
        star = Some((star_pattern, input));
    }
}

fn separator_byte(b: u8) -> bool {
    !b.is_ascii_alphanumeric() && !matches!(b, b' ' | b'.' | b'%' | b'_' | b'-')
}

fn separator(ch: char, case_sensitive: bool) -> bool {
    if ch.is_ascii() {
        return separator_byte(ch as u8);
    }

    case_sensitive || !matches!(ch, 'ſ' | 'K')
}

fn url_prefix_char(ch: char, case_sensitive: bool) -> bool {
    ch.is_ascii_lowercase()
        || ch.is_ascii_digit()
        || matches!(ch, '-' | '_' | '.')
        || (!case_sensitive && (ch.is_ascii_uppercase() || matches!(ch, 'ſ' | 'K')))
}

fn same_char(a: char, b: char, case_sensitive: bool) -> bool {
    if a == b {
        return true;
    }
    if case_sensitive {
        return false;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }

    let mut aa = [0; 4];
    let mut bb = [0; 4];
    equal_fold(
        a.encode_utf8(&mut aa).as_bytes(),
        b.encode_utf8(&mut bb).as_bytes(),
    )
}

fn rune(bytes: &[u8]) -> Option<(char, usize)> {
    let &first = bytes.first()?;
    let width = match first {
        0..=0x7f => return Some((char::from(first), 1)),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Some(('\u{fffd}', 1)),
    };
    if let Some(piece) = bytes.get(..width)
        && let Ok(text) = std::str::from_utf8(piece)
        && let Some(ch) = text.chars().next()
    {
        return Some((ch, width));
    }

    Some(('\u{fffd}', 1))
}
