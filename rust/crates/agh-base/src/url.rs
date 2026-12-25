//! URLs that are parsed, checked, and written like `net/url` does.
//!
//! The parts are [`ByteString`]s, since Go accepts any bytes from an HTTP request
//! and decodes escapes such as `%FF`.  Hosts, paths, and fragments are decoded;
//! `raw_path` and `raw_fragment` are only set if the usual encoding of the
//! decoded text differs from the source.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::{self, Display};

use crate::bytestring::ByteString;
use crate::error::{ERR_BAD_ENUM_VALUE, ERR_NO_VALUE, Error, Sentinel};
use crate::netip::Addr;
use crate::quote::quote;

/// The scheme of local files.
pub const SCHEME_FILE: &str = "file";
/// The scheme of plain HTTP.
pub const SCHEME_HTTP: &str = "http";
/// The scheme of HTTP over TLS.
pub const SCHEME_HTTPS: &str = "https";

/// The text of a URL is empty, golibs `urlutil.ErrEmpty`.
pub const ERR_EMPTY: Sentinel = Sentinel::new("empty url");

/// The most parameters in a query.
const MAX_PARAMS: usize = 10_000;

/// Parts of a URL that need different characters to be escaped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

const fn should_escape(c: u8, part: Part) -> bool {
    match c {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => false,
        b'!' | b'(' | b')' | b'*' => !matches!(part, Part::Host | Part::Zone | Part::Fragment),
        b'\'' | b'[' | b']' | b'<' | b'>' | b'"' => !matches!(part, Part::Host | Part::Zone),
        b'$' | b'&' | b'+' | b'=' => matches!(part, Part::QueryComponent),
        b':' => matches!(part, Part::QueryComponent | Part::UserPassword),
        b',' | b';' => matches!(part, Part::QueryComponent | Part::PathSegment),
        b'/' => !matches!(part, Part::Path | Part::Fragment),
        b'?' => !matches!(part, Part::Fragment),
        b'@' => matches!(
            part,
            Part::QueryComponent | Part::UserPassword | Part::Host | Part::Zone
        ),
        _ => true,
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

fn unescape(s: &[u8], part: Part) -> Result<Cow<'_, [u8]>, Error> {
    let bad_escape = |s: &[u8]| Error::msg(format!("invalid URL escape {}", quote(s)));
    let is_host = matches!(part, Part::Host | Part::Zone);

    // Errors come first, and most text has no escapes.
    let mut changes = false;
    let mut rest = s;
    while let Some((&c, tail)) = rest.split_first() {
        if c != b'%' {
            if is_host && c < 0x80 && should_escape(c, part) {
                return Err(Error::msg(format!(
                    "invalid character {} in host name",
                    quote([c])
                )));
            }
            changes |= c == b'+' && part == Part::QueryComponent;
            rest = tail;

            continue;
        }

        let escape = &rest[..rest.len().min(3)];
        let digits = match escape {
            [_, hi, lo] => hex_digit(*hi).zip(hex_digit(*lo)),
            _ => None,
        };
        let Some((hi, lo)) = digits else {
            return Err(bad_escape(escape));
        };
        // A host may only have escapes of bytes that are not ASCII, as in RFC
        // 6874.  A zone may also have ones of allowed characters and of spaces,
        // which Windows has in names of interfaces.
        let b = hi << 4 | lo;
        let refused = match part {
            Part::Host => hi < 8,
            Part::Zone => b != b' ' && should_escape(b, Part::Host),
            _ => false,
        };
        if refused && b != b'%' {
            return Err(bad_escape(escape));
        }
        changes = true;
        rest = &rest[3..];
    }

    if !changes {
        return Ok(Cow::Borrowed(s));
    }

    let mut out = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        match (c, rest) {
            (b'%', [hi, lo, tail @ ..]) => {
                out.push(hex_digit(*hi).unwrap_or(0) << 4 | hex_digit(*lo).unwrap_or(0));
                rest = tail;
            }
            (b'+', _) if part == Part::QueryComponent => out.push(b' '),
            _ => out.push(c),
        }
    }

    Ok(Cow::Owned(out))
}

fn escape(s: &[u8], part: Part) -> Cow<'_, [u8]> {
    const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

    if !s.iter().any(|&c| should_escape(c, part)) {
        return Cow::Borrowed(s);
    }

    let mut out = Vec::with_capacity(s.len() + 16);
    for &c in s {
        if c == b' ' && part == Part::QueryComponent {
            out.push(b'+');
        } else if should_escape(c, part) {
            out.extend([
                b'%',
                UPPER_HEX[usize::from(c >> 4)],
                UPPER_HEX[usize::from(c & 15)],
            ]);
        } else {
            out.push(c);
        }
    }

    Cow::Owned(out)
}

/// The escaped text consists of ASCII characters.
fn escape_text(s: &[u8], part: Part) -> String {
    escape(s, part).iter().copied().map(char::from).collect()
}

/// Escapes text for a query, `url.QueryEscape`.
pub fn query_escape(s: impl AsRef<[u8]>) -> String {
    escape_text(s.as_ref(), Part::QueryComponent)
}

/// Escapes text for a segment of a path, `url.PathEscape`.
pub fn path_escape(s: impl AsRef<[u8]>) -> String {
    escape_text(s.as_ref(), Part::PathSegment)
}

/// Decodes a part of a query, `url.QueryUnescape`.
pub fn query_unescape(s: impl AsRef<[u8]>) -> Result<ByteString, Error> {
    unescape(s.as_ref(), Part::QueryComponent).map(|s| s.into_owned().into())
}

/// Decodes a segment of a path, `url.PathUnescape`.
pub fn path_unescape(s: impl AsRef<[u8]>) -> Result<ByteString, Error> {
    unescape(s.as_ref(), Part::PathSegment).map(|s| s.into_owned().into())
}

/// A user name and maybe a password.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Userinfo {
    /// The name.
    pub username: ByteString,
    /// The password, which may be empty.
    pub password: Option<ByteString>,
}

impl Userinfo {
    /// A user without a password.
    pub fn new(username: impl Into<ByteString>) -> Self {
        Self {
            username: username.into(),
            password: None,
        }
    }

    /// A user with a password.
    pub fn with_password(username: impl Into<ByteString>, password: impl Into<ByteString>) -> Self {
        Self {
            username: username.into(),
            password: Some(password.into()),
        }
    }
}

impl Display for Userinfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape_text(&self.username, Part::UserPassword))?;
        if let Some(p) = &self.password {
            write!(f, ":{}", escape_text(p, Part::UserPassword))?;
        }

        Ok(())
    }
}

/// A parsed URL: `scheme:opaque?query#fragment` or
/// `scheme://userinfo@host/path?query#fragment`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Url {
    /// The scheme in lower case.
    pub scheme: String,
    /// What follows the scheme if that does not begin with a slash.
    pub opaque: ByteString,
    /// The user.
    pub user: Option<Userinfo>,
    /// The host, with brackets around an IPv6 address, and the port.
    pub host: ByteString,
    /// The decoded path.
    pub path: ByteString,
    /// The decoded text after `#`.
    pub fragment: ByteString,
    /// The text after `?` as it is.
    pub raw_query: ByteString,
    /// The encoded path, see [`Url::escaped_path`].
    pub raw_path: ByteString,
    /// The encoded fragment, see [`Url::escaped_fragment`].
    pub raw_fragment: ByteString,
    /// Write `?` even if the query is empty.
    pub force_query: bool,
    /// Do not write `//` if the host is empty.
    pub omit_host: bool,
}

/// Makes an error like `url.Error`, which HTTP clients use too:
/// `parse "text": source`.
pub fn error(op: &str, url: impl AsRef<[u8]>, source: Error) -> Error {
    Error::wrap(format!("{op} {}: {source}", quote(url)), source)
}

fn cut(s: &[u8], sep: u8) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&b| b == sep) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

impl Url {
    /// Parses a URL, which may be relative, `url.Parse`.
    pub fn parse(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();

        let (before, fragment) = cut(s, b'#');
        let mut url = Self::parse_inner(before, false).map_err(|e| error("parse", before, e))?;
        if let Some(f) = fragment {
            url.set_fragment(f).map_err(|e| error("parse", s, e))?;
        }

        Ok(url)
    }

    /// Parses an absolute URL or an absolute path from an HTTP request,
    /// `url.ParseRequestURI`.  It has no fragment.
    pub fn parse_request_uri(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();

        Self::parse_inner(s, true).map_err(|e| error("parse", s, e))
    }

    /// Like [`Url::parse`], but empty text is an error, golibs `urlutil.Parse`.
    pub fn parse_not_empty(s: impl AsRef<[u8]>) -> Result<Self, Error> {
        let s = s.as_ref();
        if s.is_empty() {
            return Err(ERR_EMPTY.into());
        }

        Self::parse(s)
    }

    fn parse_inner(s: &[u8], via_request: bool) -> Result<Self, Error> {
        if s.iter().any(u8::is_ascii_control) {
            return Err(Error::msg("net/url: invalid control character in URL"));
        } else if s.is_empty() && via_request {
            return Err(Error::msg("empty url"));
        }

        let mut url = Self::default();
        if s == b"*" {
            url.path = s.into();

            return Ok(url);
        }

        let (scheme, mut rest) = split_scheme(s)?;
        url.scheme = scheme.to_ascii_lowercase();

        match cut(rest, b'?') {
            (before, Some(b"")) => {
                url.force_query = true;
                rest = before;
            }
            (before, query) => {
                url.raw_query = query.unwrap_or_default().into();
                rest = before;
            }
        }

        if !rest.starts_with(b"/") {
            if !url.scheme.is_empty() {
                url.opaque = rest.into();

                return Ok(url);
            } else if via_request {
                return Err(Error::msg("invalid URI for request"));
            } else if cut(rest, b'/').0.contains(&b':') {
                return Err(Error::msg("first path segment in URL cannot contain colon"));
            }
        }

        let may_have_host = !url.scheme.is_empty() || !via_request && !rest.starts_with(b"///");
        if let Some(authority) = rest.strip_prefix(b"//").filter(|_| may_have_host) {
            let end = authority.iter().position(|&b| b == b'/');
            let (authority, path) = authority.split_at(end.unwrap_or(authority.len()));
            (url.user, url.host) = parse_authority(&url.scheme, authority)?;
            rest = path;
        } else if !url.scheme.is_empty() {
            url.omit_host = true;
        }
        url.set_path(rest)?;

        Ok(url)
    }

    fn set_path(&mut self, p: &[u8]) -> Result<(), Error> {
        (self.path, self.raw_path) = decoded_and_raw(p, Part::Path)?;

        Ok(())
    }

    fn set_fragment(&mut self, f: &[u8]) -> Result<(), Error> {
        (self.fragment, self.raw_fragment) = decoded_and_raw(f, Part::Fragment)?;

        Ok(())
    }

    /// The path as it is written: `raw_path` if it is an encoding of the path,
    /// or else the usual encoding.
    pub fn escaped_path(&self) -> Cow<'_, [u8]> {
        if is_encoding_of(&self.raw_path, &self.path, Part::Path) {
            Cow::Borrowed(&self.raw_path)
        } else if self.path == "*" {
            Cow::Borrowed(b"*")
        } else {
            escape(&self.path, Part::Path)
        }
    }

    /// The fragment as it is written, like [`Url::escaped_path`].
    pub fn escaped_fragment(&self) -> Cow<'_, [u8]> {
        if is_encoding_of(&self.raw_fragment, &self.fragment, Part::Fragment) {
            Cow::Borrowed(&self.raw_fragment)
        } else {
            escape(&self.fragment, Part::Fragment)
        }
    }

    /// The text of the URL, `URL.String`.  [`Display`] shows the same, but with
    /// U+FFFD instead of bytes that are not UTF-8.
    pub fn to_bytes(&self) -> ByteString {
        let mut out = vec![];
        if !self.scheme.is_empty() {
            out.extend_from_slice(self.scheme.as_bytes());
            out.push(b':');
        }

        if self.opaque.is_empty() {
            self.append_authority_and_path(&mut out);
        } else {
            out.extend_from_slice(&self.opaque);
        }

        if self.force_query || !self.raw_query.is_empty() {
            out.push(b'?');
            out.extend_from_slice(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            out.push(b'#');
            out.extend_from_slice(&self.escaped_fragment());
        }

        out.into()
    }

    fn append_authority_and_path(&self, out: &mut Vec<u8>) {
        let no_host = self.host.is_empty() && self.user.is_none();
        let omit = self.omit_host && no_host;

        if !omit && !(no_host && (self.scheme.is_empty() || self.path.is_empty())) {
            out.extend_from_slice(b"//");
        }
        if let Some(u) = &self.user {
            out.extend_from_slice(u.to_string().as_bytes());
            out.push(b'@');
        }
        out.extend_from_slice(&escape(&self.host, Part::Host));

        let escaped = self.escaped_path();
        let mut path = &escaped[..];
        if omit && path.starts_with(b"//") {
            // Without the escape, the path would look like a host.
            out.extend_from_slice(b"%2F");
            path = &path[1..];
        }
        if !path.is_empty() && path[0] != b'/' && !self.host.is_empty() {
            out.push(b'/');
        }
        if out.is_empty() && cut(path, b'/').0.contains(&b':') {
            // RFC 3986, section 4.2: the first segment would look like a scheme.
            out.extend_from_slice(b"./");
        }
        out.extend_from_slice(path);
    }

    /// The text with `xxxxx` instead of the password, `URL.Redacted`.
    pub fn redacted(&self) -> ByteString {
        match &self.user {
            Some(Userinfo {
                username,
                password: Some(_),
            }) => Self {
                user: Some(Userinfo::with_password(username.clone(), "xxxxx")),
                ..self.clone()
            }
            .to_bytes(),
            _ => self.to_bytes(),
        }
    }

    /// The host without the port and brackets.
    pub fn hostname(&self) -> &[u8] {
        let (host, _) = self.split_host_port();

        match host {
            [b'[', inner @ .., b']'] => inner,
            _ => host,
        }
    }

    /// The port, or an empty string.
    pub fn port(&self) -> &str {
        // A port only has digits.
        std::str::from_utf8(self.split_host_port().1).unwrap_or_default()
    }

    fn split_host_port(&self) -> (&[u8], &[u8]) {
        match self.host.iter().rposition(|&b| b == b':') {
            Some(i) if is_optional_port(&self.host[i..]) => (&self.host[..i], &self.host[i + 1..]),
            _ => (&self.host, &[]),
        }
    }

    /// Returns true if the URL has a scheme.
    pub fn is_abs(&self) -> bool {
        !self.scheme.is_empty()
    }

    /// The parameters of the query without the ones that are not valid.
    pub fn query(&self) -> Values {
        Values::parse(&self.raw_query).0
    }

    /// The path and query for an HTTP request.
    pub fn request_uri(&self) -> ByteString {
        let mut out = if self.opaque.is_empty() {
            self.escaped_path().into_owned()
        } else if self.opaque.starts_with(b"//") {
            [self.scheme.as_bytes(), b":", &self.opaque].concat()
        } else {
            self.opaque.to_vec()
        };
        if out.is_empty() {
            out.push(b'/');
        }
        if self.force_query || !self.raw_query.is_empty() {
            out.push(b'?');
            out.extend_from_slice(&self.raw_query);
        }

        out.into()
    }

    /// Parses `reference` in the context of this URL, as for a redirect.
    pub fn join(&self, reference: impl AsRef<[u8]>) -> Result<Self, Error> {
        Self::parse(reference).map(|r| self.resolve_reference(&r))
    }

    /// Makes an absolute URL from a reference, `URL.ResolveReference`.
    pub fn resolve_reference(&self, reference: &Self) -> Self {
        let mut url = reference.clone();
        if reference.scheme.is_empty() {
            url.scheme.clone_from(&self.scheme);
        }

        if !reference.scheme.is_empty() || !reference.host.is_empty() || reference.user.is_some() {
            url.set_resolved_path(&resolve_path(&reference.escaped_path(), b""));

            return url;
        }

        if !reference.opaque.is_empty() {
            url.path = ByteString::new();

            return url;
        }

        if reference.path.is_empty() && !reference.force_query && reference.raw_query.is_empty() {
            url.raw_query = self.raw_query.clone();
            if reference.fragment.is_empty() {
                url.fragment = self.fragment.clone();
                url.raw_fragment = self.raw_fragment.clone();
            }
        }
        if reference.path.is_empty() && !self.opaque.is_empty() {
            url.opaque = self.opaque.clone();

            return url;
        }

        url.host = self.host.clone();
        url.user = self.user.clone();
        url.set_resolved_path(&resolve_path(
            &self.escaped_path(),
            &reference.escaped_path(),
        ));

        url
    }

    /// Sets a path made of escaped paths.  They have no bad escapes, so there is
    /// no error to handle.
    fn set_resolved_path(&mut self, p: &[u8]) {
        if let Ok((path, raw_path)) = decoded_and_raw(p, Part::Path) {
            (self.path, self.raw_path) = (path, raw_path);
        }
    }
}

impl Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_bytes().fmt(f)
    }
}

impl std::str::FromStr for Url {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

/// Splits off the scheme, which is empty if there is none.
fn split_scheme(s: &[u8]) -> Result<(&str, &[u8]), Error> {
    let end = s
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || b"+-.".contains(b)));

    match end {
        Some(0) if s[0] == b':' => Err(Error::msg("missing protocol scheme")),
        Some(i) if s[i] == b':' && s[0].is_ascii_alphabetic() => {
            // The scheme is ASCII.
            Ok((
                std::str::from_utf8(&s[..i]).unwrap_or_default(),
                &s[i + 1..],
            ))
        }
        _ => Ok(("", s)),
    }
}

/// Returns the decoded text, and the original if its encoding is not the usual
/// one.
fn decoded_and_raw(s: &[u8], part: Part) -> Result<(ByteString, ByteString), Error> {
    let decoded = unescape(s, part)?;
    let raw = if escape(&decoded, part) == s {
        ByteString::new()
    } else {
        s.into()
    };

    Ok((decoded.into_owned().into(), raw))
}

/// Returns true if `raw` is a valid encoding of `decoded`.
fn is_encoding_of(raw: &[u8], decoded: &[u8], part: Part) -> bool {
    let is_valid = |&c: &u8| b"!$&'()*+,;=:@[]%".contains(&c) || !should_escape(c, part);

    !raw.is_empty() && raw.iter().all(is_valid) && unescape(raw, part).is_ok_and(|d| *d == *decoded)
}

fn parse_authority(
    scheme: &str,
    authority: &[u8],
) -> Result<(Option<Userinfo>, ByteString), Error> {
    let Some(at) = authority.iter().rposition(|&b| b == b'@') else {
        return Ok((None, parse_host(scheme, authority)?));
    };

    let host = parse_host(scheme, &authority[at + 1..])?;
    let userinfo = &authority[..at];
    let is_valid = |b: &u8| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(b);
    if !userinfo.iter().all(is_valid) {
        return Err(Error::msg("net/url: invalid userinfo"));
    }

    let decode = |s| unescape(s, Part::UserPassword).map(|s| ByteString::from(s.into_owned()));
    let (username, password) = cut(userinfo, b':');

    Ok((
        Some(Userinfo {
            username: decode(username)?,
            password: password.map(decode).transpose()?,
        }),
        host,
    ))
}

fn parse_host(scheme: &str, host: &[u8]) -> Result<ByteString, Error> {
    let check_port = |port: &[u8]| {
        if is_optional_port(port) {
            Ok(())
        } else {
            Err(Error::msg(format!(
                "invalid port {} after host",
                quote(port)
            )))
        }
    };

    match host.iter().rposition(|&b| b == b'[') {
        Some(0) => {}
        Some(_) => return Err(Error::msg("invalid IP-literal")),
        None => {
            // Other schemes, for example of databases, may have several hosts
            // with ports.
            let colon = if matches!(scheme, SCHEME_HTTP | SCHEME_HTTPS) {
                host.iter().position(|&b| b == b':')
            } else {
                host.iter().rposition(|&b| b == b':')
            };
            check_port(&host[colon.unwrap_or(host.len())..])?;

            return Ok(unescape(host, Part::Host)?.into_owned().into());
        }
    }

    let end = host
        .iter()
        .rposition(|&b| b == b']')
        .ok_or_else(|| Error::msg("missing ']' in host"))?;
    let (name, port) = (&host[1..end], &host[end + 1..]);
    check_port(port)?;

    // The rules for a zone, which begins with "%25", are looser.
    let zone = name.windows(3).position(|w| w == b"%25");
    let (ip, zone) = name.split_at(zone.unwrap_or(name.len()));
    let mut name = unescape(ip, Part::Host)?.into_owned();
    name.extend_from_slice(&unescape(zone, Part::Zone)?);

    let addr = Addr::parse(&name).map_err(|e| e.context("invalid host"))?;
    if addr.is_4() {
        return Err(Error::msg("invalid IP-literal"));
    }

    Ok([b"[", &name[..], b"]", port].concat().into())
}

/// Returns true if the text is empty or a colon and digits, if any.
fn is_optional_port(port: &[u8]) -> bool {
    match port {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Joins paths and resolves `.` and `..`, RFC 3986, section 5.2.
fn resolve_path(base: &[u8], reference: &[u8]) -> Vec<u8> {
    let dir_len = base.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let full = match reference {
        [] => base.to_vec(),
        [b'/', ..] => reference.to_vec(),
        _ => [&base[..dir_len], reference].concat(),
    };
    if full.is_empty() {
        return full;
    }

    let mut out = vec![b'/'];
    let mut first = true;
    let mut last = &b""[..];
    for elem in full.split(|&b| b == b'/') {
        last = elem;
        match elem {
            b"." => first = false,
            b".." => {
                let slash = out[1..].iter().rposition(|&b| b == b'/');
                out.truncate(slash.map_or(1, |i| i + 1));
                first = out.len() == 1;
            }
            _ => {
                if !first {
                    out.push(b'/');
                }
                out.extend_from_slice(elem);
                first = false;
            }
        }
    }
    if matches!(last, b"." | b"..") {
        out.push(b'/');
    }

    // The path began with a slash of its own.
    if out.get(1) == Some(&b'/') {
        out.remove(0);
    }

    out
}

/// The parameters of a query, `url.Values`, sorted by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Values(pub BTreeMap<ByteString, Vec<ByteString>>);

impl Values {
    /// No parameters.
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Parses a query.  Also returns the parameters that are valid if there is an
    /// error, which is the first one.
    pub fn parse(query: impl AsRef<[u8]>) -> (Self, Option<Error>) {
        let query = query.as_ref();

        let mut values = Self::default();
        let mut err = None;
        if query.iter().filter(|&&b| b == b'&').count() >= MAX_PARAMS {
            err = Some(Error::msg("number of URL query parameters exceeded limit"));

            return (values, err);
        }

        for param in query.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
            if param.contains(&b';') {
                // Go replaces an earlier error here.
                err = Some(Error::msg("invalid semicolon separator in query"));

                continue;
            }

            let (key, value) = cut(param, b'=');
            let decoded = query_unescape(key)
                .and_then(|k| Ok((k, query_unescape(value.unwrap_or_default())?)));
            match decoded {
                Ok((k, v)) => values.0.entry(k).or_default().push(v),
                Err(e) => err = err.or(Some(e)),
            }
        }

        (values, err)
    }

    /// The first value with the name, or an empty string.
    pub fn get(&self, name: &str) -> &[u8] {
        self.all(name).first().map_or(&[], |v| v)
    }

    /// All values with the name.
    pub fn all(&self, name: &str) -> &[ByteString] {
        self.0.get(name.as_bytes()).map_or(&[], |v| v)
    }

    /// Returns true if the parameter is there, even without a value.
    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name.as_bytes())
    }

    /// Replaces all values with the name.
    pub fn set(&mut self, name: impl Into<ByteString>, value: impl Into<ByteString>) {
        self.0.insert(name.into(), vec![value.into()]);
    }

    /// Adds a value.
    pub fn add(&mut self, name: impl Into<ByteString>, value: impl Into<ByteString>) {
        self.0.entry(name.into()).or_default().push(value.into());
    }

    /// Removes all values with the name.
    pub fn remove(&mut self, name: &str) {
        self.0.remove(name.as_bytes());
    }

    /// Writes the query, `Values.Encode`.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (name, values) in &self.0 {
            let name = query_escape(name);
            for v in values {
                if !out.is_empty() {
                    out.push('&');
                }
                out.push_str(&name);
                out.push('=');
                out.push_str(&query_escape(v));
            }
        }

        out
    }
}

/// Checks that the URL has the scheme `http` or `https`, golibs
/// `urlutil.ValidateHTTPURL`.
pub fn validate_http_url(url: Option<&Url>) -> Result<(), Error> {
    let Some(url) = url else {
        return Err(Error::from(ERR_NO_VALUE).context("bad http(s) url"));
    };

    if [SCHEME_HTTP, SCHEME_HTTPS]
        .iter()
        .any(|s| url.scheme.eq_ignore_ascii_case(s))
    {
        return Ok(());
    }

    let err = Error::wrap(
        format!(
            "scheme: {ERR_BAD_ENUM_VALUE}: {}; want {} or {}",
            quote(&url.scheme),
            quote(SCHEME_HTTP),
            quote(SCHEME_HTTPS),
        ),
        ERR_BAD_ENUM_VALUE,
    );

    Err(err.context(format!("bad http(s) url {}", quote(url.to_bytes()))))
}
