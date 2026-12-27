//! The check of the DNS-over-HTTPS routes: the patterns of Go's
//! `http.ServeMux` and their conflicts.

use agh_base::quote::quote;
use agh_base::url::path_unescape;

use crate::path;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Segment {
    text: Vec<u8>,
    wild: bool,
    multi: bool,
}

impl Segment {
    fn literal(text: impl Into<Vec<u8>>) -> Self {
        Self {
            text: text.into(),
            wild: false,
            multi: false,
        }
    }
}

struct Pattern {
    text: String,
    method: String,
    host: String,
    segments: Vec<Segment>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rel {
    Equivalent,
    MoreGeneral,
    MoreSpecific,
    Disjoint,
    Overlaps,
}

impl Rel {
    fn name(self) -> &'static str {
        match self {
            Self::Equivalent => "equivalent",
            Self::MoreGeneral => "moreGeneral",
            Self::MoreSpecific => "moreSpecific",
            Self::Disjoint => "disjoint",
            Self::Overlaps => "overlaps",
        }
    }

    fn inverse(self) -> Self {
        match self {
            Self::MoreGeneral => Self::MoreSpecific,
            Self::MoreSpecific => Self::MoreGeneral,
            r => r,
        }
    }

    fn combine(self, other: Self) -> Self {
        match self {
            Self::Equivalent => other,
            Self::Disjoint => Self::Disjoint,
            Self::Overlaps if other == Self::Disjoint => Self::Disjoint,
            Self::Overlaps => Self::Overlaps,
            Self::MoreGeneral | Self::MoreSpecific => match other {
                Self::Equivalent => self,
                o if o == self.inverse() => Self::Overlaps,
                o => o,
            },
        }
    }
}

/// Whether `method` is an HTTP token.
fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_wildcard_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().enumerate().all(|(i, c)| {
            // Rust's alphabetic includes a few marks that aren't Go letters.
            c.is_alphabetic() || c == '_' || (i != 0 && c.is_numeric())
        })
}

/// `http.cleanPath`.
fn clean_path(p: &str) -> String {
    let mut clean = path::clean(p);
    if p.ends_with('/') && clean != "/" {
        clean.push('/');
    }

    clean
}

fn parse(s: &str) -> Result<Pattern, String> {
    let at = |off: usize, message: String| format!("at offset {off}: {message}");

    let (method, mut rest, found) = match s.split_once([' ', '\t']) {
        Some((m, r)) => (m, r.trim_start_matches([' ', '\t']), true),
        None => ("", s, false),
    };
    if !method.is_empty() && !valid_method(method) {
        return Err(at(0, format!("invalid method {}", quote(method))));
    }

    let mut off = if found { method.len() + 1 } else { 0 };
    let Some(slash) = rest.find('/') else {
        return Err(at(off, "host/path missing /".to_owned()));
    };
    let (host, path) = rest.split_at_checked(slash).unwrap_or(("", rest));
    rest = path;
    if let Some(brace) = host.find('{') {
        return Err(at(
            off + brace,
            "host contains '{' (missing initial '/'?)".to_owned(),
        ));
    }
    off += slash;
    if !method.is_empty() && method != "CONNECT" && rest != clean_path(rest) {
        return Err(at(
            off,
            "non-CONNECT pattern with unclean path can never match".to_owned(),
        ));
    }

    let mut segments = Vec::new();
    let mut names = Vec::new();
    while let Some(after) = rest.strip_prefix('/') {
        rest = after;
        off = s.len() - rest.len();
        if rest.is_empty() {
            segments.push(Segment {
                text: Vec::new(),
                wild: true,
                multi: true,
            });

            break;
        }

        let end = rest.find('/').unwrap_or(rest.len());
        let (seg, tail) = rest.split_at_checked(end).unwrap_or((rest, ""));
        rest = tail;
        let Some(brace) = seg.find('{') else {
            let text = path_unescape(seg).map_or_else(|_| seg.as_bytes().to_vec(), |u| u.to_vec());
            segments.push(Segment::literal(text));

            continue;
        };
        if brace != 0 {
            return Err(at(
                off,
                "bad wildcard segment (must start with '{')".to_owned(),
            ));
        }
        let Some(name) = seg.strip_prefix('{').and_then(|n| n.strip_suffix('}')) else {
            return Err(at(
                off,
                "bad wildcard segment (must end with '}')".to_owned(),
            ));
        };
        if name == "$" {
            if !rest.is_empty() {
                return Err(at(off, "{$} not at end".to_owned()));
            }
            segments.push(Segment::literal("/"));

            break;
        }
        let (name, multi) = match name.strip_suffix("...") {
            Some(n) => (n, true),
            None => (name, false),
        };
        if multi && !rest.is_empty() {
            return Err(at(off, "{...} wildcard not at end".to_owned()));
        }
        if name.is_empty() {
            return Err(at(off, "empty wildcard".to_owned()));
        }
        if !valid_wildcard_name(name) {
            return Err(at(off, format!("bad wildcard name {}", quote(name))));
        }
        if names.contains(&name) {
            return Err(at(off, format!("duplicate wildcard name {}", quote(name))));
        }
        names.push(name);
        segments.push(Segment {
            text: name.as_bytes().to_vec(),
            wild: true,
            multi,
        });
    }

    Ok(Pattern {
        text: s.to_owned(),
        method: method.to_owned(),
        host: host.to_owned(),
        segments,
    })
}

fn compare_segments(a: &Segment, b: &Segment) -> Rel {
    match (a.multi, b.multi, a.wild, b.wild) {
        (true, true, ..) => Rel::Equivalent,
        (true, false, ..) => Rel::MoreGeneral,
        (false, true, ..) => Rel::MoreSpecific,
        (_, _, true, true) => Rel::Equivalent,
        (_, _, true, false) if b.text == b"/" => Rel::Disjoint,
        (_, _, true, false) => Rel::MoreGeneral,
        (_, _, false, true) if a.text == b"/" => Rel::Disjoint,
        (_, _, false, true) => Rel::MoreSpecific,
        _ if a.text == b.text => Rel::Equivalent,
        _ => Rel::Disjoint,
    }
}

impl Pattern {
    fn ends_multi(&self) -> bool {
        self.segments.last().is_some_and(|s| s.multi)
    }

    fn compare_methods(&self, other: &Self) -> Rel {
        match (self.method.as_str(), other.method.as_str()) {
            (a, b) if a == b => Rel::Equivalent,
            ("", _) | ("GET", "HEAD") => Rel::MoreGeneral,
            (_, "") | ("HEAD", "GET") => Rel::MoreSpecific,
            _ => Rel::Disjoint,
        }
    }

    fn compare_paths(&self, other: &Self) -> Rel {
        let (a, b) = (&self.segments, &other.segments);
        if a.len() != b.len() && !self.ends_multi() && !other.ends_multi() {
            return Rel::Disjoint;
        }

        let mut rel = Rel::Equivalent;
        for (x, y) in a.iter().zip(b) {
            rel = rel.combine(compare_segments(x, y));
            if rel == Rel::Disjoint {
                return rel;
            }
        }
        if a.len() == b.len() {
            rel
        } else if a.len() < b.len() && self.ends_multi() {
            rel.combine(Rel::MoreGeneral)
        } else if b.len() < a.len() && other.ends_multi() {
            rel.combine(Rel::MoreSpecific)
        } else {
            Rel::Disjoint
        }
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        if self.host != other.host {
            return false;
        }
        let methods = self.compare_methods(other);

        methods != Rel::Disjoint
            && matches!(
                methods.combine(self.compare_paths(other)),
                Rel::Equivalent | Rel::Overlaps
            )
    }
}

fn write_segment(out: &mut Vec<u8>, s: &Segment) {
    out.push(b'/');
    if !s.multi && s.text != b"/" {
        out.extend_from_slice(&s.text);
    }
}

/// Writes the segments of the longer pattern that are left.
fn write_rest(out: &mut Vec<u8>, a: &Pattern, b: &Pattern) {
    let n = a.segments.len().min(b.segments.len());
    for s in a.segments.iter().skip(n).chain(b.segments.iter().skip(n)) {
        write_segment(out, s);
    }
}

/// A path that both patterns match.
fn common_path(a: &Pattern, b: &Pattern) -> Vec<u8> {
    let mut out = Vec::new();
    for (x, y) in a.segments.iter().zip(&b.segments) {
        write_segment(&mut out, if x.wild { y } else { x });
    }
    write_rest(&mut out, a, b);

    out
}

/// A path that `a` matches and `b` doesn't.
fn difference_path(a: &Pattern, b: &Pattern) -> Vec<u8> {
    let mut out = Vec::new();
    for (x, y) in a.segments.iter().zip(&b.segments) {
        if x.multi {
            out.push(b'/');
            if !y.multi && y.text == b"/" {
                if x.text.is_empty() {
                    out.push(b'x');
                } else {
                    out.extend_from_slice(&x.text);
                }
            }

            return out;
        }
        if x.wild && !y.multi && !y.wild && x.text == y.text {
            out.push(b'/');
            out.extend_from_slice(&y.text);
            out.push(b'x');
        } else {
            write_segment(&mut out, x);
        }
    }
    write_rest(&mut out, a, b);

    out
}

fn describe_conflict(a: &Pattern, b: &Pattern) -> String {
    let methods = a.compare_methods(b);
    let paths = a.compare_paths(b);
    let (x, y) = (&a.text, &b.text);
    if methods.combine(paths) == Rel::Equivalent {
        return format!("{x} matches the same requests as {y}");
    }
    if paths == Rel::Overlaps {
        let q = |p: Vec<u8>| quote(p);

        return format!(
            "{x} and {y} both match some paths, like {}.\n\
             But neither is more specific than the other.\n\
             {x} matches {}, but {y} doesn't.\n\
             {y} matches {}, but {x} doesn't.",
            q(common_path(a, b)),
            q(difference_path(a, b)),
            q(difference_path(b, a)),
        );
    }
    match (methods, paths) {
        (Rel::MoreGeneral, Rel::MoreSpecific) => {
            format!("{x} matches more methods than {y}, but has a more specific path pattern")
        }
        (Rel::MoreSpecific, Rel::MoreGeneral) => {
            format!("{x} matches fewer methods than {y}, but has a more general path pattern")
        }
        _ => format!(
            "bug: unexpected way for two patterns {x} and {y} to conflict: methods {}, paths {}",
            methods.name(),
            paths.name()
        ),
    }
}

/// The place that Go names as the one that registered a pattern.  It is a
/// line of the Go source, without the directory of the build.
const LOCATION: &str = "internal/configmgr/http.go:105";

fn register(registered: &mut Vec<Pattern>, route: &[u8]) -> Result<(), String> {
    if route.is_empty() {
        return Err("http: invalid pattern".to_owned());
    }
    let route_text = agh_base::bytestring::lossy(route);
    let pat = parse(&route_text).map_err(|e| format!("parsing {}: {e}", quote(route)))?;

    // Go looks at the patterns that end with a multi wildcard first.
    let multis = registered.iter().filter(|p| p.ends_multi());
    let others = registered.iter().filter(|p| !p.ends_multi());
    if let Some(old) = multis.chain(others).find(|old| pat.conflicts_with(old)) {
        return Err(format!(
            "pattern {} (registered at {LOCATION}) conflicts with pattern {} (registered at {LOCATION}):\n{}",
            quote(&pat.text),
            quote(&old.text),
            describe_conflict(&pat, old)
        ));
    }
    registered.push(pat);

    Ok(())
}

/// Registers the routes one by one and returns the joined errors.
pub(crate) fn validate<T: AsRef<[u8]>>(routes: &[T]) -> Result<(), String> {
    let mut registered = Vec::new();
    let errors: Vec<String> = routes
        .iter()
        .enumerate()
        .filter_map(|(i, route)| {
            register(&mut registered, route.as_ref())
                .err()
                .map(|e| format!("route at index {i}: {}: {e}", quote(route.as_ref())))
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}
