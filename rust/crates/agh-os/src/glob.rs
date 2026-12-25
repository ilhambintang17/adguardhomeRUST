//! File name patterns, a port of Go's `path.Match` and `fs.Glob`.

use std::path::Path;

use agh_base::Sentinel;
use agh_base::bytestring::decode_rune;

/// The error about a malformed pattern, `path.ErrBadPattern`.
pub const ERR_BAD_PATTERN: Sentinel = Sentinel::new("syntax error in pattern");

/// Reports whether `name` as a whole matches the shell pattern.  `*` and `?`
/// don't match a slash.
pub fn match_pattern(
    pattern: impl AsRef<[u8]>,
    name: impl AsRef<[u8]>,
) -> Result<bool, Sentinel> {
    let mut pattern = pattern.as_ref();
    let mut name = name.as_ref();

    'chunks: while !pattern.is_empty() {
        let (has_star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if has_star && chunk.is_empty() {
            return Ok(!name.contains(&b'/'));
        }

        // The last chunk must match up to the end of the name.
        let is_enough = |left: &[u8]| left.is_empty() || !rest.is_empty();

        if let Some(left) = match_chunk(chunk, name)?
            && is_enough(left)
        {
            name = left;

            continue;
        }

        if has_star {
            let mut left = name;
            while let Some((b, after)) = left.split_first()
                && *b != b'/'
            {
                left = after;
                if let Some(after) = match_chunk(chunk, left)?
                    && is_enough(after)
                {
                    name = after;

                    continue 'chunks;
                }
            }
        }

        // Check the rest of the pattern, since errors in it are always reported.
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            match_chunk(chunk, b"")?;
        }

        return Ok(false);
    }

    Ok(name.is_empty())
}

/// Splits off the part of the pattern up to the next star.  Also reports whether
/// there are stars before that part.
fn scan_chunk(pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let stars = pattern.iter().take_while(|b| **b == b'*').count();
    let pattern = &pattern[stars..];

    let mut in_class = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'*' if !in_class => break,
            _ => {}
        }

        i += 1;
    }

    let (chunk, rest) = pattern.split_at(i.min(pattern.len()));

    (stars > 0, chunk, rest)
}

/// Matches a part of a pattern without stars against the beginning of `s`, and
/// returns what remains of `s`.  The whole chunk is checked even if it doesn't
/// match.
fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> Result<Option<&'a [u8]>, Sentinel> {
    let mut failed = false;
    while let Some(&first) = chunk.first() {
        failed |= s.is_empty();
        match first {
            b'[' => {
                let mut c = '\0';
                if !failed {
                    let (decoded, width) = decode_rune(s);
                    c = decoded;
                    s = &s[width..];
                }

                let (is_match, rest) = match_class(&chunk[1..], c)?;
                chunk = rest;
                failed |= !is_match;

                continue;
            }
            b'?' => {
                if !failed {
                    failed = s[0] == b'/';
                    s = &s[decode_rune(s).1..];
                }
                chunk = &chunk[1..];

                continue;
            }
            b'\\' => chunk = &chunk[1..],
            _ => {}
        }

        let (&literal, rest) = chunk.split_first().ok_or(ERR_BAD_PATTERN)?;
        chunk = rest;
        if !failed {
            failed = literal != s[0];
            s = &s[1..];
        }
    }

    Ok((!failed).then_some(s))
}

/// Matches a rune against a character class, whose opening bracket is already
/// cut off, and returns the rest of the chunk.
fn match_class(chunk: &[u8], c: char) -> Result<(bool, &[u8]), Sentinel> {
    let (is_negated, mut chunk) = match chunk.strip_prefix(b"^") {
        Some(rest) => (true, rest),
        None => (false, chunk),
    };

    let mut is_match = false;
    let mut is_first = true;
    loop {
        if !is_first && let Some(rest) = chunk.strip_prefix(b"]") {
            return Ok((is_match != is_negated, rest));
        }

        let (low, rest) = class_char(chunk)?;
        chunk = rest;
        let mut high = low;
        if let Some(rest) = chunk.strip_prefix(b"-") {
            (high, chunk) = class_char(rest)?;
        }

        is_match |= (low..=high).contains(&c);
        is_first = false;
    }
}

/// Splits off a character of a class, which may be escaped.  Something must
/// follow it.
fn class_char(chunk: &[u8]) -> Result<(char, &[u8]), Sentinel> {
    let chunk = match chunk.first() {
        None | Some(b'-' | b']') => return Err(ERR_BAD_PATTERN),
        Some(b'\\') => &chunk[1..],
        Some(_) => chunk,
    };

    let (c, width) = decode_rune(chunk);
    let rest = &chunk[width..];
    if rest.is_empty() || (c == char::REPLACEMENT_CHARACTER && width == 1) {
        return Err(ERR_BAD_PATTERN);
    }

    Ok((c, rest))
}

/// Returns the paths under `root` that match the pattern.  The pattern and the
/// results are relative to `root`, with slashes.  Errors of the file system are
/// ignored.
pub fn glob(root: &Path, pattern: &str) -> Result<Vec<String>, Sentinel> {
    match_pattern(pattern, "")?;

    if !has_meta(pattern) {
        let exists = is_valid_path(pattern) && root.join(pattern).metadata().is_ok();

        return Ok(exists.then(|| pattern.to_owned()).into_iter().collect());
    }

    let (dir, file) = match pattern.rsplit_once('/') {
        Some((dir, file)) => (dir, file),
        None => (".", pattern),
    };

    let dirs = if has_meta(dir) {
        glob(root, dir)?
    } else {
        vec![dir.to_owned()]
    };

    let mut matches = Vec::new();
    for dir in dirs {
        glob_dir(root, &dir, file, &mut matches)?;
    }

    Ok(matches)
}

/// Adds the files from `dir` that match the pattern to `matches`.
fn glob_dir(
    root: &Path,
    dir: &str,
    pattern: &str,
    matches: &mut Vec<String>,
) -> Result<(), Sentinel> {
    if !is_valid_path(dir) {
        return Ok(());
    }

    let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
        return Ok(());
    };

    // Names that aren't UTF-8 are not valid paths in the original.
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    names.sort_unstable();

    for name in names {
        if match_pattern(pattern, &name)? {
            matches.push(match dir {
                "." => name,
                dir => format!("{dir}/{name}"),
            });
        }
    }

    Ok(())
}

fn has_meta(pattern: &str) -> bool {
    pattern.contains(['*', '?', '[', '\\'])
}

/// Reports whether a relative path has no unnecessary parts, `fs.ValidPath`.
fn is_valid_path(path: &str) -> bool {
    path == "." || path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}
