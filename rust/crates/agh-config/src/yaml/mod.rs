//! The part of `go.yaml.in/yaml/v4` that AdGuard Home uses: `Unmarshal` with
//! its error texts and an `Encoder` with an indent of two spaces.
//!
//! Every stage is a port of the Go code, which differs from libyaml in what it
//! accepts and in the lines of its errors.

mod compose;
mod construct;
mod emit;
mod parser;
mod reader;
mod resolve;
mod scanner;
pub(crate) mod time;
mod value;

pub(crate) use construct::{Construction, Constructor, Target, unmarshal};
pub(crate) use emit::{Out, encode};
pub(crate) use resolve::Resolved;
pub(crate) use value::{RootMap, Value, type_name as value_type_name};

/// Longest nesting of collections that the decoder accepts.
pub(crate) const MAX_DEPTH: usize = 10_000;

/// Nesting that any thread of the program has the stack for.
const INLINE_DEPTH: usize = 32;
/// Stack for one level of nesting, with room to spare in a debug build.
const LEVEL_STACK: usize = 8 << 10;
/// The largest stack of a goroutine.
const MAX_STACK: usize = 1 << 30;

/// Runs `f`, which recurses over the values of the document `input`, where the
/// stack is large enough for them.  Go grows its stacks as needed, so it takes
/// documents that would overflow a thread of the usual size.
pub(crate) fn with_stack<T: Send>(input: &[u8], f: impl FnOnce() -> T + Send) -> Result<T, String> {
    // A document that doesn't compose is never recursed over.
    let depth = compose::compose(input).map_or(0, |doc| {
        // A walk that meets an alias of its ancestor goes down once more.
        doc.height.saturating_mul(1 + doc.cycles.min(4))
    });
    if depth <= INLINE_DEPTH {
        return Ok(f());
    }
    // The migrations add a few levels.
    let size = (depth.saturating_add(64))
        .checked_mul(LEVEL_STACK)
        .filter(|&size| size <= MAX_STACK)
        .ok_or_else(|| format!("yaml: exceeded max depth of {MAX_DEPTH}"))?;

    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .stack_size(size)
            .spawn_scoped(scope, f)
            .map_err(|e| format!("yaml: starting a thread for a deep document: {e}"))?;

        Ok(thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}
