//! Rule lists, `internal/filtering/rulelist`.

mod engine;
mod filter;
mod parser;

pub use engine::{DefaultStorage, DefaultStorageConfig, Engine, StorageClosed, TextEngine};
pub use filter::{Filter, FilterConfig};
pub use parser::{ParseError, ParseResult, Parser, parse_reader};

use std::fmt;

/// The default maximum size of a rule list, 256 MiB.
pub const DEFAULT_MAX_RULE_LIST_SIZE: u64 = 256 << 20;

/// The unique ID of a filter list, a version 7 UUID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Uid(pub [u8; 16]);

impl Uid {
    /// A new random UID.
    pub fn new() -> Result<Self, agh_base::Error> {
        let mut b = [0; 16];
        getrandom::fill(&mut b[6..])
            .map_err(|err| agh_base::Error::msg(format!("generating uid: {err}")))?;
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        b[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
        b[6] = (b[6] & 0x0f) | 0x70;
        b[8] = (b[8] & 0x3f) | 0x80;

        Ok(Self(b))
    }

    /// Parses the forms that Go's `uuid.Parse` accepts.
    pub fn parse(s: &str) -> Option<Self> {
        let s = match s.len() {
            36 | 32 => s,
            38 => s.strip_prefix('{')?.strip_suffix('}')?,
            45 => s
                .get(..9)
                .filter(|p| p.eq_ignore_ascii_case("urn:uuid:"))
                .and_then(|_| s.get(9..))?,
            _ => return None,
        };
        let digits: Vec<u8> = if s.len() == 36 {
            if [8, 13, 18, 23].iter().any(|&i| s.as_bytes()[i] != b'-') {
                return None;
            }
            s.bytes().filter(|&b| b != b'-').collect()
        } else {
            s.bytes().collect()
        };
        let (pairs, rest) = digits.as_chunks::<2>();
        if pairs.len() != 16 || !rest.is_empty() {
            return None;
        }

        let mut uid = [0; 16];
        for (out, [hi, lo]) in uid.iter_mut().zip(pairs) {
            let digit = |b: u8| char::from(b).to_digit(16);
            *out = (digit(*hi)? * 16 + digit(*lo)?) as u8;
        }

        Some(Self(uid))
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }

        Ok(())
    }
}
