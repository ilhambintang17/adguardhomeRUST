//! Parsing of the data of an HTTP response with a size limit,
//! `ioutil.LimitReader` and `rulelist.Parser`.

use std::io::Write;

use crate::http::HttpBody;
use crate::rulelist::{ParseError, ParseResult, Parser};

/// Parses the body into `dst`.  A body over `max_size` bytes is an error after
/// the data up to the limit.
pub(crate) async fn parse_body(
    body: &mut dyn HttpBody,
    max_size: u64,
    dst: &mut (dyn Write + Send),
) -> Result<ParseResult, ParseError> {
    let mut parser = Parser::new();
    let mut left = max_size;
    let read_err = loop {
        match body.chunk().await {
            Ok(None) => break None,
            Ok(Some(chunk)) => {
                let len = chunk.len() as u64;
                if len > left {
                    parser.push(&chunk[..left as usize], dst)?;
                    break Some(format!("cannot read more than {max_size} bytes"));
                }
                left -= len;
                parser.push(&chunk, dst)?;
            }
            Err(err) => break Some(err.to_string()),
        }
    };

    parser.finish(read_err, dst)
}
