//! Parsing of the data of an HTTP response with a size limit,
//! `ioutil.LimitReader` and `rulelist.Parser`.

use std::io::Write;

use crate::http::HttpBody;
use crate::rulelist::{ParseError, ParseResult, Parser};

/// Parses the body into `dst`.  A body of `max_size` bytes or more is an error
/// after the data up to the limit, as with `ioutil.LimitReader` of golibs, which
/// fails on the first read after the limit, even at the end of the data.
pub(crate) async fn parse_body(
    body: &mut dyn HttpBody,
    max_size: u64,
    dst: &mut (dyn Write + Send),
) -> Result<ParseResult, ParseError> {
    let mut parser = Parser::new();
    let mut left = max_size;
    let read_err = loop {
        if left == 0 {
            break Some(format!("cannot read more than {max_size} bytes"));
        }
        match body.chunk().await {
            Ok(None) => break None,
            Ok(Some(chunk)) => {
                let len = (chunk.len() as u64).min(left);
                left -= len;
                parser.push(&chunk[..len as usize], dst)?;
            }
            Err(err) => break Some(err.to_string()),
        }
    };

    parser.finish(read_err, dst)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! The differential tests of the parser against
    //! `rust/oracle/filtering/parser`.

    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::http::HttpFuture;

    struct Chunks(VecDeque<Vec<u8>>);

    impl HttpBody for Chunks {
        fn chunk(&mut self) -> HttpFuture<'_, Option<Vec<u8>>> {
            let chunk = self.0.pop_front();

            Box::pin(async move { Ok(chunk) })
        }
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;

            (self.0 % n as u64) as usize
        }
    }

    struct Oracle {
        child: Child,
        input: Option<ChildStdin>,
        output: BufReader<ChildStdout>,
    }

    impl Oracle {
        fn start() -> Self {
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
            let mut child = Command::new("go")
                .current_dir(root)
                .args(["run", "./rust/oracle/filtering/parser"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let input = child.stdin.take();
            let output = BufReader::new(child.stdout.take().unwrap());

            Self {
                child,
                input,
                output,
            }
        }
    }

    impl Drop for Oracle {
        fn drop(&mut self) {
            self.input = None;
            let _ = self.child.wait();
        }
    }

    fn hex(b: &[u8]) -> String {
        if b.is_empty() {
            return "-".into();
        }

        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parses the data in random chunks and returns a line in the format of
    /// the oracle.
    fn parse(data: &[u8], limit: u64, random: &mut Random) -> String {
        let mut chunks = VecDeque::new();
        let mut rest = data;
        while !rest.is_empty() {
            let max = [4, 80, 5000, 70_000][random.below(4)];
            let n = (random.below(max) + 1).min(rest.len());
            chunks.push_back(rest[..n].to_vec());
            rest = &rest[n..];
        }

        let mut dst = Vec::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let res = runtime.block_on(parse_body(&mut Chunks(chunks), limit, &mut dst));
        let (res, err) = match res {
            Ok(res) => (res, String::new()),
            // The counts of a failed parse aren't used.
            Err(err) => (ParseResult::default(), err.to_string()),
        };

        format!(
            "{} {} {} {} {} {}\n",
            res.rules_count,
            res.bytes_written,
            res.checksum,
            hex(res.title.as_bytes()),
            hex(&dst),
            hex(err.as_bytes()),
        )
    }

    const PARTS: &[&[u8]] = &[
        b"\n",
        b"\n",
        b"\n",
        b"\r\n",
        b"\r",
        b" ",
        b"\t",
        b"\x0b",
        b"\x0c",
        b"!",
        b"! Title: ",
        b"! Title:",
        b" Title: ",
        b"#",
        b"<html",
        b"<HTML>",
        b"<!DOCTYPE",
        b"<!doctype html>",
        b"<htm",
        b"||example.org^",
        b"0.0.0.0 host",
        b"name",
        b"\x00",
        b"\x01",
        b"\x1b",
        b"\x1f",
        b"\x7f",
        b"\x80",
        b"\xc2",
        b"\xc2\x85",
        b"\xc2\xa0",
        b"\xe2\x80\x83",
        b"\xe2\x80\x8c",
        b"\xe3\x80\x80",
        b"\xff",
        b"\xc5\xbf",
    ];

    fn input(random: &mut Random) -> Vec<u8> {
        let mut data = Vec::new();
        for _ in 0..random.below(30) {
            match random.below(40) {
                0 => data.push(random.below(256) as u8),
                1 if random.below(20) == 0 => {
                    let len = 65_530 + random.below(12);
                    data.resize(data.len() + len, b'a');
                }
                _ => data.extend_from_slice(PARTS[random.below(PARTS.len())]),
            }
        }

        data
    }

    fn compare(oracle: &mut Oracle, data: &[u8], limit: u64, random: &mut Random) {
        use std::io::Write as _;

        let request = format!("{limit} {}\n", hex(data));
        oracle
            .input
            .as_mut()
            .unwrap()
            .write_all(request.as_bytes())
            .unwrap();
        let mut want = String::new();
        oracle.output.read_line(&mut want).unwrap();
        let got = parse(data, limit, random);
        let want = lossy_title(&want);
        assert!(
            got == want,
            "parser mismatch for limit {limit}, data {:?}\ngot  {got:.600}\nwant {want:.600}",
            String::from_utf8_lossy(&data[..data.len().min(600)]),
        );
    }

    /// Titles are strings in Rust, so invalid UTF-8 in them is replaced, as
    /// Go does when it encodes a list name.
    fn lossy_title(line: &str) -> String {
        let mut fields: Vec<String> = line.split(' ').map(str::to_owned).collect();
        if let Some(title) = fields.get_mut(3)
            && title != "-"
        {
            let bytes: Vec<u8> = (0..title.len() / 2)
                .map(|i| u8::from_str_radix(&title[i * 2..i * 2 + 2], 16).unwrap())
                .collect();
            *title = hex(String::from_utf8_lossy(&bytes).as_bytes());
        }

        fields.join(" ")
    }

    const FIXED: &[&[u8]] = &[
        b"",
        b"<!DOCTYPE html>\n",
        b"# Comment 1\n! Comment 2\n",
        b"||blocked.example^\n<!DOCTYPE html>\n",
        b"! Title:  Test Title \n! Title: Bad\n||blocked.example^\n",
        b"||cosmetic.example## :has-text(/\xe2\x80\x8c/i)\n",
        b"! Title:  Test Title \n||blocked.example^\n>>>\x7f<<<",
        b"  \x00",
        b"! Title: \n! Title: second\n",
        b"! Title:    \n! Title: second\n",
        b"<html",
        b"\n\n<html",
        b"a\n<html",
        b"! Title: \xc5\xbf\xff",
    ];

    #[test]
    fn fixed_parser_inputs_match_go() {
        let mut oracle = Oracle::start();
        let mut random = Random(7);
        for data in FIXED {
            for limit in [0, 1, 5, 20, 1 << 30] {
                compare(&mut oracle, data, limit, &mut random);
            }
        }
        for len in [1023, 1024, 1025, 65_534, 65_535, 65_536, 65_537] {
            for end in [&b""[..], b"\n", b"\r\n", b"\nb\n"] {
                let mut data = vec![b'a'; len];
                data.extend_from_slice(end);
                for limit in [1 << 30, len as u64 - 1, len as u64, len as u64 + 1] {
                    compare(&mut oracle, &data, limit, &mut random);
                }
            }
        }
    }

    #[test]
    fn differential_parser_fuzz() {
        let seconds: u64 = std::env::var("AGH_FUZZ_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2);
        let seed: u64 = std::env::var("AGH_FUZZ_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64
            })
            .max(1);
        let mut random = Random(seed);
        let mut oracle = Oracle::start();
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut cases = 0u64;
        while Instant::now() < deadline {
            let data = input(&mut random);
            let limit = match random.below(4) {
                0 => random.below(data.len() + 2) as u64,
                _ => 1 << 30,
            };
            compare(&mut oracle, &data, limit, &mut random);
            cases += 1;
        }
        eprintln!("parser differential fuzz: {cases} cases, seed={seed}");
    }
}
