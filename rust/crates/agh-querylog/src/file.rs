//! `qLogFile` and `qLogReader`: lines from the newest to the oldest, and the
//! binary search by time.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use agh_json::Time;

const MAX_ENTRY_SIZE: i64 = 16 * 1024;
const BUFFER_SIZE: i64 = 100 * MAX_ENTRY_SIZE;
const MAX_SEARCH_DEPTH: usize = 100;

#[derive(Debug)]
pub(crate) enum SeekError {
    NotFound,
    TooEarly,
    TooLate,
    Other,
}

struct LogFile {
    file: File,
    buffer: Vec<u8>,
    position: i64,
    buffer_start: i64,
}

/// A read at an offset.  Like `os.File.Read`, nothing to read is an error.
fn read_some(file: &File, buf: &mut [u8], offset: i64) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], offset as u64 + n as u64) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }

    Ok(n)
}

fn line_start(buf: &[u8], before: usize) -> usize {
    buf[..before]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1)
}

impl LogFile {
    fn len(&self) -> io::Result<i64> {
        Ok(self.file.metadata()?.len() as i64)
    }

    fn seek_start(&mut self) -> io::Result<()> {
        self.buffer.clear();
        self.position = (self.len()? - 1).max(0);

        Ok(())
    }

    /// The line that ends at the position, or `None` at the start of the file.
    fn read_next(&mut self) -> Option<Vec<u8>> {
        if self.position == 0 {
            return None;
        }
        let position = self.position;
        let mut relative = position - self.buffer_start;
        if self.buffer.is_empty() || (relative < MAX_ENTRY_SIZE && self.buffer_start != 0) {
            self.buffer_start = (position - BUFFER_SIZE).max(0);
            self.buffer.resize(BUFFER_SIZE as usize, 0);
            read_some(&self.file, &mut self.buffer, self.buffer_start).ok()?;
            relative = position - self.buffer_start;
        }
        let relative = relative as usize;
        let start = line_start(&self.buffer, relative);
        let line = self.buffer[start..relative].to_vec();
        let index = self.buffer_start + start as i64;
        self.position = if index == 0 { 0 } else { index - 1 };

        Some(line)
    }

    /// The line with the position in it, where it starts, and where the next
    /// one starts.
    fn probe(&self, position: i64) -> io::Result<(Vec<u8>, i64, i64)> {
        let (seek, relative) = if position > MAX_ENTRY_SIZE {
            (position - MAX_ENTRY_SIZE, MAX_ENTRY_SIZE as usize)
        } else {
            (0, position as usize)
        };
        let mut buf = vec![0; 2 * MAX_ENTRY_SIZE as usize];
        let len = read_some(&self.file, &mut buf, seek)?;
        let start = line_start(&buf, relative);
        let newline = buf[..len]
            .iter()
            .enumerate()
            .skip(relative)
            .find(|&(_, &b)| b == b'\n');
        let (end, next) = match newline {
            Some((i, _)) => (i, i as i64 + seek + 1),
            None => (len, len as i64 + seek),
        };

        Ok((
            buf[start..end.max(start)].to_vec(),
            start as i64 + seek,
            next,
        ))
    }

    fn seek_ts(&mut self, timestamp: i64) -> Result<(), SeekError> {
        self.buffer.clear();
        let size = self.len().map_err(|_| SeekError::Other)?;
        let (mut start, mut end, mut probe) = (0, size, size / 2);
        let mut last = -1;
        let mut depth = 0;
        loop {
            let (line, index, next) = self.probe(probe).map_err(|_| SeekError::Other)?;
            if index == last {
                return Err(if index == 0 {
                    SeekError::TooEarly
                } else {
                    SeekError::NotFound
                });
            }
            if index == size {
                return Err(SeekError::TooLate);
            }
            last = index;
            let ts = timestamp_of(&line);
            if ts == 0 {
                return Err(SeekError::Other);
            }
            if ts == timestamp {
                self.position = index + line.len() as i64;
                return Ok(());
            }
            if ts > timestamp {
                end = index;
            } else {
                start = next;
            }
            probe = start + (end - start) / 2;
            depth += 1;
            if depth >= MAX_SEARCH_DEPTH {
                return Err(SeekError::NotFound);
            }
        }
    }
}

/// `readJSONValue`; `prefix` is `"key":"`.
pub(crate) fn json_value<'a>(line: &'a [u8], prefix: &str) -> &'a [u8] {
    let Some(rest) = after(line, prefix) else {
        return &[];
    };

    rest.iter()
        .position(|&b| b == b'"')
        .map_or(&[], |i| &rest[..i])
}

/// `readJSONNumericValue`.
pub(crate) fn json_number<'a>(line: &'a [u8], prefix: &str) -> &'a [u8] {
    let Some(rest) = after(line, prefix) else {
        return &[];
    };

    rest.iter()
        .position(|&b| !b.is_ascii_digit() && b != b'.')
        .map_or(&[], |i| &rest[..i])
}

fn after<'a>(line: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    let at = line
        .windows(prefix.len())
        .position(|w| w == prefix.as_bytes())?;

    Some(&line[at + prefix.len()..])
}

/// `readQLogTimestamp`: 0 when there is none.
pub(crate) fn timestamp_of(line: &[u8]) -> i64 {
    let mut value = json_value(line, "\"T\":\"");
    if value.is_empty() {
        value = json_value(line, "\"Time\":\"");
    }

    Time::parse_rfc3339(value).map_or(0, |t| t.unix_nanos())
}

/// `qLogReader` over files from the oldest to the newest.
pub(crate) struct Reader {
    files: Vec<LogFile>,
    current: usize,
}

impl Reader {
    /// Opens the files that exist.
    pub(crate) fn open(paths: &[PathBuf]) -> io::Result<Self> {
        let mut files = Vec::new();
        for path in paths {
            match File::open(path) {
                Ok(file) => files.push(LogFile {
                    file,
                    buffer: Vec::new(),
                    position: 0,
                    buffer_start: 0,
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let current = files.len().saturating_sub(1);

        Ok(Self { files, current })
    }

    pub(crate) fn seek_start(&mut self) -> Result<(), SeekError> {
        self.current = self.files.len().saturating_sub(1);
        match self.files.get_mut(self.current) {
            Some(f) => f.seek_start().map_err(|_| SeekError::Other),
            None => Ok(()),
        }
    }

    pub(crate) fn seek_ts(&mut self, timestamp: i64) -> Result<(), SeekError> {
        let mut result = Ok(());
        for i in (0..self.files.len()).rev() {
            match self.files[i].seek_ts(timestamp) {
                Ok(()) => {
                    self.current = i;
                    return Ok(());
                }
                Err(SeekError::TooEarly) => result = Err(SeekError::NotFound),
                Err(SeekError::TooLate) => return self.seek_start(),
                Err(e) => return Err(e),
            }
        }

        result
    }

    /// The next older line, or `None` when there are no more.
    pub(crate) fn read_next(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(line) = self.files.get_mut(self.current)?.read_next() {
                return Some(line);
            }
            self.current = self.current.checked_sub(1)?;
            self.files[self.current].seek_start().ok()?;
        }
    }
}

/// The tests of `qlogfile_internal_test.go` and `qlogreader_internal_test.go`.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const SECOND: i64 = 1_000_000_000;
    /// `2020-02-18T19:36:35.920973Z`.
    const BASE: i64 = 1_582_054_595_920_973_000;

    /// Files from the oldest, one line a second across all of them.
    fn files(name: &str, count: usize, lines: usize) -> Vec<PathBuf> {
        // Each file has the same times, as `prepareTestFiles`.
        (0..count)
            .map(|file| {
                let path = std::env::temp_dir()
                    .join(format!("agh-qlog-{name}-{}-{file}", std::process::id()));
                let data: String = (1..=lines)
                    .map(|i| {
                        let t = Time::from_unix_nanos(BASE + i as i64 * SECOND);
                        format!(
                            "{{\"IP\":\"0.0.0.{i}\",\"T\":\"{}\",\"QH\":\"example.org\",\"Result\":{{}},\"Elapsed\":0}}\n",
                            t.to_rfc3339_nano()
                        )
                    })
                    .collect();
                std::fs::write(&path, data).unwrap();

                path
            })
            .collect()
    }

    fn reader(paths: &[PathBuf]) -> Reader {
        let reader = Reader::open(paths).unwrap();
        for path in paths {
            std::fs::remove_file(path).unwrap();
        }

        reader
    }

    fn read_all(r: &mut Reader) -> usize {
        std::iter::from_fn(|| r.read_next()).count()
    }

    #[test]
    fn reads_every_line_of_every_file() {
        for (count, lines) in [(0, 0), (1, 0), (1, 10), (1, 50_000), (5, 10_000)] {
            let mut r = reader(&files(&format!("all{count}-{lines}"), count, lines));
            r.seek_start().unwrap();

            assert_eq!(read_all(&mut r), count * lines);
            assert!(r.read_next().is_none());
        }
    }

    #[test]
    fn seeks_to_a_line_by_its_time() {
        for lines in [10, 10_000] {
            let mut r = reader(&files(&format!("seek{lines}"), 1, lines));
            for i in [1, 2, lines - 2, lines] {
                r.seek_ts(BASE + i as i64 * SECOND).unwrap();
                let line = r.read_next().unwrap();

                assert_eq!(timestamp_of(&line), BASE + i as i64 * SECOND);
            }
        }
    }

    #[test]
    fn reports_where_a_missing_time_is() {
        let mut r = reader(&files("missing", 2, 10_000));
        let middle = BASE + 5_000 * SECOND;

        assert!(matches!(r.seek_ts(123), Err(SeekError::NotFound)));
        assert!(matches!(r.seek_ts(middle - 1), Err(SeekError::NotFound)));
        // Later than every line is the start.
        r.seek_ts(BASE + 100_000 * SECOND).unwrap();
        assert_eq!(read_all(&mut r), 20_000);

        let mut one = reader(&files("edges", 1, 3));
        let file = &mut one.files[0];
        file.seek_ts(BASE + 2 * SECOND).unwrap();
        assert!(matches!(
            file.seek_ts(BASE + 4 * SECOND),
            Err(SeekError::TooLate)
        ));
        assert!(matches!(file.seek_ts(BASE), Err(SeekError::TooEarly)));
    }
}
