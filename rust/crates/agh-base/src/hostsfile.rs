//! Hosts file parser and storage, golibs `hostsfile`.

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Display};
use std::hash::Hash;
use std::io::{ErrorKind, Read};

use crate::error::{Error, Sentinel};
use crate::lower::to_lower;
use crate::netip::Addr;
use crate::netutil::validate_domain_name;

/// Maximum token size for [`parse`], matching Go's `bufio.MaxScanTokenSize`.
pub const MAX_SCAN_TOKEN_SIZE: usize = 64 * 1024;

/// Initial buffer size matching Go `bufio.Scanner`'s `startBufSize`.
const START_BUF_SIZE: usize = 4096;

/// Line is empty or contains only spaces and comments, `hostsfile.ErrEmptyLine`.
pub const ERR_EMPTY_LINE: Sentinel = Sentinel::new("line is empty");

/// Record has an IP without any hostnames, `hostsfile.ErrNoHosts`.
pub const ERR_NO_HOSTS: Sentinel = Sentinel::new("no hostnames");

/// Returns default paths to system hosts files on Unix,
/// `hostsfile.DefaultHostsPaths`.
pub fn default_hosts_paths() -> &'static [&'static str] {
    &["etc/hosts"]
}

/// An error at a specific 1-based line number, `hostsfile.LineError`.
#[derive(Clone, Debug)]
pub struct LineError {
    /// 1-based line number.
    pub line: usize,
    err: Error,
}

impl LineError {
    /// The underlying error, `LineError.Unwrap`.
    pub fn unwrap_err(&self) -> &Error {
        &self.err
    }
}

impl Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.err)
    }
}

impl std::error::Error for LineError {}

/// A single hosts file record, `hostsfile.Record`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// IP address of the record.
    pub addr: Addr,
    /// Name of the source hosts file.
    pub source: String,
    /// Hostnames mapped to [`Record::addr`].
    pub names: Vec<String>,
}

fn is_host_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn trim_host_spaces(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first()
        && is_host_space(b)
    {
        s = &s[1..];
    }
    while let Some(&b) = s.last()
        && is_host_space(b)
    {
        s = &s[..s.len() - 1];
    }

    s
}

fn trim_left_host_spaces(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first()
        && is_host_space(b)
    {
        s = &s[1..];
    }

    s
}

fn cut_field(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&b| is_host_space(b)) {
        Some(i) => (&data[..i], trim_left_host_spaces(&data[i..])),
        None => (data, &[]),
    }
}

impl Record {
    /// Parses a single hosts file line, `Record.UnmarshalText`.
    pub fn unmarshal_text(&mut self, data: impl AsRef<[u8]>) -> Result<(), Error> {
        let mut data = data.as_ref();
        if let Some(comm) = data.iter().position(|&b| b == b'#') {
            data = &data[..comm];
        }

        let (field, mut hosts) = cut_field(trim_host_spaces(data));
        if field.is_empty() {
            return Err(ERR_EMPTY_LINE.into());
        } else if hosts.is_empty() {
            return Err(ERR_NO_HOSTS.into());
        }

        self.addr = Addr::from_text(field)?;

        let mut n = 0;
        let mut err = None;
        let mut scan = hosts;
        while !scan.is_empty() {
            let (f, tail) = cut_field(scan);
            if let Err(e) = validate_domain_name(f) {
                err = Some(e.context(format!("name at index {n}")));
                break;
            }
            n += 1;
            scan = tail;
        }

        let mut names = Vec::with_capacity(n);
        for _ in 0..n {
            let (f, tail) = cut_field(hosts);
            // Validated domain names are ASCII, hence valid UTF-8.
            if let Ok(s) = std::str::from_utf8(f) {
                names.push(s.to_owned());
            }
            hosts = tail;
        }
        self.names = names;

        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Formats the record as a hosts file line, `Record.MarshalText`.
    pub fn to_text(&self) -> Vec<u8> {
        let mut out = self.addr.to_text().into_bytes();
        for name in &self.names {
            out.push(b' ');
            out.extend_from_slice(name.as_bytes());
        }

        out
    }
}

/// Receives parsed hosts file records, covering both `hostsfile.Set` and
/// `hostsfile.HandleSet`.
pub trait Set {
    /// Adds a valid record, `Set.Add`.
    fn add(&mut self, rec: Record);

    /// Handles an invalid line.  By default returns `Err(err)` so [`parse`]
    /// collects line errors like Go when a `Set` does not implement `HandleSet`.
    fn handle_invalid(&mut self, _src_name: &str, _data: &[u8], err: Error) -> Result<(), Error> {
        Err(err)
    }
}

/// A [`Set`] that discards all records, `hostsfile.DiscardSet`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardSet;

impl Set for DiscardSet {
    fn add(&mut self, _rec: Record) {}
}

/// A functional [`Set`], `hostsfile.FuncSet`.
pub struct FuncSet<F>(pub F);

impl<F: FnMut(Record)> Set for FuncSet<F> {
    fn add(&mut self, rec: Record) {
        (self.0)(rec);
    }
}

impl Set for Vec<Record> {
    fn add(&mut self, rec: Record) {
        self.push(rec);
    }
}

fn drop_cr(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\r").unwrap_or(data)
}

/// Reads and parses a hosts file line by line using Go's 64 KiB
/// `bufio.Scanner` limit, `hostsfile.Parse`.
pub fn parse(dst: &mut impl Set, src: impl Read) -> Result<(), Error> {
    parse_named(dst, "", src)
}

/// Like [`parse`], setting [`Record::source`] and passing `src_name` to
/// [`Set::handle_invalid`], corresponding to a `hostsfile.NamedReader`.
pub fn parse_named(dst: &mut impl Set, src_name: &str, mut src: impl Read) -> Result<(), Error> {
    let mut buf = vec![0_u8; START_BUF_SIZE];
    let mut start = 0;
    let mut end = 0;
    let mut eof = false;
    let mut line_num = 0_usize;
    let mut errs = Vec::new();

    loop {
        if end > start || eof {
            if let Some(rel) = buf[start..end].iter().position(|&b| b == b'\n') {
                let line = drop_cr(&buf[start..start + rel]);
                process_line(dst, src_name, &mut line_num, line, &mut errs);
                start += rel + 1;
                continue;
            }
            if eof {
                if start < end {
                    let line = drop_cr(&buf[start..end]);
                    process_line(dst, src_name, &mut line_num, line, &mut errs);
                }
                break;
            }
        }

        if start > 0 && (end == buf.len() || start > buf.len() / 2) {
            buf.copy_within(start..end, 0);
            end -= start;
            start = 0;
        }
        if end == buf.len() {
            if buf.len() >= MAX_SCAN_TOKEN_SIZE {
                return Err(Error::msg("scanning: bufio.Scanner: token too long"));
            }
            let new_size = (buf.len() * 2).min(MAX_SCAN_TOKEN_SIZE);
            buf.resize(new_size, 0);
        }

        loop {
            match src.read(&mut buf[end..]) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    end += n;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::new(e).context("scanning")),
            }
        }
    }

    if let Some(joined) = Error::join(errs) {
        return Err(joined.context("parsing"));
    }

    Ok(())
}

fn process_line(
    dst: &mut impl Set,
    src_name: &str,
    line_num: &mut usize,
    line: &[u8],
    errs: &mut Vec<Error>,
) {
    *line_num += 1;
    let mut rec = Record {
        source: src_name.to_owned(),
        ..Record::default()
    };
    match rec.unmarshal_text(line) {
        Ok(()) => dst.add(rec),
        Err(e) => {
            let line_err = Error::new_wrapping(
                LineError {
                    line: *line_num,
                    err: e.clone(),
                },
                e,
            );
            if let Err(collected) = dst.handle_invalid(src_name, line, line_err) {
                errs.push(collected);
            }
        }
    }
}

/// Indexes hosts file records, `hostsfile.Storage`.
pub trait Storage {
    /// Returns the hostnames for `addr` in original case and adding order.
    fn by_addr(&self, addr: Addr) -> &[String];

    /// Returns the addresses for `name` (matched case-insensitively) in original
    /// adding order.
    fn by_name(&self, name: &str) -> &[Addr];
}

#[derive(Clone, Debug)]
struct OrderedSet<K: Hash + Eq, V> {
    set: HashSet<K>,
    vals: Vec<V>,
}

impl<K: Hash + Eq, V> Default for OrderedSet<K, V> {
    fn default() -> Self {
        Self {
            set: HashSet::new(),
            vals: Vec::new(),
        }
    }
}

impl<K: Hash + Eq, V> OrderedSet<K, V> {
    fn add(&mut self, key: K, val: V) {
        if self.set.insert(key) {
            self.vals.push(val);
        }
    }
}

/// Deduplicating hosts file storage, `hostsfile.DefaultStorage`.
#[derive(Clone, Debug, Default)]
pub struct DefaultStorage {
    names: HashMap<Addr, OrderedSet<String, String>>,
    addrs: HashMap<String, OrderedSet<Addr, Addr>>,
}

impl PartialEq for DefaultStorage {
    fn eq(&self, other: &Self) -> bool {
        if self.names.len() != other.names.len() || self.addrs.len() != other.addrs.len() {
            return false;
        }

        self.names.iter().all(|(addr, names)| {
            other
                .names
                .get(addr)
                .is_some_and(|other_names| names.vals == other_names.vals)
        })
    }
}

impl Eq for DefaultStorage {}

impl DefaultStorage {
    /// Creates an empty storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses all `readers` into a new storage, `hostsfile.NewDefaultStorage`.
    pub fn from_readers<R: Read>(readers: impl IntoIterator<Item = R>) -> Result<Self, Error> {
        Self::from_named_readers(readers.into_iter().map(|r| ("", r)))
    }

    /// Parses named readers into a new storage.
    pub fn from_named_readers<'a, R: Read>(
        readers: impl IntoIterator<Item = (&'a str, R)>,
    ) -> Result<Self, Error> {
        let mut storage = Self::new();
        for (i, (src_name, r)) in readers.into_iter().enumerate() {
            if let Err(err) = parse_named(&mut storage, src_name, r) {
                return Err(err.context(format!("reader at index {i}")));
            }
        }

        Ok(storage)
    }

    /// Adds a record directly, `DefaultStorage.Add`.
    pub fn add(&mut self, rec: Record) {
        let names = self.names.entry(rec.addr).or_default();
        for name in rec.names {
            let lowered = to_lower(&name).into_owned();
            names.add(lowered.clone(), name);
            self.addrs
                .entry(lowered)
                .or_default()
                .add(rec.addr, rec.addr);
        }
    }

    /// Handles an invalid line, `DefaultStorage.HandleInvalid`.
    pub fn handle_invalid(&mut self, _src_name: &str, _data: &[u8], _err: Error) {}

    /// Iterates over all addresses and their names in unspecified order.
    pub fn range_names(&self, mut f: impl FnMut(Addr, &[String]) -> bool) {
        for (&addr, names) in &self.names {
            if !f(addr, &names.vals) {
                break;
            }
        }
    }

    /// Iterates over all lowercased hostnames and their addresses in unspecified
    /// order.
    pub fn range_addrs(&self, mut f: impl FnMut(&str, &[Addr]) -> bool) {
        for (host, addrs) in &self.addrs {
            if !f(host, &addrs.vals) {
                break;
            }
        }
    }
}

impl Set for DefaultStorage {
    fn add(&mut self, rec: Record) {
        Self::add(self, rec);
    }

    fn handle_invalid(&mut self, src_name: &str, data: &[u8], err: Error) -> Result<(), Error> {
        Self::handle_invalid(self, src_name, data, err);
        Ok(())
    }
}

impl Storage for DefaultStorage {
    fn by_addr(&self, addr: Addr) -> &[String] {
        self.names.get(&addr).map_or(&[], |s| &s.vals)
    }

    fn by_name(&self, name: &str) -> &[Addr] {
        let lowered = to_lower(name);
        self.addrs.get(lowered.as_ref()).map_or(&[], |s| &s.vals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // From golibs/hostsfile/record_test.go.
    #[test]
    fn record_unmarshal_and_marshal_like_go() {
        let ip4 = Addr::from_4([1, 2, 3, 4]);
        let cases: &[(&str, Result<Record, &str>)] = &[
            ("", Err("line is empty")),
            ("# comment", Err("line is empty")),
            ("\t# comment", Err("line is empty")),
            ("1.2.3.4 ", Err("no hostnames")),
            (
                "256.1.2.3 host1 host2",
                Err(r#"ParseAddr("256.1.2.3"): IPv4 field has value >255"#),
            ),
            (
                "1.2.3.4 _host1",
                Err(
                    r#"name at index 0: bad domain name "_host1": bad top-level domain name label "_host1": bad top-level domain name label rune '_'"#,
                ),
            ),
            (
                "1.2.3.4 _host # this is bad host",
                Err(
                    r#"name at index 0: bad domain name "_host": bad top-level domain name label "_host": bad top-level domain name label rune '_'"#,
                ),
            ),
            (
                "1.2.3.4 good.host bad._host",
                Err(
                    r#"name at index 1: bad domain name "bad._host": bad top-level domain name label "_host": bad top-level domain name label rune '_'"#,
                ),
            ),
            (
                ":: .",
                Err(
                    r#"name at index 0: bad domain name ".": bad domain name label "": domain name label is empty"#,
                ),
            ),
            (
                "1.2.3.4 host1 host2",
                Ok(Record {
                    addr: ip4,
                    source: String::new(),
                    names: vec!["host1".into(), "host2".into()],
                }),
            ),
        ];

        for (input, want) in cases {
            let mut rec = Record::default();
            let res = rec.unmarshal_text(input);
            match want {
                Ok(w) => {
                    assert!(res.is_ok(), "input={input:?} err={res:?}");
                    assert_eq!(&rec, w);
                }
                Err(msg) => {
                    assert_eq!(res.unwrap_err().to_string(), *msg, "input={input:?}");
                }
            }
        }

        // Partial names kept on error.
        let mut partial = Record::default();
        let err = partial
            .unmarshal_text("1.2.3.4 good.host bad._host")
            .unwrap_err();
        assert!(err.to_string().starts_with("name at index 1:"));
        assert_eq!(partial.addr, ip4);
        assert_eq!(partial.names, ["good.host"]);

        // MarshalText.
        assert_eq!(Record::default().to_text(), b"");
        assert_eq!(
            Record {
                addr: ip4,
                ..Record::default()
            }
            .to_text(),
            b"1.2.3.4"
        );
        assert_eq!(
            Record {
                addr: ip4,
                names: vec!["host1".into(), "host2".into()],
                ..Record::default()
            }
            .to_text(),
            b"1.2.3.4 host1 host2"
        );
    }

    // From golibs/hostsfile/parse_test.go & defaultstorage_test.go.
    #[test]
    fn parse_and_default_storage_like_go() {
        assert_eq!(default_hosts_paths(), ["etc/hosts"]);

        for (input, want_recs, want_err) in [
            ("", vec![], None),
            ("\n", vec![], Some("parsing: line 1: line is empty")),
            ("# comment", vec![], Some("parsing: line 1: line is empty")),
            ("1.2.3.4 ", vec![], Some("parsing: line 1: no hostnames")),
            (
                "\n# comment\n1.2.3.4 host1 host2",
                vec![Record {
                    addr: Addr::from_4([1, 2, 3, 4]),
                    source: String::new(),
                    names: vec!["host1".into(), "host2".into()],
                }],
                Some("parsing: line 1: line is empty\nline 2: line is empty"),
            ),
        ] {
            let mut recs = Vec::new();
            let err = parse(&mut recs, input.as_bytes());
            assert_eq!(recs, want_recs, "input={input:?}");
            assert_eq!(
                err.err().map(|e| e.to_string()).as_deref(),
                want_err,
                "input={input:?}"
            );
        }

        // Scanner 64 KiB limit: 65535-byte line + '\n' fits, 65536 bytes without '\n' fails.
        let mut ok_line = format!("1.2.3.4 h # {}", "a".repeat(MAX_SCAN_TOKEN_SIZE - 13));
        ok_line.push('\n');
        assert_eq!(ok_line.len(), MAX_SCAN_TOKEN_SIZE);
        assert!(parse(&mut DiscardSet, ok_line.as_bytes()).is_ok());

        let too_long = format!("1.2.3.4 h # {}", "a".repeat(MAX_SCAN_TOKEN_SIZE));
        let err = parse(&mut DiscardSet, too_long.as_bytes()).unwrap_err();
        assert_eq!(err.to_string(), "scanning: bufio.Scanner: token too long");

        // TestDefaultStorage_lookup from testdata.
        let hosts_data = "\
0.0.0.1 Host.One
0.0.0.2 Host.Two
0.0.0.1 host.one
0.0.0.2 host.two Host.New
0.0.0.1 host.new
0.0.0.2 Again.Host.Two
::ffff:0.0.0.1 Host.One
::ffff:0.0.0.2 Host.Two
::ffff:0.0.0.1 host.one
::ffff:0.0.0.2 host.two Host.New
::ffff:0.0.0.1 host.new
::ffff:0.0.0.2 Again.Host.Two
::1 Host.One
::2 Host.Two
::1 host.one
::2 host.two Host.New
::1 host.new
::2 Again.Host.Two
";
        let ds = DefaultStorage::from_readers([hosts_data.as_bytes()]).unwrap();
        assert_eq!(
            ds.by_addr(Addr::parse("0.0.0.1").unwrap()),
            ["Host.One", "host.new"]
        );
        assert_eq!(
            ds.by_addr(Addr::parse("0.0.0.2").unwrap()),
            ["Host.Two", "Host.New", "Again.Host.Two"]
        );
        assert_eq!(
            ds.by_name("HOST.ONE"),
            [
                Addr::parse("0.0.0.1").unwrap(),
                Addr::parse("::ffff:0.0.0.1").unwrap(),
                Addr::parse("::1").unwrap(),
            ]
        );
        assert_eq!(
            ds.by_name("host.new"),
            [
                Addr::parse("0.0.0.2").unwrap(),
                Addr::parse("0.0.0.1").unwrap(),
                Addr::parse("::ffff:0.0.0.2").unwrap(),
                Addr::parse("::ffff:0.0.0.1").unwrap(),
                Addr::parse("::2").unwrap(),
                Addr::parse("::1").unwrap(),
            ]
        );

        // TestNewDefaultStorage_bad/file.
        let bad_hosts = "\
# comment about the following empty line

# comment about the above empty line

1.2.3.256 a.b # invalid address
1.2.3.4 a.123 # invalid top-level domain
1.2.3.4 .a.b  # empty domain
";
        let bad_ds = DefaultStorage::from_readers([bad_hosts.as_bytes()]).unwrap();
        bad_ds.range_addrs(|_, _| panic!("should not be called"));
        assert_ne!(ds, bad_ds);
        assert_eq!(bad_ds, DefaultStorage::new());
    }
}
