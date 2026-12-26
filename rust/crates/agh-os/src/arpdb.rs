//! The neighbors in the local network, from the ARP tables of the system.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use agh_base::bytestring::lossy;
use agh_base::error::ERR_NO_VALUE;
use agh_base::netip::Addr;
use agh_base::netutil::{Mac, validate_hostname};
use agh_base::{Error, ResultExt as _};
use parking_lot::RwLock;

use crate::errno::{PathError, path_error};
use crate::exec::{Command, CommandRunner, exit_code};
use crate::fs::ROOT_DIR;
use crate::ioutil::{contains_ignore_case, fields, scan_lines, split_trimmed};
use crate::log::{self, KEY_ERROR, Logger, Value};

/// A device in the local network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Neighbor {
    /// The hostname, or an empty string if it isn't known.
    pub name: String,

    /// The IPv4 or IPv6 address.
    pub ip: Addr,

    /// The hardware address.
    pub mac: Mac,
}

enum NeighborError {
    Error(Error),
    Raw(Vec<u8>),
}

impl Neighbor {
    fn parse(name: &str, ip: &[u8], mac: &[u8]) -> Result<Self, NeighborError> {
        let ip = Addr::parse(ip)
            .context("parsing neighbor ip")
            .map_err(NeighborError::Error)?;
        let mac = match std::str::from_utf8(mac) {
            Ok(s) => Mac::parse(s)
                .context("parsing neighbor mac")
                .map_err(NeighborError::Error)?,
            Err(_) => {
                // Match Go's `net.ParseMAC` error on arbitrary bytes without
                // replacing invalid UTF-8 sequences before logging.
                let mut msg = b"parsing neighbor mac: address ".to_vec();
                msg.extend_from_slice(mac);
                msg.extend_from_slice(b": invalid MAC address");

                return Err(NeighborError::Raw(msg));
            }
        };

        Ok(Self {
            name: name.to_owned(),
            ip,
            mac,
        })
    }
}

/// The future of [`Arp::table`].
pub type TableFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<Neighbor>, Error>> + Send + 'a>>;

/// Something that knows the current neighbors.
pub trait Arp: Send + Sync {
    /// Returns the current neighbors.
    fn table(&self) -> TableFuture<'_>;
}

/// The [`Arp`] without any neighbors.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyArp;

impl Arp for EmptyArp {
    fn table(&self) -> TableFuture<'_> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }
}

/// Remembers the neighbors from the last successful query.
pub struct ArpDb {
    logger: Logger,
    arp: Box<dyn Arp>,
    neighbors: RwLock<Arc<[Neighbor]>>,
}

impl ArpDb {
    /// Creates a database that is empty until the first call of
    /// [`ArpDb::refresh`].
    pub fn new(logger: Logger, arp: impl Arp + 'static) -> Self {
        Self {
            logger,
            arp: Box::new(arp),
            neighbors: RwLock::new(Arc::from([])),
        }
    }

    /// Creates a database that is always empty.
    pub fn empty() -> Self {
        Self::new(Logger::discard(), EmptyArp)
    }

    /// Updates the neighbors.  If that fails, logs the error and keeps the old
    /// ones.
    pub async fn refresh(&self) {
        match self.arp.table().await {
            Ok(neighbors) => *self.neighbors.write() = neighbors.into(),
            Err(err) => log::error!(self.logger, "querying system arp", KEY_ERROR => %err),
        }
    }

    /// Returns the neighbors from the last successful query.
    pub fn neighbors(&self) -> Arc<[Neighbor]> {
        Arc::clone(&self.neighbors.read())
    }
}

/// The path to the ARP table of the kernel, relative to the root directory.
const ARP_FILE: &str = "proc/net/arp";

/// The files that name the distribution, relative to the root directory.
const RELEASE_FILES: [&str; 3] = [
    "etc/os-release",
    "usr/lib/os-release",
    "etc/openwrt_release",
];

/// How much to read of a release file, in bytes.
const MAX_RELEASE_FILE: u64 = 64 * 1024;

/// The [`Arp`] that asks the operating system.
pub struct SystemArp {
    logger: Logger,
    runner: Arc<dyn CommandRunner>,
    root: PathBuf,
    is_openwrt: bool,
}

impl SystemArp {
    /// Creates a source that uses the files and commands of this system.
    pub fn new(logger: Logger, runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_root(logger, runner, ROOT_DIR)
    }

    /// Like [`SystemArp::new`], with another root directory for the files.
    pub fn with_root(
        logger: Logger,
        runner: Arc<dyn CommandRunner>,
        root: impl Into<PathBuf>,
    ) -> Self {
        let root = root.into();

        Self {
            is_openwrt: is_openwrt(&logger, &root),
            logger,
            runner,
            root,
        }
    }

    /// Uses the first source that knows any neighbors: the table of the kernel,
    /// the command `arp`, or the command `ip`.  Missing data is only an error if
    /// at least one of the sources has failed.
    async fn query(&self) -> Result<Vec<Neighbor>, Error> {
        let mut errs = Vec::new();
        for source in [Source::File, Source::Arp, Source::Ip] {
            match self.query_source(source).await {
                Ok(neighbors) if neighbors.is_empty() => errs.push(Error::from(ERR_NO_VALUE)),
                Ok(neighbors) => return Ok(neighbors),
                Err(err) => errs.push(err),
            }
        }

        if errs.iter().all(|err| err.is(ERR_NO_VALUE)) {
            return Ok(Vec::new());
        }

        match Error::join(errs) {
            Some(err) => Err(err.context("each table failed")),
            None => Ok(Vec::new()),
        }
    }

    async fn query_source(&self, source: Source) -> Result<Vec<Neighbor>, Error> {
        match source {
            Source::File => {
                let path = self.root.join(ARP_FILE);

                // The kernel makes this file up in memory, so reading it doesn't
                // wait for a disk.
                let data = crate::fs::read_file(&path)?;

                parse_arp_file(&self.logger, &data)
            }
            Source::Arp => {
                // The flag -n is there because by default the command resolves
                // the names of the neighbors with DNS, which may be this very
                // process.
                let out = self.run("arp", &["-a", "-n"]).await?;

                if self.is_openwrt {
                    parse_arp_openwrt(&self.logger, &out)
                } else {
                    parse_arp(&self.logger, &out)
                }
            }
            Source::Ip => parse_ip_neigh(&self.logger, &self.run("ip", &["neigh"]).await?),
        }
    }

    async fn run(&self, path: &str, args: &[&str]) -> Result<Vec<u8>, Error> {
        let cmd = Command::new(path, args.iter().copied());
        let done = self.runner.run(&cmd).await;

        done.result.map_err(|err| match exit_code(&err) {
            Some(code) => Error::msg(format!("running command: unexpected exit code {code}")),
            None => err.context("running command"),
        })?;

        Ok(done.stdout)
    }
}

impl Arp for SystemArp {
    fn table(&self) -> TableFuture<'_> {
        Box::pin(self.query())
    }
}

#[derive(Clone, Copy)]
enum Source {
    File,
    Arp,
    Ip,
}

/// Parses the contents of `/proc/net/arp`:
///
/// ```text
/// IP address       HW type     Flags       HW address            Mask     Device
/// 192.0.2.1        0x1         0x2         ab:cd:ef:ab:cd:ef     *        wan
/// ```
fn parse_arp_file(l: &Logger, data: &[u8]) -> Result<Vec<Neighbor>, Error> {
    let mut lines = scan_lines(data);
    skip_header(&mut lines)?;

    let mut neighbors = Vec::new();
    for line in lines {
        let line = line.context("scanning the output")?;
        let fields = split_trimmed(line);
        let &[ip, _, _, mac, _, _] = &*fields else {
            continue;
        };

        match Neighbor::parse("", ip, mac) {
            Ok(n) if n.ip.is_unspecified() => {
                log::debug!(l, "parsing arp cache", "line" => Value::ByteStr(line), KEY_ERROR => Value::Nil);
            }
            Ok(n) => neighbors.push(n),
            Err(err) => log_neighbor_error(l, "parsing arp cache", line, err),
        }
    }

    Ok(neighbors)
}

/// Parses the output of `arp -a -n`:
///
/// ```text
/// hostname (192.0.2.1) at ab:cd:ef:ab:cd:ef [ether] on enp0s3
/// ```
fn parse_arp(l: &Logger, data: &[u8]) -> Result<Vec<Neighbor>, Error> {
    let mut neighbors = Vec::new();
    for line in scan_lines(data) {
        let line = line.context("scanning the output")?;
        let fields = fields(line);
        let &[name, ip, _, mac, ..] = &*fields else {
            continue;
        };

        // Remove the parentheses.
        let Some(ip) = ip.len().checked_sub(1).and_then(|end| ip.get(1..end)) else {
            continue;
        };

        let name = match validate_hostname(name) {
            Ok(()) => &lossy(name),
            Err(err) => {
                log::debug!(l, "parsing host of arp output", KEY_ERROR => %err);

                ""
            }
        };

        push_parsed(l, &mut neighbors, line, name, ip, mac);
    }

    Ok(neighbors)
}

/// Parses the output of `arp -a -n` on OpenWrt, which looks like the file from
/// [`parse_arp_file`].
fn parse_arp_openwrt(l: &Logger, data: &[u8]) -> Result<Vec<Neighbor>, Error> {
    let mut lines = scan_lines(data);
    skip_header(&mut lines)?;

    parse_columns(l, lines, 3)
}

/// Parses the output of `ip neigh`:
///
/// ```text
/// 192.0.2.1 dev enp0s3 lladdr ab:cd:ef:ab:cd:ef REACHABLE
/// ```
fn parse_ip_neigh(l: &Logger, data: &[u8]) -> Result<Vec<Neighbor>, Error> {
    parse_columns(l, scan_lines(data), 4)
}

/// Parses lines with an IP address in the first column and a hardware address in
/// the one with the index `mac_index`.
fn parse_columns<'a>(
    l: &Logger,
    lines: impl Iterator<Item = Result<&'a [u8], Error>>,
    mac_index: usize,
) -> Result<Vec<Neighbor>, Error> {
    let mut neighbors = Vec::new();
    for line in lines {
        let line = line.context("scanning the output")?;
        let fields = fields(line);
        if let (Some(ip), Some(mac)) = (fields.first(), fields.get(mac_index)) {
            push_parsed(l, &mut neighbors, line, "", ip, mac);
        }
    }

    Ok(neighbors)
}

fn push_parsed(
    l: &Logger,
    neighbors: &mut Vec<Neighbor>,
    line: &[u8],
    name: &str,
    ip: &[u8],
    mac: &[u8],
) {
    match Neighbor::parse(name, ip, mac) {
        Ok(n) => neighbors.push(n),
        Err(err) => log_neighbor_error(l, "parsing arp output", line, err),
    }
}

fn log_neighbor_error(l: &Logger, msg: &str, line: &[u8], err: NeighborError) {
    match err {
        NeighborError::Error(err) => {
            log::debug!(l, msg, "line" => Value::ByteStr(line), KEY_ERROR => %err);
        }
        NeighborError::Raw(raw) => {
            log::debug!(l, msg, "line" => Value::ByteStr(line), KEY_ERROR => Value::ByteStr(&raw));
        }
    }
}

fn skip_header<'a>(lines: &mut impl Iterator<Item = Result<&'a [u8], Error>>) -> Result<(), Error> {
    match lines.next() {
        Some(res) => res.map(|_| ()).context("reading header"),
        None => Err(ERR_NO_VALUE.into()),
    }
}

/// Reports whether one of the release files mentions OpenWrt.
fn is_openwrt(l: &Logger, root: &Path) -> bool {
    RELEASE_FILES
        .iter()
        .any(|file| mentions_openwrt(l, &root.join(file)))
}

fn mentions_openwrt(l: &Logger, path: &Path) -> bool {
    use std::io::Read as _;

    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) => {
            let err = PathError::new("open", path, err);
            log::debug!(l, "failed to open file", "path" => %path.display(), KEY_ERROR => %err);

            return false;
        }
    };

    if file.metadata().map_or(true, |m| m.is_dir()) {
        return false;
    }

    let mut data = Vec::new();
    if let Err(err) = file.by_ref().take(MAX_RELEASE_FILE).read_to_end(&mut data) {
        let err = path_error("read", path)(err);
        log::debug!(l, "failed to read release file", KEY_ERROR => %err);

        return false;
    }

    contains_ignore_case(&data, b"openwrt")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TestIsOpenWrt` of golibs `netutil/arp`.
    #[test]
    fn openwrt() {
        for (i, (path, want)) in [
            ("etc/os-release", true),
            ("usr/lib/os-release", true),
            ("etc/openwrt_release", true),
            ("foo/bar", false),
        ]
        .into_iter()
        .enumerate()
        {
            let root = std::env::temp_dir().join(format!("agh-os-arp-{}-{i}", std::process::id()));
            let file = root.join(path);
            let made = file
                .parent()
                .map(std::fs::create_dir_all)
                .map(|res| res.and_then(|()| std::fs::write(&file, "openwrt")));
            assert!(matches!(made, Some(Ok(()))), "{made:?}");

            let got = is_openwrt(&Logger::discard(), &root);
            let _ = std::fs::remove_dir_all(&root);
            assert_eq!(got, want, "{path}");
        }
    }
}
