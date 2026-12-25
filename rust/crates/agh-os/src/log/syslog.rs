//! The client of the local system log, a port of Go's `log/syslog`.

use std::io::{self, Write as _};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;

use super::format::now;
use super::zone::local_time_zone;

/// The sockets where the system log may listen.
const PATHS: [&str; 3] = ["/dev/log", "/var/run/syslog", "/var/run/log"];

/// The facility `user` with the severity `notice`.
const PRIORITY: u8 = (1 << 3) | 5;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A connection to the system log.
pub struct Syslog {
    paths: Vec<PathBuf>,
    tag: String,
    zone: TimeZone,
    conn: Option<Conn>,
}

enum Conn {
    Datagram(UnixDatagram),
    Stream(UnixStream),
}

impl Syslog {
    /// Connects to the system log.  `tag` is the name of the program.
    pub fn connect(tag: &str) -> io::Result<Self> {
        Self::connect_to(tag, PATHS)
    }

    /// Like [`Syslog::connect`], with other paths to the socket.
    pub fn connect_to<P: AsRef<Path>>(
        tag: &str,
        paths: impl IntoIterator<Item = P>,
    ) -> io::Result<Self> {
        let paths: Vec<_> = paths.into_iter().map(|p| p.as_ref().to_owned()).collect();
        let conn = Conn::open(&paths)?;

        Ok(Self {
            paths,
            tag: tag.to_owned(),
            zone: local_time_zone(),
            conn: Some(conn),
        })
    }

    /// Sends a message.  Connects again if the first attempt fails.
    pub(super) fn write_message(&mut self, msg: &[u8]) -> io::Result<()> {
        if let Some(conn) = &mut self.conn
            && conn.send(&packet(&self.tag, &self.zone, msg)).is_ok()
        {
            return Ok(());
        }

        self.conn = None;
        let conn = self.conn.insert(Conn::open(&self.paths)?);

        conn.send(&packet(&self.tag, &self.zone, msg))
    }
}

impl Conn {
    fn open(paths: &[PathBuf]) -> io::Result<Self> {
        let datagram = |path| {
            let sock = UnixDatagram::unbound()?;
            sock.connect(path)?;

            io::Result::Ok(Self::Datagram(sock))
        };
        let stream = |path| UnixStream::connect(path).map(Self::Stream);

        paths
            .iter()
            .find_map(|path| datagram(path).ok())
            .or_else(|| paths.iter().find_map(|path| stream(path).ok()))
            .ok_or_else(|| io::Error::other("Unix syslog delivery error"))
    }

    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Datagram(sock) => sock.send(packet).map(|_| ()),
            Self::Stream(sock) => sock.write_all(packet),
        }
    }
}

fn packet(tag: &str, zone: &TimeZone, msg: &[u8]) -> Vec<u8> {
    let time = now();
    let t = zone.to_offset(time).to_datetime(time);
    let header = format!(
        "<{PRIORITY}>{} {:2} {:02}:{:02}:{:02} {tag}[{}]: ",
        MONTHS[t.month() as usize - 1],
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        std::process::id(),
    );

    let newline: &[u8] = if msg.ends_with(b"\n") { b"" } else { b"\n" };

    [header.as_bytes(), msg, newline].concat()
}
