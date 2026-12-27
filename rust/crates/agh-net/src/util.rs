//! The small functions of `internal/aghnet`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use agh_base::Error;
use agh_base::netip::{Addr, AddrPort, Prefix};
use agh_base::url::Url;
use agh_os::errno::ErrnoText;
use agh_os::exec::{Command, CommandRunner};
use agh_os::log::{self, KEY_ERROR, Logger};
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, Type};

/// `NormalizeDomain`: lower case without the final dot, but "." stays.
pub fn normalize_domain(host: &str) -> String {
    if host == "." {
        return host.to_owned();
    }

    agh_base::lower::to_lower(host.strip_suffix('.').unwrap_or(host)).into_owned()
}

/// `IsCommentOrEmpty`.
pub fn is_comment_or_empty(s: &str) -> bool {
    s.is_empty() || s.starts_with('#')
}

/// `GenerateHostname`: the address with dashes.  `None` for an invalid one,
/// for which the original panics.
pub fn generate_hostname(ip: &Addr) -> Option<String> {
    if !ip.is_valid() {
        return None;
    }

    let ip = ip.unmap();
    let text = ip.to_string_expanded().to_string();

    Some(text.replace(if ip.is_4() { '.' } else { ':' }, "-"))
}

/// `IsIPv6`: an IPv6 address that does not stand for an IPv4 one.
pub fn is_ipv6(addr: &Addr) -> bool {
    addr.is_6() && !addr.is_4_in_6()
}

/// `BroadcastFromPref`.
pub fn broadcast_from_prefix(p: Prefix) -> Addr {
    let bc = p.addr().unmap();
    if !bc.is_valid() {
        return Addr::default();
    }

    let len = bc.bit_len();
    // An invalid length is negative in Go, and indexes before the address.
    let bits = usize::try_from(p.bits()).unwrap_or(0);
    if bits >= len as usize {
        return bc;
    }

    let mut bytes = bc.octets().to_vec();
    for i in bits..len as usize {
        bytes[i / 8] |= 1 << (7 - i % 8);
    }

    Addr::from_slice(&bytes).unwrap_or_default()
}

/// `ParseAddrPort`: an address with an optional port, or a URL with such.
pub fn parse_addr_port(s: &str, default_port: u16) -> Result<AddrPort, Error> {
    let mut text = s.as_bytes().to_vec();
    if let Ok(u) = Url::parse(s) {
        let host: &[u8] = u.host.as_ref();
        if !host.is_empty() {
            text = host.to_vec();
        }
    }

    let err = match AddrPort::parse(&text) {
        Ok(ipp) => return Ok(ipp),
        Err(err) => err,
    };

    match Addr::parse(&text) {
        Ok(ip) => Ok(AddrPort::new(ip, default_port)),
        Err(parse_err) => Err(Error::join([err, parse_err]).unwrap_or_else(|| Error::msg(""))),
    }
}

/// `ParseSubnet`: a prefix, or an address as a prefix of one address.
pub fn parse_subnet(s: &str) -> Result<Prefix, Error> {
    if s.contains('/') {
        return Prefix::parse(s);
    }

    let ip = Addr::parse(s)?;
    let bits = ip.bit_len();

    Ok(Prefix::from_addr(ip, bits))
}

/// The address that `net.Listen` really binds: all addresses of both versions
/// for a wildcard.
fn listen_addr(addr: &SocketAddr) -> (SocketAddr, bool) {
    if addr.ip().is_unspecified() {
        let dual = SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), addr.port());

        (dual, true)
    } else {
        (*addr, false)
    }
}

fn bind(network: &str, addr: &SocketAddr) -> io::Result<Socket> {
    let (kind, protocol) = if network == "tcp" {
        (Type::STREAM, Protocol::TCP)
    } else {
        (Type::DGRAM, Protocol::UDP)
    };
    let (mut addr, wildcard) = listen_addr(addr);
    let socket = match Socket::new(Domain::for_address(addr), kind, Some(protocol)) {
        Ok(s) => {
            if wildcard {
                s.set_only_v6(false)?;
            }

            s
        }
        // A system without IPv6.
        Err(_) if wildcard => {
            addr = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), addr.port());

            Socket::new(Domain::IPV4, kind, Some(protocol))?
        }
        Err(err) => return Err(err),
    };
    if network == "tcp" {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&addr.into()).map_err(|e| annotate("bind", e))?;
    if network == "tcp" {
        socket.listen(4096).map_err(|e| annotate("listen", e))?;
    }

    Ok(socket)
}

/// A failed system call with its name.
#[derive(Debug)]
struct Call(&'static str, io::Error);

impl std::fmt::Display for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, ErrnoText(&self.1))
    }
}

impl std::error::Error for Call {}

fn annotate(name: &'static str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), Call(name, err))
}

/// The error of [`check_port`].
#[derive(Debug)]
pub(crate) struct ListenError {
    text: String,
    errno: Option<i32>,
}

impl std::fmt::Display for ListenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for ListenError {}

/// `CheckPort`: reports why the port cannot be bound.  Networks other than
/// "tcp" and "udp" are not checked.
pub fn check_port(network: &str, addr: &AddrPort) -> Result<(), Error> {
    if network != "tcp" && network != "udp" {
        return Ok(());
    }

    let text = addr.to_string();
    let zoned = || {
        let ip = addr.addr();
        let zone = std::str::from_utf8(ip.zone()).ok()?;
        let octets: [u8; 16] = ip.octets().as_ref().try_into().ok()?;
        // Like Go, an unknown zone name is the number it spells, or none.
        let scope = nix::net::if_::if_nametoindex(zone)
            .ok()
            .or_else(|| zone.parse().ok())
            .unwrap_or(0);
        let v6 = std::net::SocketAddrV6::new(octets.into(), addr.port(), 0, scope);
        ip.is_valid().then_some(SocketAddr::V6(v6))
    };
    let Some(socket_addr) = text.parse::<SocketAddr>().ok().or_else(zoned) else {
        // Only an invalid address gets here.
        return Err(Error::msg(format!(
            "listen {network}: address {text}: missing port in address"
        )));
    };

    match bind(network, &socket_addr) {
        Ok(_) => Ok(()),
        Err(err) => {
            let inner = err.get_ref().and_then(|e| e.downcast_ref::<Call>());
            let (cause, errno) = match inner {
                Some(call) => (call.to_string(), call.1.raw_os_error()),
                None => (format!("socket: {}", ErrnoText(&err)), err.raw_os_error()),
            };

            Err(Error::new(ListenError {
                text: format!("listen {network} {text}: {cause}"),
                errno,
            }))
        }
    }
}

/// `IsAddrInUse`: whether a port could not be bound because it is taken.
pub fn is_addr_in_use(err: &Error) -> bool {
    let errno = err
        .find::<ListenError>()
        .and_then(|e| e.errno)
        .or_else(|| err.find::<io::Error>().and_then(io::Error::raw_os_error));

    errno == Some(nix::errno::Errno::EADDRINUSE as i32)
}

/// `GatewayIP`: the gateway of the interface as `ip route` shows it, or the
/// invalid address.
pub async fn gateway_ip(l: &Logger, runner: &dyn CommandRunner, iface: &str) -> Addr {
    let cmd = Command::new("ip", ["route", "show", "dev", iface]);
    let done = runner.run(&cmd).await;
    if let Err(err) = done.result {
        let err = match agh_os::exec::exit_code(&err) {
            Some(code) => format!("unexpected exit code {code}: {err}"),
            None => err.to_string(),
        };
        log::debug!(l, "fetching gateway ip", KEY_ERROR => %err);

        return Addr::default();
    }

    let mut fields = done
        .stdout
        .split(|b| b.is_ascii_whitespace() || *b == 0x0b)
        .filter(|f| !f.is_empty());
    let first = fields.next();
    let (_, third) = (fields.next(), fields.next());
    match (first, third) {
        (Some(b"default"), Some(ip)) => Addr::parse(ip).unwrap_or_default(),
        _ => Addr::default(),
    }
}

/// `CanBindPrivilegedPorts`: the process has the ambient capability
/// `cap_net_bind_service`, or is root.
pub fn can_bind_privileged_ports() -> bool {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    let ambient = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapAmb:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        });

    ambient.is_some_and(|caps| caps & (1 << CAP_NET_BIND_SERVICE) != 0)
        || nix::unistd::Uid::current().is_root()
}

/// A change of an address, `IPMutFunc`.
pub type IpMutFn = Arc<dyn Fn(&mut Addr) + Send + Sync>;

/// `IPMut`: a change of addresses that can be replaced while in use.
pub struct IpMut(RwLock<IpMutFn>);

impl IpMut {
    /// `None` changes nothing.
    pub fn new(f: Option<IpMutFn>) -> Self {
        Self(RwLock::new(f.unwrap_or_else(|| Arc::new(|_| {}))))
    }

    pub fn store(&self, f: Option<IpMutFn>) {
        *self.0.write() = f.unwrap_or_else(|| Arc::new(|_| {}));
    }

    pub fn load(&self) -> IpMutFn {
        Arc::clone(&self.0.read())
    }
}
