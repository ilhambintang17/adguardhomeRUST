//! Whether an interface has a static address, and setting one through
//! `dhcpcd.conf`.

use std::io;
use std::path::Path;

use agh_base::Error;
use agh_base::netip::{Addr, Prefix};
use agh_os::errno::ErrnoText;
use agh_os::fs::{Walk, walk_files};

/// The file of `dhcpcd`, relative to the root.
const DHCPCD_CONF: &str = "etc/dhcpcd.conf";

/// The most a line of a `bufio.Scanner` holds.
const MAX_LINE: usize = 64 * 1024;

/// The error if the files don't say anything about the address.
pub const NO_STATIC_IP_INFO: agh_base::Sentinel =
    agh_base::Sentinel::new("no information about static ip");

/// The lines of `bufio.Scanner`, and whether it failed on a long one.
fn lines(data: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut lines = Vec::new();
    for line in data.split_inclusive(|&b| b == b'\n') {
        let end = line.strip_suffix(b"\n").unwrap_or(line);
        if end.len() >= MAX_LINE {
            return (lines, true);
        }
        lines.push(end.strip_suffix(b"\r").unwrap_or(end));
    }

    (lines, false)
}

fn fields(line: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(line)
        .split(char::is_whitespace)
        .filter(|f| !f.is_empty())
        .map(str::to_owned)
        .collect()
}

fn too_long() -> Error {
    Error::msg("bufio.Scanner: token too long")
}

/// Whether `dhcpcd.conf` gives the interface a static address.
fn dhcpcd_static(data: &[u8], iface: &str) -> Result<bool, Error> {
    let (lines, failed) = lines(data);
    let mut lines = lines.into_iter().map(fields);
    let found = lines.any(|f| f.len() == 2 && f[0] == "interface" && f[1] == iface);
    if found {
        for f in lines {
            if f.len() >= 2 && f[0] == "static" && f[1].starts_with("ip_address=") {
                return if failed { Err(too_long()) } else { Ok(true) };
            }
            if f.first().is_some_and(|f| f == "interface") {
                break;
            }
        }
    }

    if failed { Err(too_long()) } else { Ok(false) }
}

/// Whether a file like `/etc/network/interfaces` gives a static address, and
/// the files that it includes.
fn interfaces_static(data: &[u8], iface: &str) -> Result<(bool, Vec<String>), Error> {
    let (lines, failed) = lines(data);
    let mut sources = Vec::new();
    for line in lines {
        let f = fields(line);
        if f.first().is_none_or(|f| f.starts_with('#')) {
            continue;
        }
        if f.len() >= 4 && f[0] == "iface" && f[1] == iface && f[3] == "static" {
            return Ok((true, sources));
        }
        if f.len() >= 2 && f[0] == "source" {
            sources.push(f[1].clone());
        }
    }

    if failed {
        Err(too_long())
    } else {
        Ok((false, sources))
    }
}

/// `IfaceHasStaticIP` for the files under `root`, which is `/` on a real
/// system.
pub fn has_static_ip(root: &Path, iface: &str) -> Result<bool, Error> {
    for (file, dhcpcd) in [(DHCPCD_CONF, true), ("etc/network/interfaces", false)] {
        let found = walk_files(root, &[file], |r| {
            let mut data = Vec::new();
            r.read_to_end(&mut data)
                .map_err(|e| Error::msg(ErrnoText(&e).to_string()))?;
            let (found, sources) = if dhcpcd {
                (dhcpcd_static(&data, iface)?, Vec::new())
            } else {
                interfaces_static(&data, iface)?
            };

            Ok(if found {
                Walk::Stop
            } else {
                Walk::Continue(sources)
            })
        })?;
        if found {
            return Ok(true);
        }
    }

    Err(Error::from(NO_STATIC_IP_INFO))
}

/// The lines that make the address of the interface static.
pub fn dhcpcd_conf_iface(iface: &str, subnet: &Prefix, gateway: &Addr) -> String {
    let mut out = format!(
        "\n# {iface} added by AdGuard Home.\ninterface {iface}\nstatic ip_address={subnet}\n"
    );
    if *gateway != Addr::default() {
        out.push_str(&format!("static routers={gateway}\n"));
    }
    out.push_str(&format!("static domain_name_servers={}\n\n", subnet.addr()));

    out
}

/// The writing part of `IfaceSetStaticIP`.  The original takes the path
/// relative to the working directory, not the root, so `dir` is that.
pub fn set_static_ip(
    dir: &Path,
    iface: &str,
    subnet: &Prefix,
    gateway: &Addr,
) -> Result<(), Error> {
    if !subnet.addr().is_valid() {
        return Err(Error::msg("can't get IP address"));
    }

    let path = dir.join(DHCPCD_CONF);
    let mut body = match std::fs::read(&path) {
        Ok(body) => body,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            return Err(Error::msg(format!(
                "open {DHCPCD_CONF}: {}",
                ErrnoText(&err)
            )));
        }
    };
    body.extend(dhcpcd_conf_iface(iface, subnet, gateway).into_bytes());

    agh_os::renameio::write_file(&path, &body, 0o644).map_err(|e| e.context("writing conf"))
}
