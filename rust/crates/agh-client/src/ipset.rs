//! IP set lookup and addition logic from `internal/ipset`.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Mutex,
};

use agh_base::Error;

#[cfg(target_os = "linux")]
#[path = "ipset_linux.rs"]
mod ipset_linux;
#[cfg(target_os = "linux")]
pub use ipset_linux::LinuxIpSetBackend;

/// Address family of a Linux IP set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpSetFamily {
    /// IPv4 addresses.
    Ipv4,
    /// IPv6 addresses.
    Ipv6,
}

/// Properties needed to route and deduplicate additions to an IP set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpSetProperties {
    /// Kernel IP set name.
    pub name: String,
    /// Kernel IP set type, such as `hash:ip`.
    pub type_name: String,
    /// Family reported by the kernel, if available in the list response.
    pub family: Option<IpSetFamily>,
    /// Whether the set has no timeout and entries persist indefinitely.
    pub is_persistent: bool,
}

/// Boundary for listing sets and sending entries to the kernel.
///
/// A Linux adapter must route `add` to its IPv4 or IPv6 connection according to
/// `set.family`. Its `close` implementation must close both connections and
/// return any collected errors.
pub trait IpSetBackend: Send + Sync {
    /// Returns the properties reported by the initial set-list query.
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error>;

    /// Queries header properties when the initial list omitted the family.
    fn header(&self, name: &str) -> Result<Option<IpSetProperties>, Error>;

    /// Adds the supplied addresses to `set` in one backend operation.
    fn add(&self, set: &IpSetProperties, ips: &[IpAddr]) -> Result<(), Error>;

    /// Closes the backend connections.
    fn close(&self) -> Result<(), Error>;
}

#[derive(Default)]
struct State {
    domain_to_sets: HashMap<String, Vec<IpSetProperties>>,
    added_ips: HashMap<String, HashSet<[u8; 16]>>,
}

/// Configured IP set manager. Kernel access is supplied through [`IpSetBackend`].
pub struct IpSetManager<B> {
    backend: B,
    state: Mutex<State>,
}

impl<B: IpSetBackend> IpSetManager<B> {
    /// Creates a manager from `lines`, constructing the backend only when the
    /// configuration is nonempty, as Go's `NewManager` does.
    pub fn new<F>(lines: &[String], make_backend: F) -> Result<Option<Self>, Error>
    where
        F: FnOnce() -> Result<B, Error>,
    {
        if lines.is_empty() {
            return Ok(None);
        }

        let backend =
            make_backend().map_err(|err| Error::msg(format!("dialing netfilter: {err}")))?;
        let currently_known = backend
            .list_all()
            .map_err(|err| Error::msg(format!("getting ipsets: {err}")))?
            .into_iter()
            .map(|set| (set.name.clone(), set))
            .collect::<HashMap<_, _>>();

        let mut state = State::default();
        for (index, line) in lines.iter().enumerate() {
            let (hosts, names) = parse_config_line(line)
                .map_err(|err| Error::msg(format!("config line at idx {index}: {err}")))?;

            for name in names {
                let mut set = currently_known.get(&name).cloned().ok_or_else(|| {
                    Error::msg(format!(
                        "getting ipsets from config: unknown ipset {name:?}"
                    ))
                })?;

                if set.family.is_none() {
                    let header = backend
                        .header(&name)
                        .map_err(|err| Error::msg(format!("{name:?} making header query: {err}")))?
                        .ok_or_else(|| {
                            Error::msg(format!(
                                "{name:?} making header query: empty response or no family data"
                            ))
                        })?;
                    let Some(family) = header.family else {
                        return Err(Error::msg(format!(
                            "{name:?} making header query: empty response or no family data"
                        )));
                    };
                    set.type_name = header.type_name;
                    set.family = Some(family);
                    set.is_persistent = false;
                }

                for host in &hosts {
                    state
                        .domain_to_sets
                        .entry(host.clone())
                        .or_default()
                        .push(set.clone());
                }
            }
        }

        Ok(Some(Self {
            backend,
            state: Mutex::new(state),
        }))
    }

    /// Adds addresses to the most-specific configured domain match.
    ///
    /// The first value is the number of successfully added addresses. On error,
    /// it preserves Go's partial count from earlier sets in the same call.
    pub fn add(&self, host: &str, ip4s: &[IpAddr], ip6s: &[IpAddr]) -> (usize, Result<(), Error>) {
        // Go's mutex does not become unusable after a panic.  Recover the
        // protected state so later calls keep the same locking contract.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let State {
            domain_to_sets,
            added_ips,
        } = &mut *state;
        let Some(sets) = lookup_host(domain_to_sets, host) else {
            return (0, Ok(()));
        };

        let mut added = 0;
        for set in sets {
            let ips = match set.family {
                Some(IpSetFamily::Ipv4) => ip4s,
                Some(IpSetFamily::Ipv6) => ip6s,
                None => {
                    return (
                        added,
                        Err(Error::msg(format!(
                            "{} {:?} unexpected family",
                            set.name, set.type_name
                        ))),
                    );
                }
            };
            if ips.is_empty() {
                continue;
            }

            let mut new_ips = Vec::with_capacity(ips.len());
            let mut new_keys = Vec::with_capacity(ips.len());
            let already_added = added_ips.get(&set.name);
            for ip in ips {
                let key = ip_key(*ip);
                if !already_added.is_some_and(|set_ips| set_ips.contains(&key)) {
                    new_ips.push(*ip);
                    new_keys.push(key);
                }
            }
            if new_ips.is_empty() {
                continue;
            }

            if let Err(err) = self.backend.add(set, &new_ips) {
                let ips_text = new_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                return (
                    added,
                    Err(Error::msg(format!(
                        "adding {host:?}[{ips_text}] to {:?} {:?}: {err}",
                        set.name, set.type_name
                    ))),
                );
            }

            if set.is_persistent {
                let set_ips = added_ips.entry(set.name.clone()).or_default();
                for key in new_keys {
                    set_ips.insert(key);
                }
            }
            added += new_ips.len();
        }

        (added, Ok(()))
    }

    /// Closes the backend's IPv4 and IPv6 connections.
    pub fn close(&self) -> Result<(), Error> {
        // Serialize shutdown with additions, as Go's Manager.Close does.
        let _state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.backend.close()
    }
}

/// Creates an IP set manager with the native Linux netfilter backend.
///
/// Empty configuration returns `None` without opening sockets, matching the Go
/// manager.  On non-Linux platforms, nonempty configuration reports the same
/// unsupported-operation boundary as `ipset_others.go`.
#[cfg(target_os = "linux")]
pub fn new_system_ipset_manager(
    lines: &[String],
) -> Result<Option<IpSetManager<LinuxIpSetBackend>>, Error> {
    if lines.is_empty() {
        return Ok(None);
    }
    let backend = match LinuxIpSetBackend::connect() {
        Ok(backend) => backend,
        Err(err)
            if err
                .find::<nix::errno::Errno>()
                .is_some_and(|errno| *errno == nix::errno::Errno::EPROTONOSUPPORT) =>
        {
            // Go treats an unsupported netfilter protocol as an unavailable
            // optional feature instead of failing startup.
            return Ok(None);
        }
        Err(err) => return Err(Error::msg(format!("dialing netfilter: {err}"))),
    };
    IpSetManager::new(lines, || Ok(backend))
}

/// Backend placeholder used to keep the system-manager type available on
/// platforms without Linux IPSET netfilter support.
#[cfg(not(target_os = "linux"))]
pub struct UnsupportedIpSetBackend;

#[cfg(not(target_os = "linux"))]
fn unsupported_ipset_error() -> Error {
    let goos = match std::env::consts::OS {
        "macos" => "darwin",
        "wasi" => "wasip1",
        other => other,
    };
    Error::from(agh_base::error::ERR_UNSUPPORTED).context(format!("ipset: not supported on {goos}"))
}

#[cfg(not(target_os = "linux"))]
impl IpSetBackend for UnsupportedIpSetBackend {
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error> {
        Err(unsupported_ipset_error())
    }

    fn header(&self, _name: &str) -> Result<Option<IpSetProperties>, Error> {
        Err(unsupported_ipset_error())
    }

    fn add(&self, _set: &IpSetProperties, _ips: &[IpAddr]) -> Result<(), Error> {
        Err(unsupported_ipset_error())
    }

    fn close(&self) -> Result<(), Error> {
        Err(unsupported_ipset_error())
    }
}

/// Reports the unsupported-operation error for configured IP sets off Linux.
#[cfg(not(target_os = "linux"))]
pub fn new_system_ipset_manager(
    lines: &[String],
) -> Result<Option<IpSetManager<UnsupportedIpSetBackend>>, Error> {
    if lines.is_empty() {
        Ok(None)
    } else {
        Err(unsupported_ipset_error())
    }
}

/// Parses one `DOMAIN[,DOMAIN]/IPSET[,IPSET]` configuration line.
pub fn parse_config_line(value: &str) -> Result<(Vec<String>, Vec<String>), Error> {
    let value = value.trim();
    let parts = value.split('/').collect::<Vec<_>>();
    if parts.len() != 2 {
        return Err(Error::msg(format!(
            "invalid value {value:?}: expected one slash"
        )));
    }

    let hosts = parts[0]
        .split(',')
        .map(|host| host.trim().to_lowercase())
        .collect::<Vec<_>>();
    let names = parts[1]
        .split(',')
        .map(|name| name.trim().to_owned())
        .collect::<Vec<_>>();
    if names.iter().any(String::is_empty) {
        return Err(Error::msg(format!(
            "invalid value {value:?}: empty ipset name"
        )));
    }

    Ok((hosts, names))
}

fn lookup_host<'a>(
    domain_to_sets: &'a HashMap<String, Vec<IpSetProperties>>,
    host: &str,
) -> Option<&'a [IpSetProperties]> {
    let mut start = 0;
    loop {
        let candidate = host.get(start..)?;
        if let Some(sets) = domain_to_sets.get(candidate) {
            return Some(sets);
        }

        let Some(dot) = candidate.find('.') else {
            break;
        };
        start += dot + 1;
    }

    domain_to_sets.get("").map(Vec::as_slice)
}

fn ip_key(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => {
            let mut key = [0; 16];
            key[10] = 0xff;
            key[11] = 0xff;
            key[12..].copy_from_slice(&ip.octets());
            key
        }
        IpAddr::V6(ip) => ip.octets(),
    }
}
