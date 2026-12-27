//! The traits of [`crate::deps`] over the crates that are merged.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use agh_base::netip::Addr;
use agh_client::Storage;
use agh_client::address_processor::AddressProcessor;
use agh_client::ipset::{IpSetBackend, IpSetManager};

use crate::deps::{AddrProcessor, Clients, CustomUpstream, Ipset};

/// The persistent clients.  The `ClientUpstreams` factory of the storage must
/// build [`CustomUpstream`] values.
pub struct ClientStorage(pub Arc<Storage>);

impl Clients for ClientStorage {
    fn custom_upstream(&self, client_id: &str, client_ip: IpAddr) -> Option<CustomUpstream> {
        self.0
            .custom_upstream_config(client_id, &Addr::from(client_ip))?
            .downcast::<CustomUpstream>()
            .ok()
            .map(|custom| (*custom).clone())
    }
}

/// An address processor of the clients, such as `DefaultAddrProc`.
pub struct ClientAddrProc(pub Arc<dyn AddressProcessor>);

impl AddrProcessor for ClientAddrProc {
    fn process(&self, ip: IpAddr) {
        self.0.process(Addr::from(ip));
    }
}

impl<B: IpSetBackend> Ipset for IpSetManager<B> {
    fn add(&self, host: &[u8], ip4: &[Ipv4Addr], ip6: &[Ipv6Addr]) -> Result<usize, String> {
        let ip4: Vec<_> = ip4.iter().copied().map(IpAddr::V4).collect();
        let ip6: Vec<_> = ip6.iter().copied().map(IpAddr::V6).collect();
        let (added, result) = self.add(&String::from_utf8_lossy(host), &ip4, &ip6);

        result.map(|()| added).map_err(|err| err.to_string())
    }
}

/// `newIpsetHandler` with the kernel's sets.  `None` if there are no lines, or
/// if ipset cannot be used here: Go logs the error and goes on.
#[cfg(target_os = "linux")]
pub fn system_ipset(lines: &[String]) -> Result<Option<Arc<dyn Ipset>>, String> {
    use agh_client::ipset::LinuxIpSetBackend;
    use nix::errno::Errno;

    if lines.is_empty() {
        return Ok(None);
    }
    // The errors of the manager lose their cause, so probe the kernel first.
    let probe = LinuxIpSetBackend::connect().and_then(|b| b.list_all().map(|_| b));
    let backend = match probe {
        Ok(backend) => backend,
        // `os.ErrPermission` and `errors.ErrUnsupported`; netfilter itself
        // may be missing.
        Err(err)
            if err.find::<Errno>().is_some_and(|errno| {
                matches!(
                    *errno,
                    Errno::EPERM
                        | Errno::EACCES
                        | Errno::ENOSYS
                        | Errno::EOPNOTSUPP
                        | Errno::EPROTONOSUPPORT
                )
            }) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(format!("initializing ipset: {err}")),
    };
    let manager = IpSetManager::new(lines, || Ok(backend))
        .map_err(|err| format!("initializing ipset: {err}"))?;

    Ok(manager.map(|m| Arc::new(m) as Arc<dyn Ipset>))
}

/// IP sets are a feature of Linux; Go goes on without them.
#[cfg(not(target_os = "linux"))]
pub fn system_ipset(_: &[String]) -> Result<Option<Arc<dyn Ipset>>, String> {
    Ok(None)
}
