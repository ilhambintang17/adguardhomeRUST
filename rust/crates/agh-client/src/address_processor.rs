//! Bounded background processing of client IP addresses.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
};

use agh_base::{
    Error,
    netip::{Addr, Prefix},
};

use crate::whois::WhoisInfo;

/// The error returned when an address processor is closed more than once.
pub const ERR_CLOSED: &str = "use of closed address processor";

/// Processes an address through reverse DNS.
pub trait RdnsProcessor: Send + Sync + 'static {
    /// Returns `(host, changed)` for the address.
    fn process(&self, ip: &Addr) -> (String, bool);
}

/// Processes an address through WHOIS.
pub trait WhoisProcessor: Send + Sync + 'static {
    /// Returns `(info, changed)` for the address.
    fn process(&self, ip: &Addr) -> (Option<WhoisInfo>, bool);
}

/// Receives changes discovered by the background processor.
pub trait AddressUpdater: Send + Sync + 'static {
    /// Applies the changed hostname and WHOIS fields to storage.
    fn update_address(&self, ip: &Addr, host: &str, info: Option<&WhoisInfo>);
}

/// A processor that accepts addresses and drains them before closing.
pub trait AddressProcessor: Send + Sync {
    /// Queues an address for processing. Full queues drop the new address.
    fn process(&self, ip: Addr);
    /// Closes the input queue and waits for queued work to finish.
    fn close(&self) -> Result<(), Error>;
}

/// No-op rDNS implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyRdns;

impl RdnsProcessor for EmptyRdns {
    fn process(&self, _ip: &Addr) -> (String, bool) {
        (String::new(), false)
    }
}

/// No-op WHOIS implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyWhois;

impl WhoisProcessor for EmptyWhois {
    fn process(&self, _ip: &Addr) -> (Option<WhoisInfo>, bool) {
        (None, false)
    }
}

/// Configuration for a background address processor.
pub struct Config {
    /// Reverse DNS provider; defaults to [`EmptyRdns`].
    pub rdns: Arc<dyn RdnsProcessor>,
    /// WHOIS provider; defaults to [`EmptyWhois`].
    pub whois: Arc<dyn WhoisProcessor>,
    /// Storage callback for changed results.
    pub updater: Arc<dyn AddressUpdater>,
    /// Subnets whose reverse lookups are skipped unless enabled.
    pub private_subnets: Vec<Prefix>,
    /// Whether reverse lookup is allowed for addresses in `private_subnets`.
    pub use_private_rdns: bool,
    /// Addresses queued immediately after the worker starts.
    pub initial_addresses: Vec<Addr>,
    /// Bounded queue capacity. Defaults to 255.
    pub queue_capacity: usize,
    /// Catches worker panics and lets the worker exit cleanly.
    pub catch_panics: bool,
}

impl Config {
    /// Creates a config with no-op network processors and the Go queue size.
    pub fn new(updater: Arc<dyn AddressUpdater>) -> Self {
        Self {
            rdns: Arc::new(EmptyRdns),
            whois: Arc::new(EmptyWhois),
            updater,
            private_subnets: Vec::new(),
            use_private_rdns: false,
            initial_addresses: Vec::new(),
            queue_capacity: 255,
            catch_panics: false,
        }
    }
}

/// Running address processor with a bounded queue and one worker.
pub struct DefaultAddrProc {
    sender: Mutex<Option<mpsc::SyncSender<Addr>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DefaultAddrProc {
    /// Starts a worker and queues configured initial addresses.
    pub fn new(config: Config) -> Self {
        let initial_addresses = config.initial_addresses.clone();
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        let worker = thread::spawn(move || {
            let work = || {
                while let Ok(ip) = receiver.recv() {
                    let (host, changed_host) =
                        if should_resolve(&ip, &config.private_subnets, config.use_private_rdns) {
                            config.rdns.process(&ip)
                        } else {
                            (String::new(), false)
                        };
                    let host = if changed_host { host } else { String::new() };
                    let (info, changed_info) = config.whois.process(&ip);
                    let info = changed_info.then_some(info).flatten();
                    config.updater.update_address(&ip, &host, info.as_ref());
                }
            };

            if config.catch_panics {
                let _ = catch_unwind(AssertUnwindSafe(work));
            } else {
                work();
            }
        });
        let processor = Self {
            sender: Mutex::new(Some(sender)),
            worker: Mutex::new(Some(worker)),
        };

        for ip in initial_addresses {
            processor.process(ip);
        }

        processor
    }
}

impl AddressProcessor for DefaultAddrProc {
    fn process(&self, ip: Addr) {
        let Ok(sender) = self.sender.lock() else {
            return;
        };
        if let Some(sender) = sender.as_ref() {
            let _ = sender.try_send(ip);
        }
    }

    fn close(&self) -> Result<(), Error> {
        let Ok(mut sender) = self.sender.lock() else {
            return Err(Error::msg("address processor lock poisoned"));
        };
        if sender.take().is_none() {
            return Err(Error::msg(ERR_CLOSED));
        }
        drop(sender);

        let Ok(mut worker) = self.worker.lock() else {
            return Err(Error::msg("address processor worker lock poisoned"));
        };
        if let Some(worker) = worker.take() {
            worker
                .join()
                .map_err(|_| Error::msg("address processor worker panicked"))?;
        }

        Ok(())
    }
}

impl Drop for DefaultAddrProc {
    fn drop(&mut self) {
        if let Ok(sender) = self.sender.get_mut() {
            sender.take();
        }
    }
}

/// An address processor that does nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyAddrProc;

impl AddressProcessor for EmptyAddrProc {
    fn process(&self, _ip: Addr) {}

    fn close(&self) -> Result<(), Error> {
        Ok(())
    }
}

fn should_resolve(ip: &Addr, private_subnets: &[Prefix], use_private_rdns: bool) -> bool {
    !ip.is_loopback()
        && (use_private_rdns
            || !private_subnets
                .iter()
                .any(|subnet| subnet.contains(ip.without_zone())))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, mpsc};

    use agh_base::netip::Addr;

    use super::{
        AddressProcessor, AddressUpdater, Config, DefaultAddrProc, EmptyAddrProc, RdnsProcessor,
        WhoisProcessor,
    };
    use crate::whois::WhoisInfo;

    #[derive(Clone)]
    struct FakeRdns {
        calls: Arc<Mutex<Vec<Addr>>>,
    }

    impl RdnsProcessor for FakeRdns {
        fn process(&self, ip: &Addr) -> (String, bool) {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push(ip.clone());
            }
            ("host.example".to_owned(), true)
        }
    }

    struct FakeWhois;

    impl WhoisProcessor for FakeWhois {
        fn process(&self, _ip: &Addr) -> (Option<WhoisInfo>, bool) {
            (
                Some(WhoisInfo {
                    orgname: "Example Org".to_owned(),
                    ..WhoisInfo::default()
                }),
                true,
            )
        }
    }

    struct FakeUpdater(mpsc::Sender<(Addr, String, Option<WhoisInfo>)>);

    impl AddressUpdater for FakeUpdater {
        fn update_address(&self, ip: &Addr, host: &str, info: Option<&WhoisInfo>) {
            let _ = self.0.send((ip.clone(), host.to_owned(), info.cloned()));
        }
    }

    #[test]
    fn close_drains_initial_and_queued_addresses_and_rejects_second_close()
    -> Result<(), agh_base::Error> {
        let (updates_tx, updates_rx) = mpsc::channel();
        let rdns_calls = Arc::new(Mutex::new(Vec::new()));
        let mut config = Config::new(Arc::new(FakeUpdater(updates_tx)));
        config.rdns = Arc::new(FakeRdns {
            calls: Arc::clone(&rdns_calls),
        });
        config.whois = Arc::new(FakeWhois);
        config.initial_addresses = vec![Addr::parse("192.0.2.1")?];
        config.queue_capacity = 4;
        let processor = DefaultAddrProc::new(config);
        processor.process(Addr::parse("192.0.2.2")?);
        processor.close()?;

        let updates: Vec<_> = updates_rx.try_iter().collect();
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].1, "host.example");
        assert_eq!(
            updates[0].2.as_ref().map(|info| info.orgname.as_str()),
            Some("Example Org")
        );
        assert_eq!(
            rdns_calls
                .lock()
                .map(|calls| calls.len())
                .unwrap_or_default(),
            2
        );
        assert!(processor.close().is_err());

        Ok(())
    }

    #[test]
    fn loopback_skips_rdns_but_still_updates_whois() -> Result<(), agh_base::Error> {
        let (updates_tx, updates_rx) = mpsc::channel();
        let rdns_calls = Arc::new(Mutex::new(Vec::new()));
        let mut config = Config::new(Arc::new(FakeUpdater(updates_tx)));
        config.rdns = Arc::new(FakeRdns {
            calls: Arc::clone(&rdns_calls),
        });
        config.whois = Arc::new(FakeWhois);
        config.queue_capacity = 2;
        let processor = DefaultAddrProc::new(config);
        processor.process(Addr::parse("127.0.0.1")?);
        processor.close()?;

        let updates: Vec<_> = updates_rx.try_iter().collect();
        assert_eq!(updates.len(), 1);
        assert!(updates[0].1.is_empty());
        assert_eq!(
            rdns_calls
                .lock()
                .map(|calls| calls.len())
                .unwrap_or_default(),
            0
        );
        assert_eq!(
            updates[0].2.as_ref().map(|info| info.orgname.as_str()),
            Some("Example Org")
        );

        Ok(())
    }

    #[test]
    fn empty_processor_close_is_idempotent() -> Result<(), agh_base::Error> {
        let processor = EmptyAddrProc;
        processor.process(Addr::parse("192.0.2.1")?);
        processor.close()?;
        processor.close()?;
        Ok(())
    }
}
