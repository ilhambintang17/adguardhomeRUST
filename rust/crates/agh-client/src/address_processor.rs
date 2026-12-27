//! Bounded background processing of client IP addresses.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, mpsc},
    thread,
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
    /// Closes the input queue and returns while the worker drains queued work.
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
}

impl DefaultAddrProc {
    /// Starts a worker and queues configured initial addresses.
    pub fn new(config: Config) -> Self {
        let initial_addresses = config.initial_addresses.clone();
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        drop(thread::spawn(move || {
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
        }));
        let processor = Self {
            sender: Mutex::new(Some(sender)),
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
    use std::{
        sync::{Arc, Mutex, mpsc},
        thread,
        time::Duration,
    };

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

    struct BlockingUpdater {
        started: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        finished: mpsc::Sender<()>,
    }

    impl AddressUpdater for BlockingUpdater {
        fn update_address(&self, _ip: &Addr, _host: &str, _info: Option<&WhoisInfo>) {
            let _ = self.started.send(());
            if let Ok(release) = self.release.lock() {
                let _ = release.recv();
            }
            let _ = self.finished.send(());
        }
    }

    #[test]
    fn close_drains_queued_addresses_eventually_and_rejects_second_close()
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

        let first = updates_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|err| agh_base::Error::msg(format!("first address update: {err}")))?;
        let second = updates_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|err| agh_base::Error::msg(format!("second address update: {err}")))?;
        assert_eq!(first.1, "host.example");
        assert_eq!(
            first.2.as_ref().map(|info| info.orgname.as_str()),
            Some("Example Org")
        );
        assert_eq!(second.1, "host.example");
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
    fn close_returns_while_worker_is_processing() -> Result<(), agh_base::Error> {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let config = Config::new(Arc::new(BlockingUpdater {
            started: started_tx,
            release: Mutex::new(release_rx),
            finished: finished_tx,
        }));
        let processor = Arc::new(DefaultAddrProc::new(config));
        processor.process(Addr::parse("192.0.2.1")?);
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|err| agh_base::Error::msg(format!("address worker did not start: {err}")))?;

        let (closed_tx, closed_rx) = mpsc::channel();
        let closing_processor = Arc::clone(&processor);
        thread::spawn(move || {
            let _ = closed_tx.send(closing_processor.close());
        });
        let close_result = closed_rx.recv_timeout(Duration::from_secs(1));
        let _ = release_tx.send(());
        finished_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|err| agh_base::Error::msg(format!("address worker did not finish: {err}")))?;
        close_result
            .map_err(|err| agh_base::Error::msg(format!("Close waited for worker: {err}")))??;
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

        let update = updates_rx
            .recv_timeout(Duration::from_secs(1))
            .map_err(|err| agh_base::Error::msg(format!("loopback update: {err}")))?;
        assert!(update.1.is_empty());
        assert_eq!(
            rdns_calls
                .lock()
                .map(|calls| calls.len())
                .unwrap_or_default(),
            0
        );
        assert_eq!(
            update.2.as_ref().map(|info| info.orgname.as_str()),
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
