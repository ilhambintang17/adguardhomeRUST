//! `DefaultManager`: keeps the current certificate and reloads it.

use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use agh_base::Error;
use agh_os::errno::PathError;
use agh_os::log::{self, KEY_ERROR, Logger};
use agh_os::watcher::FsWatcher;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::tls::{
    CertPool, ExtendedTlsConfig, KeyPair, TlsConfigStatus, certificate_has_ip, load_tls_config,
    parse_ciphers, root_cas, x509_key_pair,
};

struct State {
    conf: ExtendedTlsConfig,
    cert_path: String,
    key_path: String,
    cert: Option<Arc<KeyPair>>,
    /// Whether a TLS configuration was ever made.
    ready: bool,
    cert_modified: Option<SystemTime>,
}

struct Shared {
    logger: Logger,
    watcher: Arc<dyn FsWatcher>,
    roots: CertPool,
    ciphers: Option<Vec<u16>>,
    state: Mutex<State>,
}

/// `DefaultManager`.
pub struct DefaultManager {
    shared: Arc<Shared>,
    updates: mpsc::Sender<()>,
    pending: Mutex<Option<mpsc::Receiver<()>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn modified(path: &str) -> Result<SystemTime, Error> {
    let path = Path::new(path);
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map_err(|e| Error::msg(PathError::new("stat", path, e).to_string()))
}

impl Shared {
    fn key_pair(conf: &ExtendedTlsConfig) -> Result<KeyPair, String> {
        let mut pair = x509_key_pair(
            conf.certificate_chain_data.as_deref().unwrap_or_default(),
            conf.private_key_data.as_deref().unwrap_or_default(),
        )?;
        pair.leaf.dns_names.sort();
        Ok(pair)
    }

    /// `setLocked`.
    fn watch(&self, state: &mut State, cert: &str, key: &str) -> Result<(), Error> {
        log::debug!(self.logger, "setting", "cert" => cert, "key" => key);
        let mut errors = Vec::new();
        let old = [("old cert", &state.cert_path), ("old key", &state.key_path)];
        for (what, path) in old {
            if !path.is_empty()
                && let Err(e) = self.watcher.remove(Path::new(path))
            {
                errors.push(e.context(format!("unwatching {what} {path}")));
            }
        }
        for (what, path) in [("new cert", cert), ("new key", key)] {
            if !path.is_empty()
                && let Err(e) = self.watcher.add(Path::new(path))
            {
                errors.push(e.context(format!("watching {what} {path}")));
            }
        }
        state.cert_path = cert.to_owned();
        state.key_path = key.to_owned();
        Error::join(errors).map_or(Ok(()), Err)
    }

    fn set_cert_file_time(&self, state: &mut State) {
        if state.conf.certificate_path.is_empty() {
            return;
        }
        match modified(&state.conf.certificate_path) {
            Ok(time) => state.cert_modified = Some(time),
            Err(err) => {
                log::error!(self.logger, "looking up certificate path", KEY_ERROR => &err.to_string());
            }
        }
    }

    /// `prepareTLSConfig`.
    fn prepare(&self, state: &mut State) -> Result<(), Error> {
        let mut status = std::mem::take(&mut state.conf.status);
        let loaded = load_tls_config(&self.logger, &self.roots, &mut state.conf, &mut status);
        state.conf.status = status;
        if let Err(err) = loaded {
            state.conf.enabled = false;
            return Err(err);
        }
        match Self::key_pair(&state.conf) {
            Ok(pair) => state.cert = Some(Arc::new(pair)),
            Err(err) => {
                if state.conf.port_dnscrypt != 0 && !state.conf.dnscrypt_config_file.is_empty() {
                    log::info!(self.logger, "dnscrypt is configured");
                    return Ok(());
                }
                state.conf.enabled = false;
                return Err(Error::msg(err).context("parsing tls certificate"));
            }
        }
        self.set_cert_file_time(state);
        state.ready = true;
        Ok(())
    }

    /// `updateTLSCert`.
    fn update_cert(state: &mut State, conf: &ExtendedTlsConfig) -> Result<(), Error> {
        let empty = |d: &Option<Vec<u8>>| d.as_ref().is_none_or(Vec::is_empty);
        if empty(&conf.certificate_chain_data) || empty(&conf.private_key_data) {
            return Ok(());
        }
        let pair =
            Self::key_pair(conf).map_err(|e| Error::msg(e).context("loading tls certificate"))?;
        state.cert = Some(Arc::new(pair));
        state.ready = true;
        Ok(())
    }

    fn reload(&self) {
        let mut state = self.state.lock();
        if !state.conf.enabled || state.conf.certificate_path.is_empty() {
            return;
        }
        let time = match modified(&state.conf.certificate_path) {
            Ok(time) => time,
            Err(err) => {
                log::error!(self.logger, "checking certificate file", KEY_ERROR => &err.to_string());
                return;
            }
        };
        if state.cert_modified == Some(time) {
            log::info!(self.logger, "certificate file is not modified");
            return;
        }
        log::info!(self.logger, "certificate file is modified");
        let mut conf = state.conf.clone();
        let mut status = TlsConfigStatus::default();
        if let Err(err) = load_tls_config(&self.logger, &self.roots, &mut conf, &mut status) {
            log::warn!(self.logger, "reloading interrupted", KEY_ERROR => &err.to_string());
            return;
        }
        if let Err(err) = Self::update_cert(&mut state, &conf) {
            log::warn!(self.logger, "failed to update tls certificate", KEY_ERROR => &err.to_string());
            return;
        }
        conf.status = status;
        state.conf = conf;
        state.cert_modified = Some(time);
    }
}

impl DefaultManager {
    /// `NewDefaultManager`.  Like Go, it returns the manager together with the
    /// error of a certificate that can't be used, in which case encryption is
    /// disabled.  `roots` is [`root_cas`] if `None`.
    ///
    /// # Errors
    ///
    /// An unknown cipher name, on which Go panics.
    pub fn new(
        logger: Logger,
        watcher: Arc<dyn FsWatcher>,
        conf: ExtendedTlsConfig,
        serve_plain_dns: bool,
        roots: Option<CertPool>,
    ) -> Result<(Self, Option<Error>), Error> {
        let mut conf = conf;
        let roots = roots.unwrap_or_else(|| root_cas(&logger));
        conf.serve_plain_dns = serve_plain_dns;
        conf.status = TlsConfigStatus::default();
        let ciphers = match conf.override_tls_ciphers.as_deref() {
            None | Some([]) => {
                log::info!(logger, "using default ciphers");
                None
            }
            Some(names) => Some(parse_ciphers(names)?),
        };
        let enabled = conf.enabled;
        let shared = Arc::new(Shared {
            logger,
            watcher,
            roots,
            ciphers,
            state: Mutex::new(State {
                conf,
                cert_path: String::new(),
                key_path: String::new(),
                cert: None,
                ready: false,
                cert_modified: None,
            }),
        });
        let (updates, pending) = mpsc::channel(1);
        let manager = Self {
            shared,
            updates,
            pending: Mutex::new(Some(pending)),
            tasks: Mutex::default(),
        };
        if !enabled {
            return Ok((manager, None));
        }
        let shared = &manager.shared;
        let mut state = shared.state.lock();
        let (cert, key) = (
            state.conf.certificate_path.clone(),
            state.conf.private_key_path.clone(),
        );
        if let Err(err) = shared.watch(&mut state, &cert, &key) {
            log::error!(shared.logger, "setting tls files", KEY_ERROR => &err.to_string());
        }
        let error = shared.prepare(&mut state).err();
        drop(state);
        Ok((manager, error))
    }

    /// Reloads on file events.  It must be called within a `tokio` runtime.
    pub fn start(&self) {
        let mut tasks = self.tasks.lock();
        if let Some(mut events) = self.shared.watcher.events() {
            let updates = self.updates.clone();
            tasks.push(tokio::spawn(async move {
                while events.recv().await.is_some() {
                    // A full channel already asks for a reload.
                    let _ = updates.try_send(());
                }
            }));
        } else {
            log::debug!(self.shared.logger, "watcher does not emit events");
        }
        if let Some(mut pending) = self.pending.lock().take() {
            let shared = Arc::clone(&self.shared);
            tasks.push(tokio::spawn(async move {
                while pending.recv().await.is_some() {
                    log::debug!(shared.logger, "reloading");
                    shared.reload();
                }
            }));
        }
    }

    pub fn shutdown(&self) {
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
        self.shared.watcher.shutdown();
    }

    /// Asks for a reload of the certificate file.
    pub fn refresh(&self) {
        log::debug!(self.shared.logger, "refreshing");
        // A full channel already asks for a reload.
        let _ = self.updates.try_send(());
    }

    /// Reloads the certificate now if the file was modified.
    pub fn reload(&self) {
        self.shared.reload();
    }

    #[must_use]
    pub fn cipher_suites(&self) -> Option<&[u16]> {
        self.shared.ciphers.as_deref()
    }

    #[must_use]
    pub fn roots(&self) -> &CertPool {
        &self.shared.roots
    }

    /// The certificate for a new connection, if encryption is enabled.
    #[must_use]
    pub fn certificate(&self) -> Option<Arc<KeyPair>> {
        let state = self.shared.state.lock();
        state
            .cert
            .clone()
            .filter(|_| state.conf.enabled && state.ready)
    }

    #[must_use]
    pub fn has_ip_addrs(&self) -> bool {
        let state = self.shared.state.lock();
        state
            .cert
            .as_ref()
            .is_some_and(|c| certificate_has_ip(&c.leaf))
    }

    #[must_use]
    pub fn extended_tls_config(&self) -> ExtendedTlsConfig {
        self.shared.state.lock().conf.clone()
    }

    /// `SetExtendedTLSConfig`; returns whether the HTTPS server has to be
    /// restarted.
    ///
    /// # Errors
    ///
    /// The new certificate and key don't form a pair.
    pub fn set_extended_tls_config(
        &self,
        serve_plain_dns: Option<bool>,
        mut conf: ExtendedTlsConfig,
    ) -> Result<bool, Error> {
        let shared = &self.shared;
        let mut state = shared.state.lock();
        if let Err(err) = Shared::update_cert(&mut state, &conf) {
            log::error!(shared.logger, "updating tls certificate", KEY_ERROR => &err.to_string());
            return Err(err);
        }
        conf.serve_plain_dns = serve_plain_dns.unwrap_or(state.conf.serve_plain_dns);
        conf.override_tls_ciphers = state.conf.override_tls_ciphers.clone();
        conf.dnscrypt_config_file = state.conf.dnscrypt_config_file.clone();
        conf.port_dnscrypt = state.conf.port_dnscrypt;
        let restart = state.conf != conf;
        if restart {
            log::info!(shared.logger, "config has changed, restarting https server");
        } else {
            log::info!(shared.logger, "config has not changed");
        }
        state.conf = conf;
        let (cert, key) = if state.conf.enabled {
            (
                state.conf.certificate_path.clone(),
                state.conf.private_key_path.clone(),
            )
        } else {
            (String::new(), String::new())
        };
        if let Err(err) = shared.watch(&mut state, &cert, &key) {
            log::error!(shared.logger, "setting tls files", KEY_ERROR => &err.to_string());
        }
        shared.set_cert_file_time(&mut state);
        Ok(restart)
    }
}

impl Drop for DefaultManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}
