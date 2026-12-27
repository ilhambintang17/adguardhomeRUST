//! The M1 thin slice: filtering, caching, and forwarding over plain DNS, DoT,
//! and DoH, taking the command line and the part of `AdGuardHome.yaml` that
//! `rust/oracle/goslice` takes. It has no API, query log, or statistics.

mod block;
mod config;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use agh_dnsproxy::{Config, ListenerConfig, PlainUpstream, Proxy, Upstream};
use agh_urlfilter::{DnsEngine, RuleList};
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::signal::unix::{SignalKind, signal};

type Error = Box<dyn std::error::Error + Send + Sync>;

struct Args {
    config: PathBuf,
    work: PathBuf,
}

fn args(mut raw: impl Iterator<Item = String>) -> Result<Args, Error> {
    let mut args = Args {
        config: "AdGuardHome.yaml".into(),
        work: ".".into(),
    };
    while let Some(arg) = raw.next() {
        match arg.as_str() {
            "-c" | "--c" => args.config = raw.next().ok_or("-c needs a path")?.into(),
            "-w" | "--w" => args.work = raw.next().ok_or("-w needs a path")?.into(),
            "--no-check-update" | "--no-permcheck" => {}
            _ => return Err(format!("unknown argument {arg:?}").into()),
        }
    }
    Ok(args)
}

fn engine(ids: &[u64], work: &Path) -> Result<DnsEngine, Error> {
    let mut lists = Vec::new();
    for &id in ids {
        let path = work.join("data/filters").join(format!("{id}.txt"));
        let text = std::fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        lists.push(RuleList::new(id, text));
    }
    Ok(DnsEngine::new(lists)?)
}

fn tls_config(certificate: &Path, key: &Path) -> Result<ServerConfig, Error> {
    let chain = CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?)
}

async fn run(args: Args, workers: usize) -> Result<(), Error> {
    let text = std::fs::read_to_string(&args.config)?;
    let config = config::Config::parse(&text)?;

    let mut upstreams: Vec<Arc<dyn Upstream>> = Vec::new();
    for address in &config.upstreams {
        // goslice passes no timeout, so dnsproxy applies its own default.
        let timeout = Duration::from_secs(10);
        let upstream = match address.strip_prefix("tcp://") {
            Some(address) => PlainUpstream::tcp(address.parse()?, timeout),
            None => {
                let address = address.strip_prefix("udp://").unwrap_or(address);
                PlainUpstream::udp(address.parse()?, timeout)
            }
        };
        upstreams.push(Arc::new(upstream));
    }
    let handler = block::Blocker {
        block: engine(&config.filters, &args.work)?,
        allow: engine(&config.allow_filters, &args.work)?,
        enabled: config.filtering,
        ttl: config.blocked_response_ttl,
    };
    let proxy = Arc::new(Proxy::new(Config {
        upstreams,
        cache_size: config.cache_size,
        handler: Some(Arc::new(handler)),
        ..Config::default()
    })?);

    let mut listen = ListenerConfig {
        udp_sockets: workers,
        ..ListenerConfig::default()
    };
    for &host in &config.hosts {
        listen.udp.push(SocketAddr::new(host, config.port));
        listen.tcp.push(SocketAddr::new(host, config.port));
        if let Some(tls) = &config.tls {
            if tls.port_dns_over_tls != 0 {
                listen
                    .tls
                    .push(SocketAddr::new(host, tls.port_dns_over_tls));
            }
            if tls.port_https != 0 {
                listen.https.push(SocketAddr::new(host, tls.port_https));
            }
        }
    }
    if let Some(tls) = &config.tls
        && !(listen.tls.is_empty() && listen.https.is_empty())
    {
        listen.tls_config = Some(Arc::new(tls_config(&tls.certificate, &tls.private_key)?));
    }

    // Install the handlers before serving, so an early signal stops cleanly.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let listeners = proxy.listen(listen).await?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    listeners.shutdown().await;
    Ok(())
}

/// Uses every descriptor the hard limit allows, as the Go runtime does at
/// startup. Like Go, carries on with the old limit if that fails.
fn raise_descriptor_limit() {
    if let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE)
        && soft != hard
    {
        let _ = setrlimit(Resource::RLIMIT_NOFILE, hard, hard);
    }
}

fn main() -> ExitCode {
    raise_descriptor_limit();
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let result = args(std::env::args().skip(1)).and_then(|args| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()?
            .block_on(run(args, workers))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("agh-slice: {err}");
            ExitCode::FAILURE
        }
    }
}
