//! DNS proxy core and Linux UDP, TCP, DoT, and DoH listeners.

mod cache;
mod ecs;
mod fastest;
mod https;
mod https3;
mod ratelimit;
mod route;
mod server;
mod upstream;
mod upstream_config;
mod upstream_quic;
mod upstream_tls;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::{extract_reversed_addr, ip_from_reversed_addr, is_locally_served};
use agh_dnsmsg::{
    CLASS_INET, MAX_MSG_SIZE, MIN_MSG_SIZE, Msg, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR,
    RCODE_NOT_IMPLEMENTED, RCODE_SERVER_FAILURE, RCODE_SUCCESS, RData, TYPE_A, TYPE_AAAA, TYPE_ANY,
    TYPE_DS, TYPE_NS, TYPE_PTR, TYPE_SOA,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use cache::{Cache, ClientFlags};

pub use cache::OptimisticCache;
pub use ratelimit::RateLimitConfig;
pub use route::Routes;
pub use server::{ListenerConfig, Listeners};
pub use upstream::{DnsCryptUpstream, Error, Exchange, PlainUpstream, Upstream};
pub use upstream_config::{
    BootstrapFuture, BootstrapResolver, DohRaceUpstream, upstream_from_address,
    upstream_from_address_with_bootstrap, upstream_from_stamp, upstream_from_stamp_with_bootstrap,
};
pub use upstream_quic::{Doh3Upstream, DoqUpstream};
pub use upstream_tls::{DohUpstream, DohVersion, DotUpstream};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpstreamMode {
    #[default]
    LoadBalance,
    Parallel,
    FastestAddr,
}

impl std::str::FromStr for UpstreamMode {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "load_balance" => Ok(Self::LoadBalance),
            "parallel" => Ok(Self::Parallel),
            "fastest_addr" => Ok(Self::FastestAddr),
            _ => Err(Error::new(format!(
                "invalid upstream mode {text:?}, supported: \"load_balance\", \"parallel\", \"fastest_addr\""
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Dnscrypt,
}

/// DNS payload and addresses shared by plain and encrypted listeners.
pub struct Request {
    pub message: Msg,
    pub protocol: Protocol,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    /// Client-specific routes and cache for this request, when configured.
    pub custom_upstream: Option<Arc<CustomUpstreamConfig>>,
}

/// Request-scoped upstream routes and an optional isolated response cache.
pub struct CustomUpstreamConfig {
    routes: Routes,
    cache: Option<Cache>,
}

impl CustomUpstreamConfig {
    /// Creates a custom upstream configuration. A zero cache size uses the
    /// 64 KiB default from dnsproxy v0.87.1.
    pub fn new(routes: Routes, cache_enabled: bool, cache_size: usize) -> Self {
        let cache = cache_enabled.then(|| {
            Cache::new(
                if cache_size == 0 {
                    64 * 1024
                } else {
                    cache_size
                },
                None,
            )
        });
        Self { routes, cache }
    }

    /// Clears entries from the request-scoped cache, if it is enabled.
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }
}

/// A reply and the upstream that provided it, if it was fetched for this request.
#[derive(Clone)]
pub struct Resolution {
    pub message: Msg,
    pub upstream: Option<Arc<dyn Upstream>>,
    pub cached: bool,
}

pub type Handling<'a> = Pin<Box<dyn Future<Output = Option<Msg>> + Send + 'a>>;

/// Optional request handler for application-level filtering and rewriting.
pub trait Handler: Send + Sync {
    fn handle<'a>(&'a self, proxy: &'a Arc<Proxy>, request: Request) -> Handling<'a>;
}

#[derive(Default)]
pub struct Config {
    pub upstreams: Vec<Arc<dyn Upstream>>,
    pub routes: Routes,
    pub private_routes: Option<Routes>,
    pub private_networks: Option<Vec<Prefix>>,
    pub fallback_routes: Routes,
    pub fallbacks: Vec<Arc<dyn Upstream>>,
    pub mode: UpstreamMode,
    pub cache_size: usize,
    pub cache_optimistic: Option<OptimisticCache>,
    pub ecs: bool,
    pub ecs_override: Option<IpAddr>,
    pub rate_limit: Option<RateLimitConfig>,
    pub cache_min_ttl: u32,
    pub cache_max_ttl: u32,
    pub pending_requests: bool,
    pub refuse_any: bool,
    pub dnssec: bool,
    pub dns64: Vec<Prefix>,
    pub fastest_probe_timeout: Duration,
    pub fastest_probe_ports: Option<[u16; 2]>,
    pub handler: Option<Arc<dyn Handler>>,
}

type PendingResult = watch::Sender<Option<Resolution>>;

pub struct Proxy {
    config: Config,
    cache: Option<Cache>,
    subnet_cache: Option<Cache>,
    rate_limit: Option<ratelimit::RateLimit>,
    pending: Mutex<HashMap<Vec<u8>, PendingResult>>,
    refreshing: Mutex<HashSet<Vec<u8>>>,
    stats: Mutex<HashMap<String, (f64, f64)>>,
    fastest: fastest::Fastest,
}

impl Proxy {
    pub fn new(mut config: Config) -> Result<Self, Error> {
        if config.upstreams.is_empty() && config.routes.default.is_empty() {
            return Err(Error::new("no upstreams specified"));
        }
        for (index, prefix) in config.dns64.iter_mut().enumerate() {
            if !prefix.addr().is_6() {
                return Err(Error::new(format!(
                    "prefix at index {index}: {prefix:?} is not an ipv6 prefix"
                )));
            }
            if prefix.bits() > 96 {
                return Err(Error::new(format!(
                    "prefix at index {index}: {prefix:?} is too long for dns64"
                )));
            }
            *prefix = prefix.masked();
        }
        let rate_limit = config
            .rate_limit
            .take()
            .map(ratelimit::RateLimit::new)
            .transpose()?;
        Ok(Self {
            subnet_cache: (config.cache_size != 0 && config.ecs)
                .then(|| Cache::new(config.cache_size, config.cache_optimistic)),
            rate_limit,
            cache: (config.cache_size != 0)
                .then(|| Cache::new(config.cache_size, config.cache_optimistic)),
            config,
            pending: Mutex::default(),
            refreshing: Mutex::default(),
            stats: Mutex::default(),
            fastest: fastest::Fastest::default(),
        })
    }

    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
        if let Some(cache) = &self.subnet_cache {
            cache.clear();
        }
    }

    /// Applies proxy validation and invokes an optional application handler.
    /// A zero result means the client must receive no answer.
    pub async fn handle(self: &Arc<Self>, request: Request) -> Option<Msg> {
        let message = &request.message;
        if message.response {
            return None;
        }
        let [question] = message.question.as_slice() else {
            return Some(reply(message, RCODE_FORMAT_ERROR));
        };
        if self.config.refuse_any && question.qtype == TYPE_ANY {
            let mut response = reply(message, RCODE_NOT_IMPLEMENTED);
            response.set_edns0(1452, false);
            return Some(response);
        }
        let client = Addr::from(request.peer.ip()).unmap();
        if self.private_request(message) && !self.is_private(client) {
            return Some(reply(message, RCODE_NAME_ERROR));
        }
        if request.protocol == Protocol::Udp
            && self
                .rate_limit
                .as_ref()
                .is_some_and(|limiter| !limiter.allowed(request.peer.ip()))
        {
            return None;
        }
        if let Some(handler) = &self.config.handler {
            return handler.handle(self, request).await;
        }
        Some(self.resolve(request).await.message)
    }

    /// Resolves a request independently of any configured application handler.
    pub async fn resolve(self: &Arc<Self>, request: Request) -> Resolution {
        let Request {
            mut message,
            protocol,
            peer,
            custom_upstream,
            ..
        } = request;
        if message.question.len() != 1 {
            return Resolution {
                message: reply(&message, RCODE_FORMAT_ERROR),
                upstream: None,
                cached: false,
            };
        }

        let private = self.private_request(&message);
        let client_private = private && self.is_private(Addr::from(peer.ip()).unmap());
        let subnet = if self.config.ecs {
            ecs::prepare(&mut message, self.config.ecs_override.unwrap_or(peer.ip()))
        } else {
            None
        };
        let flags = ClientFlags::new(&message);
        let cache = if let Some(custom) = custom_upstream.as_ref() {
            custom.cache.as_ref()
        } else if subnet.is_some() {
            self.subnet_cache.as_ref()
        } else {
            self.cache.as_ref()
        };
        let cache = cache.filter(|_| !private && !message.checking_disabled);
        if cache.is_some() && self.config.dnssec {
            if let Some(opt) = message.edns0_mut() {
                opt.set_do(true);
            } else {
                message.set_edns0(2048, true);
            }
        }
        let key = cache.map(|_| cache::key(&message));
        let mut pending_key = key
            .as_ref()
            .map(|key| subnet.map_or_else(|| key.clone(), |prefix| ecs::subnet_key(key, prefix)));
        if let (Some(custom), Some(key)) = (custom_upstream.as_ref(), pending_key.as_mut()) {
            let mut scoped = (Arc::as_ptr(custom) as usize).to_be_bytes().to_vec();
            scoped.extend_from_slice(key);
            *key = scoped;
        }
        let mut pending = None;
        if self.config.pending_requests
            && let Some(key) = pending_key.as_deref()
        {
            loop {
                let entry = {
                    let mut storage = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(sender) = storage.get(key) {
                        Err(sender.subscribe())
                    } else {
                        let (sender, _) = watch::channel(None);
                        storage.insert(key.to_vec(), sender.clone());
                        Ok(Pending {
                            storage: &self.pending,
                            key,
                            sender,
                        })
                    }
                };
                match entry {
                    Ok(leader) => {
                        pending = Some(leader);
                        break;
                    }
                    Err(mut waiter) => {
                        if let Ok(result) = waiter.wait_for(Option::is_some).await
                            && let Some(mut result) = result.clone()
                        {
                            result.message.set_reply(&message);
                            return result;
                        }
                        // The leader was canceled. A waiter becomes the leader.
                    }
                }
            }
        }

        if let (Some(cache), Some(key)) = (cache, key.as_deref())
            && let Some((mut response, expired)) = if let Some(subnet) = subnet {
                (0..=subnet.bits()).rev().find_map(|bits| {
                    let network = Prefix::from_addr(subnet.addr(), bits).masked();
                    cache.load(&message, &ecs::subnet_key(key, network))
                })
            } else {
                cache.load(&message, key)
            }
        {
            if expired && let Some(pending_key) = pending_key.clone() {
                self.refresh(message.clone(), key.to_vec(), pending_key, subnet);
            }
            cache::filter(&mut response, flags, 0);
            scrub(&mut response, flags, &message, protocol);
            let result = Resolution {
                message: response,
                upstream: None,
                cached: true,
            };
            if let Some(leader) = pending {
                leader.finish(&result);
            }
            return result;
        }

        let (mut response, upstream, edns) = match self
            .query_upstreams(
                &message,
                private,
                client_private,
                custom_upstream.as_deref(),
            )
            .await
        {
            Ok((mut response, upstream)) if response.question.len() == 1 => {
                response.authoritative = false;
                override_ttl(
                    &mut response,
                    self.config.cache_min_ttl,
                    self.config.cache_max_ttl,
                );
                if let (Some(cache), Some(key)) = (cache, key.as_ref())
                    && !response.checking_disabled
                {
                    if let Some(subnet) = subnet {
                        if let Some(prefix) = ecs::store_prefix(&response, subnet) {
                            cache.store(
                                ecs::subnet_key(key, prefix),
                                &response,
                                upstream.address(),
                            );
                        }
                    } else {
                        cache.store(key.clone(), &response, upstream.address());
                    }
                }
                (response, Some(upstream), flags.edns)
            }
            _ if private && (!client_private || self.config.private_routes.is_none()) => {
                return Resolution {
                    message: reply(&message, RCODE_NAME_ERROR),
                    upstream: None,
                    cached: false,
                };
            }
            _ => (reply(&message, RCODE_SERVER_FAILURE), None, None),
        };

        cache::filter(&mut response, flags, 0);
        scrub(
            &mut response,
            ClientFlags { edns, ..flags },
            &message,
            protocol,
        );
        let result = Resolution {
            message: response,
            upstream,
            cached: false,
        };
        if let Some(leader) = pending {
            leader.finish(&result);
        }
        result
    }

    fn refresh(
        self: &Arc<Self>,
        request: Msg,
        key: Vec<u8>,
        refresh_key: Vec<u8>,
        subnet: Option<Prefix>,
    ) {
        if !self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(refresh_key.clone())
        {
            return;
        }
        let proxy = Arc::downgrade(self);
        tokio::spawn(async move {
            let Some(proxy) = proxy.upgrade() else { return };
            if let Ok((mut response, upstream)) =
                proxy.query_upstreams(&request, false, false, None).await
            {
                response.authoritative = false;
                override_ttl(
                    &mut response,
                    proxy.config.cache_min_ttl,
                    proxy.config.cache_max_ttl,
                );
                if let Some(subnet) = subnet {
                    if let Some(cache) = &proxy.subnet_cache
                        && let Some(prefix) = ecs::store_prefix(&response, subnet)
                    {
                        cache.store(ecs::subnet_key(&key, prefix), &response, upstream.address());
                    }
                } else if let Some(cache) = &proxy.cache {
                    cache.store(key, &response, upstream.address());
                }
            }
            proxy
                .refreshing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&refresh_key);
        });
    }

    fn is_private(&self, addr: Addr) -> bool {
        self.config.private_networks.as_ref().map_or_else(
            || is_locally_served(addr.clone()),
            |nets| nets.iter().any(|net| net.contains(addr.clone())),
        )
    }

    fn private_request(&self, request: &Msg) -> bool {
        let question = &request.question[0];
        if !matches!(question.qtype, TYPE_PTR | TYPE_SOA | TYPE_NS) {
            return false;
        }
        if let Ok(prefix) = extract_reversed_addr(&question.name)
            && self.is_private(prefix.addr())
        {
            return true;
        }
        if question.qtype != TYPE_PTR || self.config.dns64.is_empty() {
            return false;
        }
        ip_from_reversed_addr(&question.name).is_ok_and(|addr| {
            self.config
                .dns64
                .iter()
                .any(|prefix| prefix.contains(addr.clone()))
                || addr.as_16()[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]
        })
    }

    async fn query_upstreams(
        &self,
        request: &Msg,
        private: bool,
        client_private: bool,
        custom_upstream: Option<&CustomUpstreamConfig>,
    ) -> Result<(Msg, Arc<dyn Upstream>), Error> {
        let q = &request.question[0];
        let upstreams = if private {
            self.config
                .private_routes
                .as_ref()
                .filter(|_| client_private)
                .map_or(&[][..], |routes| routes.select(&q.name, false))
        } else {
            custom_upstream
                .map(|custom| {
                    custom.routes.select_with_default(
                        &q.name,
                        q.qtype == TYPE_DS,
                        &custom.routes.default,
                    )
                })
                .filter(|selected| !selected.is_empty())
                .unwrap_or_else(|| {
                    let defaults = if self.config.routes.default.is_empty() {
                        &self.config.upstreams
                    } else {
                        &self.config.routes.default
                    };
                    self.config
                        .routes
                        .select_with_default(&q.name, q.qtype == TYPE_DS, defaults)
                })
        };
        if upstreams.is_empty() {
            return Err(Error::new("selecting upstream: no upstreams specified"));
        }
        match self.exchange(upstreams, request).await {
            Ok((mut response, mut source)) => {
                if let Some(prefix) = self.config.dns64.first().copied()
                    && dns64_required(request, &mut response, &self.config.dns64)
                {
                    let mut ipv4_request = request.clone();
                    ipv4_request.question[0].qtype = TYPE_A;
                    if let Ok((ipv4_response, dns64_source)) =
                        self.exchange(upstreams, &ipv4_request).await
                        && synthesize_dns64(request, &mut response, ipv4_response, prefix)
                    {
                        source = dns64_source;
                    }
                }
                Ok((response, source))
            }
            Err(err)
                if private
                    || (self.config.fallbacks.is_empty()
                        && self.config.fallback_routes.default.is_empty()) =>
            {
                Err(err)
            }
            Err(_) => parallel(
                self.config.fallback_routes.select_with_default(
                    &q.name,
                    false,
                    if self.config.fallback_routes.default.is_empty() {
                        &self.config.fallbacks
                    } else {
                        &self.config.fallback_routes.default
                    },
                ),
                request,
                false,
            )
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::new("no upstreams specified")),
        }
    }

    async fn exchange(
        &self,
        upstreams: &[Arc<dyn Upstream>],
        request: &Msg,
    ) -> Result<(Msg, Arc<dyn Upstream>), Error> {
        if upstreams.len() == 1 && self.config.mode != UpstreamMode::FastestAddr {
            let source = &upstreams[0];
            return Ok((source.exchange(request).await?, source.clone()));
        }
        match self.config.mode {
            UpstreamMode::Parallel => parallel(upstreams, request, false)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| Error::new("no upstreams specified")),
            UpstreamMode::FastestAddr
                if matches!(request.question[0].qtype, TYPE_A | TYPE_AAAA) =>
            {
                let mut replies = parallel(upstreams, request, true).await?;
                if let Some(ip) = self
                    .fastest
                    .select(
                        &replies,
                        self.config.fastest_probe_timeout,
                        self.config.fastest_probe_ports.unwrap_or([80, 443]),
                    )
                    .await
                    && let Some(index) = replies.iter().position(|(msg, _)| {
                        msg.answer
                            .iter()
                            .any(|record| fastest::record_ip(record) == Some(ip))
                    })
                {
                    let (mut msg, source) = replies.swap_remove(index);
                    msg.answer.retain(|record| {
                        fastest::record_ip(record).is_none_or(|candidate| candidate == ip)
                    });
                    return Ok((msg, source));
                }
                Ok(replies.swap_remove(0))
            }
            _ => self.load_balance(upstreams, request).await,
        }
    }

    async fn load_balance(
        &self,
        upstreams: &[Arc<dyn Upstream>],
        request: &Msg,
    ) -> Result<(Msg, Arc<dyn Upstream>), Error> {
        let mut weights: Vec<_> = {
            let stats = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
            upstreams
                .iter()
                .map(|u| match stats.get(u.address()) {
                    Some(&(sum, count)) if sum > 0.0 => count / sum,
                    _ => 1.0,
                })
                .collect()
        };
        let mut errors = Vec::new();
        while weights.iter().any(|weight| *weight > 0.0) {
            let random = f64::from(getrandom::u32().map_err(|err| Error::new(err.to_string()))?)
                / (f64::from(u32::MAX) + 1.0);
            let mut score = random * weights.iter().sum::<f64>();
            let Some(index) = weights.iter().position(|weight| {
                score -= weight;
                score < 0.0
            }) else {
                break;
            };
            weights[index] = 0.0;
            let u = &upstreams[index];
            let started = Instant::now();
            let result = u.exchange(request).await;
            let elapsed = if result.is_ok() {
                started.elapsed()
            } else {
                Duration::from_secs(10)
            };
            {
                let mut stats = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
                let (sum, count) = stats.entry(u.address().to_owned()).or_default();
                *sum += elapsed.as_micros() as f64;
                *count += 1.0;
            }
            match result {
                Ok(msg) => return Ok((msg, u.clone())),
                Err(err) => errors.push(err.to_string()),
            }
        }
        Err(Error::new(format!(
            "all upstreams failed to exchange request: {}",
            errors.join("\n")
        )))
    }
}

struct Pending<'a> {
    storage: &'a Mutex<HashMap<Vec<u8>, PendingResult>>,
    key: &'a [u8],
    sender: PendingResult,
}

impl Pending<'_> {
    fn finish(self, result: &Resolution) {
        self.sender.send_replace(Some(result.clone()));
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.storage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.key);
    }
}

pub(crate) fn reply(request: &Msg, code: u16) -> Msg {
    let mut response = Msg {
        recursion_available: true,
        ..Msg::default()
    };
    response.set_rcode(request, code);
    response
}

fn scrub(response: &mut Msg, flags: ClientFlags, request: &Msg, protocol: Protocol) {
    if let Some((size, do_bit)) = flags.edns
        && response.edns0().is_none()
    {
        response.set_edns0(size, do_bit);
    }
    let size = if protocol == Protocol::Udp {
        request.edns0().map_or(MIN_MSG_SIZE, |opt| {
            usize::from(opt.udp_size()).max(MIN_MSG_SIZE)
        })
    } else {
        MAX_MSG_SIZE
    };
    response.truncate(size);
    response.compress = true;
}

fn override_ttl(response: &mut Msg, min_ttl: u32, max_ttl: u32) {
    for record in response
        .answer
        .iter_mut()
        .chain(&mut response.extra)
        .chain(&mut response.ns)
    {
        if record.ttl < min_ttl {
            record.ttl = min_ttl;
        } else if max_ttl != 0 {
            record.ttl = record.ttl.min(max_ttl);
        }
    }
}

async fn parallel(
    upstreams: &[Arc<dyn Upstream>],
    request: &Msg,
    all: bool,
) -> Result<Vec<(Msg, Arc<dyn Upstream>)>, Error> {
    if upstreams.is_empty() {
        return Err(Error::new("no upstreams specified"));
    }
    if upstreams.len() == 1 {
        return Ok(vec![(
            upstreams[0].exchange(request).await?,
            upstreams[0].clone(),
        )]);
    }
    if !all {
        let (sender, mut results) = mpsc::channel(upstreams.len());
        let request = Arc::new(request.clone());
        for upstream in upstreams.iter().cloned() {
            let sender = sender.clone();
            let request = request.clone();
            tokio::spawn(async move {
                let result = upstream
                    .exchange(&request)
                    .await
                    .map(|response| (response, upstream));
                let _ = sender.send(result).await;
            });
        }
        drop(sender);

        let mut errors = Vec::new();
        let mut first_server_failure = None;
        while let Some(result) = results.recv().await {
            match result {
                Ok((response, upstream)) if response.rcode != agh_dnsmsg::RCODE_SERVER_FAILURE => {
                    return Ok(vec![(response, upstream)]);
                }
                Ok(result) => {
                    if first_server_failure.is_none() {
                        first_server_failure = Some(result);
                    }
                }
                Err(error) => errors.push(error.to_string()),
            }
        }
        if let Some(result) = first_server_failure {
            return Ok(vec![result]);
        }
        if errors.is_empty() {
            return Err(Error::new("none of upstream servers responded"));
        }
        return Err(Error::new(errors.join("\n")));
    }

    let mut tasks = JoinSet::new();
    let request = Arc::new(request.clone());
    for upstream in upstreams.iter().cloned() {
        let request = request.clone();
        tasks.spawn(async move { upstream.exchange(&request).await.map(|rsp| (rsp, upstream)) });
    }
    let mut replies = Vec::new();
    let mut errors = Vec::new();
    while let Some(value) = tasks.join_next().await {
        match value {
            Ok(Ok(resp)) => {
                replies.push(resp);
            }
            Ok(Err(err)) => errors.push(err.to_string()),
            Err(err) => errors.push(err.to_string()),
        }
    }
    if replies.is_empty() {
        return Err(Error::new(errors.join("\n")));
    }
    Ok(replies)
}

fn dns64_required(request: &Msg, response: &mut Msg, prefixes: &[Prefix]) -> bool {
    let question = &request.question[0];
    if question.qtype != TYPE_AAAA
        || question.qclass != CLASS_INET
        || response.rcode == RCODE_NAME_ERROR
    {
        return false;
    }
    if response.rcode != RCODE_SUCCESS {
        return true;
    }
    let mut has_ipv6 = false;
    response.answer.retain(|record| match record.data {
        RData::Aaaa(Some(ip)) => {
            let allowed = !prefixes
                .iter()
                .any(|prefix| prefix.contains(Addr::from(IpAddr::V6(ip))));
            has_ipv6 |= allowed;
            allowed
        }
        RData::Aaaa(None) => false,
        _ => true,
    });
    !has_ipv6
}

fn synthesize_dns64(request: &Msg, original: &mut Msg, mut v4: Msg, prefix: Prefix) -> bool {
    if v4.answer.is_empty() {
        return false;
    }
    let soa_ttl = original
        .ns
        .iter()
        .find(|record| record.rtype == TYPE_SOA && record.name == request.question[0].name)
        .map_or(600, |record| record.ttl);
    for record in &mut v4.answer {
        if let RData::A(addr) = record.data {
            let Some(addr) = addr else { return false };
            let mut bytes = prefix.addr().as_16();
            bytes[12..].copy_from_slice(&addr.octets());
            record.rtype = TYPE_AAAA;
            record.ttl = record.ttl.min(soa_ttl);
            record.data = RData::Aaaa(Some(Ipv6Addr::from(bytes)));
        }
    }
    original.answer = v4.answer;
    original.ns = v4.ns;
    original.extra = v4.extra;
    true
}
