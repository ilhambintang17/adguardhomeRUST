//! The request pipeline: `requesthandler.go`, `process.go`, `filter.go`,
//! `ipset.go` and `stats.go`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::{
    extract_reversed_addr, ip_to_reversed_addr, is_locally_served, is_special_purpose,
    is_subdomain, validate_domain_name,
};
use agh_dnsmsg::{
    Edns0, Msg, Question, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR, RCODE_NOT_IMPLEMENTED,
    RCODE_SERVER_FAILURE, RCODE_SUCCESS, Subnet, RData, Record, Svcb, SvcbParam, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_CNAME,
    TYPE_HTTPS, TYPE_PTR, TYPE_SVCB, fqdn, new_id, rcode_to_string,
};
use agh_dnsproxy::{
    ConnectionInfo, Handler, Handling, MessageConstructor, Protocol, Proxy, Request,
};

use crate::access::Access;
use crate::clientid::{ServerName, Transport, extract};
use crate::deps::*;
use crate::msg::{Messages, reply, reply_compressed};
use crate::rewrite::rewrite_response;

const DDR_HOST: &[u8] = b"_dns.resolver.arpa.";
const MOZILLA_HOST: &[u8] = b"use-application-dns.net.";
const HEALTHCHECK_HOST: &[u8] = b"healthcheck.adguardhome.test.";
const DEFAULT_BLOCKED_HOSTS: [&str; 3] = ["version.bind", "id.server", "hostname.bind"];

/// The settings of the DNS server the pipeline reads.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub allowed_clients: Vec<String>,
    pub disallowed_clients: Vec<String>,
    pub blocked_hosts: Vec<String>,
    pub aaaa_disabled: bool,
    pub refuse_any: bool,
    pub handle_ddr: bool,
    pub server_name: ServerName,
    /// Ports of the DoH, DoT and DoQ listeners, for DDR.
    pub https_ports: Vec<u16>,
    pub tls_ports: Vec<u16>,
    pub quic_ports: Vec<u16>,
    /// Whether the certificate names IP addresses.
    pub cert_has_ip_addrs: bool,
    /// Empty means `lan`.
    pub local_domain: String,
    pub use_dns64: bool,
    pub dns64_prefixes: Vec<Prefix>,
    /// `None` means the locally-served networks.  It must equal the one of the
    /// proxy.
    pub private_networks: Option<Vec<Prefix>>,
    pub use_private_rdns: bool,
    pub bogus_nxdomain: Vec<Prefix>,
    pub ecs: bool,
    pub ecs_override: Option<IpAddr>,
    /// Whether the proxy has a cache, and DNSSEC on.  Both must equal the ones
    /// of the proxy.
    pub cache_enabled: bool,
    pub dnssec: bool,
    /// The addresses of the fallback upstreams of the proxy, as
    /// `Upstream::address` gives them.
    pub fallbacks: Vec<String>,
}

/// The parts of the application the server calls.
pub struct Parts {
    pub filtering: Arc<dyn Filtering>,
    pub dhcp: Arc<dyn Dhcp>,
    pub clients: Option<Arc<dyn Clients>>,
    pub query_log: Option<Arc<dyn QueryLog>>,
    pub stats: Option<Arc<dyn Stats>>,
    pub ipset: Option<Arc<dyn Ipset>>,
    pub addr_processor: Option<Arc<dyn AddrProcessor>>,
}

/// One request, as `proxy.DNSContext` before the request handler.
#[derive(Debug, Clone)]
pub struct Query {
    pub message: Msg,
    pub protocol: Protocol,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub transport: Transport,
    pub is_private_client: bool,
    pub requested_private_rdns: Option<Prefix>,
    /// Record the log messages of the stages.
    pub trace: bool,
}

/// What became of a request.
#[derive(Debug, Default)]
pub struct Outcome {
    /// `None` sends nothing.
    pub response: Option<Msg>,
    /// Set when a stage failed; the response, if any, is still sent.
    pub error: Option<String>,
    pub trace: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Next,
    Finish,
    Error,
}

/// `dnsContext` together with the parts of `proxy.DNSContext` it changes.
struct Context<'a> {
    proxy: &'a Arc<Proxy>,
    req: Msg,
    res: Option<Msg>,
    protocol: Protocol,
    peer: SocketAddr,
    local: SocketAddr,
    client_ip: IpAddr,
    is_private_client: bool,
    requested_private_rdns: Option<Prefix>,
    client_id: String,
    setts: Settings,
    result: FilterResult,
    orig_response: Option<Msg>,
    orig_question: Option<Question>,
    protection_enabled: bool,
    response_from_upstream: bool,
    response_ad: bool,
    is_dhcp_host: bool,
    upstream: String,
    upstream_stats: Vec<UpstreamStat>,
    cached: bool,
    req_ecs: Option<(IpAddr, u8)>,
    error: Option<String>,
    start: Instant,
    trace: Option<Vec<&'static str>>,
}

impl Context<'_> {
    fn log(&mut self, message: &'static str) {
        if let Some(trace) = &mut self.trace {
            trace.push(message);
        }
    }

    fn qtype(&self) -> u16 {
        self.req.question.first().map_or(0, |q| q.qtype)
    }

    fn qname(&self) -> &[u8] {
        self.req.question.first().map_or(&[], |q| &q.name)
    }
}

/// The DNS server: the request handler of the proxy.
pub struct Server {
    conf: Config,
    parts: Parts,
    access: RwLock<Arc<Access>>,
    anonymize: AtomicBool,
    local_suffix: Vec<u8>,
    dns64_prefix: Option<Prefix>,
}

fn base_addr(ip: IpAddr) -> Addr {
    Addr::from(ip)
}

/// `aghnet.NormalizeDomain`.
pub fn normalize_domain(host: &[u8]) -> Vec<u8> {
    if host == b"." {
        return host.to_vec();
    }

    host.strip_suffix(b".").unwrap_or(host).to_ascii_lowercase()
}

fn anonymized(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            IpAddr::V4(Ipv4Addr::new(a, b, 0, 0))
        }
        IpAddr::V6(ip) => {
            let mut bytes = ip.octets();
            bytes[6..].fill(0);
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
    }
}

/// The client subnet dnsproxy adds to, or finds in, a request, and whether it
/// is added.
fn request_ecs(req: &Msg, from: IpAddr) -> Option<((IpAddr, u8), bool)> {
    let own = req.edns0().and_then(|opt| match &opt.data {
        RData::Opt(options) => options.iter().find_map(|o| match o {
            Edns0::Subnet(s) => s.address.map(|a| (a, s.source_netmask)),
            _ => None,
        }),
        _ => None,
    });
    if let Some((addr, bits)) = own.filter(|&(_, bits)| bits != 0) {
        return Some(((addr, bits), false));
    }
    let from = from.to_canonical();
    if is_special_purpose(base_addr(from)) {
        return None;
    }
    let bits = if from.is_ipv4() { 24 } else { 56 };
    let prefix = Prefix::from_addr(base_addr(from), bits).masked();
    let masked = prefix.addr().to_string().parse().ok()?;

    Some(((masked, u8::try_from(bits).ok()?), true))
}

/// `setECS`.
fn add_ecs(req: &mut Msg, (address, bits): (IpAddr, u8)) {
    if req.edns0().is_none() {
        req.set_edns0(4096, false);
    }
    if let Some(opt) = req.edns0_mut()
        && let RData::Opt(options) = &mut opt.data
    {
        options.push(Edns0::Subnet(Subnet {
            family: if address.is_ipv4() { 1 } else { 2 },
            source_netmask: bits,
            source_scope: 0,
            address: Some(address),
        }));
    }
}

fn answer_ip(data: &RData) -> Option<IpAddr> {
    match data {
        RData::A(Some(ip)) => Some(IpAddr::V4(*ip)),
        RData::Aaaa(Some(ip)) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}

impl Server {
    pub fn new(mut conf: Config, parts: Parts) -> Result<Self, String> {
        if let BlockingMode::CustomIp { ipv4, ipv6 } = parts.filtering.blocking_mode() {
            if ipv4.is_none() {
                return Err("checking blocking mode: blocking_ipv4 must be valid ipv4 on custom_ip blocking_mode".into());
            }
            if ipv6.is_none() {
                return Err("checking blocking mode: blocking_ipv6 must be valid ipv6 on custom_ip blocking_mode".into());
            }
        }
        let local_suffix = if conf.local_domain.is_empty() {
            "lan".to_owned()
        } else {
            validate_domain_name(&conf.local_domain).map_err(|e| format!("local domain: {e}"))?;
            conf.local_domain.to_lowercase()
        };
        if conf.blocked_hosts.is_empty() {
            conf.blocked_hosts = DEFAULT_BLOCKED_HOSTS.map(str::to_owned).to_vec();
        }
        let access = Access::new(
            &conf.allowed_clients,
            &conf.disallowed_clients,
            &conf.blocked_hosts,
        )
        .map_err(|e| format!("preparing access: {e}"))?;
        let dns64_prefix = conf.use_dns64.then(|| {
            conf.dns64_prefixes.first().copied().unwrap_or_else(|| {
                let well_known = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);
                Prefix::from_addr(base_addr(IpAddr::V6(well_known)), 96)
            })
        });

        Ok(Self {
            conf,
            parts,
            access: RwLock::new(Arc::new(access)),
            anonymize: AtomicBool::new(false),
            local_suffix: local_suffix.into_bytes(),
            dns64_prefix,
        })
    }

    /// The current access settings.
    pub fn access(&self) -> Arc<Access> {
        self.access
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_access(&self, access: Access) {
        *self.access.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(access);
    }

    /// Turns the anonymization of client addresses on or off.
    pub fn set_anonymize_client_ip(&self, on: bool) {
        self.anonymize.store(on, Ordering::Relaxed);
    }

    /// `Server.IsBlockedClient`.
    pub fn is_blocked_client(&self, ip: Option<IpAddr>, client_id: &str) -> (bool, String) {
        let ip = ip.map(base_addr);

        self.access().is_blocked_client(ip.as_ref(), client_id)
    }

    fn is_private(&self, addr: Addr) -> bool {
        self.conf.private_networks.as_ref().map_or_else(
            || is_locally_served(addr.clone()),
            |nets| nets.iter().any(|net| net.contains(addr.clone())),
        )
    }

    /// What dnsproxy knows about a request before calling the handler.
    pub fn query(&self, request: &Request, transport: Transport) -> Query {
        let mut requested_private_rdns = None;
        if let [q] = request.message.question.as_slice()
            && matches!(
                q.qtype,
                TYPE_PTR | agh_dnsmsg::TYPE_SOA | agh_dnsmsg::TYPE_NS
            )
            && let Ok(prefix) = extract_reversed_addr(&q.name)
            && self.is_private(prefix.addr())
        {
            requested_private_rdns = Some(prefix);
        }

        Query {
            message: request.message.clone(),
            protocol: request.protocol,
            peer: request.peer,
            local: request.local,
            transport,
            is_private_client: self.is_private(base_addr(request.peer.ip().to_canonical())),
            requested_private_rdns,
            trace: false,
        }
    }

    fn msgs(&self) -> Messages {
        Messages {
            ttl: self.parts.filtering.blocked_response_ttl(),
        }
    }

    /// `Server.Wrap(Server)`: the access settings and the ClientID, then the
    /// pipeline.
    pub async fn serve(&self, proxy: &Arc<Proxy>, query: Query) -> Outcome {
        let client_ip = query.peer.ip().to_canonical();
        let mut trace = query.trace.then(Vec::new);
        let mut log = |message| {
            if let Some(trace) = &mut trace {
                trace.push(message);
            }
        };
        let answered = |response, trace: Option<Vec<_>>| Outcome {
            response,
            error: None,
            trace: trace.unwrap_or_default(),
        };
        let mut read_name = false;
        let id = extract(
            &self.conf.server_name,
            query.protocol,
            &query.transport,
            &mut read_name,
        );
        if read_name {
            log("got client server name");
        }
        // Go logs the error and answers SERVFAIL.
        let Ok(id) = id else {
            return answered(Some(reply(&query.message, RCODE_SERVER_FAILURE)), trace);
        };
        let access = self.access();
        let (mut blocked, _) = access.is_blocked_client(Some(&base_addr(client_ip)), &id);
        if !blocked
            && let [q] = query.message.question.as_slice()
            && access.is_blocked_host(&normalize_domain(&q.name), q.qtype)
        {
            log("request is in access blocklist");
            blocked = true;
        }
        if blocked {
            let response = (!matches!(query.protocol, Protocol::Udp | Protocol::Dnscrypt))
                .then(|| reply(&query.message, agh_dnsmsg::RCODE_REFUSED));

            return answered(response, trace);
        }

        self.serve_dns(proxy, query, client_ip, id, trace).await
    }

    /// `Server.ServeDNS`: the nine stages in order.
    async fn serve_dns(
        &self,
        proxy: &Arc<Proxy>,
        query: Query,
        client_ip: IpAddr,
        client_id: String,
        trace: Option<Vec<&'static str>>,
    ) -> Outcome {
        if query.message.question.is_empty() {
            // dnsproxy answers these before the handler.
            return Outcome::default();
        }
        let mut ctx = Context {
            proxy,
            req: query.message,
            res: None,
            protocol: query.protocol,
            peer: query.peer,
            local: query.local,
            client_ip,
            is_private_client: query.is_private_client,
            requested_private_rdns: query.requested_private_rdns,
            client_id,
            setts: Settings::default(),
            result: FilterResult::default(),
            orig_response: None,
            orig_question: None,
            protection_enabled: false,
            response_from_upstream: false,
            response_ad: false,
            is_dhcp_host: false,
            upstream: String::new(),
            upstream_stats: Vec::new(),
            cached: false,
            req_ecs: None,
            error: None,
            start: Instant::now(),
            trace,
        };

        let flow = self.stages(&mut ctx).await;
        if flow == Flow::Next
            && let Some(res) = &mut ctx.res
        {
            // Some devices require DNS message compression.
            res.compress = true;
        }

        Outcome {
            response: ctx.res,
            error: ctx.error,
            trace: ctx.trace.unwrap_or_default(),
        }
    }

    async fn stages(&self, ctx: &mut Context<'_>) -> Flow {
        macro_rules! stage {
            ($start:literal, $finish:literal, $call:expr) => {{
                ctx.log($start);
                let flow = $call;
                ctx.log($finish);
                if flow != Flow::Next {
                    return flow;
                }
            }};
        }

        stage!(
            "started processing initial",
            "finished processing initial",
            self.process_initial(ctx)
        );
        stage!(
            "started processing ddr",
            "finished processing ddr",
            self.process_ddr(ctx)
        );
        stage!(
            "started processing dhcp hosts",
            "finished processing dhcp hosts",
            self.process_dhcp_hosts(ctx)
        );
        stage!(
            "started processing dhcp addrs",
            "finished processing dhcp addrs",
            self.process_dhcp_addrs(ctx)
        );
        stage!(
            "started processing filtering before request",
            "finished processing filtering before request",
            self.process_filtering_before_request(ctx).await
        );
        stage!(
            "started processing upstream",
            "finished processing upstream",
            self.process_upstream(ctx).await
        );
        stage!(
            "started processing filtering after response",
            "finished processing filtering after response",
            self.process_filtering_after_response(ctx).await
        );
        stage!(
            "started processing",
            "finished processing",
            self.process_ipset(ctx)
        );
        stage!(
            "started processing querylog and stats",
            "finished processing querylog and stats",
            self.process_query_log_and_stats(ctx)
        );

        Flow::Next
    }

    fn process_initial(&self, ctx: &mut Context<'_>) -> Flow {
        if let Some(processor) = &self.parts.addr_processor {
            processor.process(ctx.client_ip);
        }

        let qtype = ctx.qtype();
        if self.conf.aaaa_disabled && qtype == TYPE_AAAA {
            ctx.res = Some(self.msgs().nodata(&ctx.req));

            return Flow::Finish;
        }
        if matches!(qtype, TYPE_A | TYPE_AAAA) && ctx.qname() == MOZILLA_HOST {
            ctx.res = Some(self.msgs().nxdomain(&ctx.req));

            return Flow::Finish;
        }
        if ctx.qname() == HEALTHCHECK_HOST {
            // NODATA, so that nslookup exits with 0.
            ctx.res = Some(reply_compressed(&ctx.req));

            return Flow::Finish;
        }

        ctx.protection_enabled = self.protection_status();
        let mut setts = self.parts.filtering.settings();
        setts.protection_enabled = ctx.protection_enabled;
        self.parts
            .filtering
            .apply_additional_filtering(ctx.client_ip, &ctx.client_id, &mut setts);
        ctx.setts = setts;

        Flow::Next
    }

    /// `UpdatedProtectionStatus`.
    fn protection_status(&self) -> bool {
        match self.parts.filtering.protection_status() {
            (enabled, None) => enabled,
            (_, Some(until)) if SystemTime::now() < until => false,
            _ => {
                self.parts.filtering.resume_protection();
                true
            }
        }
    }

    fn process_ddr(&self, ctx: &mut Context<'_>) -> Flow {
        if !self.conf.handle_ddr || ctx.qname() != DDR_HOST {
            return Flow::Next;
        }
        ctx.res = Some(self.ddr_response(&ctx.req));

        Flow::Finish
    }

    /// `makeDDRResponse`.
    fn ddr_response(&self, req: &Msg) -> Msg {
        let mut resp = reply_compressed(req);
        if req.question.first().map_or(0, |q| q.qtype) != TYPE_SVCB {
            return resp;
        }
        let msgs = self.msgs();
        let target = fqdn(&self.conf.server_name.name);
        let record = |alpn: &str, port: u16, path: bool| {
            let mut value = vec![
                SvcbParam::Alpn(vec![alpn.as_bytes().to_vec()]),
                SvcbParam::Port(port),
            ];
            if path {
                value.push(SvcbParam::DohPath(b"/dns-query{?dns}".to_vec()));
            }
            let svcb = Svcb {
                priority: 1,
                target: target.clone(),
                value,
            };

            msgs.record(req, TYPE_SVCB, RData::Svcb(Box::new(svcb)))
        };
        resp.answer
            .extend(self.conf.https_ports.iter().map(|&p| record("h2", p, true)));
        // DNS-over-TLS needs a certificate with IP addresses, see
        // AdGuardHome issue 4927.
        if self.conf.cert_has_ip_addrs {
            resp.answer
                .extend(self.conf.tls_ports.iter().map(|&p| record("dot", p, false)));
        }
        resp.answer.extend(
            self.conf
                .quic_ports
                .iter()
                .map(|&p| record("doq", p, false)),
        );

        resp
    }

    /// The host label of a request for a DHCP client's name.
    fn dhcp_host(&self, ctx: &Context<'_>) -> Option<Vec<u8>> {
        if !self.parts.dhcp.enabled() || !matches!(ctx.qtype(), TYPE_A | TYPE_AAAA) {
            return None;
        }
        let name = ctx.qname();
        let mut host = name[..name.len().saturating_sub(1)].to_ascii_lowercase();
        if !is_subdomain(&host, &self.local_suffix) {
            return None;
        }
        host.truncate(host.len() - self.local_suffix.len() - 1);

        Some(host).filter(|h| !h.is_empty())
    }

    fn process_dhcp_hosts(&self, ctx: &mut Context<'_>) -> Flow {
        let host = self.dhcp_host(ctx);
        ctx.is_dhcp_host = host.is_some();
        let Some(host) = host else { return Flow::Next };
        if !ctx.is_private_client {
            ctx.log("requests for dhcp host");
            ctx.res = Some(self.msgs().nxdomain(&ctx.req));

            // Not even logged.
            return Flow::Finish;
        }
        let Some(ip) = self.parts.dhcp.ip_by_host(&host) else {
            // It goes on to the filters and maybe a domain-specific upstream.
            ctx.log("no dhcp record");

            return Flow::Next;
        };
        ctx.log("dhcp record for");

        let mut resp = reply_compressed(&ctx.req);
        let msgs = self.msgs();
        match (ctx.qtype(), ip) {
            (TYPE_A, IpAddr::V4(_)) => resp.answer.push(msgs.address(&ctx.req, ip)),
            (TYPE_AAAA, IpAddr::V4(ip)) => {
                if let Some(mapped) = self.map_dns64(ip) {
                    resp.answer.push(msgs.address(&ctx.req, IpAddr::V6(mapped)));
                }
            }
            _ => {}
        }
        ctx.res = Some(resp);

        Flow::Next
    }

    /// `mapDNS64`, if DNS64 is on.
    fn map_dns64(&self, ip: Ipv4Addr) -> Option<Ipv6Addr> {
        let prefix = self.dns64_prefix?;
        let mut bytes = prefix.masked().addr().as_16();
        bytes[12..].copy_from_slice(&ip.octets());

        Some(Ipv6Addr::from(bytes))
    }

    fn process_dhcp_addrs(&self, ctx: &mut Context<'_>) -> Flow {
        if ctx.res.is_some() || ctx.qtype() != TYPE_PTR {
            return Flow::Next;
        }
        let Some(addr) = ctx
            .requested_private_rdns
            .and_then(|p| p.addr().to_string().parse::<IpAddr>().ok())
        else {
            return Flow::Next;
        };
        let Some(mut host) = self.parts.dhcp.host_by_ip(addr).filter(|h| !h.is_empty()) else {
            return Flow::Next;
        };
        ctx.log("dhcp client");

        host.push('.');
        let mut target = host.into_bytes();
        target.extend_from_slice(&self.local_suffix);
        let mut resp = reply_compressed(&ctx.req);
        resp.answer.push(
            self.msgs()
                .record(&ctx.req, TYPE_PTR, RData::Ptr(fqdn(target))),
        );
        ctx.res = Some(resp);

        Flow::Next
    }

    async fn process_filtering_before_request(&self, ctx: &mut Context<'_>) -> Flow {
        if ctx.requested_private_rdns.is_some() {
            // Locally served names need no such filters.
            ctx.setts.parental_enabled = false;
            ctx.setts.safe_browsing_enabled = false;
            ctx.setts.safe_search_enabled = false;
            ctx.setts.services_rules = None;
        }
        if ctx.res.is_some() {
            return Flow::Next;
        }
        match self.filter_request(ctx).await {
            Ok(()) => Flow::Next,
            Err(err) => {
                ctx.error = Some(err);
                Flow::Error
            }
        }
    }

    /// `filterDNSRequest`.
    async fn filter_request(&self, ctx: &mut Context<'_>) -> Result<(), String> {
        let name = ctx.qname();
        let host = name.strip_suffix(b".").unwrap_or(name);
        let res = self
            .parts
            .filtering
            .check_host(host, ctx.qtype(), &ctx.setts)
            .await
            .map_err(|err| format!("checking host \"{}\": {err}", String::from_utf8_lossy(host)))?;
        ctx.result = res.clone();

        let cname_only = matches!(
            res.reason,
            Reason::FilteredSafeSearch | Reason::Rewritten | Reason::RewrittenRule
        ) && !res.canon_name.is_empty()
            && res.ip_list.is_empty();
        if cname_only {
            // Resolve the canonical name; the question is restored later.
            if let Some(q) = ctx.req.question.first_mut() {
                ctx.orig_question = Some(q.clone());
                q.name = fqdn(&res.canon_name);
            }

            return Ok(());
        }
        if res.is_filtered {
            ctx.log("host is filtered");
            ctx.res = Some(self.blocked_message(ctx, &res).await);

            return Ok(());
        }
        match res.reason {
            Reason::FilteredSafeSearch | Reason::Rewritten => {
                ctx.res = Some(
                    self.msgs()
                        .cname_with_ips(&ctx.req, &res.ip_list, &res.canon_name),
                );
            }
            Reason::RewrittenAutoHosts | Reason::RewrittenRule => {
                ctx.res = Some(rewrite_response(&self.msgs(), &ctx.req, &res)?);
            }
            _ => {}
        }

        Ok(())
    }

    /// `genDNSFilterMessage`.
    async fn blocked_message(&self, ctx: &Context<'_>, res: &FilterResult) -> Msg {
        let msgs = self.msgs();
        let filtering = &self.parts.filtering;
        let mode = filtering.blocking_mode();
        if let Some(resp) = msgs.non_address_block(&ctx.req, &mode) {
            return resp;
        }
        let mut ips: Vec<IpAddr> = Vec::new();
        for ip in res.rules.iter().filter_map(|r| r.ip) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        match res.reason {
            Reason::FilteredSafeBrowsing => {
                self.block_host_message(ctx, &filtering.safe_browsing_block_host())
                    .await
            }
            Reason::FilteredParental => {
                self.block_host_message(ctx, &filtering.parental_block_host())
                    .await
            }
            // No addresses of the requested family make a NODATA response.
            Reason::FilteredSafeSearch => msgs.cname_with_ips(&ctx.req, &ips, &res.canon_name),
            _ => msgs.for_blocking_mode(&ctx.req, &mode, &ips),
        }
    }

    /// `genBlockedHost`: the address or the answers for the host that stands
    /// in for blocked ones.
    async fn block_host_message(&self, ctx: &Context<'_>, new_addr: &str) -> Msg {
        let servfail = || reply(&ctx.req, RCODE_SERVER_FAILURE);
        if new_addr.is_empty() {
            return servfail();
        }
        if let Ok(ip) = new_addr.parse::<IpAddr>() {
            return self.msgs().with_ips(&ctx.req, &[ip]);
        }
        let mut lookup = Msg::default();
        lookup.set_question(fqdn(new_addr), ctx.qtype());
        let resolution = ctx
            .proxy
            .resolve(Request {
                message: lookup,
                protocol: ctx.protocol,
                peer: ctx.peer,
                local: ctx.local,
                connection: ConnectionInfo::default(),
                custom_upstream: None,
            })
            .await;
        if resolution.upstream.is_none() && !resolution.cached {
            return servfail();
        }
        let mut resp = reply_compressed(&ctx.req);
        let name = ctx.qname().to_vec();
        resp.answer = resolution.message.answer;
        for record in &mut resp.answer {
            record.name.clone_from(&name);
        }

        resp
    }

    async fn process_upstream(&self, ctx: &mut Context<'_>) -> Flow {
        if ctx.res.is_some() {
            return Flow::Next;
        }
        if ctx.is_dhcp_host {
            // Neither handled nor filtered so far.
            ctx.log("dhcp client hostname was not filtered");
            ctx.res = Some(self.msgs().nxdomain(&ctx.req));

            return Flow::Finish;
        }

        let custom_upstream = self
            .parts
            .clients
            .as_ref()
            .and_then(|c| c.custom_upstream(&ctx.client_id, ctx.client_ip));
        if custom_upstream.is_some() {
            ctx.log("using custom upstreams for client with");
        }
        // `Proxy.cacheWorks`.
        let cached_request = custom_upstream
            .as_ref()
            .map_or(self.conf.cache_enabled, |c| c.cache_enabled)
            && ctx.requested_private_rdns.is_none()
            && !ctx.req.checking_disabled;
        let ecs = self.conf.ecs.then(|| {
            let from = self.conf.ecs_override.unwrap_or(ctx.client_ip);
            request_ecs(&ctx.req, from)
        });
        let ecs = ecs.flatten();
        ctx.req_ecs = ecs.map(|(subnet, _)| subnet);

        let started = Instant::now();
        let mut resolution = ctx
            .proxy
            .resolve(Request {
                message: ctx.req.clone(),
                protocol: ctx.protocol,
                peer: ctx.peer,
                local: ctx.local,
                connection: ConnectionInfo::default(),
                custom_upstream: custom_upstream.map(|c| c.config),
            })
            .await;

        // dnsproxy of Go changes the request in place, and everything built
        // from it afterwards shows that.
        if let Some((subnet, true)) = ecs {
            add_ecs(&mut ctx.req, subnet);
        }
        if cached_request && self.conf.dnssec {
            if let Some(opt) = ctx.req.edns0_mut() {
                opt.set_do(true);
            } else {
                ctx.req.set_edns0(2048, true);
            }
        }

        if resolution.upstream.is_none() && !resolution.cached {
            // No upstream answered.  The proxy of Go builds these with the
            // message constructor of the server.
            let mut resp = if resolution.message.rcode == RCODE_NAME_ERROR {
                self.msgs().nxdomain(&ctx.req)
            } else {
                reply(&ctx.req, RCODE_SERVER_FAILURE)
            };
            // The proxy of Go scrubs failed resolutions too.
            resp.compress = true;
            ctx.res = Some(resp);
            ctx.error = Some("exchanging with upstreams failed".into());

            return Flow::Error;
        }

        if let Some(upstream) = &resolution.upstream {
            upstream.address().clone_into(&mut ctx.upstream);
        }
        let statistics = &resolution.statistics;
        ctx.upstream_stats = statistics
            .main
            .iter()
            .chain(&statistics.fallback)
            .map(|s| UpstreamStat {
                address: s.address.to_string(),
                duration: s.duration,
                cached: s.cached,
                failed: s.error.is_some(),
            })
            .collect();
        ctx.cached = resolution.cached;
        // Go checks neither the answers of fallbacks nor synthesized ones.
        let (source, _) = logged_upstream(&ctx.upstream_stats, &ctx.upstream, ctx.cached);
        if !self.conf.fallbacks.iter().any(|f| f == source)
            && !self.is_synthesized(&ctx.req, &resolution.message)
            && self.is_bogus(&ctx.req, &resolution.message)
        {
            resolution.message = self.msgs().nxdomain(&ctx.req);
            resolution.message.compress = true;
        }

        ctx.response_from_upstream = true;
        ctx.response_ad = resolution.message.authenticated_data;
        ctx.res = Some(resolution.message);

        Flow::Next
    }

    /// Whether DNS64 made the answer: the proxy drops the addresses of its
    /// prefixes from the upstream ones.
    fn is_synthesized(&self, req: &Msg, resp: &Msg) -> bool {
        let Some(first) = self.dns64_prefix else {
            return false;
        };
        let prefixes = if self.conf.dns64_prefixes.is_empty() {
            std::slice::from_ref(&first)
        } else {
            &self.conf.dns64_prefixes
        };

        req.question.first().is_some_and(|q| q.qtype == TYPE_AAAA)
            && resp
                .answer
                .iter()
                .filter_map(|r| answer_ip(&r.data))
                .any(|ip| {
                    let ip = base_addr(ip);
                    prefixes.iter().any(|p| p.contains(ip.clone()))
                })
    }

    /// `proxy.isBogusNXDomain`.
    fn is_bogus(&self, req: &Msg, resp: &Msg) -> bool {
        let address = req
            .question
            .first()
            .is_some_and(|q| matches!(q.qtype, TYPE_A | TYPE_AAAA));

        address
            && resp
                .answer
                .iter()
                .filter_map(|r| answer_ip(&r.data))
                .any(|ip| {
                    self.conf
                        .bogus_nxdomain
                        .iter()
                        .any(|net| net.contains(base_addr(ip)))
                })
    }

    async fn process_filtering_after_response(&self, ctx: &mut Context<'_>) -> Flow {
        match ctx.result.reason {
            Reason::NotFilteredAllowList => Flow::Next,
            Reason::Rewritten | Reason::RewrittenRule | Reason::FilteredSafeSearch => {
                // Set only for a CNAME without addresses.
                let Some(question) = ctx.orig_question.take() else {
                    return Flow::Next;
                };
                if let Some(q) = ctx.req.question.first_mut() {
                    q.clone_from(&question);
                }
                let cname = self.msgs().cname(&ctx.req, &ctx.result.canon_name);
                if let Some(res) = &mut ctx.res {
                    if let Some(q) = res.question.first_mut() {
                        q.clone_from(&question);
                    }
                    res.answer.insert(0, cname);
                }

                Flow::Next
            }
            _ => {
                // Only answers of upstreams are checked, and only with the
                // protection on.
                if !ctx.protection_enabled || !ctx.response_from_upstream {
                    return Flow::Next;
                }
                match self.filter_response(ctx).await {
                    Ok(()) => Flow::Next,
                    Err(err) => {
                        ctx.error = Some(err);
                        Flow::Error
                    }
                }
            }
        }
    }

    /// `filterDNSResponse`: checks the names, addresses and HTTPS hints of the
    /// answer.
    async fn filter_response(&self, ctx: &mut Context<'_>) -> Result<(), String> {
        if !ctx.setts.filtering_enabled {
            return Ok(());
        }
        let count = ctx.res.as_ref().map_or(0, |r| r.answer.len());
        for i in 0..count {
            let Some(record) = ctx.res.as_mut().and_then(|r| r.answer.get_mut(i)) else {
                break;
            };
            let res = self
                .check_record(record, &ctx.setts)
                .map_err(|err| format!("filtering answer at index {i}: {err}"))?;
            let Some(res) = res else { continue };
            ctx.log("checked");
            if res.is_filtered {
                let blocked = self.blocked_message(ctx, &res).await;
                ctx.result = res;
                ctx.orig_response = ctx.res.replace(blocked);
                ctx.log("matched by response");
                break;
            }
        }

        Ok(())
    }

    /// The result for one record of an answer, or `None` for a type that is not
    /// checked.
    fn check_record(
        &self,
        record: &mut Record,
        setts: &Settings,
    ) -> Result<Option<FilterResult>, String> {
        let check = |host: &[u8], qtype: u16| {
            self.parts
                .filtering
                .check_host_rules(host, qtype, setts)
                .map(Some)
        };
        match &mut record.data {
            RData::Cname(target) if record.rtype == TYPE_CNAME => {
                check(target.strip_suffix(b".").unwrap_or(target), TYPE_CNAME)
            }
            RData::A(Some(ip)) => check(ip.to_string().as_bytes(), TYPE_A),
            RData::Aaaa(Some(ip)) => check(ip.to_canonical().to_string().as_bytes(), TYPE_AAAA),
            RData::Svcb(svcb) if record.rtype == TYPE_HTTPS => {
                if self.conf.aaaa_disabled {
                    svcb.value.retain(|p| !matches!(p, SvcbParam::Ipv6Hint(_)));
                }
                let hints = svcb.value.iter().flat_map(|p| match p {
                    SvcbParam::Ipv4Hint(ips) => ips.iter().map(|&ip| IpAddr::V4(ip)).collect(),
                    SvcbParam::Ipv6Hint(ips) => ips.iter().map(|&ip| IpAddr::V6(ip)).collect(),
                    _ => Vec::new(),
                });
                for ip in hints {
                    let res = check(ip.to_canonical().to_string().as_bytes(), TYPE_HTTPS)?;
                    if res.as_ref().is_some_and(|r| r.is_filtered) {
                        return Ok(res);
                    }
                }

                // Go reports "checked" for every HTTPS record.
                Ok(Some(FilterResult::default()))
            }
            _ => Ok(None),
        }
    }

    /// `ipsetHandler.process`.
    fn process_ipset(&self, ctx: &mut Context<'_>) -> Flow {
        let Some(ipset) = &self.parts.ipset else {
            return Flow::Next;
        };
        if !ctx.response_from_upstream || !matches!(ctx.qtype(), TYPE_A | TYPE_AAAA | TYPE_ANY) {
            return Flow::Next;
        }
        let Some(res) = &ctx.res else {
            return Flow::Next;
        };
        let name = ctx.qname();
        let host = name.strip_suffix(b".").unwrap_or(name).to_ascii_lowercase();
        let (mut ip4, mut ip6) = (Vec::new(), Vec::new());
        for ip in res.answer.iter().filter_map(|r| answer_ip(&r.data)) {
            match ip.to_canonical() {
                IpAddr::V4(ip) => ip4.push(ip),
                IpAddr::V6(ip) => ip6.push(ip),
            }
        }
        // Errors do not fail the request.
        match ipset.add(&host, &ip4, &ip6) {
            Ok(_) => ctx.log("added new ipset entries"),
            Err(_) => ctx.log("adding host ips"),
        }

        Flow::Next
    }

    /// `processQueryLogsAndStats`.
    fn process_query_log_and_stats(&self, ctx: &mut Context<'_>) -> Flow {
        let host = normalize_domain(ctx.qname());
        let elapsed = ctx.start.elapsed();
        let ip = if self.anonymize.load(Ordering::Relaxed) {
            anonymized(ctx.client_ip)
        } else {
            ctx.client_ip
        };
        let ip_text = ip.to_string();
        ctx.log("client ip for stats and querylog");

        let both = [ctx.client_id.as_str(), ip_text.as_str()];
        let mut ids = both.as_slice();
        if ctx.client_id.is_empty() {
            ids = &ids[1..];
        }
        let (qtype, qclass) = ctx
            .req
            .question
            .first()
            .map_or((0, 0), |q| (q.qtype, q.qclass));

        let query_log = self.parts.query_log.as_ref().filter(|log| {
            !(qtype == TYPE_ANY && self.conf.refuse_any)
                && log.should_log(&host, qtype, qclass, ids)
        });
        let logged = query_log.is_some();
        let (upstream, cached) = logged_upstream(&ctx.upstream_stats, &ctx.upstream, ctx.cached);
        if let Some(log) = query_log {
            log.add(QueryLogEntry {
                question: &ctx.req,
                req_ecs: ctx.req_ecs,
                answer: ctx.res.as_ref(),
                orig_answer: ctx.orig_response.as_ref(),
                result: &ctx.result,
                client_id: &ctx.client_id,
                client_ip: ip,
                client_proto: match ctx.protocol {
                    Protocol::Https => ClientProto::Doh,
                    Protocol::Quic => ClientProto::Doq,
                    Protocol::Tls => ClientProto::Dot,
                    Protocol::Dnscrypt => ClientProto::DnsCrypt,
                    Protocol::Udp | Protocol::Tcp => ClientProto::Plain,
                },
                upstream,
                elapsed,
                cached,
                authenticated_data: ctx.response_ad,
            });
        }

        let stats = self
            .parts
            .stats
            .as_ref()
            .filter(|s| s.should_count(&host, qtype, qclass, ids));
        let counted = stats.is_some();
        if let Some(stats) = stats {
            stats.update(StatsEntry {
                client: if ctx.client_id.is_empty() {
                    ip_text.clone()
                } else {
                    ctx.client_id.clone()
                },
                domain: host,
                upstream_stats: ctx.upstream_stats.clone(),
                result: match ctx.result.reason {
                    Reason::FilteredSafeBrowsing => StatsResult::SafeBrowsing,
                    Reason::FilteredParental => StatsResult::Parental,
                    Reason::FilteredSafeSearch => StatsResult::SafeSearch,
                    Reason::FilteredBlockList
                    | Reason::FilteredInvalid
                    | Reason::FilteredBlockedService => StatsResult::Filtered,
                    _ => StatsResult::NotFiltered,
                },
                processing_time: elapsed,
            });
        }
        if !logged {
            ctx.log("not adding to querylog");
        }
        if !counted {
            ctx.log("not counting in stats");
        }

        Flow::Next
    }

    /// `Server.Exchange`: the name and TTL of an address, for the client list.
    /// An empty name means that it was not looked up or has none.
    pub async fn exchange(
        &self,
        proxy: &Arc<Proxy>,
        ip: IpAddr,
    ) -> Result<(String, Duration), String> {
        let arpa = ip_to_reversed_addr(base_addr(ip)).map_err(|e| format!("reversing ip: {e}"))?;
        let private = self.is_private(base_addr(ip));
        if private && !self.conf.use_private_rdns {
            return Ok((String::new(), Duration::ZERO));
        }
        let mut req = Msg {
            id: new_id(),
            recursion_desired: true,
            compress: true,
            ..Msg::default()
        };
        req.question.push(Question {
            name: fqdn(arpa),
            qtype: TYPE_PTR,
            qclass: agh_dnsmsg::CLASS_INET,
        });
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let resolution = proxy
            .resolve(Request {
                message: req,
                protocol: Protocol::Udp,
                // The proxy takes private requests from private clients only.
                peer: local,
                local,
                connection: ConnectionInfo::default(),
                custom_upstream: None,
            })
            .await;
        if resolution.upstream.is_none() && !resolution.cached {
            let prefix = if private {
                "resolving a private address"
            } else {
                "resolving an address"
            };
            return Err(format!("{prefix}: exchanging with upstreams failed"));
        }

        host_from_ptr(&resolution.message)
    }
}

/// The upstream and the cache mark of the query log, as `logQuery` picks them:
/// a cached answer names the upstream of its only statistics entry.
fn logged_upstream<'a>(
    stats: &'a [UpstreamStat],
    resolved: &'a str,
    cached: bool,
) -> (&'a str, bool) {
    match stats {
        [only] if only.cached => (&only.address, true),
        _ => (resolved, cached),
    }
}

/// `hostFromPTR`: the target with the longest TTL.
fn host_from_ptr(resp: &Msg) -> Result<(String, Duration), String> {
    if resp.rcode != RCODE_SUCCESS && resp.rcode != RCODE_NAME_ERROR {
        let code = rcode_to_string(resp.rcode).unwrap_or_default();
        return Err(format!("received {code} response: rdns lookup failed"));
    }
    let mut best: Option<&[u8]> = None;
    let mut ttl = 0;
    for record in &resp.answer {
        if let RData::Ptr(target) = &record.data
            && record.ttl >= ttl
        {
            best = Some(target);
            ttl = record.ttl;
        }
    }
    let Some(host) = best.filter(|h| !h.is_empty()) else {
        return Ok((String::new(), Duration::ZERO));
    };
    let host = String::from_utf8_lossy(host.strip_suffix(b".").unwrap_or(host)).into_owned();

    Ok((host, Duration::from_secs(ttl.into())))
}

impl Handler for Server {
    fn handle<'a>(&'a self, proxy: &'a Arc<Proxy>, request: Request) -> Handling<'a> {
        let info = &request.connection;
        let transport = Transport::from_connection(
            info.tls_server_name.clone(),
            info.http_host.clone(),
            &info.http_path,
        );
        let query = self.query(&request, transport);

        Box::pin(async move { self.serve(proxy, query).await.response })
    }
}

/// The answers dnsproxy builds itself, `msg.go`.  Set it as the message
/// constructor of the proxy.
impl MessageConstructor for Server {
    fn nxdomain(&self, request: &Msg) -> Msg {
        self.msgs().nxdomain(request)
    }

    fn servfail(&self, request: &Msg) -> Msg {
        reply(request, RCODE_SERVER_FAILURE)
    }

    fn not_implemented(&self, request: &Msg) -> Msg {
        let mut resp = Msg::default();
        resp.set_rcode(request, RCODE_NOT_IMPLEMENTED);
        resp.recursion_available = true;
        // Without EDNS the client would take it that EDNS is not supported.
        if request.edns0().is_some() {
            resp.set_edns0(1452, false);
        }

        resp
    }

    fn format_error(&self, request: &Msg) -> Msg {
        reply(request, RCODE_FORMAT_ERROR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_answers_log_the_cached_upstream() {
        let stat = |cached| UpstreamStat {
            address: "1.2.3.4:53".into(),
            duration: Duration::ZERO,
            cached,
            failed: false,
        };
        assert_eq!(
            logged_upstream(&[stat(true)], "", true),
            ("1.2.3.4:53", true)
        );
        assert_eq!(logged_upstream(&[stat(false)], "a", false), ("a", false));
        assert_eq!(
            logged_upstream(&[stat(true), stat(false)], "b", false),
            ("b", false)
        );
    }
}
