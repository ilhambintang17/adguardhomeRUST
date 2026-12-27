//! Fakes for the parts the DNS server calls, built from the same JSON as the
//! `dnsforward_script` operation of the Go oracle.
// Each test binary uses its own part of the fakes.
#![allow(dead_code, clippy::expect_used, clippy::type_complexity)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::ip_from_reversed_addr;
use agh_dnsforward::*;
use agh_dnsmsg::{
    Msg, RCODE_NAME_ERROR, RData, Record, Svcb, SvcbParam, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_CNAME,
    TYPE_HTTPS, TYPE_PTR, fqdn, type_to_string,
};
use agh_dnsproxy::{Config as ProxyConfig, PlainUpstream, Protocol, Proxy, Request, Upstream};
use agh_urlfilter::{DnsEngine, DnsRequest, DnsResult, RuleList};
use serde_json::{Map, Value, json};

pub fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
}

fn addr(ip: IpAddr) -> Addr {
    Addr::from(ip)
}

fn std_ip(ip: &Addr) -> Option<IpAddr> {
    ip.to_string().parse().ok()
}

struct Client {
    name: String,
    ids: Vec<String>,
    tags: Vec<String>,
    own: bool,
    filtering: bool,
    safe_browsing: bool,
    parental: bool,
}

/// A `DNSFilter` with the behaviour the oracle's cases need.
pub struct FakeFilter {
    block: Option<DnsEngine>,
    allow: Option<DnsEngine>,
    hosts: Vec<(IpAddr, String)>,
    rewrites: Vec<(String, String)>,
    safe_browsing: Vec<String>,
    parental: Vec<String>,
    safe_search: HashMap<String, (Option<IpAddr>, String)>,
    clients: Vec<Client>,
    enabled: [bool; 4],
    pub protection: Mutex<(bool, Option<SystemTime>)>,
    pub mode: BlockingMode,
    pub parental_host: String,
    pub safe_browsing_host: String,
}

fn result(reason: Reason, rules: Vec<ResultRule>) -> FilterResult {
    FilterResult {
        is_filtered: matches!(
            reason,
            Reason::FilteredBlockList
                | Reason::FilteredSafeBrowsing
                | Reason::FilteredParental
                | Reason::FilteredSafeSearch
                | Reason::FilteredBlockedService
        ),
        reason,
        rules,
        ..FilterResult::default()
    }
}

fn rule(text: &[u8], list_id: u64, ip: Option<IpAddr>) -> ResultRule {
    ResultRule {
        text: text.to_vec(),
        filter_list_id: list_id as i64,
        ip,
    }
}

/// The list IDs `filtering` gives the sources without a list of their own.
const HOSTS_LIST: i64 = -1;
const PARENTAL_LIST: i64 = -3;
const SAFE_BROWSING_LIST: i64 = -4;
const SAFE_SEARCH_LIST: i64 = -5;

fn under(host: &str, domains: &[String]) -> bool {
    domains
        .iter()
        .any(|d| host == d || host.ends_with(&format!(".{d}")))
}

impl FakeFilter {
    pub fn new(spec: &Value, clients: &Value) -> Self {
        let engine = |lists: &Value, user: &[String]| {
            let mut all = Vec::new();
            if !user.is_empty() {
                all.push(RuleList::new(0, user.join("\n").into_bytes()));
            }
            for list in lists.as_array().into_iter().flatten() {
                let id = list["id"].as_u64().unwrap_or(0);
                all.push(RuleList::new(id, text(&list["data"]).as_bytes().to_vec()));
            }
            (!all.is_empty()).then(|| DnsEngine::new(all).expect("engine"))
        };
        let hosts = text(&spec["etc_hosts"])
            .lines()
            .flat_map(|line| {
                let mut fields = line.split_whitespace();
                let ip = fields.next().and_then(|s| s.parse::<IpAddr>().ok());
                fields.filter_map(move |name| ip.map(|ip| (ip, name.to_owned())))
            })
            .collect();
        let ip = |key: &str| text(&spec[key]).parse().ok();
        let mode = match text(&spec["blocking_mode"]) {
            "refused" => BlockingMode::Refused,
            "nxdomain" => BlockingMode::NxDomain,
            "null_ip" => BlockingMode::NullIp,
            "custom_ip" => BlockingMode::CustomIp {
                ipv4: ip("blocking_ipv4").and_then(|ip| match ip {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                }),
                ipv6: ip("blocking_ipv6").and_then(|ip| match ip {
                    IpAddr::V6(ip) => Some(ip),
                    IpAddr::V4(_) => None,
                }),
            },
            _ => BlockingMode::Default,
        };
        let clients = clients
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| Client {
                name: text(&c["name"]).into(),
                ids: strings(&c["ids"]),
                tags: strings(&c["tags"]),
                own: flag(&c["use_own_settings"]),
                filtering: flag(&c["filtering_enabled"]),
                safe_browsing: flag(&c["safe_browsing_enabled"]),
                parental: flag(&c["parental_enabled"]),
            })
            .collect();
        let rewrites = spec["rewrites"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| flag(&r["enabled"]) && flag(&spec["rewrites_enabled"]))
            .map(|r| (text(&r["domain"]).to_owned(), text(&r["answer"]).to_owned()))
            .collect();

        Self {
            block: engine(&spec["block_filters"], &strings(&spec["user_rules"])),
            allow: engine(&spec["allow_filters"], &[]),
            hosts,
            rewrites,
            safe_browsing: strings(&spec["sb_blocked"]),
            parental: strings(&spec["parental_blocked"]),
            safe_search: HashMap::new(),
            clients,
            enabled: [
                flag(&spec["filtering_enabled"]),
                false,
                flag(&spec["safe_browsing_enabled"]),
                flag(&spec["parental_enabled"]),
            ],
            protection: Mutex::new((flag(&spec["protection_enabled"]), None)),
            mode,
            parental_host: "192.0.2.201".into(),
            safe_browsing_host: "192.0.2.202".into(),
        }
    }

    pub fn add_safe_search(&mut self, host: &str, ip: Option<IpAddr>, cname: &str) {
        self.enabled[1] = true;
        self.safe_search.insert(host.into(), (ip, cname.into()));
    }

    fn client(&self, ip: IpAddr, id: &str) -> Option<&Client> {
        let find =
            |f: &dyn Fn(&str) -> bool| self.clients.iter().find(|c| c.ids.iter().any(|i| f(i)));
        find(&|i| !id.is_empty() && i == id)
            .or_else(|| find(&|i| i.parse() == Ok(ip)))
            .or_else(|| find(&|i| Prefix::parse(i).is_ok_and(|p| p.masked().contains(addr(ip)))))
    }

    fn matching<'a>(
        engine: &'a DnsEngine,
        host: &[u8],
        qtype: u16,
        setts: &Settings,
    ) -> DnsResult<'a> {
        let mut tags: Vec<&[u8]> = setts.client_tags.iter().map(|t| t.as_bytes()).collect();
        tags.sort_unstable();
        let name = [setts.client_name.as_bytes()];
        engine.match_request(&DnsRequest {
            hostname: host,
            rr_type: qtype,
            client_ip: setts.client_ip.map(addr).unwrap_or_default(),
            client_tags: &tags,
            client_identifiers: &name,
            ..DnsRequest::default()
        })
    }

    fn hosts_result(&self, host: &str, qtype: u16) -> Option<FilterResult> {
        let line = |ip: IpAddr, name: &str| ResultRule {
            filter_list_id: HOSTS_LIST,
            ..rule(format!("{ip} {name}").as_bytes(), 0, None)
        };
        let (mut values, mut rules) = (Vec::new(), Vec::new());
        if qtype == TYPE_PTR {
            let ip = std_ip(&ip_from_reversed_addr(host).ok()?)?;
            for (have, name) in self.hosts.iter().filter(|(have, _)| *have == ip) {
                values.push(RewriteValue::Text(name.as_str().into()));
                rules.push(line(*have, name));
            }
            if values.is_empty() {
                return None;
            }
        } else {
            let same: Vec<_> = self
                .hosts
                .iter()
                .filter(|(_, name)| name.eq_ignore_ascii_case(host))
                .collect();
            if same.is_empty() || !matches!(qtype, TYPE_A | TYPE_AAAA) {
                return None;
            }
            for (ip, name) in same {
                if ip.is_ipv4() == (qtype == TYPE_A) {
                    values.push(RewriteValue::Address(addr(*ip)));
                }
                // The rules of the other family are reported too.
                rules.push(line(*ip, name));
            }
        }
        let mut res = result(Reason::RewrittenAutoHosts, rules);
        res.dns_rewrite = Some(DnsRewriteResult {
            rcode: 0,
            response: Some(BTreeMap::from([(qtype, values)])),
        });

        Some(res)
    }

    fn rewrite_result(res: &DnsResult<'_>, host: &[u8]) -> Option<FilterResult> {
        let rewrites = res.dns_rewrites();
        if rewrites.is_empty() {
            return None;
        }
        let mut rules = Vec::new();
        let mut response: BTreeMap<u16, Vec<RewriteValue>> = BTreeMap::new();
        for r in rewrites {
            let Some(rw) = r.rewrite() else { continue };
            let this = rule(r.text(), r.list_id(), None);
            if !rw.new_cname.is_empty() {
                if &rw.new_cname[..] == host {
                    return None;
                }
                let mut res = result(Reason::RewrittenRule, vec![this]);
                res.canon_name = rw.new_cname.to_vec();
                return Some(res);
            }
            if rw.rcode != 0 {
                let mut res = result(Reason::RewrittenRule, vec![this]);
                res.dns_rewrite = Some(DnsRewriteResult {
                    rcode: rw.rcode,
                    response: None,
                });
                return Some(res);
            }
            response
                .entry(rw.rr_type)
                .or_default()
                .push(rw.value.clone());
            rules.push(this);
        }
        let mut res = result(Reason::RewrittenRule, rules);
        res.dns_rewrite = Some(DnsRewriteResult {
            rcode: 0,
            response: Some(response),
        });

        Some(res)
    }
}

impl Filtering for FakeFilter {
    fn settings(&self) -> Settings {
        let [filtering_enabled, safe_search, safe_browsing, parental] = self.enabled;
        Settings {
            filtering_enabled,
            safe_search_enabled: safe_search,
            safe_browsing_enabled: safe_browsing,
            parental_enabled: parental,
            ..Settings::default()
        }
    }

    fn apply_additional_filtering(&self, client_ip: IpAddr, client_id: &str, setts: &mut Settings) {
        setts.client_ip = Some(client_ip);
        let Some(c) = self.client(client_ip, client_id) else {
            return;
        };
        setts.client_name.clone_from(&c.name);
        setts.client_tags.clone_from(&c.tags);
        if c.own {
            setts.filtering_enabled = c.filtering;
            setts.safe_search_enabled = false;
            setts.safe_browsing_enabled = c.safe_browsing;
            setts.parental_enabled = c.parental;
        }
    }

    fn check_host<'a>(
        &'a self,
        host: &'a [u8],
        qtype: u16,
        setts: &'a Settings,
    ) -> CheckFuture<'a> {
        Box::pin(async move {
            // The real filter waits for the hash lookups.
            tokio::task::yield_now().await;
            self.check(host, qtype, setts)
        })
    }

    fn check_host_rules(
        &self,
        host: &[u8],
        qtype: u16,
        setts: &Settings,
    ) -> Result<FilterResult, String> {
        self.rules(host, qtype, setts)
    }

    fn blocking_mode(&self) -> BlockingMode {
        self.mode.clone()
    }

    fn blocked_response_ttl(&self) -> u32 {
        0
    }

    fn safe_browsing_block_host(&self) -> String {
        self.safe_browsing_host.clone()
    }

    fn parental_block_host(&self) -> String {
        self.parental_host.clone()
    }

    fn protection_status(&self) -> (bool, Option<SystemTime>) {
        *self.protection.lock().expect("lock")
    }

    fn resume_protection(&self) {
        *self.protection.lock().expect("lock") = (true, None);
    }
}

impl FakeFilter {
    fn check(&self, host: &[u8], qtype: u16, setts: &Settings) -> Result<FilterResult, String> {
        let name = String::from_utf8_lossy(host).to_lowercase();
        if name.is_empty() {
            return Ok(FilterResult::default());
        }
        if name == "broken.filter.test" {
            return Err("filter is broken".into());
        }
        if setts.filtering_enabled
            && let Some((_, answer)) = self.rewrites.iter().find(|(d, _)| *d == name)
        {
            let mut res = result(Reason::Rewritten, Vec::new());
            match answer.parse::<IpAddr>() {
                Ok(ip) if ip.is_ipv4() == (qtype == TYPE_A) => res.ip_list = vec![ip],
                Ok(_) => {}
                Err(_) => res.canon_name = answer.clone().into_bytes(),
            }
            return Ok(res);
        }
        if setts.filtering_enabled
            && let Some(res) = self.hosts_result(&name, qtype)
        {
            return Ok(res);
        }
        let res = self.rules(name.as_bytes(), qtype, setts)?;
        if res.reason != Reason::NotFilteredNotFound {
            return Ok(res);
        }
        if !setts.protection_enabled {
            return Ok(res);
        }
        let hashed = |kind: &str, filter_list_id| {
            vec![ResultRule {
                text: kind.as_bytes().to_vec(),
                filter_list_id,
                ip: None,
            }]
        };
        if setts.safe_browsing_enabled && under(&name, &self.safe_browsing) {
            return Ok(result(
                Reason::FilteredSafeBrowsing,
                hashed("adguard-malware-shavar", SAFE_BROWSING_LIST),
            ));
        }
        if setts.parental_enabled && under(&name, &self.parental) {
            return Ok(result(
                Reason::FilteredParental,
                hashed("parental CATEGORY_BLACKLISTED", PARENTAL_LIST),
            ));
        }
        if setts.safe_search_enabled
            && let Some((ip, cname)) = self.safe_search.get(&name)
        {
            let mut res = result(
                Reason::FilteredSafeSearch,
                vec![ResultRule {
                    ip: *ip,
                    filter_list_id: SAFE_SEARCH_LIST,
                    text: Vec::new(),
                }],
            );
            res.canon_name = cname.clone().into_bytes();
            res.ip_list = ip.iter().copied().collect();
            return Ok(res);
        }

        Ok(res)
    }

    fn rules(&self, host: &[u8], qtype: u16, setts: &Settings) -> Result<FilterResult, String> {
        if !setts.filtering_enabled {
            return Ok(FilterResult::default());
        }
        let host = host.to_ascii_lowercase();
        if setts.protection_enabled
            && let Some(allow) = &self.allow
        {
            let res = Self::matching(allow, &host, qtype, setts);
            let rules: Vec<_> = if let Some(r) = res.network_rule {
                vec![rule(r.text(), r.list_id(), None)]
            } else if !res.host_rules_v4.is_empty() {
                res.host_rules_v4
                    .iter()
                    .map(|h| rule(h.text, h.list_id, None))
                    .collect()
            } else {
                res.host_rules_v6
                    .iter()
                    .map(|h| rule(h.text, h.list_id, None))
                    .collect()
            };
            if !rules.is_empty() {
                return Ok(result(Reason::NotFilteredAllowList, rules));
            }
        }
        let Some(block) = &self.block else {
            return Ok(FilterResult::default());
        };
        let res = Self::matching(block, &host, qtype, setts);
        if let Some(rewritten) = Self::rewrite_result(&res, &host) {
            return Ok(rewritten);
        }
        if !res.matched() || !setts.protection_enabled {
            return Ok(FilterResult::default());
        }
        if let Some(r) = res.network_rule {
            let reason = if r.is_allow() {
                Reason::NotFilteredAllowList
            } else {
                Reason::FilteredBlockList
            };
            return Ok(result(reason, vec![rule(r.text(), r.list_id(), None)]));
        }
        let by_type = match qtype {
            TYPE_A => &res.host_rules_v4,
            TYPE_AAAA => &res.host_rules_v6,
            _ => &Vec::new(),
        };
        if !by_type.is_empty() {
            let rules = by_type
                .iter()
                .map(|h| rule(h.text, h.list_id, std_ip(h.ip)))
                .collect();
            return Ok(result(Reason::FilteredBlockList, rules));
        }
        let first = res
            .host_rules_v4
            .first()
            .or_else(|| res.host_rules_v6.first());
        Ok(first.map_or_else(FilterResult::default, |h| {
            result(
                Reason::FilteredBlockList,
                vec![rule(h.text, h.list_id, None)],
            )
        }))
    }
}

#[derive(Default)]
pub struct FakeDhcp(pub Vec<(IpAddr, String)>);

impl Dhcp for FakeDhcp {
    fn enabled(&self) -> bool {
        !self.0.is_empty()
    }

    fn host_by_ip(&self, ip: IpAddr) -> Option<String> {
        self.0.iter().find(|l| l.0 == ip).map(|l| l.1.clone())
    }

    fn ip_by_host(&self, host: &[u8]) -> Option<IpAddr> {
        let found = self
            .0
            .iter()
            .find(|l| l.1.as_bytes().eq_ignore_ascii_case(host));

        found.map(|l| l.0)
    }
}

/// An entry as the query log file of Go has it, without the time.
#[derive(Default)]
pub struct FakeLog {
    pub entries: Mutex<Vec<Value>>,
    /// The names the oracle gives the addresses of its other stubs.
    pub names: Mutex<HashMap<String, String>>,
    pub reasons: Mutex<Vec<(Reason, Value)>>,
}

fn base64(data: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut word = 0_u32;
        for (i, &b) in chunk.iter().enumerate() {
            word |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(word >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn value_json(v: &RewriteValue) -> Value {
    match v {
        RewriteValue::None => Value::Null,
        RewriteValue::Address(a) => json!(a.to_string()),
        RewriteValue::Text(t) => json!(String::from_utf8_lossy(&t[..])),
        RewriteValue::Mx {
            exchange,
            preference,
        } => {
            json!({"Exchange": String::from_utf8_lossy(&exchange[..]), "Preference": preference})
        }
        RewriteValue::Srv {
            target,
            priority,
            weight,
            port,
        } => json!({
            "Target": String::from_utf8_lossy(&target[..]),
            "Priority": priority, "Weight": weight, "Port": port,
        }),
        RewriteValue::Svcb {
            params,
            target,
            priority,
        } => {
            let params: Map<String, Value> = params
                .iter()
                .flatten()
                .map(|(k, v)| {
                    let k = String::from_utf8_lossy(&k[..]).into_owned();
                    (k, json!(String::from_utf8_lossy(&v[..])))
                })
                .collect();
            let params = if params.is_empty() {
                Value::Null
            } else {
                Value::Object(params)
            };
            json!({"Params": params, "Target": String::from_utf8_lossy(&target[..]),
                "Priority": priority})
        }
    }
}

/// `filtering.Result` as Go encodes it.
pub fn result_json(r: &FilterResult) -> Value {
    let mut out = Map::new();
    if let Some(rw) = &r.dns_rewrite {
        let mut dns = Map::new();
        if let Some(response) = rw.response.as_ref().filter(|r| !r.is_empty()) {
            let response: Map<String, Value> = response
                .iter()
                .map(|(t, values)| {
                    let list = values.iter().map(value_json).collect::<Vec<_>>();
                    (
                        t.to_string(),
                        if list.is_empty() {
                            Value::Null
                        } else {
                            list.into()
                        },
                    )
                })
                .collect();
            dns.insert("Response".into(), response.into());
        }
        if rw.rcode != 0 {
            dns.insert("RCode".into(), rw.rcode.into());
        }
        out.insert("DNSRewriteResult".into(), dns.into());
    }
    if !r.canon_name.is_empty() {
        out.insert(
            "CanonName".into(),
            String::from_utf8_lossy(&r.canon_name).into(),
        );
    }
    if !r.service_name.is_empty() {
        out.insert("ServiceName".into(), r.service_name.clone().into());
    }
    if !r.ip_list.is_empty() {
        out.insert("IPList".into(), json!(r.ip_list));
    }
    if !r.rules.is_empty() {
        let rules: Vec<Value> = r
            .rules
            .iter()
            .map(|rule| {
                let mut out = Map::new();
                if !rule.text.is_empty() {
                    out.insert("Text".into(), String::from_utf8_lossy(&rule.text).into());
                }
                if let Some(ip) = rule.ip {
                    out.insert("IP".into(), json!(ip));
                }
                if rule.filter_list_id != 0 {
                    out.insert("FilterListID".into(), rule.filter_list_id.into());
                }
                out.into()
            })
            .collect();
        out.insert("Rules".into(), rules.into());
    }
    if r.reason != Reason::NotFilteredNotFound {
        out.insert("Reason".into(), (r.reason as u8).into());
    }
    if r.is_filtered {
        out.insert("IsFiltered".into(), true.into());
    }
    out.into()
}

impl QueryLog for FakeLog {
    fn should_log(&self, _: &[u8], _: u16, _: u16, _: &[&str]) -> bool {
        true
    }

    fn add(&self, e: QueryLogEntry<'_>) {
        let q = &e.question.question[0];
        let type_name =
            |t: u16| type_to_string(t).map_or_else(|| format!("TYPE{t}"), |s| s.to_string());
        let host = String::from_utf8_lossy(&q.name).to_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        let mut out = Map::new();
        out.insert("QH".into(), host.into());
        out.insert("QT".into(), type_name(q.qtype).into());
        out.insert("QC".into(), "IN".into());
        if !e.client_id.is_empty() {
            out.insert("CID".into(), e.client_id.into());
        }
        out.insert("CP".into(), e.client_proto.name().into());
        if !e.upstream.is_empty() {
            let names = self.names.lock().expect("lock");
            let name = names.get(e.upstream).map_or("stub-upstream", |n| n);
            out.insert("Upstream".into(), name.into());
        }
        for (key, msg) in [("Answer", e.answer), ("OrigAnswer", e.orig_answer)] {
            if let Some(msg) = msg {
                out.insert(key.into(), base64(&msg.pack().expect("pack")).into());
            }
        }
        out.insert("IP".into(), e.client_ip.to_string().into());
        if let Some((ip, bits)) = e.req_ecs {
            out.insert("ECS".into(), format!("{ip}/{bits}").into());
        }
        let result = result_json(e.result);
        out.insert("Result".into(), result.clone());
        if e.cached {
            out.insert("Cached".into(), true.into());
        }
        if e.authenticated_data {
            out.insert("AD".into(), true.into());
        }
        self.entries.lock().expect("lock").push(out.into());
        self.reasons
            .lock()
            .expect("lock")
            .push((e.result.reason, result));
    }
}

#[derive(Default)]
pub struct FakeStats(pub Mutex<Vec<StatsEntry>>);

impl Stats for FakeStats {
    fn should_count(&self, _: &[u8], _: u16, _: u16, _: &[&str]) -> bool {
        true
    }

    fn update(&self, entry: StatsEntry) {
        self.0.lock().expect("lock").push(entry);
    }
}

#[derive(Default)]
pub struct FakeIpset(
    pub Mutex<Vec<(Vec<u8>, Vec<Ipv4Addr>, Vec<Ipv6Addr>)>>,
    pub bool,
);

impl Ipset for FakeIpset {
    fn add(&self, host: &[u8], ip4: &[Ipv4Addr], ip6: &[Ipv6Addr]) -> Result<usize, String> {
        self.0
            .lock()
            .expect("lock")
            .push((host.to_vec(), ip4.to_vec(), ip6.to_vec()));
        if self.1 {
            return Err("no ipset".into());
        }

        Ok(ip4.len() + ip6.len())
    }
}

/// The upstream of the Go oracle: answers from the records of the case.
pub async fn stub(records: Value) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let mut buf = vec![0; 65535];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(request) = Msg::unpack(&buf[..n]) else {
                continue;
            };
            let Some(resp) = stub_answer(&records, &request) else {
                continue;
            };
            let _ = socket.send_to(&resp.pack().expect("pack"), peer).await;
        }
    });
    local
}

pub fn stub_answer(records: &Value, request: &Msg) -> Option<Msg> {
    let mut resp = Msg::default();
    resp.set_reply(request);
    let Some(q) = request.question.first() else {
        return Some(resp);
    };
    let name = String::from_utf8_lossy(&q.name).to_lowercase();
    let record =
        records.as_array().into_iter().flatten().find(|r| {
            format!("{}.", text(&r["host"]).to_lowercase().trim_end_matches('.')) == name
        });
    let Some(record) = record else {
        resp.rcode = RCODE_NAME_ERROR;
        return Some(resp);
    };
    if flag(&record["drop"]) {
        return None;
    }
    if let Some(rcode) = record["rcode"].as_u64().filter(|&c| c != 0) {
        resp.rcode = rcode as u16;
        return Some(resp);
    }
    let ptr = text(&record["ptr"]);
    if !ptr.is_empty() {
        let target = fqdn(ptr);
        resp.answer.push(Record::new(
            q.name.clone(),
            TYPE_PTR,
            60,
            RData::Ptr(target),
        ));
    }
    if let Some(hints) = record.get("https") {
        let v4: Vec<_> = strings(&hints["ipv4hint"])
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let v6: Vec<_> = strings(&hints["ipv6hint"])
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let mut value = vec![SvcbParam::Ipv4Hint(v4)];
        if !v6.is_empty() {
            value.push(SvcbParam::Ipv6Hint(v6));
        }
        let svcb = Svcb {
            priority: 1,
            target: fqdn("svc.test"),
            value,
        };
        resp.answer.push(Record::new(
            q.name.clone(),
            TYPE_HTTPS,
            60,
            RData::Svcb(Box::new(svcb)),
        ));
    }
    resp.authenticated_data = flag(&record["ad"]);
    let cname = text(&record["cname"]);
    if !cname.is_empty() {
        let target = fqdn(cname);
        resp.answer.push(Record::new(
            q.name.clone(),
            TYPE_CNAME,
            60,
            RData::Cname(target),
        ));
    }
    if q.qtype == TYPE_A || q.qtype == TYPE_ANY || !cname.is_empty() {
        for ip in strings(&record["a"])
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        {
            let owner = if cname.is_empty() {
                q.name.clone()
            } else {
                fqdn(cname)
            };
            resp.answer
                .push(Record::new(owner, TYPE_A, 60, RData::A(Some(ip))));
        }
    }
    if q.qtype == TYPE_AAAA || q.qtype == TYPE_ANY {
        for ip in strings(&record["aaaa"])
            .iter()
            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
        {
            resp.answer.push(Record::new(
                q.name.clone(),
                TYPE_AAAA,
                60,
                RData::Aaaa(Some(ip)),
            ));
        }
    }

    Some(resp)
}

/// A server, its proxy and the fakes behind it.
pub struct World {
    pub server: Arc<Server>,
    pub proxy: Arc<Proxy>,
    pub log: Arc<FakeLog>,
    pub stats: Arc<FakeStats>,
}

pub fn config_from(spec: &Value) -> Config {
    let ports: Vec<u16> = spec["https_ports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_u64().map(|p| p as u16))
        .collect();
    let prefixes = |key: &str| -> Vec<Prefix> {
        strings(&spec[key])
            .iter()
            .map(|s| Prefix::parse(s).expect("prefix"))
            .collect()
    };

    Config {
        allowed_clients: strings(&spec["allowed_clients"]),
        disallowed_clients: strings(&spec["disallowed_clients"]),
        blocked_hosts: strings(&spec["blocked_hosts"]),
        aaaa_disabled: flag(&spec["aaaa_disabled"]),
        refuse_any: flag(&spec["refuse_any"]),
        handle_ddr: flag(&spec["handle_ddr"]),
        server_name: ServerName {
            name: text(&spec["server_name"]).into(),
            strict: false,
        },
        https_ports: ports,
        local_domain: text(&spec["local_domain"]).into(),
        use_dns64: !strings(&spec["dns64_prefixes"]).is_empty(),
        dns64_prefixes: prefixes("dns64_prefixes"),
        bogus_nxdomain: prefixes("bogus_nxdomain"),
        ecs: flag(&spec["ecs"]),
        ecs_override: text(&spec["ecs_custom_ip"]).parse().ok(),
        cache_enabled: flag(&spec["cache"]),
        dnssec: flag(&spec["dnssec"]),
        ..Config::default()
    }
}

pub fn leases(spec: &Value) -> FakeDhcp {
    FakeDhcp(
        spec["dhcp_leases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|l| {
                (
                    text(&l["ip"]).parse().expect("ip"),
                    text(&l["hostname"]).into(),
                )
            })
            .collect(),
    )
}

/// Builds the server around the given parts and a proxy that asks `upstream`.
pub fn world_with(
    config: Config,
    upstream: SocketAddr,
    filter: Arc<FakeFilter>,
    edit: impl FnOnce(&mut Parts),
) -> World {
    world_proxy(
        config,
        upstream,
        filter,
        edit,
        Duration::from_secs(2),
        |_| {},
    )
}

/// [`world_with`] with other settings of the proxy.
pub fn world_proxy(
    config: Config,
    upstream: SocketAddr,
    filter: Arc<FakeFilter>,
    edit: impl FnOnce(&mut Parts),
    timeout: Duration,
    proxy_edit: impl FnOnce(&mut ProxyConfig),
) -> World {
    let dns64 = if config.use_dns64 {
        if config.dns64_prefixes.is_empty() {
            vec![Prefix::parse("64:ff9b::/96").expect("prefix")]
        } else {
            config.dns64_prefixes.clone()
        }
    } else {
        Vec::new()
    };
    let log = Arc::new(FakeLog::default());
    let stats = Arc::new(FakeStats::default());
    let mut parts = Parts {
        filtering: filter,
        dhcp: Arc::new(FakeDhcp::default()),
        clients: None,
        query_log: Some(log.clone()),
        stats: Some(stats.clone()),
        ipset: None,
        addr_processor: None,
    };
    edit(&mut parts);
    let refuse_any = config.refuse_any;
    let server = Arc::new(Server::new(config, parts).expect("server"));
    let upstream: Arc<dyn Upstream> = Arc::new(PlainUpstream::udp(upstream, timeout));
    let mut proxy_config = ProxyConfig {
        upstreams: vec![upstream],
        dns64,
        handler: Some(server.clone()),
        messages: Some(server.clone()),
        refuse_any,
        ..ProxyConfig::default()
    };
    proxy_edit(&mut proxy_config);
    let proxy = Arc::new(Proxy::new(proxy_config).expect("proxy"));

    World {
        server,
        proxy,
        log,
        stats,
    }
}

pub fn request(message: Msg, protocol: Protocol, peer: &str) -> Request {
    Request {
        message,
        protocol,
        peer: peer.parse().expect("peer"),
        local: "127.0.0.1:53".parse().expect("local"),
        connection: Default::default(),
        custom_upstream: None,
    }
}
