//! Message construction: `internal/dnsforward/msg.go`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_dnsmsg::{
    Msg, RCODE_NAME_ERROR, RCODE_REFUSED, RCODE_SUCCESS, RData, Record, Soa, TYPE_A, TYPE_AAAA,
    TYPE_CNAME, TYPE_HTTPS, TYPE_SOA, fqdn,
};

use crate::deps::BlockingMode;

/// Builds answers with the TTL of blocked responses.
#[derive(Debug, Clone, Copy)]
pub struct Messages {
    pub ttl: u32,
}

/// `Server.reply`: the response copies the EDNS size and DO bit of `req`.
pub fn reply(req: &Msg, rcode: u16) -> Msg {
    let mut resp = Msg::default();
    resp.set_rcode(req, rcode);
    resp.recursion_available = true;
    if let Some(opt) = req.edns0() {
        resp.set_edns0(opt.udp_size(), opt.do_bit());
    }

    resp
}

/// `Server.replyCompressed`.
pub fn reply_compressed(req: &Msg) -> Msg {
    let mut resp = reply(req, RCODE_SUCCESS);
    resp.compress = true;

    resp
}

fn qname(req: &Msg) -> &[u8] {
    req.question.first().map_or(&[], |q| &q.name)
}

fn qtype(req: &Msg) -> u16 {
    req.question.first().map_or(0, |q| q.qtype)
}

impl Messages {
    /// A record of the question's name.
    pub fn record(&self, req: &Msg, rtype: u16, data: RData) -> Record {
        Record::new(qname(req).to_vec(), rtype, self.ttl, data)
    }

    pub fn address(&self, req: &Msg, ip: IpAddr) -> Record {
        match ip {
            IpAddr::V4(ip) => self.record(req, TYPE_A, RData::A(Some(ip))),
            IpAddr::V6(ip) => self.record(req, TYPE_AAAA, RData::Aaaa(Some(ip))),
        }
    }

    pub fn cname(&self, req: &Msg, target: &[u8]) -> Record {
        self.record(req, TYPE_CNAME, RData::Cname(fqdn(target)))
    }

    fn soa(&self, req: &Msg) -> Record {
        let zone = qname(req).to_vec();
        let mut mbox = b"hostmaster.".to_vec();
        if zone != b"." {
            mbox.extend_from_slice(&zone);
        }
        let ttl = if self.ttl == 0 { 3600 } else { self.ttl };

        Record::new(
            zone,
            TYPE_SOA,
            ttl,
            RData::Soa(Box::new(Soa {
                ns: b"fake-for-negative-caching.adguard.com.".to_vec(),
                mbox,
                serial: 100_500,
                refresh: 1800,
                retry: 900,
                expire: 604_800,
                minttl: 86_400,
            })),
        )
    }

    /// `NewMsgNXDOMAIN`.
    pub fn nxdomain(&self, req: &Msg) -> Msg {
        let mut resp = reply(req, RCODE_NAME_ERROR);
        resp.ns = vec![self.soa(req)];

        resp
    }

    /// `NewMsgNODATA`.
    pub fn nodata(&self, req: &Msg) -> Msg {
        let mut resp = reply(req, RCODE_SUCCESS);
        resp.ns = vec![self.soa(req)];

        resp
    }

    /// The A records for `ips`, or none at all if one of them is not IPv4.
    fn ipv4_answers(&self, req: &Msg, ips: &[IpAddr]) -> Vec<Record> {
        if ips.iter().any(IpAddr::is_ipv6) {
            return Vec::new();
        }

        ips.iter().map(|&ip| self.address(req, ip)).collect()
    }

    fn answers(&self, req: &Msg, ips: &[IpAddr]) -> Vec<Record> {
        match qtype(req) {
            TYPE_A => self.ipv4_answers(req, ips),
            TYPE_AAAA => ips
                .iter()
                .filter(|ip| ip.is_ipv6())
                .map(|&ip| self.address(req, ip))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// `genResponseWithIPs`.
    pub fn with_ips(&self, req: &Msg, ips: &[IpAddr]) -> Msg {
        let mut resp = reply_compressed(req);
        resp.answer = self.answers(req, ips);

        resp
    }

    /// `getCNAMEWithIPs`: the addresses belong to `cname`, if there is one.
    pub fn cname_with_ips(&self, req: &Msg, ips: &[IpAddr], cname: &[u8]) -> Msg {
        let mut resp = reply_compressed(req);
        if cname.is_empty() {
            resp.answer = self.answers(req, ips);

            return resp;
        }
        resp.answer.push(self.cname(req, cname));
        let mut renamed = req.clone();
        if let Some(q) = renamed.question.first_mut() {
            q.name = fqdn(cname);
        }
        resp.answer.extend(self.answers(&renamed, ips));

        resp
    }

    fn null_ip(&self, req: &Msg) -> Msg {
        match qtype(req) {
            TYPE_A => self.with_ips(req, &[IpAddr::V4(Ipv4Addr::UNSPECIFIED)]),
            TYPE_AAAA => self.with_ips(req, &[IpAddr::V6(Ipv6Addr::UNSPECIFIED)]),
            _ => reply_compressed(req),
        }
    }

    /// The response for a blocked question of a type without addresses.
    pub fn non_address_block(&self, req: &Msg, mode: &BlockingMode) -> Option<Msg> {
        if matches!(qtype(req), TYPE_A | TYPE_AAAA | TYPE_HTTPS) {
            None
        } else if *mode == BlockingMode::NullIp {
            Some(reply_compressed(req))
        } else {
            Some(self.nodata(req))
        }
    }

    /// `genForBlockingMode`; `ips` are those of hosts-style rules.
    pub fn for_blocking_mode(&self, req: &Msg, mode: &BlockingMode, ips: &[IpAddr]) -> Msg {
        match *mode {
            BlockingMode::CustomIp { ipv4, ipv6 } => {
                let ip = match qtype(req) {
                    TYPE_A => ipv4.map(IpAddr::V4),
                    TYPE_AAAA => ipv6.map(IpAddr::V6),
                    _ => None,
                };
                let mut resp = reply_compressed(req);
                resp.answer.extend(ip.map(|ip| self.address(req, ip)));

                resp
            }
            BlockingMode::Default if !ips.is_empty() => self.with_ips(req, ips),
            BlockingMode::Default | BlockingMode::NullIp => self.null_ip(req),
            BlockingMode::NxDomain => self.nxdomain(req),
            BlockingMode::Refused => reply(req, RCODE_REFUSED),
        }
    }
}
