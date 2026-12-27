//! Size-bounded response cache, response TTL handling, and DNSSEC filtering.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_dnsmsg::{
    Msg, RCODE_NAME_ERROR, RCODE_SERVER_FAILURE, RCODE_SUCCESS, TYPE_A, TYPE_AAAA, TYPE_DNSKEY,
    TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_OPT, TYPE_RRSIG, TYPE_SIG, TYPE_SOA,
};

#[derive(Clone, Copy)]
pub(crate) struct ClientFlags {
    pub(crate) ad: bool,
    pub(crate) edns: Option<(u16, bool)>,
}

impl ClientFlags {
    pub(crate) fn new(msg: &Msg) -> Self {
        Self {
            ad: msg.authenticated_data,
            edns: msg.edns0().map(|opt| (opt.udp_size(), opt.do_bit())),
        }
    }

    pub(crate) fn dnssec(self) -> bool {
        self.edns.is_some_and(|(_, do_bit)| do_bit)
    }
}

pub(crate) fn key(req: &Msg) -> Vec<u8> {
    let q = &req.question[0];
    let mut key = Vec::with_capacity(q.name.len() + 5);
    key.push(u8::from(
        req.edns0().is_some_and(agh_dnsmsg::Record::do_bit),
    ));
    key.extend(q.qtype.to_be_bytes());
    key.extend(q.qclass.to_be_bytes());
    key.extend(q.name.iter().map(u8::to_ascii_lowercase));
    key
}

#[derive(Debug, Clone, Copy)]
pub struct OptimisticCache {
    pub max_age: Duration,
    pub answer_ttl: u32,
}

impl Default for OptimisticCache {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(12 * 60 * 60),
            answer_ttl: 30,
        }
    }
}

pub(crate) struct Cache {
    capacity: usize,
    optimistic: Option<OptimisticCache>,
    storage: Mutex<Storage>,
}

#[derive(Default)]
struct Storage {
    time: u128,
    bytes: usize,
    entries: HashMap<Arc<[u8]>, (u128, Entry)>,
    least_recent: BTreeMap<u128, Arc<[u8]>>,
}

#[derive(Clone)]
struct Entry {
    packet: Arc<[u8]>,
    upstream: Arc<str>,
    expires: u64,
    cost: usize,
}

impl Cache {
    pub(crate) fn new(capacity: usize, optimistic: Option<OptimisticCache>) -> Self {
        Self {
            capacity,
            optimistic,
            storage: Mutex::new(Storage::default()),
        }
    }

    pub(crate) fn clear(&self) {
        *self
            .storage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Storage::default();
    }

    /// The reply, whether it has expired, and the upstream that gave it.
    pub(crate) fn load(&self, req: &Msg, key: &[u8]) -> Option<(Msg, bool, Arc<str>)> {
        let now = epoch_seconds();
        let entry = {
            let mut storage = self
                .storage
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (key, (time, entry)) = storage.entries.remove_entry(key)?;
            storage.least_recent.remove(&time);
            if entry.expires <= now
                && self
                    .optimistic
                    .is_none_or(|conf| entry.expires.saturating_add(conf.max_age.as_secs()) <= now)
            {
                storage.bytes -= entry.cost;
                return None;
            }
            let result = entry.clone();
            storage.insert(key, entry);
            result
        };
        let cached = Msg::unpack(&entry.packet).ok()?;
        let mut response = Msg {
            authenticated_data: cached.authenticated_data,
            recursion_available: cached.recursion_available,
            answer: cached.answer,
            ns: cached.ns,
            extra: cached.extra,
            ..Msg::default()
        };
        response.set_rcode(req, cached.rcode);
        let expired = entry.expires <= now;
        let ttl = if expired {
            self.optimistic?.answer_ttl
        } else {
            (entry.expires - now) as u32
        };
        filter(&mut response, ClientFlags::new(req), ttl);
        Some((response, expired, entry.upstream))
    }

    pub(crate) fn store(&self, key: Vec<u8>, msg: &Msg, address: &str) {
        let ttl = cache_ttl(msg);
        if ttl == 0 {
            return;
        }
        let Ok(packet) = msg.pack() else { return };
        // The original accounts for the expiration timestamp, packet length,
        // packed response, upstream address, and lookup key.
        let cost = key.len() + 6 + packet.len() + address.len();
        if cost > self.capacity {
            return;
        }
        let entry = Entry {
            packet: packet.into(),
            upstream: address.into(),
            expires: epoch_seconds() + u64::from(ttl),
            cost,
        };
        let mut storage = self
            .storage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((time, previous)) = storage.entries.remove(key.as_slice()) {
            storage.least_recent.remove(&time);
            storage.bytes -= previous.cost;
        }
        while storage.bytes > self.capacity - cost {
            let Some((_, oldest)) = storage.least_recent.pop_first() else {
                return;
            };
            if let Some((_, previous)) = storage.entries.remove(&oldest) {
                storage.bytes -= previous.cost;
            }
        }
        storage.bytes += cost;
        storage.insert(key.into(), entry);
    }
}

impl Storage {
    fn insert(&mut self, key: Arc<[u8]>, entry: Entry) {
        self.time += 1;
        self.least_recent.insert(self.time, key.clone());
        self.entries.insert(key, (self.time, entry));
    }
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cache_ttl(msg: &Msg) -> u32 {
    let [q] = msg.question.as_slice() else {
        return 0;
    };
    if msg.truncated {
        return 0;
    }
    let min = msg
        .answer
        .iter()
        .chain(&msg.ns)
        .chain(&msg.extra)
        .filter(|record| record.rtype != TYPE_OPT)
        .map(|record| record.ttl)
        .min()
        .unwrap_or(u32::MAX);
    let negative = || {
        msg.ns.iter().any(|record| record.rtype == TYPE_SOA)
            && !msg.ns.iter().any(|record| record.rtype == TYPE_NS)
    };
    match msg.rcode {
        RCODE_SERVER_FAILURE => min.min(30),
        RCODE_NAME_ERROR if min != u32::MAX && negative() => min,
        RCODE_SUCCESS
            if min != u32::MAX
                && (!matches!(q.qtype, TYPE_A | TYPE_AAAA)
                    || msg
                        .answer
                        .iter()
                        .any(|record| matches!(record.rtype, TYPE_A | TYPE_AAAA))
                    || negative()) =>
        {
            min
        }
        _ => 0,
    }
}

pub(crate) fn filter(msg: &mut Msg, flags: ClientFlags, ttl: u32) {
    msg.authenticated_data &= flags.ad || flags.dnssec();
    let qtype = msg.question[0].qtype;
    for (section, except) in [
        (&mut msg.answer, qtype),
        (&mut msg.ns, 0),
        (&mut msg.extra, 0),
    ] {
        section.retain_mut(|record| {
            if record.rtype == TYPE_OPT
                || (!flags.dnssec()
                    && record.rtype != except
                    && matches!(
                        record.rtype,
                        TYPE_DNSKEY | TYPE_DS | TYPE_NSEC | TYPE_NSEC3 | TYPE_RRSIG | TYPE_SIG
                    ))
            {
                return false;
            }
            if ttl != 0 {
                record.ttl = ttl;
            }
            true
        });
    }
}
