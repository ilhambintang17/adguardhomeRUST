//! Whole messages.

use std::cell::RefCell;
use std::fs::File;
use std::hash::{BuildHasher as _, RandomState};
use std::io::{Read as _, Write as _};
use std::sync::LazyLock;

use crate::error::Error;
use crate::name::{Compression, Name, Seen};
use crate::record::{Question, Record};
use crate::tables::*;
use crate::wire;

const HEADER_SIZE: usize = 12;

/// The least size a truncated message is fitted into.
pub const MIN_MSG_SIZE: usize = 512;
pub const MAX_MSG_SIZE: usize = 65535;
pub const DEFAULT_MSG_SIZE: usize = 4096;

/// A DNS message, as `dns.Msg`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Msg {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub zero: bool,
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    /// The response code, with the upper bits from the OPT record.
    pub rcode: u16,
    /// Whether `pack` compresses names.
    pub compress: bool,
    pub question: Vec<Question>,
    pub answer: Vec<Record>,
    pub ns: Vec<Record>,
    pub extra: Vec<Record>,
}

/// The CSPRNG of the kernel.
static URANDOM: LazyLock<Option<File>> = LazyLock::new(|| File::open("/dev/urandom").ok());

/// Returns a random message ID, as `dns.Id`.  IDs guard against spoofed
/// replies, so they come from the kernel, read in blocks to spare a system
/// call per query.
pub fn new_id() -> u16 {
    thread_local! {
        static POOL: RefCell<([u8; 512], usize)> = const { RefCell::new(([0; 512], 0)) };
    }

    POOL.with_borrow_mut(|(pool, left)| {
        if *left == 0 {
            if !URANDOM
                .as_ref()
                .is_some_and(|mut f| f.read_exact(pool).is_ok())
            {
                // Without `/dev`, a SipHash under keys seeded by the system.
                return RandomState::new().hash_one(()) as u16;
            }
            *left = pool.len();
        }
        *left -= 2;

        u16::from_le_bytes([pool[*left], pool[*left + 1]])
    })
}

/// Reads a section into `dst`, which is left empty on an error.
fn replace_section(
    dst: &mut Vec<Record>,
    msg: &[u8],
    off: &mut usize,
    count: u64,
) -> Result<(), Error> {
    dst.clear();
    *dst = unpack_section(msg, off, count)?;

    Ok(())
}

/// Reads up to `count` records.
fn unpack_section(msg: &[u8], off: &mut usize, count: u64) -> Result<Vec<Record>, Error> {
    let mut records = vec![];
    for _ in 0..count {
        let before = *off;
        let record = Record::unpack(msg, off)?;
        // The count of the header is not true.
        if before == *off {
            break;
        }
        records.push(record);
    }

    Ok(records)
}

/// Adds records while they fit into `size`.  Returns the length and the number
/// of records that fit.
fn fit<'a>(
    records: &'a [Record],
    size: usize,
    mut l: usize,
    seen: &mut Seen<'a>,
) -> (usize, usize) {
    for (i, r) in records.iter().enumerate() {
        l += r.wire_len(l, Some(seen));
        if l > size {
            return (size, i);
        }
        if l == size {
            return (l, i + 1);
        }
    }

    (l, records.len())
}

impl Msg {
    /// Reads a message.
    pub fn unpack(msg: &[u8]) -> Result<Self, Error> {
        let mut m = Self::default();
        m.unpack_from(msg)?;

        Ok(m)
    }

    /// Reads a message, as `Msg.Unpack`.  After an error it holds what was
    /// read before it, such as the header of a truncated reply.
    pub fn unpack_from(&mut self, msg: &[u8]) -> Result<(), Error> {
        let mut off = 0;
        let mut header = [0; 6];
        for (v, field) in header.iter_mut().zip([
            "bad header id",
            "bad header bits",
            "bad header question count",
            "bad header answer count",
            "bad header ns count",
            "bad header extra count",
        ]) {
            *v = wire::uint(msg, &mut off, 2).map_err(|e| e.wrap(field))?;
        }
        let [id, bits, questions, answers, authorities, extras] = header;
        let bit = |b: u32| bits & 1 << b != 0;
        self.id = id as u16;
        self.response = bit(15);
        self.opcode = (bits >> 11) as u8 & 0xf;
        self.authoritative = bit(10);
        self.truncated = bit(9);
        self.recursion_desired = bit(8);
        self.recursion_available = bit(7);
        self.zero = bit(6);
        self.authenticated_data = bit(5);
        self.checking_disabled = bit(4);
        self.rcode = bits as u16 & 0xf;

        // Some servers send only the header with an error code.
        self.question.clear();
        if off == msg.len() {
            self.answer.clear();
            self.ns.clear();
            self.extra.clear();

            return Ok(());
        }
        for _ in 0..questions {
            let q = Question::unpack(msg, &mut off)?;
            self.question.push(q);
        }
        // As Go, sections after a broken one keep what they had.
        let result = replace_section(&mut self.answer, msg, &mut off, answers)
            .and_then(|()| replace_section(&mut self.ns, msg, &mut off, authorities))
            .and_then(|()| replace_section(&mut self.extra, msg, &mut off, extras));
        if let Some(rcode) = self.edns0().map(Record::extended_rcode) {
            self.rcode |= rcode;
        }

        result
    }

    /// Returns the OPT record, as `IsEdns0`.
    pub fn edns0(&self) -> Option<&Record> {
        self.extra.iter().rev().find(|r| r.rtype == TYPE_OPT)
    }

    pub fn edns0_mut(&mut self) -> Option<&mut Record> {
        self.extra.iter_mut().rev().find(|r| r.rtype == TYPE_OPT)
    }

    /// Adds an OPT record.
    pub fn set_edns0(&mut self, udp_size: u16, do_bit: bool) -> &mut Self {
        self.extra.push(Record::opt(udp_size, do_bit));

        self
    }

    /// Makes a query of class IN with a random ID.
    pub fn set_question(&mut self, name: Name, qtype: u16) -> &mut Self {
        self.id = new_id();
        self.recursion_desired = true;
        self.question = vec![Question {
            name,
            qtype,
            qclass: CLASS_INET,
        }];

        self
    }

    /// Makes a reply to `request`.
    pub fn set_reply(&mut self, request: &Self) -> &mut Self {
        self.id = request.id;
        self.response = true;
        self.opcode = request.opcode;
        if self.opcode == OPCODE_QUERY {
            self.recursion_desired = request.recursion_desired;
            self.checking_disabled = request.checking_disabled;
        }
        self.rcode = RCODE_SUCCESS;
        if let Some(q) = request.question.first() {
            self.question = vec![q.clone()];
        }

        self
    }

    /// Makes a reply to `request` with a response code.
    pub fn set_rcode(&mut self, request: &Self, rcode: u16) -> &mut Self {
        self.set_reply(request);
        self.rcode = rcode;

        self
    }

    fn compressible(&self) -> bool {
        self.question.len() > 1
            || !self.answer.is_empty()
            || !self.ns.is_empty()
            || !self.extra.is_empty()
    }

    fn records(&self) -> impl Iterator<Item = &Record> {
        self.answer.iter().chain(&self.ns).chain(&self.extra)
    }

    fn len_with<'a>(&'a self, mut seen: Option<&mut Seen<'a>>) -> usize {
        let mut l = HEADER_SIZE;
        for q in &self.question {
            l += q.wire_len(l, seen.as_deref_mut());
        }
        for r in self.records() {
            l += r.wire_len(l, seen.as_deref_mut());
        }

        l
    }

    /// The length of the message in wire form, as `dns.Msg.Len`.
    pub fn wire_len(&self) -> usize {
        if self.compress && self.compressible() {
            self.len_with(Some(&mut Seen::new()))
        } else {
            self.len_with(None)
        }
    }

    /// Returns the message in wire form.
    pub fn pack(&self) -> Result<Vec<u8>, Error> {
        let mut buf = vec![];
        self.pack_into(&mut buf)?;

        Ok(buf)
    }

    /// Writes the message in wire form into `buf`, whose memory is used again.
    pub fn pack_into(&self, buf: &mut Vec<u8>) -> Result<(), Error> {
        if self.rcode > 0xfff {
            return Err(Error::new("dns: bad rcode"));
        }
        let opt = self.edns0();
        if opt.is_none() && self.rcode > 0xf {
            return Err(Error::new("dns: bad extended rcode"));
        }

        buf.clear();
        buf.resize(self.len_with(None) + 1, 0);
        let msg = buf.as_mut_slice();
        let compress = self.compress && self.compressible();
        let mut compression = compress.then(Compression::new);

        let mut bits = u64::from(self.opcode) << 11 | u64::from(self.rcode & 0xf);
        for (set, b) in [
            (self.response, 15),
            (self.authoritative, 10),
            (self.truncated, 9),
            (self.recursion_desired, 8),
            (self.recursion_available, 7),
            (self.zero, 6),
            (self.authenticated_data, 5),
            (self.checking_disabled, 4),
        ] {
            bits |= u64::from(set) << b;
        }
        let mut off = 0;
        for v in [
            u64::from(self.id),
            bits & 0xffff,
            self.question.len() as u64 & 0xffff,
            self.answer.len() as u64 & 0xffff,
            self.ns.len() as u64 & 0xffff,
            self.extra.len() as u64 & 0xffff,
        ] {
            wire::put_uint(msg, &mut off, v, 2)?;
        }
        for q in &self.question {
            q.pack(msg, &mut off, compression.as_mut(), compress)?;
        }
        for r in self.records() {
            // The OPT record carries the upper bits of the response code.
            let ttl = if opt.is_some_and(|o| std::ptr::eq(o, r)) {
                r.ttl & 0x00ff_ffff | u32::from(self.rcode >> 4) << 24
            } else {
                r.ttl
            };
            r.pack(ttl, msg, &mut off, compression.as_mut(), compress)?;
        }
        buf.truncate(off);

        Ok(())
    }

    /// Removes records until the message fits into `size` octets, and sets the
    /// TC bit if any was removed.
    pub fn truncate(&mut self, size: usize) {
        if self.extra.last().is_some_and(|r| r.rtype == TYPE_TSIG) {
            return;
        }
        let mut size = size.max(MIN_MSG_SIZE);
        if self.len_with(None) <= size {
            self.compress = false;
            return;
        }
        self.compress = true;

        let opt = self
            .extra
            .iter()
            .rposition(|r| r.rtype == TYPE_OPT)
            .map(|i| self.extra.remove(i));
        if let Some(opt) = &opt {
            // The least size holds any OPT record but one with huge options.
            size = size.wrapping_sub(opt.wire_len(0, None));
        }
        // As Go, where a negative size keeps nothing.
        let size = if size > isize::MAX as usize { 0 } else { size };

        let mut seen = Seen::new();
        let mut l = HEADER_SIZE;
        for q in &self.question {
            l += q.wire_len(l, Some(&mut seen));
        }
        let mut kept = [0; 3];
        for (n, records) in kept.iter_mut().zip([&self.answer, &self.ns, &self.extra]) {
            if l < size {
                (l, *n) = fit(records, size, l, &mut seen);
            }
        }
        drop(seen);

        let [answers, authorities, extras] = kept;
        self.truncated |=
            self.answer.len() > answers || self.ns.len() > authorities || self.extra.len() > extras;
        self.answer.truncate(answers);
        self.ns.truncate(authorities);
        self.extra.truncate(extras);
        self.extra.extend(opt);
    }

    /// Returns the message as text, as `dns.Msg.String`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(256);
        let _ = write!(
            s,
            ";; opcode: {}, status: {}, id: {}\n;; flags:",
            opcode_to_string(self.opcode).unwrap_or_default(),
            rcode_to_string(self.rcode).unwrap_or_default(),
            self.id
        );
        for (set, flag) in [
            (self.response, " qr"),
            (self.authoritative, " aa"),
            (self.truncated, " tc"),
            (self.recursion_desired, " rd"),
            (self.recursion_available, " ra"),
            (self.zero, " z"),
            (self.authenticated_data, " ad"),
            (self.checking_disabled, " cd"),
        ] {
            if set {
                s.extend_from_slice(flag.as_bytes());
            }
        }
        s.extend_from_slice(b"; ");

        let update = self.opcode == OPCODE_UPDATE;
        let titles = if update {
            ["ZONE", "PREREQ", "UPDATE"]
        } else {
            ["QUERY", "ANSWER", "AUTHORITY"]
        };
        let _ = writeln!(
            s,
            "{}: {}, {}: {}, {}: {}, ADDITIONAL: {}",
            titles[0],
            self.question.len(),
            titles[1],
            self.answer.len(),
            titles[2],
            self.ns.len(),
            self.extra.len()
        );
        let opt = self.edns0();
        if let Some(opt) = opt {
            opt.text(&mut s);
            s.push(b'\n');
        }
        let section = |s: &mut Vec<u8>, title: &str| {
            let _ = writeln!(s, "\n;; {title} SECTION:");
        };
        if !self.question.is_empty() {
            section(&mut s, if update { "ZONE" } else { "QUESTION" });
            for q in &self.question {
                q.text(&mut s);
                s.push(b'\n');
            }
        }
        let records = |s: &mut Vec<u8>, list: &[Record]| {
            for r in list {
                r.text(s);
                s.push(b'\n');
            }
        };
        if !self.answer.is_empty() {
            section(&mut s, if update { "PREREQUISITE" } else { "ANSWER" });
            records(&mut s, &self.answer);
        }
        if !self.ns.is_empty() {
            section(&mut s, if update { "UPDATE" } else { "AUTHORITY" });
            records(&mut s, &self.ns);
        }
        if !self.extra.is_empty() && (opt.is_none() || self.extra.len() > 1) {
            section(&mut s, "ADDITIONAL");
            for r in self.extra.iter().filter(|r| r.rtype != TYPE_OPT) {
                r.text(&mut s);
                s.push(b'\n');
            }
        }

        s
    }
}
