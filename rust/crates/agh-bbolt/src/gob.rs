//! The value of a unit of `stats.db` in `encoding/gob`, see `unitDB` in
//! `internal/stats`.
//!
//! A stream describes its types before the value, and the decoder of Go matches
//! fields by name, skips the unknown ones, and rejects the ones of another
//! kind.  This one does the same for the single type that is stored.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

/// The descriptions of the types of `unitDB` that Go writes first.
const TYPES: &[u8] = b"\xff\x93\x7f\x03\x01\x01\x06unitDB\x01\xff\x80\x00\x01\x08\
    \x01\x07NResult\x01\xff\x82\x00\
    \x01\x07Domains\x01\xff\x86\x00\
    \x01\x0eBlockedDomains\x01\xff\x86\x00\
    \x01\x07Clients\x01\xff\x86\x00\
    \x01\x12UpstreamsResponses\x01\xff\x86\x00\
    \x01\x10UpstreamsTimeSum\x01\xff\x86\x00\
    \x01\x06NTotal\x01\x06\x00\
    \x01\x07TimeAvg\x01\x06\x00\
    \x00\x00\
    \x16\xff\x81\x02\x01\x01\x08[]uint64\x01\xff\x82\x00\x01\x06\x00\x00\
    \x20\xff\x85\x02\x01\x01\x11[]stats.countPair\x01\xff\x86\x00\x01\xff\x84\x00\x00\
    \x2a\xff\x83\x03\x01\x01\x09countPair\x01\xff\x84\x00\x01\x02\
    \x01\x04Name\x01\x0c\x00\
    \x01\x05Count\x01\x06\x00\
    \x00\x00";
/// The type number of `unitDB` in [`TYPES`].
const UNIT_ID: i64 = 64;

// The numbers of the built-in types.
const BOOL: i32 = 1;
const INT: i32 = 2;
const UINT: i32 = 3;
const FLOAT: i32 = 4;
const BYTES: i32 = 5;
const STRING: i32 = 6;
const COMPLEX: i32 = 7;
const INTERFACE: i32 = 8;
const FIRST_USER: i32 = 64;

/// Go limits messages and lengths to this.
const TOO_BIG: u64 = 1 << 33;
/// Values of real files are a few levels deep.  Go takes more, on a stack that
/// grows.
const MAX_DEPTH: usize = 500;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CountPair {
    pub name: Vec<u8>,
    pub count: u64,
}

/// The statistics of one period.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnitDb {
    /// The number of requests by the kind of result.
    pub n_result: Vec<u64>,
    pub domains: Vec<CountPair>,
    pub blocked_domains: Vec<CountPair>,
    pub clients: Vec<CountPair>,
    pub upstreams_responses: Vec<CountPair>,
    /// The time spent by each upstream, in microseconds.
    pub upstreams_time_sum: Vec<CountPair>,
    pub n_total: u64,
    /// The mean processing time, in microseconds.
    pub time_avg: u32,
}

/// Why a stream is not a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError(&'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gob: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

type Result<T> = std::result::Result<T, DecodeError>;

const EOF: DecodeError = DecodeError("unexpected EOF");
const BAD_UINT: DecodeError = DecodeError("encoded unsigned integer out of range");
const BAD_LENGTH: DecodeError = DecodeError("invalid length");
const RANGE: DecodeError = DecodeError("bad data: field numbers out of bounds");
const OVERFLOW: DecodeError = DecodeError("value out of range");
const BAD_TYPE: DecodeError = DecodeError("unknown type id or corrupted data");
const WRONG_TYPE: DecodeError = DecodeError("wrong type for received field");
const TOO_DEEP: DecodeError = DecodeError("invalid nesting depth");

impl UnitDb {
    /// The bytes that Go writes for the unit.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        put_uint(&mut body, (UNIT_ID as u64) << 1);
        let mut fields = Fields::new(&mut body);
        if !self.n_result.is_empty() {
            let out = fields.next(0);
            put_uint(out, self.n_result.len() as u64);
            for &n in &self.n_result {
                put_uint(out, n);
            }
        }
        for (i, pairs) in [
            &self.domains,
            &self.blocked_domains,
            &self.clients,
            &self.upstreams_responses,
            &self.upstreams_time_sum,
        ]
        .into_iter()
        .enumerate()
        {
            if pairs.is_empty() {
                continue;
            }
            let out = fields.next(1 + i as u64);
            put_uint(out, pairs.len() as u64);
            for pair in pairs {
                let mut fields = Fields::new(out);
                if !pair.name.is_empty() {
                    let out = fields.next(0);
                    put_uint(out, pair.name.len() as u64);
                    out.extend(&pair.name);
                }
                if pair.count != 0 {
                    put_uint(fields.next(1), pair.count);
                }
                out.push(0);
            }
        }
        if self.n_total != 0 {
            put_uint(fields.next(6), self.n_total);
        }
        if self.time_avg != 0 {
            put_uint(fields.next(7), self.time_avg.into());
        }
        body.push(0);

        let mut out = TYPES.to_vec();
        put_uint(&mut out, body.len() as u64);
        out.extend(body);

        out
    }

    /// Reads the first value of a stream.
    pub fn decode(data: &[u8]) -> std::result::Result<Self, DecodeError> {
        let mut dec = Decoder {
            stream: data,
            buf: &[],
            types: HashMap::new(),
        };
        let id = dec.type_sequence(false)?;
        let mut plans = Plans::default();
        // The types that have been found to be skippable.
        let mut checked = HashSet::new();
        let plan = dec.compile(id, Target::Unit, &mut checked)?;
        // A value of a type with no field in common is a mistake.
        if plan.iter().all(|a| matches!(a, Action::Skip(_)))
            && dec
                .types
                .get(&id)
                .is_some_and(|w| w.fields.as_ref().is_some_and(|f| !f.is_empty()))
        {
            return Err(DecodeError("type mismatch: no fields matched"));
        }
        dec.compile_slices(&plan, id, &mut plans, &mut checked)?;

        dec.unit(&plan, &plans)
    }
}

/// Writes the fields of a struct: each one after its distance from the last.
struct Fields<'a> {
    out: &'a mut Vec<u8>,
    next: u64,
}

impl<'a> Fields<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self { out, next: 0 }
    }

    fn next(&mut self, field: u64) -> &mut Vec<u8> {
        put_uint(self.out, field + 1 - self.next);
        self.next = field + 1;

        self.out
    }
}

fn put_uint(out: &mut Vec<u8>, v: u64) {
    if v <= 0x7f {
        out.push(v as u8);
        return;
    }
    let bytes = v.to_be_bytes();
    let skip = v.leading_zeros() as usize / 8;
    out.push((skip as u8).wrapping_sub(8));
    out.extend(&bytes[skip..]);
}

/// Takes an unsigned number from the front.
fn take_uint(from: &mut &[u8]) -> Result<u64> {
    let (&first, rest) = from.split_first().ok_or(EOF)?;
    *from = rest;
    if first <= 0x7f {
        return Ok(first.into());
    }
    let n = usize::from(first.wrapping_neg());
    if n > 8 {
        return Err(BAD_UINT);
    }
    let (bytes, rest) = from.split_at_checked(n).ok_or(EOF)?;
    *from = rest;

    Ok(bytes.iter().fold(0, |x, &b| x << 8 | u64::from(b)))
}

fn to_int(x: u64) -> i64 {
    if x & 1 != 0 {
        !((x >> 1) as i64)
    } else {
        (x >> 1) as i64
    }
}

/// A description of a type from the stream.  A description may claim several
/// kinds at once.
#[derive(Default)]
struct Wire {
    /// The element and the length.
    array: Option<(i32, i64)>,
    slice: Option<i32>,
    /// The fields of a struct: names and types.
    fields: Option<Vec<(Vec<u8>, i32)>>,
    map: Option<(i32, i32)>,
    /// Written by a method of the type.
    opaque: bool,
}

/// The fields of the built-in struct types, which describe types.  They matter
/// because a stream may claim that its value has one of them.
fn builtin_fields(id: i32) -> Option<&'static [(&'static str, i32)]> {
    Some(match id {
        16 => &[
            ("ArrayT", 17),
            ("SliceT", 19),
            ("StructT", 20),
            ("MapT", 23),
            ("GobEncoderT", 24),
            ("BinaryMarshalerT", 24),
            ("TextMarshalerT", 24),
        ],
        17 => &[("CommonType", 18), ("Elem", INT), ("Len", INT)],
        18 => &[("Name", STRING), ("Id", INT)],
        19 => &[("CommonType", 18), ("Elem", INT)],
        20 => &[("CommonType", 18), ("Field", 22)],
        21 => &[("Name", STRING), ("Id", INT)],
        23 => &[("CommonType", 18), ("Key", INT), ("Elem", INT)],
        24 => &[("CommonType", 18)],
        _ => return None,
    })
}

/// `[]fieldType`, the only built-in slice type.
const FIELD_SLICE: (i32, i32) = (22, 21);
const LAST_BUILTIN: i32 = 24;

#[derive(Clone, Copy)]
enum Target {
    Unit,
    Pair,
}

/// What the decoder does with a field of the stream.
#[derive(Clone, Copy)]
enum Action {
    Skip(i32),
    /// The number of the field of the target.
    Set(usize),
}

/// Go compiles one reader for each Go type of an element and uses it for all
/// fields of that type, even if the stream gives them other types.
#[derive(Default)]
struct Plans {
    pair: Option<Vec<Action>>,
}

/// A slice that keeps what it had, as Go reuses the memory when a field comes
/// twice.
struct Slice<T> {
    items: Vec<T>,
    len: usize,
}

impl<T> Default for Slice<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            len: 0,
        }
    }
}

impl<T: Default> Slice<T> {
    fn into_vec(mut self) -> Vec<T> {
        self.items.truncate(self.len);

        self.items
    }
}

struct Decoder<'a> {
    stream: &'a [u8],
    /// The rest of the message.
    buf: &'a [u8],
    /// Shared, so that a value can be read while its interfaces add types.
    types: HashMap<i32, Rc<Wire>>,
}

impl<'a> Decoder<'a> {
    fn message(&mut self) -> Result<()> {
        let n = take_uint(&mut self.stream)?;
        if n >= TOO_BIG {
            return Err(DecodeError("invalid message length"));
        }
        let (message, rest) = self.stream.split_at_checked(n as usize).ok_or(EOF)?;
        (self.buf, self.stream) = (message, rest);

        Ok(())
    }

    /// Reads type descriptions up to the type number of a value.
    fn type_sequence(&mut self, in_interface: bool) -> Result<i32> {
        loop {
            if self.buf.is_empty() {
                self.message()?;
            }
            // Go cuts the number to 32 bits.
            let id = to_int(self.uint()?) as i32;
            if id >= 0 {
                return Ok(id);
            }
            self.receive_type(id.wrapping_neg())?;
            if !self.buf.is_empty() {
                if !in_interface {
                    return Err(DecodeError("extra data in buffer"));
                }
                self.uint()?;
            }
        }
    }

    fn receive_type(&mut self, id: i32) -> Result<()> {
        if id < FIRST_USER || self.types.contains_key(&id) {
            return Err(DecodeError("duplicate type received"));
        }
        let mut wire = Wire::default();
        self.structure(7, |dec, kind| {
            match kind {
                0 => {
                    let (mut elem, mut len) = (0, 0);
                    dec.structure(3, |dec, field| match field {
                        0 => dec.common_type(),
                        1 => dec.int32().map(|v| elem = v),
                        _ => dec.int().map(|v| len = v),
                    })?;
                    wire.array = Some((elem, len));
                }
                1 => {
                    let mut elem = 0;
                    dec.structure(2, |dec, field| match field {
                        0 => dec.common_type(),
                        _ => dec.int32().map(|v| elem = v),
                    })?;
                    wire.slice = Some(elem);
                }
                2 => {
                    let mut fields = Vec::new();
                    dec.structure(2, |dec, field| match field {
                        0 => dec.common_type(),
                        _ => dec.field_types(&mut fields),
                    })?;
                    wire.fields = Some(fields);
                }
                3 => {
                    let (mut key, mut elem) = (0, 0);
                    dec.structure(3, |dec, field| match field {
                        0 => dec.common_type(),
                        1 => dec.int32().map(|v| key = v),
                        _ => dec.int32().map(|v| elem = v),
                    })?;
                    wire.map = Some((key, elem));
                }
                _ => {
                    dec.structure(1, |dec, _| dec.common_type())?;
                    wire.opaque = true;
                }
            }

            Ok(())
        })?;
        self.types.insert(id, Rc::new(wire));

        Ok(())
    }

    fn common_type(&mut self) -> Result<()> {
        self.structure(2, |dec, field| match field {
            0 => dec.string().map(drop),
            _ => dec.int32().map(drop),
        })
    }

    fn field_types(&mut self, fields: &mut Vec<(Vec<u8>, i32)>) -> Result<()> {
        for _ in 0..self.slice_length(8)? {
            if self.buf.is_empty() {
                return Err(BAD_LENGTH);
            }
            let (mut name, mut id) = (Vec::new(), 0);
            self.structure(2, |dec, field| match field {
                0 => dec.string().map(|v| name = v.to_vec()),
                _ => dec.int32().map(|v| id = v),
            })?;
            fields.push((name, id));
        }

        Ok(())
    }

    /// Reads a struct of `count` fields and calls `f` for the ones present.
    fn structure(
        &mut self,
        count: usize,
        mut f: impl FnMut(&mut Self, usize) -> Result<()>,
    ) -> Result<()> {
        let mut next: i64 = 0;
        while !self.buf.is_empty() {
            let delta = self.uint()? as i64;
            if delta < 0 {
                return Err(DecodeError("corrupted data: negative delta"));
            }
            if delta == 0 {
                break;
            }
            // `next` is one more than the last field.
            if delta > count as i64 - next {
                return Err(RANGE);
            }
            next += delta;
            f(self, (next - 1) as usize)?;
        }

        Ok(())
    }

    fn uint(&mut self) -> Result<u64> {
        take_uint(&mut self.buf)
    }

    fn int(&mut self) -> Result<i64> {
        self.uint().map(to_int)
    }

    fn int32(&mut self) -> Result<i32> {
        i32::try_from(self.int()?).map_err(|_| OVERFLOW)
    }

    /// A length that the rest of the message can hold.
    fn length(&mut self) -> Result<usize> {
        let n = self.uint()?;
        if n > self.buf.len() as u64 || n >= TOO_BIG {
            return Err(BAD_LENGTH);
        }

        Ok(n as usize)
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.length()?;

        self.bytes(n)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self.buf.split_at_checked(n).ok_or(BAD_LENGTH)?;
        self.buf = rest;

        Ok(bytes)
    }

    /// The length of a slice whose elements take `size` bytes of memory in Go.
    fn slice_length(&mut self, size: u64) -> Result<u64> {
        let n = self.uint()?;
        let bytes = n.wrapping_mul(size);
        if (n as i64) < 0 || bytes > 1 << 33 || bytes / size != n {
            return Err(DecodeError("slice too big"));
        }

        Ok(n)
    }

    /// Whether a built-in or described type is written by a method of its own.
    fn opaque(&self, id: i32) -> bool {
        self.types.get(&id).is_some_and(|w| w.opaque)
    }

    /// The element of a slice type.
    fn slice_elem(&self, id: i32) -> Option<i32> {
        if (1..=LAST_BUILTIN).contains(&id) {
            (id == FIELD_SLICE.0).then_some(FIELD_SLICE.1)
        } else {
            self.types.get(&id)?.slice
        }
    }

    /// Matches the fields of a struct type of the stream with those of the
    /// target.
    fn compile(&self, id: i32, target: Target, checked: &mut HashSet<i32>) -> Result<Vec<Action>> {
        let fields: Vec<(&[u8], i32)> = if (1..=LAST_BUILTIN).contains(&id) {
            let fields = builtin_fields(id).ok_or(DecodeError("want struct type"))?;
            fields.iter().map(|&(n, i)| (n.as_bytes(), i)).collect()
        } else {
            let wire = self.types.get(&id).ok_or(BAD_TYPE)?;
            let fields = wire
                .fields
                .as_ref()
                .ok_or(DecodeError("want struct type"))?;
            fields.iter().map(|(n, i)| (n.as_slice(), *i)).collect()
        };

        fields
            .into_iter()
            .map(|(name, fw)| {
                if name.is_empty() {
                    return Err(DecodeError("empty name for remote field"));
                }
                let local: &[&str] = match target {
                    Target::Unit => &[
                        "NResult",
                        "Domains",
                        "BlockedDomains",
                        "Clients",
                        "UpstreamsResponses",
                        "UpstreamsTimeSum",
                        "NTotal",
                        "TimeAvg",
                    ],
                    Target::Pair => &["Name", "Count"],
                };
                let Some(n) = local.iter().position(|l| l.as_bytes() == name) else {
                    self.check_skip(fw, checked)?;

                    return Ok(Action::Skip(fw));
                };
                let fits = !self.opaque(fw)
                    && match (target, n) {
                        (Target::Unit, 0) => self.slice_elem(fw) == Some(UINT),
                        (Target::Unit, 1..=5) => {
                            self.slice_elem(fw).is_some_and(|e| !self.opaque(e))
                        }
                        (Target::Pair, 0) => fw == STRING,
                        _ => fw == UINT,
                    };

                if fits {
                    Ok(Action::Set(n))
                } else {
                    Err(WRONG_TYPE)
                }
            })
            .collect()
    }

    /// Compiles the reader of the pairs from the first field that has them.
    fn compile_slices(
        &self,
        plan: &[Action],
        id: i32,
        plans: &mut Plans,
        checked: &mut HashSet<i32>,
    ) -> Result<()> {
        let types: Vec<i32> = match self.types.get(&id).and_then(|w| w.fields.as_ref()) {
            Some(fields) => fields.iter().map(|f| f.1).collect(),
            None => builtin_fields(id)
                .unwrap_or_default()
                .iter()
                .map(|f| f.1)
                .collect(),
        };
        for (action, fw) in plan.iter().zip(types) {
            if let Action::Set(1..=5) = action
                && plans.pair.is_none()
            {
                let elem = self.slice_elem(fw).ok_or(BAD_TYPE)?;
                plans.pair = Some(self.compile(elem, Target::Pair, checked)?);
            }
        }

        Ok(())
    }

    /// Checks that a value of the type can be skipped: all types that it is
    /// made of are described.
    fn check_skip(&self, id: i32, checked: &mut HashSet<i32>) -> Result<()> {
        let mut todo = vec![id];
        while let Some(id) = todo.pop() {
            if (BOOL..=INTERFACE).contains(&id) || !checked.insert(id) {
                continue;
            }
            let wire = self.types.get(&id).ok_or(DecodeError("undefined type"))?;
            if let Some((elem, _)) = wire.array {
                todo.push(elem);
            } else if let Some((key, elem)) = wire.map {
                todo.extend([key, elem]);
            } else if let Some(elem) = wire.slice {
                todo.push(elem);
            } else if let Some(fields) = &wire.fields {
                if fields.iter().any(|f| f.0.is_empty()) {
                    return Err(DecodeError("empty name for remote field"));
                }
                todo.extend(fields.iter().map(|f| f.1));
            } else if !wire.opaque {
                return Err(DecodeError("ignore can't handle type"));
            }
        }

        Ok(())
    }

    fn unit(&mut self, plan: &[Action], plans: &Plans) -> Result<UnitDb> {
        let mut unit = UnitDb::default();
        let mut n_result = Slice::<u64>::default();
        let mut pairs: [Slice<CountPair>; 5] = Default::default();
        self.structure(plan.len(), |dec, field| match plan[field] {
            Action::Skip(id) => dec.skip(id, 0),
            Action::Set(0) => dec.slice(8, &mut n_result, |dec, v| {
                *v = dec.uint()?;

                Ok(())
            }),
            Action::Set(n @ 1..=5) => {
                let pair = plans.pair.as_deref().ok_or(BAD_TYPE)?;
                // A name and a count take 24 bytes in Go.
                dec.slice(24, &mut pairs[n - 1], |dec, v| dec.pair(pair, v))
            }
            Action::Set(6) => dec.uint().map(|v| unit.n_total = v),
            Action::Set(_) => {
                unit.time_avg = u32::try_from(dec.uint()?).map_err(|_| OVERFLOW)?;

                Ok(())
            }
        })?;
        unit.n_result = n_result.into_vec();
        let [a, b, c, d, e] = pairs;
        unit.domains = a.into_vec();
        unit.blocked_domains = b.into_vec();
        unit.clients = c.into_vec();
        unit.upstreams_responses = d.into_vec();
        unit.upstreams_time_sum = e.into_vec();

        Ok(unit)
    }

    fn pair(&mut self, plan: &[Action], pair: &mut CountPair) -> Result<()> {
        self.structure(plan.len(), |dec, field| match plan[field] {
            Action::Skip(id) => dec.skip(id, 0),
            Action::Set(0) => dec.string().map(|v| pair.name = v.to_vec()),
            Action::Set(_) => dec.uint().map(|v| pair.count = v),
        })
    }

    fn slice<T: Default>(
        &mut self,
        size: u64,
        slice: &mut Slice<T>,
        mut read: impl FnMut(&mut Self, &mut T) -> Result<()>,
    ) -> Result<()> {
        let n = self.slice_length(size)?;
        if n > slice.items.len() as u64 {
            slice.items.clear();
        }
        for i in 0..n as usize {
            if self.buf.is_empty() {
                return Err(DecodeError("length exceeds input size"));
            }
            if i == slice.items.len() {
                slice.items.push(T::default());
            }
            read(self, &mut slice.items[i])?;
        }
        slice.len = n as usize;

        Ok(())
    }

    /// Passes over a value that the target has no place for.
    fn skip(&mut self, id: i32, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(TOO_DEEP);
        }
        match id {
            BOOL | INT | UINT | FLOAT => return self.uint().map(drop),
            COMPLEX => {
                self.uint()?;
                return self.uint().map(drop);
            }
            BYTES | STRING => return self.string().map(drop),
            INTERFACE => return self.skip_interface(),
            _ => {}
        }
        let wire = Rc::clone(self.types.get(&id).ok_or(BAD_TYPE)?);
        let part = |dec: &mut Self, part: i32| dec.skip(part, depth + 1);
        if let Some((elem, len)) = wire.array {
            if self.uint()? != len as u64 {
                return Err(DecodeError("length mismatch in ignoreArray"));
            }
            self.skip_elements(len, |dec| part(dec, elem))?;
        } else if let Some((key, elem)) = wire.map {
            for _ in 0..self.uint()? as i64 {
                let before = self.buf.len();
                part(self, key)?;
                part(self, elem)?;
                // Go repeats this for every entry, to no effect.
                if before == 0 {
                    break;
                }
            }
        } else if let Some(elem) = wire.slice {
            let n = self.uint()? as i64;
            self.skip_elements(n, |dec| part(dec, elem))?;
        } else if let Some(fields) = &wire.fields {
            return self.structure(fields.len(), |dec, field| part(dec, fields[field].1));
        } else {
            self.string()?;
        }

        Ok(())
    }

    fn skip_elements(
        &mut self,
        n: i64,
        mut skip: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<()> {
        for _ in 0..n {
            if self.buf.is_empty() {
                return Err(DecodeError("length exceeds input size"));
            }
            skip(self)?;
        }

        Ok(())
    }

    fn skip_interface(&mut self) -> Result<()> {
        let n = self.length()?;
        self.bytes(n)?;
        self.type_sequence(true)?;
        let n = self.length()?;
        self.bytes(n).map(drop)
    }
}
