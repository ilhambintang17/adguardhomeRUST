//! The value of an `any`, which the migrations work on.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use agh_base::ByteString;
use agh_base::quote::quote;
use agh_base::strconv::Float;

use super::construct::{Construction, Constructor, Target};
use super::resolve::Resolved;
use super::time::Timestamp;

/// A decoded YAML value of an unknown type.  Strings are bytes, because a
/// `!!binary` value may not be UTF-8.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(Vec<u8>),
    Time(Timestamp),
    Seq(Vec<Value>),
    /// A mapping with string keys.
    Map(BTreeMap<Vec<u8>, Value>),
    /// A mapping with at least one key that isn't a string.
    AnyMap(Vec<(Value, Value)>),
}

impl Value {
    pub fn str(s: impl Into<Vec<u8>>) -> Self {
        Self::Str(s.into())
    }
}

impl From<Resolved> for Value {
    fn from(value: Resolved) -> Self {
        match value {
            Resolved::Null => Self::Null,
            Resolved::Bool(b) => Self::Bool(b),
            Resolved::Int(i) => Self::Int(i),
            Resolved::Uint(u) => Self::Uint(u),
            Resolved::Float(f) => Self::Float(f),
            Resolved::Str(s) => Self::Str(s),
            Resolved::Time(t) => Self::Time(t),
        }
    }
}

/// The name of the Go type of `v`, as `%T` prints it.
pub(crate) fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "<nil>",
        Value::Bool(_) => "bool",
        Value::Int(_) => "int",
        Value::Uint(_) => "uint64",
        Value::Float(_) => "float64",
        Value::Str(_) => "string",
        Value::Time(_) => "time.Time",
        Value::Seq(_) => "[]interface {}",
        Value::Map(_) => "map[string]interface {}",
        Value::AnyMap(_) => "map[interface {}]interface {}",
    }
}

/// `v` as `%#v` prints it.
pub(super) fn go_syntax(v: &Value) -> String {
    let nil_or = |v: &Value| match v {
        Value::Null => "interface {}(nil)".to_owned(),
        v => go_syntax(v),
    };
    match v {
        Value::Null => "<nil>".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Uint(u) => format!("{u:#x}"),
        Value::Float(f) => Float(*f).to_string(),
        Value::Str(s) => quote(s),
        Value::Time(t) => t.go_syntax(),
        Value::Seq(items) => {
            let items: Vec<String> = items.iter().map(nil_or).collect();

            format!("{}{{{}}}", type_name(v), items.join(", "))
        }
        Value::Map(map) => {
            let pairs: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}:{}", quote(k), nil_or(v)))
                .collect();

            format!("{}{{{}}}", type_name(v), pairs.join(", "))
        }
        Value::AnyMap(map) => {
            let mut sorted: Vec<&(Value, Value)> = map.iter().collect();
            sorted.sort_by(|a, b| print_order(&a.0, &b.0));
            let pairs: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{}", nil_or(k), nil_or(v)))
                .collect();

            format!("{}{{{}}}", type_name(v), pairs.join(", "))
        }
    }
}

/// The order in which `fmt` prints the keys of a `map[any]any`: by the address
/// of their types in the binary, and then by their values.
fn print_order(a: &Value, b: &Value) -> Ordering {
    let rank = |v: &Value| match v {
        Value::Null => 0,
        Value::Str(_) => 1,
        Value::Uint(_) => 2,
        Value::Int(_) => 3,
        Value::Float(_) => 4,
        Value::Bool(_) => 5,
        Value::Time(_) => 6,
        Value::Seq(_) | Value::Map(_) | Value::AnyMap(_) => 7,
    };
    match (a, b) {
        (Value::Str(a), Value::Str(b)) => a.cmp(b),
        (Value::Uint(a), Value::Uint(b)) => a.cmp(b),
        (Value::Int(a), Value::Int(b)) => a.cmp(b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        // A NaN comes before the numbers.
        (Value::Float(a), Value::Float(b)) => a
            .partial_cmp(b)
            .unwrap_or_else(|| b.is_nan().cmp(&a.is_nan())),
        // Fields of `time.Time`: the nanoseconds are in the first one.
        (Value::Time(a), Value::Time(b)) => {
            let ((a_secs, a_nanos), (b_secs, b_nanos)) = (a.unix(), b.unix());

            (a_nanos, a_secs).cmp(&(b_nanos, b_secs))
        }
        _ => rank(a).cmp(&rank(b)),
    }
}

/// What equal keys of a Go map share, or `None` for a key that equals nothing.
pub(super) fn key_id(key: &Value) -> Option<String> {
    match key {
        Value::Float(f) if f.is_nan() => None,
        Value::Float(f) if *f == 0.0 => Some("Float(0.0)".to_owned()),
        Value::Time(t) => t.go_key(),
        key => Some(format!("{key:?}")),
    }
}

/// A key of a mapping, which must be hashable.
pub(super) fn hashable(v: &Value) -> bool {
    !matches!(v, Value::Seq(_) | Value::Map(_) | Value::AnyMap(_))
}

impl Target for Value {
    fn type_name(&self) -> String {
        "interface {}".to_owned()
    }

    fn null(&mut self) -> bool {
        *self = Self::Null;

        true
    }

    fn scalar(
        &mut self,
        _c: &mut Constructor<'_>,
        _id: usize,
        tag: &str,
        value: Resolved,
    ) -> Construction {
        // A merge key that isn't a mapping key has no value.
        if tag == super::resolve::MERGE {
            return Ok(false);
        }
        *self = value.into();

        Ok(true)
    }

    fn sequence(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        let mut out = Vec::new();
        for &item in c.items(id)? {
            let mut v = Self::Null;
            if c.construct(item, &mut v)? {
                out.push(v);
            }
        }
        *self = Self::Seq(out);

        Ok(true)
    }

    fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        let string_keys = c
            .items(id)?
            .iter()
            .step_by(2)
            .all(|&k| matches!(c.short_tag(k), "!!str" | "!!merge"));
        let Some(pairs) = c.effective_mapping(id, string_keys)? else {
            return Ok(false);
        };
        if string_keys {
            let mut map = BTreeMap::new();
            fill_string_map(c, &pairs, &mut map)?;
            *self = Self::Map(map);
        } else {
            let mut map: Vec<(Self, Self)> = Vec::new();
            let mut index: std::collections::HashMap<String, usize> = Default::default();
            for (k, v) in pairs {
                let mut key = Self::Null;
                if !c.construct(k, &mut key)? {
                    continue;
                }
                if !hashable(&key) {
                    return Err(c.unhashable(k, &key));
                }
                let mut value = Self::Null;
                if !c.construct(v, &mut value)? && c.short_tag(v) != "!!null" {
                    continue;
                }
                let Some(id) = key_id(&key) else {
                    map.push((key, value));
                    continue;
                };
                match index.get(&id) {
                    // Go replaces the key too, which shows for -0.0 and 0.0.
                    Some(&i) => {
                        if let Some(slot) = map.get_mut(i) {
                            *slot = (key, value);
                        }
                    }
                    None => {
                        index.insert(id, map.len());
                        map.push((key, value));
                    }
                }
            }
            *self = Self::AnyMap(map);
        }

        Ok(true)
    }
}

fn fill_string_map(
    c: &mut Constructor<'_>,
    pairs: &[(usize, usize)],
    map: &mut BTreeMap<Vec<u8>, Value>,
) -> Result<(), super::construct::Fatal> {
    for &(k, v) in pairs {
        // A merged key may be of another type, which is decoded as a string.
        let mut key = ByteString::default();
        if !c.construct(k, &mut key)? {
            continue;
        }
        let key = key.as_bytes().to_vec();
        let mut value = Value::Null;
        if c.construct(v, &mut value)? || c.short_tag(v) == "!!null" && !map.contains_key(&key) {
            map.insert(key, value);
        }
    }

    Ok(())
}

/// The top level of a configuration file, a `map[string]any`.
#[derive(Debug)]
pub(crate) struct RootMap(pub Option<BTreeMap<Vec<u8>, Value>>);

impl Target for RootMap {
    fn type_name(&self) -> String {
        "map[string]interface {}".to_owned()
    }

    fn null(&mut self) -> bool {
        self.0 = None;

        true
    }

    fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        let Some(pairs) = c.effective_mapping(id, true)? else {
            return Ok(false);
        };
        let map = self.0.get_or_insert_default();
        for (k, v) in pairs {
            let mut key = ByteString::default();
            if !c.construct(k, &mut key)? {
                continue;
            }
            let mut value = Value::Null;
            if c.construct(v, &mut value)?
                || c.short_tag(v) == "!!null" && !map.contains_key(key.as_bytes())
            {
                map.insert(key.as_bytes().to_vec(), value);
            }
        }

        Ok(true)
    }
}
