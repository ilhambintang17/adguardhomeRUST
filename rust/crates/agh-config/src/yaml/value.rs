//! The value of an `any`, which the migrations work on.

use std::collections::BTreeMap;

use agh_base::quote::quote;
use agh_base::strconv::format_float;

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
fn go_syntax(v: &Value) -> String {
    let nil_or = |v: &Value| match v {
        Value::Null => "interface {}(nil)".to_owned(),
        v => go_syntax(v),
    };
    match v {
        Value::Null => "<nil>".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Uint(u) => format!("{u:#x}"),
        Value::Float(f) => format_float(*f),
        Value::Str(s) => quote(s),
        // The fields of a time are not ported.
        Value::Time(_) => "time.Time{}".to_owned(),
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
            let pairs: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}:{}", nil_or(k), nil_or(v)))
                .collect();

            format!("{}{{{}}}", type_name(v), pairs.join(", "))
        }
    }
}

/// What equal keys of a Go map share, or `None` for a key that equals nothing.
pub(super) fn key_id(key: &Value) -> Option<String> {
    match key {
        Value::Float(f) if f.is_nan() => None,
        Value::Float(f) if *f == 0.0 => Some("Float(0.0)".to_owned()),
        key => Some(format!("{key:?}")),
    }
}

/// A key of a mapping, which must be hashable.
fn hashable(v: &Value) -> bool {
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
                    return Err(c.fatal(
                        k,
                        &format!(
                            "cannot use '{}' as a map key; try decoding into yaml.Node",
                            go_syntax(&key)
                        ),
                    ));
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
        let mut key = Value::Null;
        if !c.construct(k, &mut key)? {
            continue;
        }
        let Value::Str(key) = key else {
            continue;
        };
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
            let mut key = String::new();
            if !c.construct(k, &mut key)? {
                continue;
            }
            let mut value = Value::Null;
            if c.construct(v, &mut value)?
                || c.short_tag(v) == "!!null" && !map.contains_key(key.as_bytes())
            {
                map.insert(key.into_bytes(), value);
            }
        }

        Ok(true)
    }
}
