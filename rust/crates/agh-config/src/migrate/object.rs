//! Typed access to the values of a decoded file, `fieldVal` and `moveVal`.

use std::collections::BTreeMap;

use crate::yaml::{Value, value_type_name};

/// A mapping with string keys, `yobj`.
pub(super) type Obj = BTreeMap<Vec<u8>, Value>;

/// The result of a migration.
pub(super) type Step = Result<(), String>;

/// The text of the Go panic on writing into a mapping that is `null`.
pub(super) const NIL_MAP: &str = "panic: assignment to entry in nil map";

/// The Go type that a value is expected to have.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Any,
    Bool,
    Int,
    Str,
    Seq,
    Map,
}

impl Kind {
    fn matches(self, v: &Value) -> bool {
        matches!(
            (self, v),
            (Self::Any, _)
                | (Self::Bool, Value::Bool(_))
                | (Self::Int, Value::Int(_))
                | (Self::Str, Value::Str(_))
                | (Self::Seq, Value::Seq(_))
                | (Self::Map, Value::Map(_))
        )
    }

    /// The value that stands for `null`.  A nil slice or map is written as an
    /// empty one.
    fn zero(self) -> Value {
        match self {
            Self::Any => Value::Null,
            Self::Bool => Value::Bool(false),
            Self::Int => Value::Int(0),
            Self::Str => Value::Str(Vec::new()),
            Self::Seq => Value::Seq(Vec::new()),
            Self::Map => Value::Map(Obj::new()),
        }
    }
}

fn check(key: &str, v: &Value, kind: Kind) -> Step {
    if matches!(v, Value::Null) || kind.matches(v) {
        return Ok(());
    }

    Err(format!(
        "unexpected type of {}: {}",
        agh_base::quote::quote(key),
        value_type_name(v)
    ))
}

/// Returns the value of `key`, or `None` if there is none.
pub(super) fn field(obj: &Obj, key: &str, kind: Kind) -> Result<Option<Value>, String> {
    let Some(v) = obj.get(key.as_bytes()) else {
        return Ok(None);
    };
    check(key, v, kind)?;

    Ok(Some(match v {
        Value::Null => kind.zero(),
        v => v.clone(),
    }))
}

/// A mapping that may be nil, which is read as empty but cannot be written.
#[derive(Debug)]
pub(super) struct YObj<'a>(Option<&'a mut Obj>);

impl YObj<'_> {
    pub(super) fn field(&self, key: &str, kind: Kind) -> Result<Option<Value>, String> {
        match &self.0 {
            Some(map) => field(map, key, kind),
            None => Ok(None),
        }
    }

    pub(super) fn set(&mut self, key: &str, value: Value) -> Step {
        let map = self.0.as_mut().ok_or(NIL_MAP)?;
        map.insert(key.as_bytes().to_vec(), value);

        Ok(())
    }

    pub(super) fn remove(&mut self, key: &str) {
        if let Some(map) = self.0.as_mut() {
            map.remove(key.as_bytes());
        }
    }

    pub(super) fn obj(&mut self, key: &str) -> Result<Option<YObj<'_>>, String> {
        match self.0.as_mut() {
            Some(map) => yobj(map, key),
            None => Ok(None),
        }
    }

    pub(super) fn seq(&mut self, key: &str) -> Result<Option<&mut [Value]>, String> {
        match self.0.as_mut() {
            Some(map) => seq(map, key),
            None => Ok(None),
        }
    }

    /// `moveVal` within one mapping.
    pub(super) fn rename(&mut self, from: &str, to: &str, kind: Kind) -> Step {
        match self.0.as_mut() {
            Some(map) => rename(map, from, to, kind),
            None => Ok(()),
        }
    }

    /// `moveVal` from this mapping into `dst`.
    pub(super) fn move_into(&mut self, dst: &mut Obj, from: &str, to: &str, kind: Kind) -> Step {
        match self.0.as_mut() {
            Some(map) => move_val(map, dst, from, to, kind),
            None => Ok(()),
        }
    }
}

/// Returns the mapping at `key`, or `None` if there is no such key.
pub(super) fn yobj<'a>(obj: &'a mut Obj, key: &str) -> Result<Option<YObj<'a>>, String> {
    let Some(v) = obj.get_mut(key.as_bytes()) else {
        return Ok(None);
    };
    check(key, v, Kind::Map)?;

    Ok(Some(YObj(match v {
        Value::Map(m) => Some(m),
        _ => None,
    })))
}

/// Returns the items of the sequence at `key`, or `None` if there is no such
/// key.  A `null` has no items.
pub(super) fn seq<'a>(obj: &'a mut Obj, key: &str) -> Result<Option<&'a mut [Value]>, String> {
    let Some(v) = obj.get_mut(key.as_bytes()) else {
        return Ok(None);
    };
    check(key, v, Kind::Seq)?;

    Ok(Some(match v {
        Value::Seq(s) => s,
        _ => &mut [],
    }))
}

/// Moves the value of `from` in `src` to `to` in `dst` if there is one.
pub(super) fn move_val(src: &mut Obj, dst: &mut Obj, from: &str, to: &str, kind: Kind) -> Step {
    if let Some(v) = field(src, from, kind)? {
        dst.insert(to.as_bytes().to_vec(), v);
        src.remove(from.as_bytes());
    }

    Ok(())
}

/// [`move_val`] within one mapping.
pub(super) fn rename(obj: &mut Obj, from: &str, to: &str, kind: Kind) -> Step {
    if let Some(v) = field(obj, from, kind)? {
        obj.insert(to.as_bytes().to_vec(), v);
        obj.remove(from.as_bytes());
    }

    Ok(())
}

/// Runs all the moves and joins their errors, `errors.Join`.
pub(super) fn join(results: impl IntoIterator<Item = Step>) -> Step {
    let errors: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// Makes a mapping of the given pairs.
pub(super) fn map<const N: usize>(pairs: [(&str, Value); N]) -> Obj {
    pairs
        .into_iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v))
        .collect()
}
