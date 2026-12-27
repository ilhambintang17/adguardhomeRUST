//! Nodes to values, which is `constructor.go`.  A [`Target`] takes the place
//! of a `reflect.Value`.

use std::collections::{HashMap, HashSet};

use agh_base::ByteString;

use super::compose::{self, Doc, Node, NodeKind};
use super::resolve::{self, MAP, NULL, Resolved, SEQ, STR};
use super::scanner::line_error;
use super::value::{self, Value};

/// An error that stops the decoding.
#[derive(Debug)]
pub(crate) struct Fatal(pub String);

pub(crate) type Construction = Result<bool, Fatal>;

/// A value that can be decoded into.
pub(crate) trait Target {
    /// The name of the Go type for error messages.
    fn type_name(&self) -> String;

    /// Reports whether the value is a Go string.
    fn is_string(&self) -> bool {
        false
    }

    /// Handles a null.  Only pointers, slices, maps, and interfaces change.
    fn null(&mut self) -> bool {
        false
    }

    /// Decodes a node that isn't null into the value behind a pointer or with
    /// its own unmarshaler.  `None` means that the value has neither.
    fn prepare(&mut self, _c: &mut Constructor<'_>, _id: usize) -> Option<Construction> {
        None
    }

    /// Returns true if the value is a `TextUnmarshaler`.
    fn is_text(&self) -> bool {
        false
    }

    /// Implements `UnmarshalText`.
    fn unmarshal_text(&mut self, _text: &[u8]) -> Result<(), agh_base::Error> {
        Ok(())
    }

    /// Decodes a scalar that isn't null and has no `UnmarshalText`.
    fn scalar(
        &mut self,
        c: &mut Constructor<'_>,
        id: usize,
        tag: &str,
        _value: Resolved,
    ) -> Construction {
        Ok(c.tag_error(id, tag, &self.type_name()))
    }

    fn sequence(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        Ok(c.tag_error(id, SEQ, &self.type_name()))
    }

    fn mapping(&mut self, c: &mut Constructor<'_>, id: usize) -> Construction {
        // Go resolves the merge keys before it looks at the target, so their
        // errors come first.
        if c.effective_mapping(id, false)?.is_none() {
            return Ok(false);
        }

        Ok(c.tag_error(id, MAP, &self.type_name()))
    }
}

pub(crate) struct Constructor<'a> {
    pub doc: &'a Doc,
    errors: Vec<(u64, String)>,
    /// Aliases that are being expanded.
    aliases: HashSet<usize>,
    construct_count: u64,
    alias_count: u64,
    alias_depth: u32,
    /// Keys of merged mappings that are reached through an alias.
    merged: HashSet<usize>,
}

#[expect(clippy::cast_precision_loss, reason = "Go converts the same way")]
fn excessive_aliasing(aliases: u64, constructs: u64) -> bool {
    const LOW: u64 = 400_000;
    const HIGH: u64 = 4_000_000;
    if aliases <= 100 || constructs <= 1000 {
        return false;
    }
    let allowed = if constructs <= LOW {
        0.99
    } else if constructs >= HIGH {
        0.10
    } else {
        0.99 - 0.89 * ((constructs - LOW) as f64 / (HIGH - LOW) as f64)
    };

    aliases as f64 / constructs as f64 > allowed
}

impl<'a> Constructor<'a> {
    pub fn new(doc: &'a Doc) -> Self {
        Self {
            doc,
            errors: Vec::new(),
            aliases: HashSet::new(),
            construct_count: 0,
            alias_count: 0,
            alias_depth: 0,
            merged: HashSet::new(),
        }
    }

    /// Returns the node `id`, which comes from `self.doc`.
    pub fn node(&self, id: usize) -> Result<&'a Node, Fatal> {
        self.doc
            .node(id)
            .ok_or_else(|| Fatal("yaml: missing node".to_owned()))
    }

    pub fn line(&self, id: usize) -> u64 {
        self.doc.node(id).map_or(0, |n| n.line)
    }

    /// `Node.ShortTag`.
    pub fn short_tag(&self, id: usize) -> &'a str {
        let mut id = id;
        // Aliases of aliases don't exist, but a bound costs nothing.
        for _ in 0..2 {
            let Some(n) = self.doc.node(id) else {
                break;
            };
            // The tag "!" says nothing about the kind.
            if !n.tag.is_empty() && n.tag != "!" {
                return &n.tag;
            }
            match n.kind {
                NodeKind::Mapping => return MAP,
                NodeKind::Sequence => return SEQ,
                NodeKind::Alias => id = n.alias,
                NodeKind::Scalar if n.quoted || n.tag == "!" => return STR,
                NodeKind::Scalar => {
                    return match resolve::resolve("", &n.value) {
                        // A plain node has its tag from the resolver.
                        Ok((tag, _)) => static_tag(&tag),
                        Err(_) => STR,
                    };
                }
            }
        }

        STR
    }

    pub fn error_count(&self) -> usize {
        self.errors.len()
    }

    pub fn error(&mut self, id: usize, message: impl Into<String>) {
        let line = self.line(id);
        self.errors.push((line, message.into()));
    }

    pub fn fatal(&self, id: usize, message: &str) -> Fatal {
        Fatal(line_error(self.line(id), message))
    }

    /// The error of the key `id`, which a Go map can't hold.
    pub fn unhashable(&self, id: usize, key: &Value) -> Fatal {
        self.fatal(
            id,
            &format!(
                "cannot use '{}' as a map key; try decoding into yaml.Node",
                value::go_syntax(key)
            ),
        )
    }

    /// Records that the node `id` can't be decoded into `type_name`.
    pub fn tag_error(&mut self, id: usize, tag: &str, type_name: &str) -> bool {
        let Some(n) = self.doc.node(id) else {
            return false;
        };
        // Untagged nodes have the tag of the resolver.
        let tag = if n.tag.is_empty() { tag } else { &n.tag };
        let value = if tag == SEQ || tag == MAP {
            String::new()
        } else {
            let value = n.value.as_bytes();
            let cut = if value.len() > 10 {
                [value.get(..7).unwrap_or(value), b"..."].concat()
            } else {
                value.to_vec()
            };
            format!(" `{}`", agh_base::bytestring::lossy(&cut))
        };
        let message = format!("cannot construct {tag}{value} into {type_name}");
        self.error(id, message);

        false
    }

    /// Returns the joined type errors.
    pub fn take_errors(&mut self) -> Result<(), String> {
        if self.errors.is_empty() {
            return Ok(());
        }
        let errors: Vec<String> = std::mem::take(&mut self.errors)
            .into_iter()
            .map(|(line, message)| {
                if line > 0 {
                    format!("line {line}: {message}")
                } else {
                    format!("<unknown position>: {message}")
                }
            })
            .collect();

        Err(format!("yaml: construct errors: {}", errors.join("; ")))
    }

    fn check(&mut self, id: usize) -> Result<(), Fatal> {
        self.construct_count += 1;
        if self.alias_depth > 0 {
            self.alias_count += 1;
        }
        if excessive_aliasing(self.alias_count, self.construct_count) {
            return Err(self.fatal(id, "document contains excessive aliasing"));
        }

        Ok(())
    }

    /// `Constructor.Construct`.
    pub fn construct(&mut self, id: usize, out: &mut dyn Target) -> Construction {
        let merged = self.merged.contains(&id);
        self.alias_depth += u32::from(merged);
        let good = self.construct_node(id, out);
        self.alias_depth -= u32::from(merged);

        good
    }

    fn construct_node(&mut self, id: usize, out: &mut dyn Target) -> Construction {
        self.check(id)?;
        let n = self.node(id)?;
        if n.kind == NodeKind::Alias {
            if !self.aliases.insert(id) {
                return Err(self.fatal(id, &format!("anchor '{}' value contains itself", n.value)));
            }
            self.alias_depth += 1;
            let good = self.construct(n.alias, out);
            self.alias_depth -= 1;
            self.aliases.remove(&id);

            return good;
        }

        if self.short_tag(id) != NULL
            && let Some(good) = out.prepare(self, id)
        {
            return good;
        }

        self.construct_value(id, out)
    }

    /// The part of `Construct` after `prepare`.
    pub fn construct_value(&mut self, id: usize, out: &mut dyn Target) -> Construction {
        let n = self.node(id)?;
        if n.kind != NodeKind::Scalar && out.is_text() {
            let message = format!(
                "cannot construct {} into {} (TextUnmarshaler)",
                self.short_tag(id),
                out.type_name()
            );
            self.error(id, message);

            return Ok(false);
        }

        match n.kind {
            NodeKind::Scalar => self.scalar(id, out),
            NodeKind::Sequence => out.sequence(self, id),
            NodeKind::Mapping => out.mapping(self, id),
            NodeKind::Alias => Ok(false),
        }
    }

    fn scalar(&mut self, id: usize, out: &mut dyn Target) -> Construction {
        let n = self.node(id)?;
        let (tag, value) = if n.tag == STR || (n.tag.is_empty() || n.tag == "!") && n.quoted {
            (STR.to_owned(), Resolved::Str(n.value.as_bytes().to_vec()))
        } else {
            let (tag, value) =
                resolve::resolve(&n.tag, &n.value).map_err(|m| Fatal(format!("yaml: {m}")))?;
            if tag == resolve::BINARY {
                let Some(data) = resolve::decode_base64(&n.value) else {
                    return Err(self.fatal(id, "!!binary value contains invalid base64 data"));
                };
                (tag, Resolved::Str(data))
            } else {
                (tag, value)
            }
        };
        if value == Resolved::Null {
            return Ok(out.null());
        }
        // A time.Time is set directly, before UnmarshalText.
        if out.is_text() && !(matches!(value, Resolved::Time(_)) && out.type_name() == "time.Time")
        {
            let text = match &value {
                Resolved::Str(data) if tag == resolve::BINARY => data.as_slice(),
                _ => n.value.as_bytes(),
            };

            return Ok(match out.unmarshal_text(text) {
                Ok(()) => true,
                Err(e) => {
                    self.error(id, e.to_string());
                    false
                }
            });
        }

        // Only a string takes a merge key; the others pass over it in silence.
        if tag == resolve::MERGE && !out.is_string() {
            return Ok(false);
        }

        out.scalar(self, id, &tag, value)
    }

    /// Returns the keys and values of the mapping `id` with merge keys
    /// applied, or `None` if the mapping has repeated keys.
    ///
    /// `key` identifies a decoded key.
    pub fn effective_mapping(
        &mut self,
        id: usize,
        string_keys: bool,
    ) -> Result<Option<Vec<(usize, usize)>>, Fatal> {
        let n = self.node(id)?;
        match n.kind {
            NodeKind::Alias => {
                let target = n.alias;
                if self.node(target)?.kind != NodeKind::Mapping {
                    return Err(self.want_map(id));
                }
                if !self.aliases.insert(id) {
                    return Err(self.fatal(id, "merge-key: cyclic merge alias"));
                }
                self.alias_depth += 1;
                self.check(id)?;
                let resolved = self.effective_mapping(target, string_keys)?;
                if let Some(pairs) = &resolved {
                    for &(k, v) in pairs {
                        self.check(k)?;
                        self.check(v)?;
                        self.merged.insert(k);
                        self.merged.insert(v);
                    }
                }
                self.alias_depth -= 1;
                self.aliases.remove(&id);

                Ok(resolved)
            }
            NodeKind::Mapping => self.plain_mapping(id, string_keys),
            NodeKind::Scalar | NodeKind::Sequence => Err(self.want_map(id)),
        }
    }

    fn want_map(&self, id: usize) -> Fatal {
        self.fatal(
            id,
            "map merge requires map or sequence of maps as the value",
        )
    }

    fn is_merge(&self, id: usize) -> bool {
        self.doc.node(id).is_some_and(|n| {
            n.kind == NodeKind::Scalar
                && (n.tag == resolve::MERGE || n.tag.is_empty() && !n.quoted && n.value == "<<")
        })
    }

    fn plain_mapping(
        &mut self,
        id: usize,
        string_keys: bool,
    ) -> Result<Option<Vec<(usize, usize)>>, Fatal> {
        let n = self.node(id)?;
        let pairs: Vec<(usize, usize)> = n
            .content
            .chunks_exact(2)
            .filter_map(|p| Some((*p.first()?, *p.get(1)?)))
            .collect();

        // Keys with the same kind and text are repeated.
        let mut seen: HashMap<(u8, &str), u64> = HashMap::with_capacity(pairs.len());
        let mut repeated = Vec::new();
        for (i, &(k, _)) in pairs.iter().enumerate() {
            let key = self.node(k)?;
            let kind = key.kind as u8;
            match seen.get(&(kind, key.value.as_str())) {
                Some(_) => repeated.push(i),
                None => {
                    seen.insert((kind, &key.value), key.line);
                }
            }
        }
        if !repeated.is_empty() {
            // Go reports every pair of equal keys, ordered by the first one.
            let mut reports = Vec::new();
            for (i, &(a, _)) in pairs.iter().enumerate() {
                for &(b, _) in pairs.iter().skip(i + 1) {
                    let (a, b) = (self.node(a)?, self.node(b)?);
                    if a.kind == b.kind && a.value == b.value {
                        let value = agh_base::quote::quote(&b.value);
                        reports.push((
                            b.line,
                            format!("mapping key {value} already defined at line {}", a.line),
                        ));
                        if reports.len() > 1000 {
                            break;
                        }
                    }
                }
            }
            self.errors.append(&mut reports);

            return Ok(None);
        }

        let mut own = Vec::with_capacity(pairs.len());
        let mut directive = None;
        for (k, v) in pairs {
            if self.is_merge(k) {
                directive = Some(v);
            } else {
                own.push((k, v));
            }
        }
        // Only the last merge key counts.
        let Some(directive) = directive else {
            return Ok(Some(own));
        };
        let candidates = match self.node(directive)? {
            d if d.kind == NodeKind::Sequence => d.content.clone(),
            _ => vec![directive],
        };
        let mut groups = vec![own];
        for candidate in candidates {
            if let Some(source) = self.effective_mapping(candidate, string_keys)? {
                groups.push(source);
            }
        }

        // The first mapping with a key owns it.
        let mut owners: HashMap<String, usize> = HashMap::new();
        let mut keyed = Vec::new();
        for (group, entries) in groups.into_iter().enumerate() {
            for (k, v) in entries {
                let Some(key) = self.merge_key(k, string_keys)? else {
                    continue;
                };
                if let Some(key) = &key {
                    owners.entry(key.clone()).or_insert(group);
                }
                keyed.push((group, key, k, v));
            }
        }

        Ok(Some(
            keyed
                .into_iter()
                .filter(|(group, key, ..)| {
                    key.as_ref()
                        .is_none_or(|key| owners.get(key) == Some(group))
                })
                .map(|(_, _, k, v)| (k, v))
                .collect(),
        ))
    }

    /// The decoded key `id`, or `None` if it can't be decoded.  The inner
    /// `None` is a key that no other key equals.
    #[expect(clippy::option_option, reason = "the two cases differ")]
    fn merge_key(&mut self, id: usize, string_keys: bool) -> Result<Option<Option<String>>, Fatal> {
        // Go refuses a collection as a key before it looks at the type.
        if !string_keys || self.node(id)?.kind != NodeKind::Scalar {
            let mut key = Value::Null;
            let good = self.construct(id, &mut key)?;
            if good && !value::hashable(&key) {
                return Err(self.unhashable(id, &key));
            }
            if !string_keys {
                return Ok(good.then(|| value::key_id(&key)));
            }
        }
        let mut key = ByteString::default();

        Ok(self
            .construct(id, &mut key)?
            .then(|| Some(format!("{:?}", key.as_bytes()))))
    }

    /// The items of a sequence.
    pub fn items(&self, id: usize) -> Result<&'a [usize], Fatal> {
        Ok(&self.node(id)?.content)
    }

    /// Decodes the mapping `id` into a structure.  `field` decodes the value
    /// node into the field with the given name and returns false for unknown
    /// names.
    pub fn structure(
        &mut self,
        id: usize,
        type_name: &str,
        mut field: impl FnMut(&mut Self, &str, usize) -> Result<bool, Fatal>,
    ) -> Construction {
        let Some(pairs) = self.effective_mapping(id, true)? else {
            return Ok(false);
        };
        let mut done: HashSet<String> = HashSet::new();
        for (k, v) in pairs {
            let mut name = ByteString::default();
            if !self.construct(k, &mut name)? {
                continue;
            }
            // No field has a name that isn't UTF-8.
            let name = agh_base::bytestring::lossy(name.as_bytes()).into_owned();
            if done.contains(&name) {
                self.error(k, format!("field {name} already set in type {type_name}"));
                continue;
            }
            if field(self, &name, v)? {
                done.insert(name);
            }
        }

        Ok(true)
    }
}

fn static_tag(tag: &str) -> &'static str {
    match tag {
        "!!bool" => "!!bool",
        "!!int" => "!!int",
        "!!float" => "!!float",
        NULL => NULL,
        "!!timestamp" => "!!timestamp",
        "!!merge" => "!!merge",
        _ => STR,
    }
}

/// Decodes the document `doc` into `out` as `yaml.Unmarshal` does.
pub(crate) fn unmarshal_doc(doc: &Doc, out: &mut dyn Target) -> Result<(), String> {
    let Some(root) = doc.root else {
        return Ok(());
    };
    let mut c = Constructor::new(doc);
    // The document node counts as one construction.
    c.construct_count = 1;
    c.construct(root, out).map_err(|e| e.0)?;

    c.take_errors()
}

/// `yaml.Unmarshal`.
pub(crate) fn unmarshal(input: &[u8], out: &mut dyn Target) -> Result<(), String> {
    unmarshal_doc(&compose::compose(input)?, out)
}
