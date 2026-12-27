//! Events to a tree of nodes, which is `composer.go`.

use std::collections::HashMap;

use super::MAX_DEPTH;
use super::parser::{Event, Parser};
use super::scanner::line_error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Scalar,
    Sequence,
    Mapping,
    Alias,
}

#[derive(Debug)]
pub(crate) struct Node {
    pub kind: NodeKind,
    /// The short form of an explicit tag, or an empty string.
    pub tag: String,
    /// The value of a scalar or the name of an alias.
    pub value: String,
    /// The scalar is quoted, literal, or folded.
    pub quoted: bool,
    /// The line in the input, starting from one.
    pub line: u64,
    /// Children of a collection; keys and values alternate in a mapping.
    pub content: Vec<usize>,
    /// The target of an alias.
    pub alias: usize,
}

/// A composed document.  Nodes refer to each other by their index.
#[derive(Debug, Default)]
pub(crate) struct Doc {
    pub nodes: Vec<Node>,
    /// The root node, unless the stream has no document.
    pub root: Option<usize>,
}

impl Doc {
    pub fn node(&self, id: usize) -> Option<&Node> {
        self.nodes.get(id)
    }
}

fn short_tag(tag: String) -> String {
    match tag.strip_prefix("tag:yaml.org,2002:") {
        Some(rest) => format!("!!{rest}"),
        None => tag,
    }
}

/// Composes the first document of `input`.
pub(crate) fn compose(input: &[u8]) -> Result<Doc, String> {
    let mut parser = Parser::new(input);
    let mut doc = Doc::default();
    let mut anchors: HashMap<String, usize> = HashMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let explicit = |tag: Option<String>| tag.map(short_tag).unwrap_or_default();

    loop {
        let (event, line) = parser.parse()?;
        let mut node = Node {
            kind: NodeKind::Scalar,
            tag: String::new(),
            value: String::new(),
            quoted: false,
            line,
            content: Vec::new(),
            alias: 0,
        };
        let mut anchor_name = None;
        let mut open = false;

        match event {
            Event::StreamEnd | Event::DocumentEnd => return Ok(doc),
            Event::End => {
                stack.pop();

                continue;
            }
            Event::Alias(anchor) => {
                let Some(&target) = anchors.get(&anchor) else {
                    return Err(line_error(
                        line,
                        &format!("unknown anchor '{anchor}' referenced"),
                    ));
                };
                node.kind = NodeKind::Alias;
                node.value = anchor;
                node.alias = target;
            }
            Event::Scalar {
                anchor,
                tag,
                value,
                plain,
            } => {
                node.value = value;
                node.quoted = !plain;
                node.tag = explicit(tag);
                anchor_name = anchor;
            }
            Event::Start {
                mapping,
                anchor,
                tag,
            } => {
                node.kind = if mapping {
                    NodeKind::Mapping
                } else {
                    NodeKind::Sequence
                };
                node.tag = explicit(tag);
                anchor_name = anchor;
                open = true;
            }
        }

        let id = doc.nodes.len();
        doc.nodes.push(node);
        if let Some(&parent) = stack.last() {
            if let Some(p) = doc.nodes.get_mut(parent) {
                p.content.push(id);
            }
        } else {
            doc.root = Some(id);
        }
        if let Some(name) = anchor_name {
            anchors.insert(name, id);
        }
        if open {
            stack.push(id);
            // Indentless sequences don't count as levels of the scanner.
            if stack.len() > 2 * MAX_DEPTH {
                return Err(line_error(
                    line,
                    &format!("exceeded max depth of {MAX_DEPTH}"),
                ));
            }
        }
    }
}
