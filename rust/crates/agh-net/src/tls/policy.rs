//! `policiesValid` of `crypto/x509`: the policy graph of RFC 5280 as updated by
//! RFC 9618.  Policies are the contents of their OBJECT IDENTIFIER.

use std::collections::{BTreeMap, BTreeSet};

use crate::tls::x509::Certificate;

/// `anyPolicy`, 2.5.29.32.0.
const ANY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

struct Node {
    valid: Vec<u8>,
    expected: Vec<Vec<u8>>,
    parents: BTreeSet<usize>,
    children: BTreeSet<usize>,
}

struct Graph {
    nodes: Vec<Node>,
    /// The nodes of each depth by their valid policy.
    strata: Vec<BTreeMap<Vec<u8>, usize>>,
    /// The nodes of the previous depth by the policies they expect.
    parent_index: BTreeMap<Vec<u8>, Vec<usize>>,
    depth: usize,
}

impl Graph {
    fn new() -> Self {
        let root = Node {
            valid: ANY.to_vec(),
            expected: vec![ANY.to_vec()],
            parents: BTreeSet::new(),
            children: BTreeSet::new(),
        };
        Self {
            nodes: vec![root],
            strata: vec![BTreeMap::from([(ANY.to_vec(), 0)])],
            parent_index: BTreeMap::new(),
            depth: 0,
        }
    }

    /// Adds a node for `valid` to the current depth.
    fn insert(&mut self, valid: Vec<u8>, expected: Vec<Vec<u8>>, parents: &[usize]) {
        let id = self.nodes.len();
        for &p in parents {
            self.nodes[p].children.insert(id);
        }
        self.strata[self.depth].insert(valid.clone(), id);
        self.nodes.push(Node {
            valid,
            expected,
            parents: parents.iter().copied().collect(),
            children: BTreeSet::new(),
        });
    }

    fn leaf(&self, policy: &[u8]) -> Option<usize> {
        self.strata[self.depth].get(policy).copied()
    }

    fn previous(&self) -> impl Iterator<Item = usize> {
        self.strata[self.depth - 1].values().copied()
    }

    /// Removes the node at `depth` from the graph.
    fn delete(&mut self, depth: usize, policy: &[u8]) {
        let Some(id) = self.strata[depth].remove(policy) else {
            return;
        };
        for p in std::mem::take(&mut self.nodes[id].parents) {
            self.nodes[p].children.remove(&id);
        }
        for c in std::mem::take(&mut self.nodes[id].children) {
            self.nodes[c].parents.remove(&id);
        }
    }

    /// Removes the nodes without children above the current depth.
    fn prune(&mut self) {
        for depth in (1..self.depth).rev() {
            let childless: Vec<Vec<u8>> = self.strata[depth]
                .values()
                .filter(|&&id| self.nodes[id].children.is_empty())
                .map(|&id| self.nodes[id].valid.clone())
                .collect();
            for policy in childless {
                self.delete(depth, &policy);
            }
        }
    }

    fn incr_depth(&mut self) {
        self.parent_index.clear();
        for &id in self.strata[self.depth].values() {
            for expected in &self.nodes[id].expected {
                self.parent_index
                    .entry(expected.clone())
                    .or_default()
                    .push(id);
            }
        }
        self.depth += 1;
        self.strata.push(BTreeMap::new());
    }

    /// Whether a policy is valid for the leaf: a node below `anyPolicy` or
    /// `anyPolicy` itself at the current depth.
    fn has_valid_policy(&self) -> bool {
        self.leaf(ANY).is_some()
            || self.strata.iter().flat_map(BTreeMap::values).any(|&id| {
                let n = &self.nodes[id];
                n.valid != ANY
                    && n.parents.len() == 1
                    && n.parents.iter().all(|&p| self.nodes[p].valid == ANY)
            })
    }

    /// Steps 6.1.3 (d) for one certificate.
    fn add_policies(&mut self, policies: &[Vec<u8>], add_any: bool) {
        self.incr_depth();
        for policy in policies.iter().filter(|p| *p != ANY) {
            let mut parents = self.parent_index.get(policy).cloned().unwrap_or_default();
            if parents.is_empty() {
                parents.extend(self.strata[self.depth - 1].get(ANY));
            }
            if !parents.is_empty() {
                self.insert(policy.clone(), vec![policy.clone()], &parents);
            }
        }
        if add_any && policies.iter().any(|p| p == ANY) {
            let mut missing = BTreeMap::<Vec<u8>, Vec<usize>>::new();
            for id in self.previous() {
                for expected in &self.nodes[id].expected {
                    if self.leaf(expected).is_none() {
                        missing.entry(expected.clone()).or_default().push(id);
                    }
                }
            }
            for (policy, parents) in missing {
                self.insert(policy.clone(), vec![policy], &parents);
            }
        }
        self.prune();
    }

    /// Steps 6.1.4 (b); `false` for a mapping from or to `anyPolicy`.
    fn map_policies(&mut self, mappings: &[(Vec<u8>, Vec<u8>)], allowed: bool) -> bool {
        let mut mapped = BTreeMap::<&[u8], Vec<Vec<u8>>>::new();
        for (issuer, subject) in mappings {
            if allowed {
                if issuer == ANY || subject == ANY {
                    return false;
                }
                mapped.entry(issuer).or_default().push(subject.clone());
            } else {
                self.delete(self.depth, issuer);
            }
        }
        self.prune();
        for (issuer, subjects) in mapped {
            if let Some(id) = self.leaf(issuer) {
                self.nodes[id].expected = subjects;
            } else if let Some(any) = self.leaf(ANY) {
                self.insert(issuer.to_vec(), subjects, &[any]);
            }
        }
        true
    }
}

/// `policiesValid` with the default options; `chain` starts at the leaf.
pub(crate) fn policies_valid(chain: &[&Certificate]) -> bool {
    if chain.len() <= 1 {
        return true;
    }
    // The length of the chain without the trust anchor.
    let n = chain.len() - 1;
    let mut graph = Some(Graph::new());
    let start = n as u64 + 1;
    let (mut explicit, mut mapping, mut inhibit_any) = (start, start, start);

    for i in (0..n).rev() {
        let cert = chain[i];
        let self_signed = cert.raw_issuer == cert.raw_subject;
        if cert.policies.is_empty() {
            graph = None;
        }
        if explicit == 0 && graph.is_none() {
            return false;
        }
        if let Some(graph) = &mut graph {
            graph.add_policies(&cert.policies, inhibit_any > 0 || (i > 0 && self_signed));
            if i != 0
                && !cert.policy_mappings.is_empty()
                && !graph.map_policies(&cert.policy_mappings, mapping > 0)
            {
                return false;
            }
        }
        if i != 0 {
            if !self_signed {
                explicit = explicit.saturating_sub(1);
                mapping = mapping.saturating_sub(1);
                inhibit_any = inhibit_any.saturating_sub(1);
            }
            explicit = cert
                .require_explicit_policy
                .map_or(explicit, |v| v.min(explicit));
            mapping = cert
                .inhibit_policy_mapping
                .map_or(mapping, |v| v.min(mapping));
            inhibit_any = cert
                .inhibit_any_policy
                .map_or(inhibit_any, |v| v.min(inhibit_any));
        }
    }

    explicit = explicit.saturating_sub(1);
    if chain[0].require_explicit_policy == Some(0) {
        explicit = 0;
    }
    explicit != 0 || graph.is_some_and(|g| g.has_valid_policy())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u8 = 1;
    const B: u8 = 2;
    const C: u8 = 3;

    fn oid(n: u8) -> Vec<u8> {
        if n == 0 { ANY.to_vec() } else { vec![0x2a, n] }
    }

    fn cert(name: u8, policies: &[u8], mappings: &[(u8, u8)]) -> Certificate {
        Certificate {
            raw_issuer: vec![name - 1],
            raw_subject: vec![name],
            policies: policies.iter().map(|&p| oid(p)).collect(),
            policy_mappings: mappings.iter().map(|&(i, s)| (oid(i), oid(s))).collect(),
            ..Certificate::default()
        }
    }

    /// The result for the chain root, `first`, `second`, `leaf`.
    fn valid(first: &[(u8, u8)], second: Option<&[(u8, u8)]>, leaf: u8) -> bool {
        let mut i1 = cert(2, &[A], first);
        i1.require_explicit_policy = Some(0);
        let root = cert(1, &[], &[]);
        let leaf = cert(4, &[leaf], &[]);
        match second {
            Some(mappings) => policies_valid(&[&leaf, &cert(3, &[A, 0], mappings), &i1, &root]),
            None => policies_valid(&[&leaf, &i1, &root]),
        }
    }

    /// Chains the earlier list of expected policies judged differently from Go.
    #[test]
    fn mappings_follow_the_policy_graph() {
        assert!(!valid(&[], Some(&[(A, B)]), A));
        assert!(!valid(&[(A, B), (B, C)], None, C));
        assert!(valid(&[(A, B), (A, C)], None, C));
        assert!(valid(&[(A, B), (A, C)], None, B));
        assert!(!valid(&[(A, B), (A, C)], None, A));
    }
}
