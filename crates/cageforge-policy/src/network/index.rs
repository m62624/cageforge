// SPDX-License-Identifier: Apache-2.0

//! One immutable rule set per policy layer. Logical equality, formatting
//! and iteration see the original ordered rules, never the lookup index.

use super::prefix::{Entry, Interval, Match, Ports, Prefixes};
use super::{DomainAccess, DomainMatcher, DomainRule, parse_ip_literal};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::{Arc, OnceLock};

#[derive(Clone)]
pub(super) struct DomainRules(Option<Arc<Snapshot>>);

#[derive(Default)]
struct Snapshot {
    rules: Vec<DomainRule>,
    normalized: OnceLock<Option<DomainRules>>,
    index: OnceLock<Index>,
    inherited: SharedPrefixes,
    #[cfg(test)]
    counters: Arc<Counters>,
}

#[cfg(test)]
#[derive(Default)]
struct Counters {
    builds: std::sync::atomic::AtomicUsize,
    copies: std::sync::atomic::AtomicUsize,
    normalizations: std::sync::atomic::AtomicUsize,
}

#[derive(Default, Clone)]
struct SharedPrefixes {
    v4: Option<Arc<Prefixes<u32>>>,
    v6: Option<Arc<Prefixes<u128>>>,
}

#[derive(Default)]
struct Index {
    v4: Arc<Prefixes<u32>>,
    v6: Arc<Prefixes<u128>>,
    v4_positions: Vec<usize>,
    v6_positions: Vec<usize>,
    literals: BTreeMap<IpAddr, Vec<usize>>,
    hosts: HashMap<Box<str>, Host>,
    ports: Vec<(u16, u16)>,
    patterns: Vec<usize>,
    has_address_denials: bool,
}

#[derive(Default)]
struct Host {
    positions: Vec<usize>,
    many: Option<Ports>,
}

impl DomainRules {
    pub const fn empty() -> Self {
        Self(None)
    }

    pub fn push(&mut self, rule: DomainRule) {
        let inner = Arc::make_mut(self.0.get_or_insert_with(Arc::default));
        inner.index.take();
        inner.inherited = SharedPrefixes::default();
        inner.normalized.take();
        inner.rules.push(rule);
    }

    // Family-local offsets let us share a tree even when a rule of the
    // other family was inserted at the front. Never retain a chain of snapshots.
    pub fn replace(&self, rules: Vec<DomainRule>) -> Self {
        if rules.is_empty() {
            return Self::empty();
        }
        Self(Some(Arc::new(Snapshot {
            inherited: self.unchanged_prefixes(&rules),
            rules,
            ..Snapshot::default()
        })))
    }

    fn unchanged_prefixes(&self, rules: &[DomainRule]) -> SharedPrefixes {
        let Some(previous) = &self.0 else {
            return SharedPrefixes::default();
        };
        let mut inherited = previous.inherited.clone();
        if let Some(index) = previous.index.get() {
            inherited.v4 = Some(index.v4.clone());
            inherited.v6 = Some(index.v6.clone());
        }
        let same = |v4: bool| {
            let family = |r: &&DomainRule| r.ip_prefix().is_some_and(|(ip, _)| ip.is_ipv4() == v4);
            self.iter().filter(family).eq(rules.iter().filter(family))
        };
        if inherited.v4.is_some() && !same(true) {
            inherited.v4 = None;
        }
        if inherited.v6.is_some() && !same(false) {
            inherited.v6 = None;
        }
        inherited
    }

    pub fn normalized(&self) -> Self {
        let Some(snapshot) = &self.0 else {
            return Self::empty();
        };
        snapshot
            .normalized
            .get_or_init(|| {
                #[cfg(test)]
                snapshot
                    .counters
                    .normalizations
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut positions = HashMap::with_capacity(self.len());
                let mut unique: Option<Vec<DomainRule>> = None;
                for (pos, rule) in self.iter().enumerate() {
                    if let Some(&earlier) = positions.get(rule.pattern()) {
                        let output = unique.get_or_insert_with(|| self[..pos].to_vec());
                        if rule.access == DomainAccess::Deny {
                            let existing: &mut DomainRule = &mut output[earlier];
                            existing.access = DomainAccess::Deny;
                        }
                    } else {
                        let offset = unique.as_ref().map_or(pos, Vec::len);
                        positions.insert(rule.pattern(), offset);
                        if let Some(output) = unique.as_mut() {
                            output.push(rule.clone());
                        }
                    }
                }
                unique.map(|rules| {
                    let clean = Snapshot {
                        inherited: self.unchanged_prefixes(&rules),
                        rules,
                        normalized: OnceLock::from(None),
                        ..Snapshot::default()
                    };
                    Self(Some(Arc::new(clean)))
                })
            })
            .clone()
            .unwrap_or_else(|| self.clone())
    }

    fn index(&self) -> Option<&Index> {
        self.0.as_ref().map(|s| {
            s.index.get_or_init(|| {
                #[cfg(test)]
                s.counters
                    .builds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Index::build(&s.rules, &s.inherited)
            })
        })
    }

    pub fn lookup_ip(&self, ip: IpAddr, port: Option<u16>) -> Match {
        let Some(index) = self.index() else {
            return Match::default();
        };
        // Only legacy text rules need the canonical spelling of a literal.
        if index.patterns.is_empty() && index.literals.is_empty() {
            return index.address(ip, port);
        }
        self.lookup_inner(index, &ip.to_string(), Some(ip), port)
    }

    pub fn lookup(&self, host: &str, port: Option<u16>) -> Match {
        let Some(index) = self.index() else {
            return Match::default();
        };
        self.lookup_inner(index, host, parse_ip_literal(host), port)
    }

    fn lookup_inner(
        &self,
        index: &Index,
        host: &str,
        ip: Option<IpAddr>,
        port: Option<u16>,
    ) -> Match {
        let mut result = Match::default();
        if let Some(ip) = ip {
            result = index.address(ip, port);
            if result.access == Some(DomainAccess::Deny) {
                return result;
            }
            // A mapped destination must also pass IPv4 denies. An IPv4
            // allow alone never grants the IPv6 destination.
            if let IpAddr::V6(v6) = ip
                && let Some(inner) = v6.to_ipv4_mapped()
                && (!index.patterns.is_empty() || index.literals.contains_key(&IpAddr::V4(inner)))
                && self.text_match(index, &inner.to_string(), port).access
                    == Some(DomainAccess::Deny)
            {
                result.record(DomainAccess::Deny, false);
                return result;
            }
        }
        let text = self.text_match(index, host, port);
        if let Some(access) = text.access {
            result.record(access, text.local);
        }
        result
    }

    fn text_match(&self, index: &Index, host: &str, port: Option<u16>) -> Match {
        let mut result = Match::default();
        if let Some(h) = index.hosts.get(host) {
            let access = if let Some(many) = &h.many {
                many.lookup(&index.ports, port)
            } else {
                let rule = &self[h.positions[0]];
                rule.applies_to_port(port).then_some(rule.access)
            };
            if let Some(access) = access {
                result.record(access, true);
            }
        }
        for &pos in &index.patterns {
            let rule = &self[pos];
            if rule.applies_to_port(port) && rule.matches(host) {
                result.record(rule.access, false);
                if rule.access == DomainAccess::Deny {
                    break;
                }
            }
        }
        result
    }

    pub fn denies_address(&self, ip: IpAddr, port: Option<u16>) -> bool {
        self.index().is_some_and(|index| {
            index.has_address_denials && index.address(ip, port).access == Some(DomainAccess::Deny)
        })
    }

    pub fn visit_host(&self, host: &str, mut visit: impl FnMut(&DomainRule)) {
        if let Some(index) = self.index() {
            if let Some(h) = index.hosts.get(host) {
                for &pos in &h.positions {
                    visit(&self[pos]);
                }
            }
            for &pos in &index.patterns {
                if self[pos].matches(host) {
                    visit(&self[pos]);
                }
            }
        }
    }

    pub fn visit_ip(&self, base: IpAddr, len: u8, mut visit: impl FnMut(&DomainRule)) {
        let Some(index) = self.index() else {
            return;
        };
        let end = match base {
            IpAddr::V4(ip) if len <= 32 => {
                index.v4.visit(ip.to_bits(), len, |pos| {
                    visit(&self[index.v4_positions[pos]])
                });
                IpAddr::V4((ip.to_bits() | u32::MAX.checked_shr(len.into()).unwrap_or(0)).into())
            }
            IpAddr::V6(ip) if len <= 128 => {
                index.v6.visit(ip.to_bits(), len, |pos| {
                    visit(&self[index.v6_positions[pos]])
                });
                IpAddr::V6((ip.to_bits() | u128::MAX.checked_shr(len.into()).unwrap_or(0)).into())
            }
            _ => return,
        };
        for (_, items) in index.literals.range(base..=end) {
            for &pos in items {
                visit(&self[pos]);
            }
        }
        for &pos in &index.patterns {
            visit(&self[pos]);
        }
    }
}

impl From<Vec<DomainRule>> for DomainRules {
    fn from(rules: Vec<DomainRule>) -> Self {
        if rules.is_empty() {
            return Self::empty();
        }
        Self(Some(Arc::new(Snapshot {
            rules,
            ..Snapshot::default()
        })))
    }
}

impl Deref for DomainRules {
    type Target = [DomainRule];
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().map_or(&[], |s| s.rules.as_slice())
    }
}

impl PartialEq for DomainRules {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a.rules == b.rules,
            (None, None) => true,
            _ => false,
        }
    }
}

impl Eq for DomainRules {}

impl std::fmt::Debug for DomainRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.deref().fmt(f)
    }
}

impl Clone for Snapshot {
    fn clone(&self) -> Self {
        Self {
            #[cfg(test)]
            counters: {
                self.counters
                    .copies
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.counters.clone()
            },
            rules: self.rules.clone(),
            ..Self::default()
        }
    }
}

impl Index {
    fn build(rules: &[DomainRule], inherited: &SharedPrefixes) -> Self {
        let mut index = Self::default();
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (position, rule) in rules.iter().enumerate() {
            match rule.matcher {
                DomainMatcher::Prefix(ip, len) => {
                    index.has_address_denials |= rule.access == DomainAccess::Deny;
                    match ip {
                        IpAddr::V4(ip) => {
                            if inherited.v4.is_none() {
                                v4.push(Entry::new(
                                    ip.to_bits(),
                                    len,
                                    rule,
                                    index.v4_positions.len(),
                                ));
                            }
                            index.v4_positions.push(position);
                        }
                        IpAddr::V6(ip) => {
                            if inherited.v6.is_none() {
                                v6.push(Entry::new(
                                    ip.to_bits(),
                                    len,
                                    rule,
                                    index.v6_positions.len(),
                                ));
                            }
                            index.v6_positions.push(position);
                        }
                    }
                }
                DomainMatcher::Literal(_) | DomainMatcher::Host => {
                    if let DomainMatcher::Literal(ip) = rule.matcher {
                        index.literals.entry(ip).or_default().push(position);
                    }
                    index
                        .hosts
                        .entry(rule.host().into())
                        .or_default()
                        .positions
                        .push(position);
                }
                _ => index.patterns.push(position),
            }
        }
        index.v4 = inherited
            .v4
            .clone()
            .unwrap_or_else(|| Arc::new(Prefixes::build(v4)));
        index.v6 = inherited
            .v6
            .clone()
            .unwrap_or_else(|| Arc::new(Prefixes::build(v6)));
        for host in index.hosts.values_mut().filter(|h| h.positions.len() > 1) {
            let mut intervals: Vec<_> = host
                .positions
                .iter()
                .map(|&i| Interval::new(&rules[i]))
                .collect();
            intervals.sort_unstable();
            host.many = Some(Ports::collect(intervals.into_iter(), &mut index.ports));
        }
        index
    }

    fn address(&self, ip: IpAddr, port: Option<u16>) -> Match {
        match ip {
            IpAddr::V4(v) => self.v4.lookup(v.to_bits(), port),
            IpAddr::V6(v) => {
                if let Some(v4) = v.to_ipv4_mapped() {
                    let mapped = self.v4.lookup(v4.to_bits(), port);
                    if mapped.access == Some(DomainAccess::Deny) {
                        return mapped;
                    }
                }
                self.v6.lookup(v.to_bits(), port)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Barrier, atomic::Ordering};

    #[test]
    fn one_build_for_concurrent_readers_and_unchanged_families_survive_edits() {
        let mut rules = DomainRules::empty();
        for i in 0..1024 {
            for pattern in [
                format!("8.8.{}.{}/32", i / 256, i % 256),
                format!("2606:4700::{i:x}/128"),
            ] {
                rules.push(DomainRule::new(pattern, DomainAccess::Allow).unwrap());
            }
        }
        let start = Barrier::new(32);
        std::thread::scope(|scope| {
            for _ in 0..32 {
                scope.spawn(|| {
                    start.wait();
                    let view = rules.normalized();
                    for (host, max) in [("8.8.0.1", 33), ("2606:4700::2", 129)] {
                        let hit = view.lookup(host, Some(443));
                        assert_eq!(hit.access, Some(DomainAccess::Allow));
                        assert!(hit.visits > 0 && hit.visits <= max);
                    }
                });
            }
        });
        let snapshot = rules.0.as_ref().unwrap();
        assert_eq!(snapshot.counters.builds.load(Ordering::Relaxed), 1);
        assert_eq!(snapshot.counters.normalizations.load(Ordering::Relaxed), 1);
        assert_eq!(snapshot.counters.copies.load(Ordering::Relaxed), 0);
        let prior = rules.index().unwrap();
        let mut duplicates = rules.to_vec();
        duplicates.push(DomainRule::new("8.8.0.1/32", DomainAccess::Deny).unwrap());
        let merged = rules.replace(duplicates).normalized();
        assert!(Arc::ptr_eq(&prior.v6, &merged.index().unwrap().v6));
        assert!(!Arc::ptr_eq(&prior.v4, &merged.index().unwrap().v4));
        assert_eq!(
            merged.lookup("8.8.0.1", None).access,
            Some(DomainAccess::Deny)
        );
        let mut edited = rules.to_vec();
        edited.insert(
            0,
            DomainRule::new("8.8.0.0/24", DomainAccess::Deny).unwrap(),
        );
        let next = rules.replace(edited);
        assert_eq!(
            next.lookup("8.8.0.1", Some(443)).access,
            Some(DomainAccess::Deny)
        );
        assert_eq!(
            rules.lookup("8.8.0.1", Some(443)).access,
            Some(DomainAccess::Allow)
        );
        assert!(Arc::ptr_eq(&prior.v6, &next.index().unwrap().v6));
        assert!(!Arc::ptr_eq(&prior.v4, &next.index().unwrap().v4));
        let mut found = vec![];
        next.visit_ip("2606:4700::2".parse().unwrap(), 128, |r| {
            found.push(r.pattern().to_owned())
        });
        assert_eq!(found, ["2606:4700::2/128"]);
        let weak = Arc::downgrade(snapshot);
        let old_v4 = Arc::downgrade(&prior.v4);
        drop(rules);
        assert!(weak.upgrade().is_none());
        assert!(old_v4.upgrade().is_none());
        assert_eq!(
            next.lookup("2606:4700::2", None).access,
            Some(DomainAccess::Allow)
        );
    }

    #[test]
    fn mutation_invalidates_both_normalization_and_port_index() {
        let mut rules = DomainRules::empty();
        rules.push(DomainRule::new("8.0.0.0/8:443", DomainAccess::Allow).unwrap());
        let old = rules.normalized();
        let original = format!("{old:?}");
        assert_eq!(
            rules.lookup("8.0.0.1", Some(443)).access,
            Some(DomainAccess::Allow)
        );
        rules.push(DomainRule::new("8.0.0.0/8:443", DomainAccess::Deny).unwrap());
        assert_eq!(rules.normalized().len(), 1);
        assert_eq!(
            rules.normalized().lookup("8.0.0.1", Some(443)).access,
            Some(DomainAccess::Deny)
        );
        assert_eq!(
            rules.lookup("8.0.0.1", Some(443)).access,
            Some(DomainAccess::Deny)
        );
        assert_eq!(
            old.lookup("8.0.0.1", Some(443)).access,
            Some(DomainAccess::Allow)
        );
        assert_eq!(format!("{old:?}"), original);
    }
}
