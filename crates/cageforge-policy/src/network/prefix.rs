// SPDX-License-Identifier: Apache-2.0

//! Numeric prefix lookups and interval unions. A deny on any ancestor
//! applies even if a longer prefix allows the target.

use super::{DomainAccess, DomainRule};
use std::net::IpAddr;
use std::ops::Range;

const LINEAR_LIMIT: usize = 16;
const NONE: usize = usize::MAX;

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Match {
    pub access: Option<DomainAccess>,
    pub local: bool,
    #[cfg(test)]
    pub visits: usize,
}

#[derive(Default)]
pub(super) struct Prefixes<K> {
    nodes: Vec<Node<K>>,
    ports: Vec<(u16, u16)>,
    positions: Vec<usize>,
    small: Vec<Entry<K>>,
}

struct Node<K> {
    base: K,
    bits: u8,
    children: [usize; 2],
    rules: Range<usize>,
    ports: Ports,
    local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Entry<K> {
    base: K,
    bits: u8,
    ports: Interval,
    position: usize,
    local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Interval {
    deny: bool,
    low: u16,
    high: u16,
    unqualified: bool,
}

pub(super) struct Ports {
    start: usize,
    middle: usize,
    end: usize,
    unqualified_allow: bool,
}

pub(super) trait Key: Ord + Copy + Default {
    const WIDTH: u8;
    fn prefix(self, len: u8) -> Self;

    fn common(self, other: Self) -> u8;

    fn side(self, len: u8) -> usize;
}

macro_rules! key {
    ($t:ty) => {
        impl Key for $t {
            const WIDTH: u8 = <$t>::BITS as u8;
            fn prefix(self, len: u8) -> Self {
                if len == 0 {
                    0
                } else {
                    self & (<$t>::MAX << (Self::WIDTH - len))
                }
            }
            fn common(self, other: Self) -> u8 {
                (self ^ other).leading_zeros() as u8
            }
            fn side(self, len: u8) -> usize {
                ((self >> (Self::WIDTH - 1 - len)) & 1) as usize
            }
        }
    };
}
key!(u32);
key!(u128);

pub(super) fn covers(base: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (base, ip) {
        (IpAddr::V4(b), IpAddr::V4(v)) => len <= 32 && v.to_bits().prefix(len) == b.to_bits(),
        (IpAddr::V6(b), IpAddr::V6(v)) => len <= 128 && v.to_bits().prefix(len) == b.to_bits(),
        _ => false,
    }
}

pub(super) fn local_exception(ip: IpAddr, len: u8) -> bool {
    match ip {
        IpAddr::V4(v) => {
            len == 32
                || (v.is_private()
                    && len
                        >= match v.octets()[0] {
                            10 => 8,
                            172 => 12,
                            _ => 16,
                        })
        }
        IpAddr::V6(v) => len == 128 || (len >= 7 && v.is_unique_local()),
    }
}

impl Match {
    pub fn record(&mut self, access: DomainAccess, local: bool) {
        if access == DomainAccess::Deny {
            self.access = Some(access);
            self.local = false;
        } else if self.access != Some(DomainAccess::Deny) {
            self.access = Some(access);
            self.local |= local;
        }
    }
}

impl<K> Entry<K> {
    pub fn new(base: K, bits: u8, rule: &DomainRule, position: usize) -> Self {
        Self {
            base,
            bits,
            ports: Interval::new(rule),
            position,
            local: rule.allows_local_ip(),
        }
    }
}

impl Interval {
    pub fn new(rule: &DomainRule) -> Self {
        let (low, high) = rule.port_range().map_or((0, u16::MAX), |r| r.into_inner());
        Self {
            deny: rule.access() == DomainAccess::Deny,
            low,
            high,
            unqualified: rule.ports.is_none(),
        }
    }
}

impl Ports {
    /// The input is sorted by decision and lower endpoint. Keep the
    /// unqualified case separate: an explicit 0-65535 still requires a port.
    pub fn collect(entries: impl Iterator<Item = Interval>, storage: &mut Vec<(u16, u16)>) -> Self {
        let start = storage.len();
        let mut middle = None;
        let mut unqualified_allow = false;
        for p in entries {
            if p.deny {
                middle.get_or_insert(storage.len());
            } else {
                unqualified_allow |= p.unqualified;
            }
            if storage.len() > middle.unwrap_or(start)
                && let Some(last) = storage.last_mut()
                && p.low <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(p.high);
            } else {
                storage.push((p.low, p.high));
            }
        }
        Self {
            start,
            middle: middle.unwrap_or(storage.len()),
            end: storage.len(),
            unqualified_allow,
        }
    }

    pub fn lookup(&self, all: &[(u16, u16)], port: Option<u16>) -> Option<DomainAccess> {
        let contains = |pairs: &[(u16, u16)], p: u16| {
            if let &[(first, last)] = pairs {
                return first <= p && p <= last;
            }
            pairs
                .get(pairs.partition_point(|&(_, last)| last < p))
                .is_some_and(|&(first, _)| first <= p)
        };
        if self.middle != self.end && port.is_none_or(|p| contains(&all[self.middle..self.end], p))
        {
            Some(DomainAccess::Deny)
        } else if port.map_or(self.unqualified_allow, |p| {
            contains(&all[self.start..self.middle], p)
        }) {
            Some(DomainAccess::Allow)
        } else {
            None
        }
    }
}

impl<K: Key> Prefixes<K> {
    pub fn build(mut entries: Vec<Entry<K>>) -> Self {
        let mut tree = Self::default();
        if entries.len() <= LINEAR_LIMIT {
            tree.small = entries;
            return tree;
        }
        entries.sort_unstable();
        tree.positions = entries.iter().map(|e| e.position).collect();
        tree.insert(&entries, 0);
        tree
    }

    // The first and last sorted addresses determine the longest common
    // prefix. A shorter rule at the same base must remain an ancestor.
    fn insert(&mut self, entries: &[Entry<K>], offset: usize) -> usize {
        let Some(first) = entries.first() else {
            return NONE;
        };
        let bits = first
            .bits
            .min(first.base.common(entries[entries.len() - 1].base));
        let base = first.base.prefix(bits);
        let own = entries
            .iter()
            .take_while(|e| e.bits == bits && e.base == base)
            .count();
        let ports = Ports::collect(entries[..own].iter().map(|e| e.ports), &mut self.ports);
        let id = self.nodes.len();
        self.nodes.push(Node {
            base,
            bits,
            children: [NONE; 2],
            rules: offset..offset + own,
            ports,
            local: entries[..own].iter().any(|e| e.local),
        });
        let rest = &entries[own..];
        if !rest.is_empty() {
            let split = rest.partition_point(|e| e.base.side(bits) == 0);
            let left = self.insert(&rest[..split], offset + own);
            let right = self.insert(&rest[split..], offset + own + split);
            self.nodes[id].children = [left, right];
        }
        id
    }

    pub fn lookup(&self, ip: K, port: Option<u16>) -> Match {
        let mut result = Match::default();
        for e in &self.small {
            let p = e.ports;
            if ip.prefix(e.bits) == e.base
                && port.map_or(p.unqualified || p.deny, |value| {
                    p.low <= value && value <= p.high
                })
            {
                if p.deny {
                    result.record(DomainAccess::Deny, false);
                    return result;
                }
                result.record(DomainAccess::Allow, e.local);
            }
        }
        let mut index = 0;
        while let Some(node) = self.nodes.get(index) {
            #[cfg(test)]
            {
                result.visits += 1;
            }
            if ip.prefix(node.bits) != node.base {
                break;
            }
            if let Some(access) = node.ports.lookup(&self.ports, port) {
                result.record(access, node.local);
                if access == DomainAccess::Deny {
                    break;
                }
            }
            if node.bits == K::WIDTH {
                break;
            }
            index = node.children[ip.side(node.bits)];
        }
        result
    }

    /// Visit covering ancestors and matching descendants. Depth is bounded
    /// by the address width, independent of the rule count.
    pub fn visit(&self, base: K, len: u8, mut f: impl FnMut(usize)) {
        for entry in &self.small {
            if base.common(entry.base) >= entry.bits.min(len) {
                f(entry.position);
            }
        }
        self.visit_node(0, base, len, &mut f);
    }

    fn visit_node(&self, id: usize, base: K, len: u8, visit: &mut impl FnMut(usize)) {
        let Some(n) = self.nodes.get(id) else {
            return;
        };
        if base.common(n.base) < n.bits.min(len) {
            return;
        }
        for &pos in &self.positions[n.rules.clone()] {
            visit(pos);
        }
        if n.bits < len && n.bits < K::WIDTH {
            self.visit_node(n.children[base.side(n.bits)], base, len, visit);
        } else {
            for child in n.children {
                self.visit_node(child, base, len, visit);
            }
        }
    }
}
