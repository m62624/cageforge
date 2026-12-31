// SPDX-License-Identifier: Apache-2.0

//! Divide each requested rectangle only at intersecting address and port
//! boundaries. The same sweep cuts temporary denies when a host reopens a
//! smaller region. A /0 with no subdivisions costs one rectangle.

use crate::{DomainAccess, DomainMode, DomainRule, NetworkPolicy, RunError};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Default)]
pub(super) struct Slices {
    edges: BTreeMap<u128, Vec<(usize, bool)>>,
    bands: Vec<(Ports, Option<usize>)>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Span {
    pub first: u128,
    pub last: u128,
    pub ports: Ports,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Ports {
    pub first: u16,
    pub last: u16,
}

pub(super) trait RuleIndex {
    fn visit_host_rules(&self, host: &str, visit: impl FnMut(&DomainRule));

    fn visit_ip_rules(&self, base: IpAddr, len: u8, visit: impl FnMut(&DomainRule));
}

impl RuleIndex for NetworkPolicy {
    fn visit_host_rules(&self, host: &str, visit: impl FnMut(&DomainRule)) {
        self.visit_host_rules(host, visit)
    }

    fn visit_ip_rules(&self, base: IpAddr, len: u8, visit: impl FnMut(&DomainRule)) {
        self.visit_ip_rules(base, len, visit)
    }
}

impl RuleIndex for cageforge_policy_compose::EffectiveNetworkLayer<'_> {
    fn visit_host_rules(&self, host: &str, visit: impl FnMut(&DomainRule)) {
        self.visit_host_rules(host, visit)
    }

    fn visit_ip_rules(&self, base: IpAddr, len: u8, visit: impl FnMut(&DomainRule)) {
        self.visit_ip_rules(base, len, visit)
    }
}

impl Slices {
    pub fn local_boundaries(&mut self, root: &DomainRule, scope: Span) {
        if let Some((ip, _)) = root.ip_prefix() {
            NetworkPolicy::visit_non_public_ranges(ip, address(ip, scope.last), |lo, hi| {
                self.add(
                    Span {
                        first: number(lo),
                        last: number(hi),
                        ..scope
                    },
                    None,
                );
            });
        }
    }

    // Only request rectangles carry IDs. Policy edges partition rectangles
    // without assigning authority or duplicating the policy matcher here.
    pub fn add(&mut self, span: Span, request: Option<usize>) {
        let index = self.bands.len();
        self.bands.push((span.ports, request));
        self.edges
            .entry(span.first)
            .or_default()
            .push((index, true));
        if let Some(next) = span.last.checked_add(1) {
            self.edges.entry(next).or_default().push((index, false));
        }
    }

    pub fn walk(
        self,
        mut visit: impl FnMut(Span, &BTreeSet<usize>) -> Result<(), RunError>,
    ) -> Result<(), RunError> {
        self.walk_with((), |_, _, _| {}, |span, ids, _| visit(span, ids))
    }

    // Each selector enters and leaves the active set once per address
    // band. Consumers can track overlap without rechecking every matching
    // selector at every port edge.
    pub fn walk_with<T>(
        self,
        mut state: T,
        mut edge: impl FnMut(&mut T, usize, bool),
        mut visit: impl FnMut(Span, &BTreeSet<usize>, &mut T) -> Result<(), RunError>,
    ) -> Result<(), RunError> {
        let mut edges = self.edges.into_iter().peekable();
        let mut active = BTreeSet::new();
        let mut ports = Vec::new();
        let mut requests = BTreeSet::new();
        while let Some((first, changes)) = edges.next() {
            for (index, add) in changes {
                if add {
                    active.insert(index);
                } else {
                    active.remove(&index);
                }
            }
            if active.is_empty() {
                continue;
            }
            let last = edges.peek().map_or(u128::MAX, |(next, _)| next - 1);
            ports.clear();
            for &i in &active {
                let (port, request) = self.bands[i];
                ports.push((u32::from(port.first), request, true));
                ports.push((u32::from(port.last) + 1, request, false));
            }
            ports.sort_unstable();
            let mut start = 0;
            for &(end, id, add) in &ports {
                if end > start && !requests.is_empty() {
                    let ports = Ports {
                        first: start as u16,
                        last: (end - 1) as u16,
                    };
                    visit(Span { first, last, ports }, &requests, &mut state)?;
                }
                if let Some(id) = id {
                    edge(&mut state, id, add);
                    if add {
                        requests.insert(id);
                    } else {
                        requests.remove(&id);
                    }
                }
                start = end;
            }
        }
        Ok(())
    }
}

impl Span {
    pub fn of(rule: &DomainRule) -> Self {
        let (first, last) = match prefix(rule) {
            None => (0, 0),
            Some((ip, len)) => {
                let bits = width(ip);
                let size_mask = u128::MAX
                    .checked_shr(128 - bits + u32::from(len))
                    .unwrap_or(0);
                let first = number(ip);
                (first, first | size_mask)
            }
        };
        let ports = rule.port_range().unwrap_or(0..=u16::MAX);
        Self {
            first,
            last,
            ports: Ports {
                first: *ports.start(),
                last: *ports.end(),
            },
        }
    }

    // Every point in a slice shares one set of applicable rules.
    pub fn target(self, root: &DomainRule) -> String {
        match root.ip_prefix() {
            Some((ip, _)) => endpoint(&address(ip, self.first).to_string(), self.ports.first),
            None => endpoint(root.host(), self.ports.first),
        }
    }

    pub fn intersect(self, other: Self) -> Option<Self> {
        let first = self.first.max(other.first);
        let last = self.last.min(other.last);
        let ports = Ports {
            first: self.ports.first.max(other.ports.first),
            last: self.ports.last.min(other.ports.last),
        };
        (first <= last && ports.first <= ports.last).then_some(Self { first, last, ports })
    }

    // Only adjacent bands with exactly the same other dimension can merge.
    pub fn append(mut self, parts: &mut Vec<Self>) {
        while let Some(previous) = parts.last() {
            if self.first == previous.first
                && self.last == previous.last
                && previous.ports.last.checked_add(1) == Some(self.ports.first)
            {
                self.ports.first = previous.ports.first;
            } else if self.ports.first == previous.ports.first
                && self.ports.last == previous.ports.last
                && previous.last.checked_add(1) == Some(self.first)
            {
                self.first = previous.first;
            } else {
                break;
            }
            parts.pop();
        }
        parts.push(self);
    }

    pub fn endpoints(self, source: &DomainRule, mut emit: impl FnMut(String)) {
        let qualified = source.port_range().is_some();
        let Some((ip, _)) = source.ip_prefix() else {
            emit(self.ports.format(source.host(), qualified));
            return;
        };
        // Pick the largest aligned prefix wholly within the remaining span.
        // An inclusive last address avoids an unrepresentable 2^128 sentinel.
        let mut first = self.first;
        loop {
            let mut bits = first.trailing_zeros().min(width(ip));
            let last = loop {
                let mask = u128::MAX.checked_shr(128 - bits).unwrap_or(0);
                if first | mask <= self.last {
                    break first | mask;
                }
                bits -= 1;
            };
            let host = format!("{}/{}", address(ip, first), width(ip) - bits);
            emit(self.ports.format(&host, qualified));
            if last == self.last {
                break;
            }
            first = last + 1;
        }
    }
}

impl Ports {
    fn format(self, host: &str, qualified: bool) -> String {
        if !qualified && self.first == 0 && self.last == u16::MAX {
            return host.to_owned();
        }
        let mut output = endpoint(host, self.first);
        if self.first != self.last {
            output.push_str(&format!("-{}", self.last));
        }
        output
    }
}

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

fn address(ip: IpAddr, n: u128) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(n as u32)),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(n)),
    }
}

fn width(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

pub(super) fn prefix(rule: &DomainRule) -> Option<(IpAddr, u8)> {
    rule.ip_prefix()
        .or_else(|| rule.literal_ip().map(|ip| (ip, width(ip) as u8)))
}

// Lookup is restricted to intersecting prefixes or matching text rules.
// For a literal, including a scoped one, the text itself is unambiguous.
// For a subnet only a uniform match can be used without more boundaries.
fn intersecting_ip(
    net: &impl RuleIndex,
    ip: IpAddr,
    len: u8,
    literal: Option<&str>,
    scope: Span,
    denies_only: bool,
    mut visit: impl FnMut(Span),
) -> Result<(), RunError> {
    let mut uncertain = false;
    net.visit_ip_rules(ip, len, |rule| {
        if denies_only && rule.access() != DomainAccess::Deny {
            return;
        }
        if let Some((other, _)) = prefix(rule) {
            if literal.is_none()
                && rule.host().contains('%')
                && scope.intersect(Span::of(rule)).is_some()
            {
                uncertain = true;
                return;
            }
            if other.is_ipv4() == ip.is_ipv4()
                && (rule.ip_prefix().is_some() || literal.is_none() || literal == Some(rule.host()))
            {
                visit(Span::of(rule));
            }
            return;
        }
        let mut band = scope;
        band.ports = Span::of(rule).ports;
        let pattern = rule.host();
        if scope.first == scope.last {
            let name = literal.map_or_else(|| ip.to_string(), str::to_owned);
            if rule.matches(&name) {
                visit(band);
            }
        } else if pattern == "*" {
            visit(band);
        } else if could_match_ip(pattern, ip) && scope.intersect(band).is_some() {
            uncertain = true;
        }
    });
    if uncertain {
        return Err(crate::PolicyError::InvalidRule {
            message: "cannot prove access to the entire prefix with a text pattern or scoped IP, request one address or use CIDR rules".to_owned(),
        }.into());
    }
    Ok(())
}

fn could_match_ip(pattern: &str, ip: IpAddr) -> bool {
    // A required letter outside the address alphabet rules out a match.
    // Character classes, alternatives and escapes require a separate proof.
    pattern.contains(['[', '{', '\\'])
        || !pattern
            .bytes()
            .any(|b| b.is_ascii_alphabetic() && (ip.is_ipv4() || !b.is_ascii_hexdigit()))
}

pub(super) fn groups(
    rules: &[&DomainRule],
    mut visit: impl FnMut(&DomainRule, Span, Slices) -> Result<(), RunError>,
) -> Result<(), RunError> {
    // A prefix either contains another prefix or is disjoint from it. Sweep
    // overlapping requests together so a changed endpoint is shown once.
    let mut ordered: Vec<_> = (0..rules.len()).collect();
    ordered.sort_by_key(|&i| {
        let r = rules[i];
        (prefix(r), r.ip_prefix().is_none(), r.host(), i)
    });
    let mut remaining = ordered.as_slice();
    while let Some(&id) = remaining.first() {
        let root = rules[id];
        let block = Span::of(root);
        let count = remaining
            .iter()
            .take_while(|&&other| {
                let rule = rules[other];
                match (root.ip_prefix(), prefix(rule)) {
                    (Some((a, _)), Some((b, _))) if a.is_ipv4() == b.is_ipv4() => {
                        number(b) <= block.last
                    }
                    _ => rule.host() == root.host(),
                }
            })
            .count();
        let (group, rest) = remaining.split_at(count);
        remaining = rest;
        let mut slices = Slices::default();
        let mut scope = block;
        for &i in group {
            let rule = rules[i];
            // A scoped allow cannot carve an exception for all interfaces.
            if root.ip_prefix().is_some() && rule.host().contains('%') {
                return Err(RunError::AccessConflict);
            }
            let span = Span::of(rule);
            scope.ports.first = scope.ports.first.min(span.ports.first);
            scope.ports.last = scope.ports.last.max(span.ports.last);
            slices.add(span, Some(i));
        }
        visit(root, scope, slices)?;
    }
    Ok(())
}

pub(super) fn boundaries(
    policy: &impl RuleIndex,
    root: &DomainRule,
    scope: Span,
    slices: &mut Slices,
) -> Result<(), RunError> {
    let mut split = |span| {
        if let Some(overlap) = scope.intersect(span) {
            slices.add(overlap, None);
        }
    };
    let Some((ip, len)) = prefix(root) else {
        policy.visit_host_rules(root.host(), |rule| split(Span::of(rule)));
        return Ok(());
    };
    let literal = root.ip_prefix().is_none().then(|| root.host());
    intersecting_ip(policy, ip, len, literal, scope, false, &mut split)?;
    // The same numerical and text denies apply to the embedded IPv4.
    // They cannot be withdrawn by an IPv6 grant because that would also
    // release the native IPv4 target.
    const MAPPED: u128 = 0xffff << 32;
    if ip.is_ipv6() && scope.first <= MAPPED | u128::from(u32::MAX) && scope.last >= MAPPED {
        let v4 = Span {
            first: scope.first.max(MAPPED) - MAPPED,
            last: (scope.last - MAPPED).min(u128::from(u32::MAX)),
            ports: scope.ports,
        };
        intersecting_ip(
            policy,
            Ipv4Addr::from(v4.first as u32).into(),
            len.saturating_sub(96),
            None,
            v4,
            true,
            |span| {
                split(Span {
                    first: span.first | MAPPED,
                    last: span.last | MAPPED,
                    ..span
                })
            },
        )?;
    }
    Ok(())
}

pub(super) fn switch_ip_mode(
    current: &NetworkPolicy,
    rules: Vec<DomainRule>,
    offline: bool,
) -> Result<NetworkPolicy, crate::PolicyError> {
    // Switching between Offline and Proxy changes only the IP settings.
    let mut next = if offline {
        NetworkPolicy::disabled()
    } else {
        NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted)
    }
    .with_domain_rules(rules)?
    .with_local_network_access(current.local_network_access())
    .with_windows_named_pipe_mode(current.windows_named_pipe_mode())?;
    for rule in current.local_ipc() {
        next = next.with_local_ipc(rule.endpoint().clone(), rule.access())?;
    }
    for rule in current.unix_sockets() {
        if !next.unix_sockets().contains(rule) {
            next = next.with_unix_socket(rule.path(), rule.access())?;
        }
    }
    Ok(next
        .with_unix_socket_mode(current.unix_socket_mode())
        .with_network_limits(current.network_limits()))
}
