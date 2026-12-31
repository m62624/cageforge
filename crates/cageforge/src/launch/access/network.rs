// SPDX-License-Identifier: Apache-2.0

//! Network changes use one candidate policy and one approval. Preserve the
//! original selectors for that policy, even when only a few parts change.
//! Splitting a broad public allow into private prefixes could grant local
//! exceptions that the original rule did not have.

use super::PermissionChange;
use crate::network_ranges::{Span, boundaries, groups, prefix};
use crate::{
    DomainAccess, DomainMode, DomainRule, LocalNetworkAccess, NetworkDecision, NetworkMode,
    NetworkPolicy, RunError, Sandbox,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone)]
pub(super) struct Update {
    pub requested: Vec<DomainRule>,
    pub dns_reopened: BTreeSet<String>,
    pub proposed: NetworkPolicy,
    pub identity: [u8; 32],
}

// Track a selector until its first changed interval. A selector active
// across thousands of nested intervals still needs just one mark per band.
#[derive(Default)]
struct ActiveEdits {
    pending: BTreeSet<usize>,
    denies: usize,
    explicit: usize,
}

impl ActiveEdits {
    fn edge(&mut self, index: usize, rule: &DomainRule, enter: bool) {
        let denied = usize::from(rule.access() == DomainAccess::Deny);
        let local = usize::from(rule.allows_local_ip());
        if enter {
            self.pending.insert(index);
            self.denies += denied;
            self.explicit += local;
        } else {
            self.pending.remove(&index);
            self.denies -= denied;
            self.explicit -= local;
        }
    }

    fn mark(&mut self, changed: &mut [bool]) {
        for &index in &self.pending {
            changed[index] = true;
        }
        self.pending.clear();
    }
}

impl Update {
    pub fn prepare(
        base: &Sandbox,
        raw: &[(String, DomainAccess)],
        offline: bool,
        items: &mut Vec<PermissionChange>,
    ) -> Result<Option<Self>, RunError> {
        if !offline && raw.is_empty() {
            return Ok(None);
        }
        let current = base.0.policy.network();
        if current.mode() == NetworkMode::External {
            return Err(RunError::AccessConflict);
        }
        let mut seen = HashSet::new();
        let mut requested = Vec::new();
        for (domain, access) in raw {
            let rule = DomainRule::new(domain, *access)?;
            if rule.ip_prefix().is_none() {
                // Validate concrete names with the policy's own host grammar.
                // The port, including a possible interval, was checked above.
                NetworkPolicy::disabled().decision_for_domain(rule.host())?;
            }
            if seen.insert((rule.pattern().to_owned(), *access)) {
                requested.push(rule);
            }
        }
        let mut dns_reopened = BTreeSet::new();
        let proposed = candidate(base, &requested, offline, &mut dns_reopened)?.normalized()?;
        if !offline {
            deltas(base, &proposed, &requested, items)?;
        }
        let identity = super::identity::network_change(base, &requested, &dns_reopened, items);
        Ok(Some(Self {
            identity,
            requested,
            dns_reopened,
            proposed,
        }))
    }
}

fn candidate(
    base: &Sandbox,
    requested: &[DomainRule],
    offline: bool,
    dns_reopened: &mut BTreeSet<String>,
) -> Result<NetworkPolicy, RunError> {
    let current = base.0.policy.network();
    let original = base.0.initial.network();
    let mut rules = Vec::new();
    if !offline {
        let enabled =
            current.mode() == NetworkMode::Enabled && current.domain_mode() != DomainMode::Disabled;
        let mut changes = reopen(original, current, requested, dns_reopened)?;
        for (i, rule) in current.domains().iter().enumerate() {
            if let Some(replacements) = changes.remove(&i) {
                rules.extend(replacements);
            } else if enabled || rule.access() == DomainAccess::Deny {
                rules.push(rule.clone());
            }
        }
        rules.extend_from_slice(requested);
        if current.mode() == NetworkMode::Enabled {
            return Ok(current
                .clone()
                .with_domain_mode(if enabled {
                    current.domain_mode()
                } else {
                    DomainMode::Restricted
                })
                .with_domain_rules(rules)?);
        }
    } else {
        rules.extend(
            original
                .domains()
                .iter()
                .filter(|r| r.access() == DomainAccess::Deny)
                .cloned(),
        );
    }
    Ok(crate::network_ranges::switch_ip_mode(
        current, rules, offline,
    )?)
}

// Sweep current temporary restrictions and new grants together. Matching
// each restriction against every proposed port would be quadratic on a
// busy host. Keep unchanged rules in place and never edit original denies.
fn reopen(
    original: &NetworkPolicy,
    current: &NetworkPolicy,
    requested: &[DomainRule],
    dns_reopened: &mut BTreeSet<String>,
) -> Result<BTreeMap<usize, Vec<DomainRule>>, RunError> {
    let mut changes = BTreeMap::new();
    if !requested.iter().any(|r| r.access() == DomainAccess::Allow)
        || !current
            .domains()
            .iter()
            .any(|r| r.access() == DomainAccess::Deny)
    {
        return Ok(changes);
    }
    let fixed: HashSet<_> = original
        .domains()
        .iter()
        .filter(|r| r.access() == DomainAccess::Deny)
        .map(DomainRule::pattern)
        .collect();
    // CIDR denies apply to DNS answers, unlike a literal host denial.
    // Preserve both classes independently when the same point is covered
    // by several temporary restrictions.
    let mut temporary: Vec<_> = current
        .domains()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.access() == DomainAccess::Deny && !fixed.contains(r.pattern()))
        .collect();
    // Prefer the widest covering source so thousands of nested denials
    // can produce one residual range and one DNS review entry.
    temporary.sort_by_key(|(_, r)| {
        let prefix = r.ip_prefix();
        let ports = Span::of(r).ports;
        (
            prefix.is_none(),
            prefix.map(|(_, len)| len),
            ports.first,
            std::cmp::Reverse(ports.last),
        )
    });
    let prefixes = temporary.partition_point(|(_, r)| r.ip_prefix().is_some());
    let (positions, mut edits): (Vec<_>, Vec<_>) = temporary.into_iter().unzip();
    let count = edits.len();
    if count == 0 {
        return Ok(changes);
    }
    edits.extend(
        requested
            .iter()
            .filter(|r| r.access() == DomainAccess::Allow),
    );
    let mut kept = vec![Vec::new(); count];
    let mut removed = vec![Vec::new(); count];
    let mut touched = vec![false; count];
    groups(&edits, |_, _, slices| {
        slices.walk_with(
            ActiveEdits::default(),
            |active, i, enter| {
                if i < count {
                    active.edge(i, edits[i], enter);
                }
            },
            |span, ids, active| {
                let intersects = ids.last().is_some_and(|i| *i >= count);
                let parts = if intersects {
                    active.mark(&mut touched);
                    &mut removed
                } else {
                    &mut kept
                };
                // A single copy of a region per class is enough. Every
                // overlapping restriction still needs to release the grant.
                for &i in ids
                    .range(..prefixes)
                    .next()
                    .into_iter()
                    .chain(ids.range(prefixes..count).next())
                {
                    span.append(&mut parts[i]);
                }
                Ok(())
            },
        )
    })?;
    for (i, regions) in removed.into_iter().enumerate() {
        if !touched[i] {
            continue;
        }
        let deny = edits[i];
        if deny.ip_prefix().is_some() {
            for region in regions {
                region.endpoints(deny, |s| {
                    dns_reopened.insert(s);
                });
            }
        }
        let mut parts = Vec::new();
        for region in &kept[i] {
            region.endpoints(deny, |s| parts.push(s));
        }
        let replacements = parts
            .into_iter()
            .map(|s| DomainRule::new(s, DomainAccess::Deny))
            .collect::<Result<_, _>>()?;
        changes.insert(positions[i], replacements);
    }
    Ok(changes)
}

fn deltas(
    base: &Sandbox,
    proposed: &NetworkPolicy,
    requested: &[DomainRule],
    items: &mut Vec<PermissionChange>,
) -> Result<(), RunError> {
    let mut changed = vec![false; requested.len()];
    let mut parts = vec![Vec::new(); requested.len()];
    let rules: Vec<_> = requested.iter().collect();
    groups(&rules, |root, scope, mut slices| {
        slices.local_boundaries(root, scope);
        let layers = base
            .0
            .ceiling
            .layers()
            .map(|owner| owner.policy().network());
        for layer in layers.chain([base.0.policy.network(), proposed]) {
            boundaries(layer, root, scope, &mut slices)?;
        }
        slices.walk_with(
            ActiveEdits::default(),
            |active, i, enter| active.edge(i, &requested[i], enter),
            |span, ids, active| {
                let first = *ids.first().ok_or(RunError::AccessConflict)?;
                let after = requested[first].access();
                if active.denies != 0 && active.denies != ids.len() {
                    return Err(RunError::AccessConflict);
                }
                if changed_at(base, proposed, root, span, after, active.explicit > 0)? {
                    active.mark(&mut changed);
                    span.append(&mut parts[first]);
                }
                Ok(())
            },
        )
    })?;
    if changed.contains(&false) {
        return Err(RunError::AccessConflict);
    }
    for (rule, parts) in requested.iter().zip(parts) {
        let after = rule.access();
        let before = match after {
            DomainAccess::Allow => DomainAccess::Deny,
            DomainAccess::Deny => DomainAccess::Allow,
        };
        for part in parts {
            part.endpoints(rule, |domain| {
                items.push(PermissionChange::Domain {
                    domain,
                    before,
                    after,
                });
            });
        }
    }
    Ok(())
}

fn changed_at(
    base: &Sandbox,
    proposed: &NetworkPolicy,
    root: &DomainRule,
    span: Span,
    after: DomainAccess,
    explicit: bool,
) -> Result<bool, RunError> {
    let target = span.target(root);
    let destination = target.as_str();
    let allows = |layer: &NetworkPolicy| {
        if root.host() == "localhost" && !layer.permits_localhost(span.ports.first) {
            return Ok(false);
        }
        let decision = if prefix(root).is_some() {
            // No DNS lookup. The policy checks the literal itself, including locality.
            layer.decision_for_domain_with_resolved_ips(destination, &[])
        } else {
            layer.decision_for_domain(destination)
        }?;
        Ok::<_, RunError>(decision == NetworkDecision::Allow)
    };
    let mut before = allows(base.0.policy.network())?;
    let grant = after == DomainAccess::Allow;
    if !super::Review::allows_changes(base.0.approval.mode()) {
        // Validate syntax, conflicts and no-ops before Review rejects the
        // change. In these modes the initial policy is an implicit ceiling.
        // Testing a grant against it would hide the disabled approval mode.
        for layer in base.0.ceiling.layers() {
            before &= allows(layer.policy().network())?;
        }
        return Ok(before != grant);
    }
    if (proposed.decision_for_domain(destination)? == NetworkDecision::Allow) != grant {
        return Err(RunError::AccessConflict);
    }
    let available = allows(proposed)?;
    let broad = !explicit && proposed.local_network_access() == LocalNetworkAccess::Deny;
    if grant && !available && !broad {
        return Err(RunError::AccessConflict);
    }
    for layer in base.0.ceiling.layers() {
        let owner = layer.policy().network();
        let allowed = allows(owner)?;
        if grant
            && !allowed
            && (available || owner.decision_for_domain(destination)? != NetworkDecision::Allow)
        {
            return Err(RunError::CeilingExceeded {
                field: "network.domains",
            });
        }
        before &= allowed;
    }
    Ok(before != available && (before || grant))
}
