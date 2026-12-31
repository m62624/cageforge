// SPDX-License-Identifier: Apache-2.0

//! Compare the requested access to the current effective policy. Only this
//! change set is editable. The initial denies and owner layers are immutable.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use super::{RequestBuilder, Review, network::Update};
use crate::{
    Access, DomainAccess, FilesystemCapability, FilesystemDecision, FilesystemOperation,
    NativePathKey, NetworkCapability, NetworkMode, PermissionSet, PreflightError, RunError,
    RuntimeInputError, Sandbox, is_within, resolve_lexical_path,
};

/// An explicit change to review before issuing a grant. Existing processes
/// keep their previous rights. An offline request leaves local IPC unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PermissionChange {
    /// Set access to a file or subtree.
    Path {
        /// Absolute target resolved against the sandbox base.
        path: PathBuf,
        /// Access before the request.
        before: Access,
        /// Access after the request.
        after: Access,
    },
    /// A changed host, address or prefix with an optional port interval.
    /// A request can produce multiple disjoint changes.
    Domain {
        /// Normalized destination.
        domain: String,
        /// Access before the request.
        before: DomainAccess,
        /// Access after the request.
        after: DomainAccess,
    },
    /// Replace the shared proxy limits. Existing payload use still counts.
    NetworkLimits {
        /// Effective limits at review time.
        before: crate::NetworkLimits,
        /// Proposed totals, including an explicit removal of either limit.
        after: crate::NetworkLimits,
    },
    /// Close IP networking and discard the previous IP grants.
    Offline,
}

#[derive(Clone, Default)]
pub(super) struct Changes {
    pub(super) items: Vec<PermissionChange>,
    pub(super) network: Option<Update>,
    pub(super) additional: PermissionSet,
    pub(super) revoked: PermissionSet,
}

impl<T> RequestBuilder<T> {
    pub(super) fn changes(&self, base: &Sandbox) -> Result<Changes, RunError> {
        let mut entries = Vec::new();
        let mut paths = BTreeMap::new();
        let context = base
            .0
            .effective
            .path_context(&base.0.context)
            .map_err(RuntimeInputError::from)?;
        for (input, after) in &self.paths {
            let after = *after;
            let path = if input.is_absolute() {
                input.clone()
            } else {
                let [root] = context.workspace_roots() else {
                    return Err(RunError::MissingBase);
                };
                resolve_lexical_path(root, input).map_err(RuntimeInputError::from)?
            };
            if path.parent().is_none() || input.as_os_str().is_empty() {
                return Err(RunError::AccessConflict);
            }
            if let Some(previous) = paths.insert(NativePathKey::new(&path), after) {
                if previous != after {
                    return Err(RunError::AccessConflict);
                }
                continue;
            }
            let before = access(
                base.0
                    .effective
                    .filesystem()
                    .access_for_path(&path, &context)
                    .map_err(RuntimeInputError::from)?,
            )?;
            if before == after {
                return Err(RunError::AccessConflict);
            }
            entries.push(PermissionChange::Path {
                path,
                before,
                after,
            });
        }
        if self.offline {
            if !self.domains.is_empty() || base.0.policy.network().mode() != NetworkMode::Enabled {
                return Err(RunError::AccessConflict);
            }
            entries.push(PermissionChange::Offline);
        }
        let network = Update::prepare(base, &self.domains, self.offline, &mut entries)?;
        if let Some(after) = self.network_limits {
            let before = base.network_limits();
            let allowed = after.intersect(base.0.ceiling.network_limits());
            if allowed != after {
                return Err(RunError::CeilingExceeded {
                    field: if allowed.bytes != after.bytes {
                        "network_limits.bytes"
                    } else {
                        "network_limits.connections"
                    },
                });
            }
            if before != after {
                entries.push(PermissionChange::NetworkLimits { before, after });
            }
        }
        Changes::new(entries, base, network)
    }
}

impl Changes {
    fn new(
        items: Vec<PermissionChange>,
        base: &Sandbox,
        network: Option<Update>,
    ) -> Result<Self, RunError> {
        let mut additional = PermissionSet::new();
        let mut revoked = PermissionSet::new();
        let mut granted_destinations = Vec::new();
        let mut revoked_destinations = Vec::new();
        for item in &items {
            match item {
                PermissionChange::Path {
                    path,
                    before,
                    after,
                } => {
                    if before.can_write() && !after.can_write() {
                        revoked = revoked.with_filesystem(file(path, FilesystemOperation::Write)?);
                    }
                    if *after == Access::Deny {
                        revoked = revoked.with_filesystem(file(path, FilesystemOperation::Read)?);
                    } else if *after == Access::ReadWrite {
                        additional =
                            additional.with_filesystem(file(path, FilesystemOperation::Write)?);
                    } else if *before == Access::Deny {
                        additional =
                            additional.with_filesystem(file(path, FilesystemOperation::Read)?);
                    }
                }
                PermissionChange::Domain { domain, after, .. } => {
                    let cap = NetworkCapability::new(domain).map_err(PreflightError::from)?;
                    match after {
                        DomainAccess::Allow => granted_destinations.push(cap),
                        DomainAccess::Deny => revoked_destinations.push(cap),
                    }
                }
                PermissionChange::NetworkLimits { .. } => {}
                PermissionChange::Offline => {
                    let previous = base.resolved_permissions()?;
                    for endpoint in previous.network() {
                        if !endpoint.endpoint().starts_with("unix:")
                            && !endpoint.endpoint().starts_with("windows-pipes:")
                        {
                            revoked_destinations.push(endpoint.clone());
                        }
                    }
                }
            }
        }
        Ok(Self {
            items,
            network,
            additional: additional.with_network_batch(granted_destinations),
            revoked: revoked.with_network_batch(revoked_destinations),
        })
    }

    pub(super) fn validate(&self, sandbox: &Sandbox) -> Result<(), RunError> {
        let state = &sandbox.0;
        let context = state
            .effective
            .path_context(&state.context)
            .map_err(RuntimeInputError::from)?;
        for item in &self.items {
            match item {
                PermissionChange::Path { path, after, .. } => {
                    let requested = access(
                        state
                            .policy
                            .filesystem()
                            .access_for_path(path, &state.context)?,
                    )?;
                    if requested != *after {
                        return Err(RunError::AccessConflict);
                    }
                    let actual = state
                        .effective
                        .filesystem()
                        .access_for_path(path, &context)
                        .map_err(RuntimeInputError::from)?;
                    if access(actual)? != *after {
                        return Err(RunError::CeilingExceeded {
                            field: "filesystem.paths",
                        });
                    }
                    // An overlapping child in this change cannot weaken a parent reduction.
                    if *after == Access::Read && self.items.iter().any(|other|
                        matches!(other,PermissionChange::Path {path:child,after:Access::ReadWrite,..}
                            if is_within(child,path))) {
                        return Err(RunError::AccessConflict);
                    }
                }
                // Network changes are validated over their entire requested
                // ranges when preparing the one immutable candidate.
                PermissionChange::Domain { .. } => {}
                PermissionChange::NetworkLimits { after, .. }
                    if *after != sandbox.network_limits() =>
                {
                    return Err(RunError::CeilingExceeded {
                        field: "network_limits",
                    });
                }
                PermissionChange::Offline | PermissionChange::NetworkLimits { .. } => {}
            }
        }
        Ok(())
    }
}

impl Review {
    pub(super) fn narrow_changes(&self, subset: &PermissionSet) -> Result<Changes, RunError> {
        if !subset.is_subset_of(&self.changes.additional) {
            return Err(RunError::AccessConflict);
        }
        let mut items = Vec::new();
        let network: BTreeSet<_> = subset
            .network()
            .iter()
            .map(NetworkCapability::endpoint)
            .collect();
        let mut retained = Vec::new();
        for change in &self.changes.items {
            // PermissionSet contains destinations, not quantities. A narrowed
            // grant cannot silently keep a resource increase.
            if let PermissionChange::NetworkLimits { before, after } = change {
                let reduced = before.intersect(*after);
                if reduced != *before {
                    items.push(PermissionChange::NetworkLimits {
                        before: *before,
                        after: reduced,
                    });
                }
                continue;
            }
            let keep = match change {
                PermissionChange::Path {
                    path,
                    before,
                    after,
                } if after.can_write() || *before == Access::Deny => {
                    let op = if after.can_write() {
                        FilesystemOperation::Write
                    } else {
                        FilesystemOperation::Read
                    };
                    subset.filesystem().contains(&file(path, op)?)
                }
                PermissionChange::Domain { domain, after, .. } => {
                    if *after == DomainAccess::Allow && network.contains(domain.as_str()) {
                        retained.push((domain.clone(), *after));
                    }
                    false
                }
                _ => true,
            };
            if keep {
                items.push(change.clone());
            }
        }
        let update = if let Some(update) = &self.changes.network {
            // A discarded addition cannot release a blanket denial. Retain
            // the complete original reductions, including DNS restrictions.
            if network.len() == self.changes.additional.network().len() {
                items.extend(
                    self.changes
                        .items
                        .iter()
                        .filter(|i| matches!(i, PermissionChange::Domain { .. }))
                        .cloned(),
                );
                Some(update.clone())
            } else {
                retained.extend(
                    update
                        .requested
                        .iter()
                        .filter(|rule| rule.access() == DomainAccess::Deny)
                        .map(|rule| (rule.pattern().to_owned(), rule.access())),
                );
                Update::prepare(&self.base, &retained, false, &mut items)?
            }
        } else {
            None
        };
        if items.is_empty() {
            return Err(RunError::AccessConflict);
        }
        Changes::new(items, &self.base, update)
    }
}

pub(super) fn access(decision: FilesystemDecision) -> Result<Access, RunError> {
    match decision {
        FilesystemDecision::Deny => Ok(Access::Deny),
        FilesystemDecision::Read => Ok(Access::Read),
        FilesystemDecision::Write => Ok(Access::ReadWrite),
        FilesystemDecision::ExternallyEnforced => Err(RunError::AccessConflict),
    }
}

fn file(path: &Path, op: FilesystemOperation) -> Result<FilesystemCapability, RunError> {
    FilesystemCapability::new(
        op,
        path.to_str().ok_or(crate::PreflightError::PathEncoding)?,
    )
    .map_err(|e| PreflightError::from(e).into())
}
