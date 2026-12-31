// SPDX-License-Identifier: Apache-2.0

//! Immutable constraint views for native backend lowering.
//!
//! The effective decision APIs are sufficient for dynamic checks, but a
//! native backend also needs the concrete rules, protected paths, and matcher
//! settings from every constraint layer when it builds an operating-system
//! sandbox. These views expose all layers together without exposing a single
//! requested or ceiling policy as an interchangeable enforcement value.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use cageforge_policy::{
    DomainMode, DomainRule, FilesystemMode, FilesystemPolicy, FilesystemRule, FilesystemTarget,
    LocalIpcRule, LocalNetworkAccess, NetworkMode, NetworkPolicy, PathPattern, UnixSocketMode,
    UnixSocketRule,
};

/// One exact static root shared by deny rules from all layers.
#[doc(hidden)]
pub struct GlobScan<'a> {
    pub root: PathBuf,
    pub patterns: Vec<(usize, &'a PathPattern)>,
    context: &'a crate::EffectivePathContext,
}

/// The complete filesystem constraint set required by one effective result.
///
/// Every layer returned by [`Self::layers`] is mandatory input to lowering.
/// A backend must enforce the conjunction of all layers; treating one layer
/// as an alternative policy would widen the effective result.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveFilesystemLowering<'a> {
    layers: &'a [FilesystemPolicy],
    glob_scan_max_depth: Option<NonZeroUsize>,
}

/// One immutable filesystem constraint layer in an effective lowering view.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveFilesystemLayer<'a> {
    policy: &'a FilesystemPolicy,
}

/// The complete network constraint set required by one effective result.
///
/// Every layer returned by [`Self::layers`] is mandatory input to lowering.
/// Runtime connections must still use the exact-target authorization methods
/// after lowering; these rules are not themselves socket authorization.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveNetworkLowering<'a> {
    layers: &'a [NetworkPolicy],
}

/// One immutable network constraint layer in an effective lowering view.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveNetworkLayer<'a> {
    policy: &'a NetworkPolicy,
}

impl GlobScan<'_> {
    /// Match through the narrowed runtime context.
    pub fn matching_indices(&self, path: &Path, output: &mut Vec<usize>) {
        PathPattern::matching_indices(&self.patterns, path, self.context.raw(), output);
    }
}

impl<'a> EffectiveFilesystemLowering<'a> {
    pub(crate) fn new(
        layers: &'a [FilesystemPolicy],
        glob_scan_max_depth: Option<NonZeroUsize>,
    ) -> Self {
        Self {
            layers,
            glob_scan_max_depth,
        }
    }

    /// Returns every filesystem constraint layer that must be enforced.
    ///
    /// The iterator always contains all composition inputs, including when
    /// one of them is unrestricted. It is intentionally the only way to
    /// inspect lowering rules, so callers receive the complete constraint set
    /// instead of choosing a requested or ceiling side through a public
    /// accessor.
    pub fn layers(&self) -> impl ExactSizeIterator<Item = EffectiveFilesystemLayer<'a>> + '_ {
        self.layers.iter().map(EffectiveFilesystemLayer::new)
    }

    /// Build scan groups without touching the filesystem.
    #[doc(hidden)]
    pub fn glob_scans(&self, context: &'a crate::EffectivePathContext) -> Vec<GlobScan<'a>> {
        let mut groups = Vec::<GlobScan<'a>>::new();
        let mut positions = BTreeMap::new();
        let patterns = self
            .layers
            .iter()
            .flat_map(|layer| layer.entries())
            .filter_map(|rule| match rule.target() {
                FilesystemTarget::Glob(pattern) => Some(pattern),
                FilesystemTarget::Scope(_) => None,
            });
        for (id, pattern) in patterns.enumerate() {
            for root in context.glob_search_roots(pattern) {
                // Distinct spellings can name different objects even on Windows.
                let index = *positions
                    .entry(root.as_os_str().to_owned())
                    .or_insert_with(|| {
                        groups.push(GlobScan {
                            root,
                            patterns: Vec::new(),
                            context,
                        });
                        groups.len() - 1
                    });
                groups[index].patterns.push((id, pattern));
            }
        }
        groups
    }

    /// Returns the conservative glob scan depth required by all layers.
    pub const fn glob_scan_max_depth(&self) -> Option<NonZeroUsize> {
        self.glob_scan_max_depth
    }
}

impl<'a> EffectiveFilesystemLayer<'a> {
    fn new(policy: &'a FilesystemPolicy) -> Self {
        Self { policy }
    }

    /// Returns this layer's enforcement ownership mode.
    pub const fn mode(&self) -> FilesystemMode {
        self.policy.mode()
    }

    /// Returns all validated rules in this constraint layer.
    pub fn entries(&self) -> &[FilesystemRule] {
        self.policy.entries()
    }

    /// Returns the layer's configured glob scan depth.
    pub const fn glob_scan_max_depth(&self) -> Option<NonZeroUsize> {
        self.policy.glob_scan_max_depth()
    }

    /// Returns all protected relative paths in this constraint layer.
    pub fn protected_relative_paths(&self) -> &[std::path::PathBuf] {
        self.policy.protected_relative_paths()
    }
}

impl<'a> EffectiveNetworkLowering<'a> {
    pub(crate) fn new(layers: &'a [NetworkPolicy]) -> Self {
        Self { layers }
    }

    /// Returns every network constraint layer that must be enforced.
    pub fn layers(&self) -> impl ExactSizeIterator<Item = EffectiveNetworkLayer<'a>> + '_ {
        self.layers.iter().map(EffectiveNetworkLayer::new)
    }
}

impl<'a> EffectiveNetworkLayer<'a> {
    /// The aggregate limits declared by this network layer.
    pub const fn network_limits(&self) -> cageforge_policy::NetworkLimits {
        self.policy.network_limits()
    }

    fn new(policy: &'a NetworkPolicy) -> Self {
        Self { policy }
    }

    /// Returns this layer's enforcement ownership mode.
    pub const fn mode(&self) -> NetworkMode {
        self.policy.mode()
    }

    /// Returns the default behavior for unmatched domains.
    pub const fn domain_mode(&self) -> DomainMode {
        self.policy.domain_mode()
    }

    /// Returns the default behavior for unmatched Unix socket paths.
    pub const fn unix_socket_mode(&self) -> UnixSocketMode {
        self.policy.unix_socket_mode()
    }

    /// Returns the layer's local-address restriction mode.
    pub const fn local_network_access(&self) -> LocalNetworkAccess {
        self.policy.local_network_access()
    }

    /// Tests the name and local access rules for `localhost` in this layer
    /// before resolving the destination.
    pub fn permits_localhost(&self, port: u16) -> bool {
        self.policy.permits_localhost(port)
    }

    /// Visits candidate rules in this layer that intersect a numeric prefix.
    /// Inspect ports and textual patterns separately. Only the full composed
    /// policy can authorize a connection.
    pub fn visit_ip_rules(&self, base: std::net::IpAddr, len: u8, visit: impl FnMut(&DomainRule)) {
        self.policy.visit_ip_rules(base, len, visit)
    }

    /// Visits rules for a normalized DNS name in this layer, before port checks.
    pub fn visit_host_rules(&self, host: &str, visit: impl FnMut(&DomainRule)) {
        self.policy.visit_host_rules(host, visit)
    }

    /// Returns all validated domain rules in this constraint layer.
    pub fn domains(&self) -> &[DomainRule] {
        self.policy.domains()
    }

    /// Returns all validated Unix socket rules in this constraint layer.
    pub fn unix_sockets(&self) -> &[UnixSocketRule] {
        self.policy.unix_sockets()
    }

    /// Returns all typed local-IPC rules in this constraint layer.
    pub fn local_ipc(&self) -> &[LocalIpcRule] {
        self.policy.local_ipc()
    }
}
