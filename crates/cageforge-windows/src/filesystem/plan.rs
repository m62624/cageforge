// SPDX-License-Identifier: Apache-2.0

//! Complete Windows filesystem lowering before ACL mutation.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::num::NonZeroUsize;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use cageforge_backend_api::{BackendContractError, PreparedBackendRequest, SandboxBackend};
use cageforge_path::{NativePathKey, is_within, normalize_lexical_path, paths_equal};
use cageforge_policy::{
    FilesystemDecision, FilesystemMode, FilesystemTarget, MissingPathBehavior, PathPattern,
    PathSelector,
};
use cageforge_policy_compose::{EffectiveFilesystemLayer, EffectivePathContext, GlobScan};
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::ValidatedPathError;
use crate::filesystem::path::ValidatedPath;

pub(crate) struct FilesystemPlan {
    profile_sha256: String,
    package_policy_sha256: String,
    targets: Vec<FilesystemPlanTarget>,
    missing: Vec<MissingFilesystemTarget>,
    profile_anchor: PathBuf,
    has_glob: bool,
}

struct FilesystemPlanCollector<'scope, 'request, B: SandboxBackend> {
    backend: &'scope B,
    prepared: &'scope PreparedBackendRequest<'request, B>,
    context: &'scope EffectivePathContext,
    glob_scan_max_depth: Option<NonZeroUsize>,
    container: bool,
    cached: Option<&'scope ScopeDecisions>,
    opened: ScopeDecisions,
    pending: BTreeMap<NativePathKey, PendingFilesystemTarget>,
    missing: BTreeMap<(MissingFilesystemTargetKind, NativePathKey), MissingFilesystemTarget>,
    protected_relative_paths: BTreeMap<NativePathKey, PathBuf>,
    read_only_paths: Vec<PathBuf>,
    readable_platform_base: bool,
}

// The context owns an opaque composition identity as well as all resolved
// roots. Cache exactly one policy per session. Never retain native handles,
// path existence, ACLs, SDK probe results or user-provided file contents.
#[derive(Default)]
pub(crate) struct ContainerScopes(OnceLock<(EffectivePathContext, ScopeDecisions)>);

pub(crate) struct FilesystemPlanTarget {
    path: ValidatedPath,
    access: FilesystemPlanAccess,
    origins: TargetOrigins,
}

pub(crate) struct MissingFilesystemTarget {
    protected_access: Option<FilesystemPlanAccess>,
    path: PathBuf,
    anchor: Option<ValidatedPath>,
    kind: MissingFilesystemTargetKind,
}

struct PendingFilesystemTarget {
    path: ValidatedPath,
    policy_path: PathBuf,
    decision: FilesystemDecision,
    origins: TargetOrigins,
}

type ScopeDecisions = BTreeMap<OsString, FilesystemDecision>;

#[derive(Debug, Clone, Copy, Default)]
struct TargetOrigins {
    scope: bool,
    // Every spelling was a positive scope with no grant in the intersection.
    unmatched_grant: bool,
    platform_default: bool,
    read_only: bool,
    glob: bool,
    protected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MissingFilesystemTargetKind {
    SkippedScope,
    ReadOnly,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilesystemPlanAccess {
    ReadRoot,
    /// An existing OS runtime root whose DACL is validated but not mutated.
    PlatformReadRoot,
    WriteRoot,
    ReadOnly,
    Deny,
}

#[derive(Debug, Error)]
pub(crate) enum FilesystemPlanError {
    #[error(transparent)]
    BackendContract(#[from] BackendContractError),
    #[error("Windows filesystem planning does not accept external ownership")]
    ExternalOwnership,
    #[error(
        "Windows elevated filesystem enforcement requires a readable root or platform runtime scope"
    )]
    MissingReadablePlatformBase,
    #[error("Windows filesystem planning cannot enforce the conventional Unix /tmp selector")]
    SlashTmpScope,
    #[error("Windows filesystem rule requires missing path {path:?}")]
    RequiredPathMissing { path: PathBuf },
    #[error("failed to inspect Windows filesystem target {path:?}: {source}")]
    Metadata {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to enumerate Windows deny-glob root {path:?}: {source}")]
    GlobScan {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Windows deny-glob scan encountered reparse point {path:?}")]
    GlobReparsePoint { path: PathBuf },
    #[error("Windows rejects an unbounded recursive deny glob rooted at a complete volume")]
    UnboundedRootGlob,
    #[error("read-only path {path:?} is outside its resolved writable root {root:?}")]
    ReadOnlyOutsideWriteRoot { path: PathBuf, root: PathBuf },
    #[error("read-only path {path:?} remained writable after effective policy composition")]
    ReadOnlyPolicyMismatch { path: PathBuf },
    #[error("protected path {path:?} remained writable after effective policy composition")]
    ProtectedPathWritable { path: PathBuf },
    #[error("deny-glob match {path:?} was not denied by the complete effective policy")]
    GlobPolicyMismatch { path: PathBuf },
    #[error("Windows filesystem planning received an externally enforced path {path:?}")]
    ExternalPath { path: PathBuf },
    #[error("missing protected or read-only target {path:?} has no validated existing ancestor")]
    MissingTargetWithoutAnchor { path: PathBuf },
    #[error(transparent)]
    InvalidPath(#[from] ValidatedPathError),
}

impl FilesystemPlan {
    pub(crate) fn lower<'request, B: SandboxBackend>(
        backend: &B,
        prepared: &PreparedBackendRequest<'request, B>,
    ) -> Result<Self, FilesystemPlanError> {
        Self::collect(backend, prepared, false, None)
    }

    pub(crate) fn for_container<'request, B: SandboxBackend>(
        backend: &B,
        prepared: &PreparedBackendRequest<'request, B>,
        cache: Option<&ContainerScopes>,
    ) -> Result<Self, FilesystemPlanError> {
        Self::collect(backend, prepared, true, cache)
    }

    fn collect<'request, B: SandboxBackend>(
        backend: &B,
        prepared: &PreparedBackendRequest<'request, B>,
        container: bool,
        cache: Option<&ContainerScopes>,
    ) -> Result<Self, FilesystemPlanError> {
        let sandbox = prepared.sandbox(backend)?;
        if sandbox.filesystem().requirements().mode() == FilesystemMode::External {
            return Err(FilesystemPlanError::ExternalOwnership);
        }
        let lowering = prepared.filesystem_lowering(backend)?;
        let context = prepared.path_context(backend)?;
        let mut collector = FilesystemPlanCollector::new(
            backend,
            prepared,
            context,
            lowering.glob_scan_max_depth(),
            container,
        );
        collector.cached = cache
            .and_then(|scopes| scopes.0.get())
            .filter(|(bound, _)| bound == context)
            .map(|(_, decisions)| decisions);
        for layer in lowering.layers() {
            collector.collect_layer(layer)?;
        }
        let mut has_glob = false;
        for scan in lowering.glob_scans(context) {
            has_glob = true;
            collector.collect_glob(&scan)?;
        }
        let opened = std::mem::take(&mut collector.opened);
        let mut plan = collector.finish()?;
        plan.has_glob = has_glob;
        if let Some(scopes) = cache
            && scopes.0.get().is_none()
        {
            let _ = scopes.0.set((context.clone(), opened));
        }
        Ok(plan)
    }

    // Reuse a read capability only when no exception applies to that tree.
    // In Offline, the complete package SID still enforces a separate deny.
    // Every denied tree is pinned and checked in full on each admission.
    fn independent_reads(&self, allow_disjoint_denies: bool) -> bool {
        if self.has_glob || !self.missing.is_empty() {
            return false;
        }
        let mut roots = Vec::<&ValidatedPath>::new();
        for target in &self.targets {
            if target.access == FilesystemPlanAccess::PlatformReadRoot {
                continue;
            }
            let path = &target.path;
            if roots.len() >= crate::runner::protocol::MAX_FILE_TAGS
                || !(target.access == FilesystemPlanAccess::ReadRoot
                    || (allow_disjoint_denies
                        && target.access == FilesystemPlanAccess::Deny
                        && target.origins.scope
                        && !target.origins.platform_default))
                || target.origins.glob
                || target.origins.read_only
                || target.origins.protected
                || !path.is_fixed_directory()
                || roots.iter().any(|prior| {
                    prior.identity() == path.identity()
                        || cageforge_path::is_within(path.final_path(), prior.final_path())
                        || cageforge_path::is_within(prior.final_path(), path.final_path())
                })
            {
                return false;
            }
            roots.push(path);
        }
        !roots.is_empty()
    }

    pub(crate) fn read_packages(
        &self,
        allow_disjoint_denies: bool,
    ) -> impl Iterator<Item = (NativePathKey, String)> + '_ {
        let independent = self.independent_reads(allow_disjoint_denies);
        self.targets
            .iter()
            .filter(move |target| independent && target.access == FilesystemPlanAccess::ReadRoot)
            .map(|target| {
                let path = &target.path;
                let mut hash = Sha256::new();
                hash.update(b"cageforge-windows-read-tree-v1\0");
                hash.update(path.identity().volume_serial_number().to_le_bytes());
                hash.update(path.identity().file_id());
                for unit in canonical_path_units(path.final_path()) {
                    hash.update(unit.to_le_bytes());
                }
                (
                    NativePathKey::new(path.final_path()),
                    hash.finalize()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                )
            })
    }

    pub(crate) fn profile_sha256(&self) -> &str {
        &self.profile_sha256
    }

    pub(crate) fn package_policy_sha256(&self) -> &str {
        &self.package_policy_sha256
    }

    pub(crate) fn profile_anchor(&self) -> &Path {
        &self.profile_anchor
    }

    pub(crate) fn targets(&self) -> &[FilesystemPlanTarget] {
        &self.targets
    }

    pub(crate) fn missing_targets(&self) -> &[MissingFilesystemTarget] {
        &self.missing
    }
}

impl<'scope, 'request, B: SandboxBackend> FilesystemPlanCollector<'scope, 'request, B> {
    fn new(
        backend: &'scope B,
        prepared: &'scope PreparedBackendRequest<'request, B>,
        context: &'scope EffectivePathContext,
        glob_scan_max_depth: Option<NonZeroUsize>,
        container: bool,
    ) -> Self {
        Self {
            backend,
            prepared,
            context,
            glob_scan_max_depth,
            container,
            cached: None,
            opened: BTreeMap::new(),
            pending: BTreeMap::new(),
            missing: BTreeMap::new(),
            protected_relative_paths: BTreeMap::new(),
            read_only_paths: Vec::new(),
            readable_platform_base: false,
        }
    }

    fn collect_layer(
        &mut self,
        layer: EffectiveFilesystemLayer<'_>,
    ) -> Result<(), FilesystemPlanError> {
        if layer.mode() == FilesystemMode::External {
            return Err(FilesystemPlanError::ExternalOwnership);
        }
        for protected in layer.protected_relative_paths() {
            self.protected_relative_paths
                .entry(NativePathKey::new(protected))
                .or_insert_with(|| protected.clone());
        }
        for rule in layer.entries() {
            match rule.target() {
                FilesystemTarget::Scope(selector) => {
                    if selector.is_slash_tmp_scope() {
                        return Err(FilesystemPlanError::SlashTmpScope);
                    }
                    for path in self.context.resolve(selector) {
                        // Both layers often refer to the same literal scope.
                        // Only a successful open in this command can stand in
                        // for another open. Missing paths retain per-rule handling.
                        let key = path.as_os_str();
                        let opened = self.opened.get(key).copied();
                        let decision = match opened.or_else(|| self.cached?.get(key).copied()) {
                            Some(value) => value,
                            None => self
                                .prepared
                                .filesystem_access_for_path(self.backend, &path)?,
                        };
                        if matches!(
                            decision,
                            FilesystemDecision::Read | FilesystemDecision::Write
                        ) && (selector.is_root_scope()
                            || selector.is_runtime_scope()
                            || is_complete_volume_root(&path))
                        {
                            self.readable_platform_base = true;
                        }
                        // A later explicit denial must still participate in the
                        // merge even when the container already pinned this path.
                        let exists = (opened.is_some() && decision != FilesystemDecision::Deny)
                            || self.collect_scope(
                                &path,
                                rule.missing_path_behavior(),
                                decision,
                                TargetOrigins {
                                    scope: true,
                                    unmatched_grant: decision == FilesystemDecision::Deny
                                        && rule.access().can_read(),
                                    platform_default: !self.container
                                        && is_windows_platform_default_read_root(selector, &path),
                                    ..TargetOrigins::default()
                                },
                            )?;
                        if self.container && exists && opened.is_none() {
                            self.opened.insert(key.to_owned(), decision);
                        }
                        if exists {
                            self.collect_read_only_subpaths(&path, rule.read_only_subpaths())?;
                        }
                    }
                }
                FilesystemTarget::Glob(_) => {}
            }
        }
        Ok(())
    }

    fn collect_scope(
        &mut self,
        path: &Path,
        missing: MissingPathBehavior,
        decision: FilesystemDecision,
        origins: TargetOrigins,
    ) -> Result<bool, FilesystemPlanError> {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                self.insert_resolved(path, path, origins, decision)?;
                Ok(true)
            }
            Err(source)
                if source.kind() == std::io::ErrorKind::NotFound
                    && missing == MissingPathBehavior::Skip =>
            {
                self.insert_missing(path, MissingFilesystemTargetKind::SkippedScope, None, None)?;
                Ok(false)
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                Err(FilesystemPlanError::RequiredPathMissing {
                    path: path.to_path_buf(),
                })
            }
            Err(source) => Err(FilesystemPlanError::Metadata {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    fn collect_read_only_subpaths(
        &mut self,
        write_root: &Path,
        selectors: &[cageforge_policy::PathSelector],
    ) -> Result<(), FilesystemPlanError> {
        for selector in selectors {
            for path in self.context.resolve(selector) {
                if !is_within(&path, write_root) {
                    return Err(FilesystemPlanError::ReadOnlyOutsideWriteRoot {
                        path,
                        root: write_root.to_path_buf(),
                    });
                }
                self.read_only_paths.push(path);
            }
        }
        Ok(())
    }

    fn collect_glob(&mut self, scan: &GlobScan<'_>) -> Result<(), FilesystemPlanError> {
        if self.glob_scan_max_depth.is_none()
            && is_complete_volume_root(&scan.root)
            && scan
                .patterns
                .iter()
                .any(|(_, pattern)| pattern_is_recursive(pattern))
        {
            return Err(FilesystemPlanError::UnboundedRootGlob);
        }
        for path in scan_glob(scan, self.glob_scan_max_depth.map(NonZeroUsize::get))? {
            if self
                .prepared
                .filesystem_access_for_path(self.backend, &path)?
                != FilesystemDecision::Deny
            {
                return Err(FilesystemPlanError::GlobPolicyMismatch { path });
            }
            self.insert_existing(
                &path,
                TargetOrigins {
                    glob: true,
                    ..TargetOrigins::default()
                },
            )?;
        }
        Ok(())
    }

    fn insert_existing(
        &mut self,
        path: &Path,
        origins: TargetOrigins,
    ) -> Result<(), FilesystemPlanError> {
        self.insert_existing_with_policy_path(path, path, origins)
    }

    fn insert_existing_with_policy_path(
        &mut self,
        path: &Path,
        policy_path: &Path,
        origins: TargetOrigins,
    ) -> Result<(), FilesystemPlanError> {
        let decision = self
            .prepared
            .filesystem_access_for_path(self.backend, policy_path)?;
        self.insert_resolved(path, policy_path, origins, decision)
    }

    fn insert_resolved(
        &mut self,
        path: &Path,
        policy_path: &Path,
        origins: TargetOrigins,
        decision: FilesystemDecision,
    ) -> Result<(), FilesystemPlanError> {
        if decision == FilesystemDecision::ExternallyEnforced {
            return Err(FilesystemPlanError::ExternalPath {
                path: policy_path.to_path_buf(),
            });
        }
        let validated = if self.container {
            ValidatedPath::open_for_container(path)?
        } else if origins.platform_default {
            ValidatedPath::open_file_for_readback(path)?
        } else if decision == FilesystemDecision::Read || origins.unmatched_grant {
            // A ceiling can name a runtime root by its absolute path. Merge
            // the pinned scopes before requesting WRITE_DAC in classify_pending.
            ValidatedPath::open_for_acl_inspection(path)?
        } else {
            ValidatedPath::open_for_acl(path)?
        };
        let key = NativePathKey::new(validated.final_path());
        if let Some(existing) = self.pending.get_mut(&key) {
            existing.decision = combine_local_decisions(existing.decision, decision)?;
            existing.origins.merge(origins);
            existing.origins.unmatched_grant &= paths_equal(&existing.policy_path, policy_path);
        } else {
            self.pending.insert(
                key,
                PendingFilesystemTarget {
                    path: validated,
                    policy_path: policy_path.to_path_buf(),
                    decision,
                    origins,
                },
            );
        }
        Ok(())
    }

    fn insert_missing(
        &mut self,
        path: &Path,
        kind: MissingFilesystemTargetKind,
        required_root: Option<&Path>,
        protected_access: Option<FilesystemPlanAccess>,
    ) -> Result<(), FilesystemPlanError> {
        let anchor = match kind {
            MissingFilesystemTargetKind::SkippedScope => None,
            MissingFilesystemTargetKind::ReadOnly | MissingFilesystemTargetKind::Protected => Some(
                nearest_existing_ancestor(path, required_root, self.container)?,
            ),
        };
        let key = (kind, NativePathKey::new(path));
        self.missing
            .entry(key)
            .or_insert_with(|| MissingFilesystemTarget {
                protected_access,
                path: path.to_path_buf(),
                anchor,
                kind,
            });
        Ok(())
    }

    fn finish(mut self) -> Result<FilesystemPlan, FilesystemPlanError> {
        if !self.readable_platform_base {
            return Err(FilesystemPlanError::MissingReadablePlatformBase);
        }
        self.validate_pending()?;
        let write_roots = self
            .pending
            .values()
            .filter(|target| {
                target.decision == FilesystemDecision::Write && target.path.is_directory()
            })
            .map(|target| {
                (
                    target.path.final_path().to_path_buf(),
                    target.policy_path.clone(),
                )
            })
            .collect::<Vec<_>>();

        // A layer can grant a broad tree with an exception while the other
        // grants only a writable child. Bind exceptions to the effective
        // writable directory, regardless of which layer declared them.
        for path in std::mem::take(&mut self.read_only_paths) {
            let Some((_, write_root)) = write_roots
                .iter()
                .filter(|(_, root)| is_within(&path, root))
                .max_by_key(|(_, root)| root.components().count())
            else {
                continue;
            };
            match fs::symlink_metadata(&path) {
                Ok(_) => self.insert_existing(
                    &path,
                    TargetOrigins {
                        read_only: true,
                        ..TargetOrigins::default()
                    },
                )?,
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                    self.insert_missing(
                        &path,
                        MissingFilesystemTargetKind::ReadOnly,
                        Some(write_root),
                        None,
                    )?;
                }
                Err(source) => return Err(FilesystemPlanError::Metadata { path, source }),
            }
        }

        for (root, policy_root) in &write_roots {
            let protected_paths = self
                .protected_relative_paths
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for protected in protected_paths {
                let path = root.join(&protected);
                let policy_path = policy_root.join(protected);
                let protected_access = match self
                    .prepared
                    .filesystem_access_for_path(self.backend, &policy_path)?
                {
                    FilesystemDecision::Write => {
                        return Err(FilesystemPlanError::ProtectedPathWritable {
                            path: policy_path,
                        });
                    }
                    FilesystemDecision::ExternallyEnforced => {
                        return Err(FilesystemPlanError::ExternalPath { path: policy_path });
                    }
                    FilesystemDecision::Read => FilesystemPlanAccess::ReadOnly,
                    FilesystemDecision::Deny => FilesystemPlanAccess::Deny,
                };
                match fs::symlink_metadata(&path) {
                    Ok(_) => self.insert_existing_with_policy_path(
                        &path,
                        &policy_path,
                        TargetOrigins {
                            protected: true,
                            ..TargetOrigins::default()
                        },
                    )?,
                    Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                        self.insert_missing(
                            &path,
                            MissingFilesystemTargetKind::Protected,
                            Some(root),
                            Some(protected_access),
                        )?;
                    }
                    Err(source) => {
                        return Err(FilesystemPlanError::Metadata { path, source });
                    }
                }
            }
        }

        let targets = self.classify_pending()?;
        let profile_anchor = targets
            .iter()
            .find(|target| {
                matches!(
                    target.access,
                    FilesystemPlanAccess::ReadRoot
                        | FilesystemPlanAccess::PlatformReadRoot
                        | FilesystemPlanAccess::WriteRoot
                )
            })
            .map(|target| target.path.final_path().to_path_buf())
            .ok_or(FilesystemPlanError::MissingReadablePlatformBase)?;
        let missing = self.missing.into_values().collect::<Vec<_>>();
        let profile_sha256 = profile_digest(&targets, &missing, false);
        let package_policy_sha256 = profile_digest(&targets, &missing, true);
        Ok(FilesystemPlan {
            profile_sha256,
            package_policy_sha256,
            targets,
            missing,
            profile_anchor,
            has_glob: false,
        })
    }

    fn classify_pending(&mut self) -> Result<Vec<FilesystemPlanTarget>, FilesystemPlanError> {
        self.validate_pending()?;
        // A ceiling can name a whole tree when the request grants one file.
        // An inherited deny on that tree would override the file grant. Omit
        // only unmatched positive scopes outside any native grant. Keep
        // explicit, glob, protected and alias restrictions after merging.
        let mut unmatched = Vec::new();
        let mut write_roots = Vec::new();
        for (key, pending) in &self.pending {
            if pending.origins.unmatched_grant
                && key
                    .clone()
                    .ancestor_lookup(|ancestor| {
                        self.pending
                            .get(ancestor)
                            .filter(|target| target.decision != FilesystemDecision::Deny)
                    })
                    .is_none()
            {
                unmatched.push(key.clone());
            }
            if pending.decision == FilesystemDecision::Write {
                write_roots.push(pending.path.final_path().to_path_buf());
            }
        }
        for key in unmatched {
            self.pending.remove(&key);
        }
        let mut targets = Vec::with_capacity(self.pending.len());
        for pending in std::mem::take(&mut self.pending).into_values() {
            let path = pending.path.final_path();
            let access = match pending.decision {
                FilesystemDecision::Write => FilesystemPlanAccess::WriteRoot,
                FilesystemDecision::Read
                    if write_roots.iter().any(|root| is_within(path, root)) =>
                {
                    FilesystemPlanAccess::ReadOnly
                }
                FilesystemDecision::Read if pending.origins.platform_default => {
                    FilesystemPlanAccess::PlatformReadRoot
                }
                FilesystemDecision::Read => FilesystemPlanAccess::ReadRoot,
                FilesystemDecision::Deny => FilesystemPlanAccess::Deny,
                FilesystemDecision::ExternallyEnforced => {
                    return Err(FilesystemPlanError::ExternalPath {
                        path: path.to_path_buf(),
                    });
                }
            };
            let validated = match access {
                _ if self.container => pending.path,
                FilesystemPlanAccess::PlatformReadRoot => {
                    ValidatedPath::open_file_for_readback(path)?
                }
                FilesystemPlanAccess::ReadRoot
                | FilesystemPlanAccess::WriteRoot
                | FilesystemPlanAccess::ReadOnly
                | FilesystemPlanAccess::Deny => ValidatedPath::open_for_acl(path)?,
            };
            targets.push(FilesystemPlanTarget {
                path: validated,
                access,
                origins: pending.origins,
            });
        }
        Ok(targets)
    }

    fn validate_pending(&self) -> Result<(), FilesystemPlanError> {
        for pending in self.pending.values() {
            let path = pending.path.final_path();
            if pending.decision == FilesystemDecision::Write && pending.origins.protected {
                return Err(FilesystemPlanError::ProtectedPathWritable {
                    path: path.to_path_buf(),
                });
            }
            if pending.decision == FilesystemDecision::Write && pending.origins.read_only {
                return Err(FilesystemPlanError::ReadOnlyPolicyMismatch {
                    path: path.to_path_buf(),
                });
            }
            if pending.decision == FilesystemDecision::ExternallyEnforced {
                return Err(FilesystemPlanError::ExternalPath {
                    path: path.to_path_buf(),
                });
            }
        }
        Ok(())
    }
}

impl FilesystemPlanTarget {
    pub(crate) const fn access(&self) -> FilesystemPlanAccess {
        self.access
    }

    pub(crate) fn path(&self) -> &ValidatedPath {
        &self.path
    }
}

impl MissingFilesystemTarget {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn anchor(&self) -> Option<&ValidatedPath> {
        self.anchor.as_ref()
    }

    pub(crate) fn is_protected_read_only(&self) -> bool {
        self.protected_access == Some(FilesystemPlanAccess::ReadOnly)
    }

    pub(crate) const fn kind(&self) -> MissingFilesystemTargetKind {
        self.kind
    }
}

impl TargetOrigins {
    fn merge(&mut self, other: Self) {
        self.scope |= other.scope;
        self.unmatched_grant &= other.unmatched_grant;
        self.platform_default |= other.platform_default;
        self.read_only |= other.read_only;
        self.glob |= other.glob;
        self.protected |= other.protected;
    }
}

fn combine_local_decisions(
    left: FilesystemDecision,
    right: FilesystemDecision,
) -> Result<FilesystemDecision, FilesystemPlanError> {
    match (left.as_access_mode(), right.as_access_mode()) {
        (Some(left), Some(right)) => Ok(left.most_restrictive(right).into()),
        _ => Err(FilesystemPlanError::ExternalOwnership),
    }
}

/// System directories for the standard runtime. The normal Windows
/// token and OS DACLs still apply. Never provision grants on these trees.
#[allow(unsafe_code)]
pub fn windows_runtime_roots() -> Vec<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: the length bounds the writable UTF-16 buffer. On failure or
    // truncation, do not classify any extra path as a platform root.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Vec::new();
    }
    let system = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]));
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesCommon, FOLDERID_ProgramFilesCommonX86,
        FOLDERID_ProgramFilesX86,
    };
    let mut paths = [
        "System32",
        "SysWOW64",
        "Microsoft.NET",
        "Fonts",
        "WinSxS",
        "Globalization",
        "SystemResources",
    ]
    .map(|name| system.join(name))
    .to_vec();
    for id in [
        &FOLDERID_ProgramFiles,
        &FOLDERID_ProgramFilesX86,
        &FOLDERID_ProgramFilesCommon,
        &FOLDERID_ProgramFilesCommonX86,
    ] {
        if let Ok(path) = crate::setup::state_path::known_directory(id)
            && path.is_absolute()
            && path.parent().is_some()
            && !paths.iter().any(|p| paths_equal(p, &path))
        {
            paths.push(path);
        }
    }
    paths
}

fn is_windows_platform_default_read_root(selector: &PathSelector, path: &Path) -> bool {
    if !selector.is_runtime_scope() {
        return false;
    }
    windows_runtime_roots()
        .iter()
        .any(|root| paths_equal(path, root))
}

fn nearest_existing_ancestor(
    path: &Path,
    required_root: Option<&Path>,
    container: bool,
) -> Result<ValidatedPath, FilesystemPlanError> {
    let mut candidate = path.parent();
    while let Some(parent) = candidate {
        if required_root.is_some_and(|root| !is_within(parent, root)) {
            break;
        }
        match fs::symlink_metadata(parent) {
            Ok(_) if container => {
                return ValidatedPath::open_for_container(parent).map_err(Into::into);
            }
            Ok(_) => return ValidatedPath::open_for_acl(parent).map_err(Into::into),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                candidate = parent.parent();
            }
            Err(source) => {
                return Err(FilesystemPlanError::Metadata {
                    path: parent.to_path_buf(),
                    source,
                });
            }
        }
    }
    Err(FilesystemPlanError::MissingTargetWithoutAnchor {
        path: path.to_path_buf(),
    })
}

fn scan_glob(
    scan: &GlobScan<'_>,
    maximum_depth: Option<usize>,
) -> Result<Vec<PathBuf>, FilesystemPlanError> {
    let root = &scan.root;
    let mut ids = Vec::new();
    let root_metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(FilesystemPlanError::Metadata {
                path: root.to_path_buf(),
                source,
            });
        }
    };
    let mut stack = vec![(root.to_path_buf(), root_metadata, 0usize)];
    let mut matches = BTreeMap::new();
    while let Some((path, metadata, depth)) = stack.pop() {
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(FilesystemPlanError::GlobReparsePoint { path });
        }
        scan.matching_indices(&path, &mut ids);
        if !ids.is_empty() {
            matches
                .entry(NativePathKey::new(&path))
                .or_insert_with(|| path.clone());
        }
        if !metadata.is_dir() || maximum_depth.is_some_and(|maximum| depth >= maximum) {
            continue;
        }
        let entries = fs::read_dir(&path).map_err(|source| FilesystemPlanError::GlobScan {
            path: path.clone(),
            source,
        })?;
        let mut children = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| FilesystemPlanError::GlobScan {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let metadata =
                fs::symlink_metadata(&child).map_err(|source| FilesystemPlanError::Metadata {
                    path: child.clone(),
                    source,
                })?;
            children.push((NativePathKey::new(&child), child, metadata));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        stack.extend(
            children
                .into_iter()
                .rev()
                .map(|(_, path, metadata)| (path, metadata, depth + 1)),
        );
    }
    Ok(matches.into_values().collect())
}

fn profile_digest(
    targets: &[FilesystemPlanTarget],
    missing: &[MissingFilesystemTarget],
    for_package: bool,
) -> String {
    let mut records = Vec::new();
    for target in targets {
        records.push((
            access_digest_tag(target.access),
            canonical_path_units(target.path.final_path()),
            Vec::new(),
        ));
        if target.origins.read_only {
            records.push((
                if for_package { 10 } else { 4 },
                canonical_path_units(target.path.final_path()),
                Vec::new(),
            ));
        }
        if target.origins.glob {
            records.push((
                5,
                canonical_path_units(target.path.final_path()),
                Vec::new(),
            ));
        }
        if target.origins.protected {
            records.push((
                6,
                canonical_path_units(target.path.final_path()),
                Vec::new(),
            ));
        }
    }
    for target in missing {
        // Package identity follows the declared protected path and its effective access.
        // The native ACL journal separately retains its missing-path anchor and creation state.
        if for_package && let Some(access) = target.protected_access {
            let path = canonical_path_units(&target.path);
            records.push((access_digest_tag(access), path.clone(), Vec::new()));
            records.push((6, path, Vec::new()));
            continue;
        }
        records.push((
            missing_digest_tag(target.kind),
            canonical_path_units(&target.path),
            target
                .anchor
                .as_ref()
                .map(|anchor| canonical_path_units(anchor.final_path()))
                .unwrap_or_default(),
        ));
    }
    digest_records(records, for_package)
}

/// JSON journals recorded the profile digest but not the package digest.
/// Reconstruct only the old read-only project plus System32 policy. The
/// caller must match the profile in the journal before using the package.
pub(super) fn legacy_read_digests(root: &Path) -> Option<(String, String)> {
    let system = windows_runtime_roots()
        .into_iter()
        .find(|p| p.ends_with("System32"))?;
    let records = vec![
        (
            access_digest_tag(FilesystemPlanAccess::ReadRoot),
            canonical_path_units(root),
            vec![],
        ),
        (
            access_digest_tag(FilesystemPlanAccess::PlatformReadRoot),
            canonical_path_units(&system),
            vec![],
        ),
    ];
    Some((
        digest_records(records.clone(), false),
        digest_records(records, true),
    ))
}

fn digest_records(mut records: Vec<(u8, Vec<u16>, Vec<u16>)>, for_package: bool) -> String {
    records.sort();
    records.dedup();
    let mut digest = Sha256::new();
    if for_package {
        digest.update(b"cageforge-windows-appcontainer-policy-v1\0");
    } else {
        digest.update(b"cageforge-windows-filesystem-profile-v1\0");
    }
    for (kind, path, anchor) in records {
        digest.update([kind]);
        update_units(&mut digest, &path);
        update_units(&mut digest, &anchor);
    }
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

const fn access_digest_tag(access: FilesystemPlanAccess) -> u8 {
    match access {
        FilesystemPlanAccess::ReadRoot => 0,
        FilesystemPlanAccess::WriteRoot => 1,
        FilesystemPlanAccess::ReadOnly => 2,
        FilesystemPlanAccess::Deny => 3,
        FilesystemPlanAccess::PlatformReadRoot => 4,
    }
}

const fn missing_digest_tag(kind: MissingFilesystemTargetKind) -> u8 {
    match kind {
        MissingFilesystemTargetKind::SkippedScope => 7,
        MissingFilesystemTargetKind::ReadOnly => 8,
        MissingFilesystemTargetKind::Protected => 9,
    }
}

fn canonical_path_units(path: &Path) -> Vec<u16> {
    let normalized = normalize_lexical_path(path);
    let units = normalized.as_os_str().encode_wide().collect::<Vec<_>>();
    match String::from_utf16(&units) {
        Ok(value) => value.to_lowercase().encode_utf16().collect(),
        Err(_) => units,
    }
}

fn update_units(digest: &mut Sha256, units: &[u16]) {
    digest.update((units.len() as u64).to_le_bytes());
    for unit in units {
        digest.update(unit.to_le_bytes());
    }
}

fn pattern_is_recursive(pattern: &PathPattern) -> bool {
    pattern
        .as_str()
        .split(['/', '\\'])
        .any(|component| component == "**")
}

fn is_complete_volume_root(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::Prefix(_)))
        && matches!(components.next(), Some(Component::RootDir))
        && components.next().is_none()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use cageforge_backend_api::{
        BackendCapabilities, BackendCapability, BackendIdentity, BackendRequest, SandboxBackend,
    };
    use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec};
    use cageforge_path::paths_equal;
    use cageforge_policy::{
        Access, FilesystemDecision, FilesystemPolicy, FilesystemRule, NetworkPolicy,
        PathResolutionContext, PathSelector, SandboxPolicy,
    };
    use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
    use pretty_assertions::{assert_eq, assert_ne};

    use super::{
        ContainerScopes, FilesystemPlan, FilesystemPlanAccess, FilesystemPlanError,
        combine_local_decisions,
    };

    struct TestBackend {
        identity: BackendIdentity,
        capabilities: BackendCapabilities,
    }

    impl TestBackend {
        fn new() -> Self {
            Self {
                identity: BackendIdentity::new(),
                capabilities: BackendCapabilities::from_capabilities([
                    BackendCapability::CommandExecution,
                    BackendCapability::WorkingDirectory,
                    BackendCapability::StdioInherit,
                    BackendCapability::StdioNull,
                    BackendCapability::StdioPipe,
                    BackendCapability::TimeoutBackendDefault,
                    BackendCapability::FilesystemRestricted,
                    BackendCapability::FilesystemScopes,
                    BackendCapability::FilesystemAbsoluteScopes,
                    BackendCapability::FilesystemWorkspaceScopes,
                    BackendCapability::FilesystemRuntimeScopes,
                    BackendCapability::FilesystemGlobs,
                    BackendCapability::FilesystemGlobScanDepth,
                    BackendCapability::FilesystemReadOnlySubpaths,
                    BackendCapability::FilesystemMissingPathBehavior,
                    BackendCapability::FilesystemProtectedPaths,
                    BackendCapability::NetworkDisabled,
                    BackendCapability::EnvironmentAll,
                ]),
            }
        }
    }

    impl SandboxBackend for TestBackend {
        fn identity(&self) -> &BackendIdentity {
            &self.identity
        }

        fn capabilities(&self) -> BackendCapabilities {
            self.capabilities.clone()
        }
    }

    #[test]
    fn native_alias_decisions_merge_most_restrictively() {
        assert_eq!(
            combine_local_decisions(FilesystemDecision::Write, FilesystemDecision::Read)
                .expect("local decisions"),
            FilesystemDecision::Read
        );
        assert_eq!(
            combine_local_decisions(FilesystemDecision::Write, FilesystemDecision::Deny)
                .expect("local decisions"),
            FilesystemDecision::Deny
        );
    }

    #[test]
    fn native_alias_decision_rejects_external_ownership() {
        assert!(matches!(
            combine_local_decisions(
                FilesystemDecision::Read,
                FilesystemDecision::ExternallyEnforced
            ),
            Err(FilesystemPlanError::ExternalOwnership)
        ));
    }

    #[test]
    fn intersecting_file_and_directory_grants_do_not_create_inherited_denies() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        let work = temp.path().join("work");
        let parent = temp.path().join("shared");
        for dir in [&runtime, &work, &parent] {
            std::fs::create_dir(dir).unwrap();
        }
        let file = parent.join("file");
        std::fs::write(&file, b"data").unwrap();
        let policy = |path, access| {
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(absolute(&work), Access::Read),
                FilesystemRule::new(absolute(path), access),
            ])
        };
        let modes = [Access::Deny, Access::Read, Access::ReadWrite];
        for outer in modes {
            for inner in modes {
                let folder = policy(&parent, outer);
                let leaf = policy(&file, inner);
                let expected = match outer.most_restrictive(inner) {
                    Access::ReadWrite => Some(FilesystemPlanAccess::WriteRoot),
                    Access::Read => Some(FilesystemPlanAccess::ReadRoot),
                    Access::Deny if inner == Access::Deny => Some(FilesystemPlanAccess::Deny),
                    Access::Deny => None,
                };
                for (request, limit) in [(&folder, &leaf), (&leaf, &folder)] {
                    for cache in [None, Some(&ContainerScopes::default())] {
                        let plan = lower(&work, &runtime, request.clone(), limit.clone(), cache);
                        assert_eq!(
                            target_access(&plan, &parent),
                            (outer == Access::Deny).then_some(FilesystemPlanAccess::Deny)
                        );
                        assert_eq!(target_access(&plan, &file), expected);
                        assert!(plan.missing_targets().is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn filesystem_plan_consumes_ceiling_deny_layer() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        let secret = workspace.join("secret.txt");
        std::fs::create_dir_all(&minimal).expect("minimal directory");
        std::fs::create_dir_all(&workspace).expect("workspace directory");
        std::fs::write(&secret, b"secret").expect("secret fixture");
        let requested = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
        ]);
        let ceiling = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
            FilesystemRule::new(absolute(&secret), Access::Deny),
        ]);

        let plan = plan(&workspace, &minimal, requested, ceiling);

        assert_eq!(
            target_access(&plan, &secret),
            Some(FilesystemPlanAccess::Deny)
        );
    }

    #[test]
    fn only_offline_can_reuse_a_read_tree_beside_a_denied_directory() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        let project = temp.path().join("project");
        let sibling = temp.path().join("sibling");
        let nested = project.join("private");
        let file = sibling.join("file.txt");
        for path in [&runtime, &project, &sibling, &nested] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(&file, b"private").unwrap();
        let lower = |deny: &Path| {
            let rules = FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(absolute(&project), Access::Read),
                FilesystemRule::new(absolute(deny), Access::Deny),
            ]);
            plan(&project, &runtime, rules.clone(), rules)
        };
        let isolated = lower(&sibling);
        assert_eq!(
            target_access(&isolated, &sibling),
            Some(FilesystemPlanAccess::Deny)
        );
        // The synthetic runtime is an ordinary read directory in this fixture.
        assert_eq!(isolated.read_packages(true).count(), 2);
        assert_eq!(isolated.read_packages(false).count(), 0);
        assert_eq!(lower(&nested).read_packages(true).count(), 0);
        assert_eq!(lower(&file).read_packages(true).count(), 0);
    }

    #[test]
    fn filesystem_profile_digest_ignores_declaration_order() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        std::fs::create_dir_all(&minimal).expect("minimal directory");
        std::fs::create_dir_all(&workspace).expect("workspace directory");
        let first = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
        ]);
        let second = FilesystemPolicy::restricted([
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
        ]);

        let first = plan(&workspace, &minimal, first.clone(), first);
        let second = plan(&workspace, &minimal, second.clone(), second);

        assert_eq!(first.profile_sha256(), second.profile_sha256());
    }

    #[test]
    fn package_identity_preserves_protected_policy_across_materialization() {
        let temporary = tempfile::tempdir().unwrap();
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        let path = workspace.join(".profile-guard");
        std::fs::create_dir(&minimal).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        let rules = [
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
        ];
        let base = FilesystemPolicy::restricted(rules.clone());
        let protected = base
            .clone()
            .with_additional_protected_relative_path(".profile-guard")
            .unwrap();
        let lower =
            |policy: &FilesystemPolicy| plan(&workspace, &minimal, policy.clone(), policy.clone());
        let absent = lower(&protected);
        assert_ne!(
            absent.package_policy_sha256(),
            lower(&base).package_policy_sha256()
        );
        std::fs::create_dir(&path).unwrap();
        let present = lower(&protected);
        assert_eq!(
            absent.package_policy_sha256(),
            present.package_policy_sha256()
        );
        assert_ne!(absent.profile_sha256(), present.profile_sha256());
        let denied = FilesystemPolicy::restricted(
            rules
                .into_iter()
                .chain([FilesystemRule::new(absolute(&path), Access::Deny)]),
        )
        .with_additional_protected_relative_path(".profile-guard")
        .unwrap();
        assert_ne!(
            present.package_policy_sha256(),
            lower(&denied).package_policy_sha256()
        );
    }

    #[test]
    fn filesystem_profile_digest_changes_with_missing_protected_obligation() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        std::fs::create_dir_all(&minimal).expect("minimal directory");
        std::fs::create_dir_all(&workspace).expect("workspace directory");
        let base = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
        ]);
        let extended = base
            .clone()
            .with_additional_protected_relative_path(".cageforge-test")
            .expect("protected path");

        let base = plan(&workspace, &minimal, base.clone(), base);
        let extended = plan(&workspace, &minimal, extended.clone(), extended);

        assert_ne!(base.profile_sha256(), extended.profile_sha256());
    }

    #[test]
    fn absolute_ceiling_keeps_the_runtime_root_on_its_system_dacl() {
        let workspace = tempfile::tempdir().unwrap();
        let system = super::windows_runtime_roots().into_iter().next().unwrap();
        let policy = |selector| {
            FilesystemPolicy::restricted([
                FilesystemRule::new(selector, Access::Read),
                FilesystemRule::new(absolute(workspace.path()), Access::Read),
            ])
        };
        let runtime = policy(PathSelector::runtime());
        let ceiling = policy(absolute(&system));
        let plan = plan(workspace.path(), &system, runtime, ceiling);
        let pin = crate::filesystem::path::ValidatedPath::open_for_acl_inspection(&system).unwrap();
        let targets: Vec<_> = plan
            .targets()
            .iter()
            .filter(|target| target.path().identity() == pin.identity())
            .map(|target| target.access())
            .collect();
        assert_eq!(targets, [FilesystemPlanAccess::PlatformReadRoot]);
        assert_eq!(
            target_access(&plan, workspace.path()),
            Some(FilesystemPlanAccess::ReadRoot)
        );
    }

    #[test]
    fn narrower_write_grant_preserves_exceptions_from_either_layer() {
        let temporary = tempfile::tempdir().unwrap();
        let minimal = temporary.path().join("minimal");
        let parent = temporary.path().join("parent");
        let child = parent.join("work");
        let locked = child.join("locked");
        let unrelated = parent.join("other");
        std::fs::create_dir(&minimal).unwrap();
        std::fs::create_dir_all(&locked).unwrap();
        let runtime = FilesystemRule::new(PathSelector::runtime(), Access::Read);
        let broad = FilesystemPolicy::restricted([
            runtime.clone(),
            FilesystemRule::new(absolute(&parent), Access::ReadWrite)
                .with_read_only_subpath(absolute(&locked))
                .unwrap()
                .with_read_only_subpath(absolute(&unrelated))
                .unwrap(),
        ]);
        let narrow = FilesystemPolicy::restricted([
            runtime,
            FilesystemRule::new(absolute(&child), Access::ReadWrite),
        ]);
        for (request, owner) in [(&broad, &narrow), (&narrow, &broad)] {
            for cache in [None, Some(&ContainerScopes::default())] {
                let plan = lower(&child, &minimal, request.clone(), owner.clone(), cache);
                assert_eq!(target_access(&plan, &parent), None);
                assert_eq!(
                    target_access(&plan, &child),
                    Some(FilesystemPlanAccess::WriteRoot)
                );
                assert_eq!(
                    target_access(&plan, &locked),
                    Some(FilesystemPlanAccess::ReadOnly)
                );
                assert!(
                    !plan
                        .missing
                        .iter()
                        .any(|target| paths_equal(&target.path, &unrelated))
                );
            }
        }
    }

    #[test]
    fn writable_child_remains_distinct_below_read_only_parent() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        let read_only = workspace.join("read-only");
        let writable = read_only.join("writable");
        std::fs::create_dir_all(&minimal).expect("minimal directory");
        std::fs::create_dir_all(&writable).expect("nested writable directory");
        let workspace_rule = FilesystemRule::new(absolute(&workspace), Access::ReadWrite)
            .with_read_only_subpath(absolute(&read_only))
            .expect("read-only carve-out");
        let policy = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            workspace_rule,
            FilesystemRule::new(absolute(&writable), Access::ReadWrite),
        ]);

        let plan = plan(&workspace, &minimal, policy.clone(), policy);

        assert_eq!(
            target_access(&plan, &workspace),
            Some(FilesystemPlanAccess::WriteRoot)
        );
        assert_eq!(
            target_access(&plan, &read_only),
            Some(FilesystemPlanAccess::ReadOnly)
        );
        assert_eq!(
            target_access(&plan, &writable),
            Some(FilesystemPlanAccess::WriteRoot)
        );
    }

    #[test]
    fn complex_nested_glob_is_expanded_into_denied_windows_targets() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let minimal = temporary.path().join("minimal");
        let workspace = temporary.path().join("workspace");
        let denied = workspace.join("Artifacts/deep/private/a7.json");
        let allowed = workspace.join("Artifacts/deep/public/a7.json");
        std::fs::create_dir_all(&minimal).expect("minimal directory");
        std::fs::create_dir_all(denied.parent().expect("denied parent")).expect("denied tree");
        std::fs::create_dir_all(allowed.parent().expect("allowed parent")).expect("allowed tree");
        std::fs::write(&denied, b"denied").expect("denied fixture");
        std::fs::write(&allowed, b"allowed").expect("allowed fixture");
        let policy = FilesystemPolicy::restricted([
            FilesystemRule::new(PathSelector::runtime(), Access::Read),
            FilesystemRule::new(absolute(&workspace), Access::ReadWrite),
            FilesystemRule::workspace_glob(
                "Artifacts/**/{private,{secret,内部}}/[a-c][0-9].{json,toml}",
                Access::Deny,
            )
            .expect("nested alternate glob"),
        ]);

        let plan = plan(&workspace, &minimal, policy.clone(), policy);

        assert_eq!(
            target_access(&plan, &denied),
            Some(FilesystemPlanAccess::Deny)
        );
        assert_eq!(
            target_access(&plan, &allowed),
            None,
            "a non-matching file must remain covered by the workspace root, not a deny target"
        );
    }

    fn plan(
        workspace: &Path,
        minimal: &Path,
        requested_filesystem: FilesystemPolicy,
        ceiling_filesystem: FilesystemPolicy,
    ) -> FilesystemPlan {
        lower(
            workspace,
            minimal,
            requested_filesystem,
            ceiling_filesystem,
            None,
        )
    }

    #[test]
    fn container_scope_cache_is_bound_to_one_composed_policy() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let runtime = dir.path().join("runtime");
        let shared = workspace.join("input.txt");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        std::fs::write(&shared, "input").unwrap();
        let policy = |access| {
            FilesystemPolicy::restricted([
                FilesystemRule::new(PathSelector::runtime(), Access::Read),
                FilesystemRule::new(absolute(&workspace), Access::Read),
                FilesystemRule::new(absolute(&shared), access),
            ])
        };
        let cache = ContainerScopes::default();
        let prepare = |access| {
            lower(
                &workspace,
                &runtime,
                policy(Access::Read),
                policy(access),
                Some(&cache),
            )
        };
        let first = prepare(Access::Read);
        assert!(cache.0.get().unwrap().1.contains_key(shared.as_os_str()));
        assert_eq!(
            target_access(&first, &shared),
            Some(FilesystemPlanAccess::ReadRoot)
        );
        drop(first);
        let second = prepare(Access::Deny);
        assert_eq!(
            target_access(&second, &shared),
            Some(FilesystemPlanAccess::Deny)
        );
    }

    fn lower(
        workspace: &Path,
        minimal: &Path,
        requested_filesystem: FilesystemPolicy,
        ceiling_filesystem: FilesystemPolicy,
        cache: Option<&ContainerScopes>,
    ) -> FilesystemPlan {
        let environment = EnvironmentSpec::inherit_all();
        let requested = SandboxPolicy::new(requested_filesystem, NetworkPolicy::disabled());
        let ceiling = PolicyCeiling::new(
            SandboxPolicy::new(ceiling_filesystem, NetworkPolicy::disabled()),
            environment.clone(),
        );
        let effective = compose(CompositionRequest::new(&requested, &environment, &ceiling))
            .expect("compose policies");
        let command = CommandRequest::new(CommandSpec::new("cmd.exe").expect("command"))
            .with_working_directory(workspace)
            .expect("working directory")
            .with_environment(environment);
        let context = PathResolutionContext::new()
            .with_workspace_root(workspace)
            .expect("workspace root")
            .with_minimal_path(minimal)
            .expect("minimal path")
            .with_current_directory(workspace)
            .expect("current directory");
        let backend = TestBackend::new();
        let prepared = BackendRequest::new(&command, &effective)
            .prepare_for(&backend, &context)
            .expect("prepare backend request");
        match cache {
            Some(cache) => FilesystemPlan::for_container(&backend, &prepared, Some(cache)),
            None => FilesystemPlan::lower(&backend, &prepared),
        }
        .expect("lower filesystem plan")
    }

    fn target_access(plan: &FilesystemPlan, path: &Path) -> Option<FilesystemPlanAccess> {
        let validated = crate::filesystem::path::ValidatedPath::open_for_acl(path)
            .expect("validated assertion path");
        plan.targets()
            .iter()
            .find(|target| paths_equal(target.path().final_path(), validated.final_path()))
            .map(|target| target.access())
    }

    fn absolute(path: &Path) -> PathSelector {
        PathSelector::absolute(PathBuf::from(path)).expect("absolute selector")
    }
}
