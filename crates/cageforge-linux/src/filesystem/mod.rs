// SPDX-License-Identifier: Apache-2.0

//! Linux filesystem policy lowering into a Bubblewrap mount overlay.

mod glob;
mod pins;
pub(super) mod protected_create;
pub(super) mod synthetic;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cageforge_backend_api::{BackendCapability, PreparedBackendRequest};
use cageforge_path::{is_within, normalize_lexical_path};
use cageforge_policy::{
    Access, FilesystemDecision, FilesystemMode, FilesystemTarget, MissingPathBehavior,
};
use cageforge_policy_compose::{EffectiveFilesystemLayer, EffectiveSandbox};

use self::synthetic::{SetupLock, SyntheticMountTarget};
use crate::backend::{IN_SANDBOX_HELPER_PATH, LinuxBackend};
use crate::error::{
    BubblewrapFlag, FilesystemLoweringError, FilesystemMetadataOperation, LinuxBackendError,
    PolicyLoweringExpectation,
};
use crate::network::IN_SANDBOX_GATEWAY_SOCKET;

const FD_FLAGS: [&str; 3] = [
    BubblewrapFlag::BindFd.as_str(),
    BubblewrapFlag::ReadOnlyBindFd.as_str(),
    BubblewrapFlag::ReadOnlyBindData.as_str(),
];

const PRIVATE_RUNTIME_ROOT: &str = "/dev/.cageforge-runtime";

struct LayerMountCollector<'scope, 'request> {
    backend: &'scope LinuxBackend,
    prepared: &'scope PreparedBackendRequest<'request, LinuxBackend>,
    context: &'scope cageforge_policy_compose::EffectivePathContext,
    mounts: &'scope mut BTreeMap<PathBuf, Mount>,
    protected_paths: &'scope mut BTreeSet<PathBuf>,
}

#[derive(Default)]
struct MaskPlan {
    virtual_parents: BTreeSet<PathBuf>,
    pending_seals: Vec<PathBuf>,
}

struct MaskTargets {
    directories: Vec<PathBuf>,
    has_files: bool,
    traversable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mount {
    Read,
    Write,
    ReadOnly,
    Deny,
}

#[derive(Debug)]
pub(crate) struct FilesystemPlan {
    pub(crate) args: Vec<OsString>,
    pub(crate) preserved_files: Vec<File>,
    mask_pins: pins::MaskPins,
    synthetic_targets: Vec<SyntheticMountTarget>,
    protected_create_paths: Vec<PathBuf>,
}

impl<'scope, 'request> LayerMountCollector<'scope, 'request> {
    fn new(
        backend: &'scope LinuxBackend,
        prepared: &'scope PreparedBackendRequest<'request, LinuxBackend>,
        context: &'scope cageforge_policy_compose::EffectivePathContext,
        mounts: &'scope mut BTreeMap<PathBuf, Mount>,
        protected_paths: &'scope mut BTreeSet<PathBuf>,
    ) -> Self {
        Self {
            backend,
            prepared,
            context,
            mounts,
            protected_paths,
        }
    }

    fn collect(&mut self, layer: EffectiveFilesystemLayer<'_>) -> Result<(), LinuxBackendError> {
        self.protected_paths
            .extend(layer.protected_relative_paths().iter().cloned());
        for rule in layer.entries() {
            match rule.target() {
                FilesystemTarget::Scope(selector) => {
                    for path in self.context.resolve(selector) {
                        add_scope_mount(
                            self.backend,
                            self.prepared,
                            &path,
                            rule.missing_path_behavior(),
                            self.mounts,
                        )?;
                        for subpath in rule.read_only_subpaths() {
                            for subpath in self.context.resolve(subpath) {
                                if is_within(&subpath, &path) {
                                    add_read_only_path(
                                        self.backend,
                                        self.prepared,
                                        &subpath,
                                        self.mounts,
                                    )?;
                                }
                            }
                        }
                    }
                }
                FilesystemTarget::Glob(_) => {}
            }
        }
        Ok(())
    }
}

impl Mount {
    fn is_bind(self) -> bool {
        matches!(self, Self::Read | Self::Write)
    }

    fn is_mask(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Deny)
    }

    fn access(self) -> Access {
        match self {
            Self::Read | Self::ReadOnly | Self::Deny => Access::Read,
            Self::Write => Access::ReadWrite,
        }
    }

    fn effective_bind_access(self) -> Option<Access> {
        match self {
            Self::Read | Self::ReadOnly => Some(Access::Read),
            Self::Write => Some(Access::ReadWrite),
            Self::Deny => None,
        }
    }
}

impl FilesystemPlan {
    pub(crate) fn verify_masks(&self) -> Result<(), LinuxBackendError> {
        self.mask_pins.verify()
    }

    pub(crate) fn take_descriptor_files(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.preserved_files)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub(crate) fn remap_descriptor_arguments(
        args: &mut [OsString],
        descriptors: &BTreeMap<RawFd, RawFd>,
    ) -> Result<(), LinuxBackendError> {
        for index in 1..args.len() {
            if !args[index - 1]
                .to_str()
                .is_some_and(|flag| FD_FLAGS.contains(&flag))
            {
                continue;
            }
            let descriptor = args[index]
                .to_str()
                .and_then(|argument| argument.parse::<RawFd>().ok())
                .ok_or_else(|| LinuxBackendError::FilesystemLoweringFailed {
                    path: PathBuf::from("/proc/self/fd"),
                    source: FilesystemLoweringError::UnretainedMountDescriptor { descriptor: -1 },
                })?;
            let mapped = descriptors.get(&descriptor).copied().ok_or_else(|| {
                LinuxBackendError::FilesystemLoweringFailed {
                    path: PathBuf::from("/proc/self/fd"),
                    source: FilesystemLoweringError::UnretainedMountDescriptor { descriptor },
                }
            })?;
            args[index] = mapped.to_string().into();
        }
        Ok(())
    }

    pub(crate) fn take_synthetic_targets(&mut self) -> Vec<SyntheticMountTarget> {
        std::mem::take(&mut self.synthetic_targets)
    }

    pub(crate) fn take_protected_create_paths(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.protected_create_paths)
    }
}

fn nearest_mount(path: &Path, mounts: &BTreeMap<PathBuf, Mount>) -> Option<Mount> {
    path.ancestors()
        .skip(1)
        .find_map(|ancestor| mounts.get(ancestor).copied())
}

fn is_redundant_bind(path: &Path, mount: Mount, mounts: &BTreeMap<PathBuf, Mount>) -> bool {
    // Even identical write grants need a mount boundary to prevent rename.
    if mount == Mount::Write {
        return false;
    }
    let Some(access) = mount.effective_bind_access() else {
        return false;
    };

    nearest_mount(path, mounts).and_then(Mount::effective_bind_access) == Some(access)
}

pub(crate) fn lower<'a>(
    backend: &LinuxBackend,
    prepared: &PreparedBackendRequest<'a, LinuxBackend>,
    sandbox: &EffectiveSandbox,
    gateway_mount: Option<&File>,
) -> Result<FilesystemPlan, LinuxBackendError> {
    let mode = sandbox.filesystem().requirements().mode();
    if mode == FilesystemMode::External {
        return Err(LinuxBackendError::UnsupportedCapability {
            capability: BackendCapability::FilesystemExternal,
        });
    }
    if mode == FilesystemMode::Unrestricted {
        let setup_lock = SetupLock::acquire()?;
        drop(setup_lock);
        let mut args = Vec::new();
        let mut preserved_files = Vec::new();
        add_bind(
            &mut args,
            Path::new("/"),
            Access::ReadWrite,
            None,
            &mut preserved_files,
        )?;
        append_dev(&mut args, true);
        append_shared_state_mask(&mut args);
        append_private_runtime(
            &mut args,
            backend.hardening_helper_file(),
            gateway_mount,
            &mut preserved_files,
        )?;
        return Ok(FilesystemPlan {
            args,
            preserved_files,
            mask_pins: pins::MaskPins::default(),
            synthetic_targets: Vec::new(),
            protected_create_paths: Vec::new(),
        });
    }

    let context = prepared.path_context(backend)?;
    let lowering = prepared.filesystem_lowering(backend)?;
    let mut mounts = BTreeMap::<PathBuf, Mount>::new();
    let mut protected_paths = BTreeSet::new();
    for layer in lowering.layers() {
        LayerMountCollector::new(
            backend,
            prepared,
            context,
            &mut mounts,
            &mut protected_paths,
        )
        .collect(layer)?;
    }
    let scans = lowering.glob_scans(context);
    if !scans.is_empty() {
        for (path, direct) in glob::expand(&scans, lowering.glob_scan_max_depth())? {
            if direct
                && prepared.filesystem_access_for_path(backend, &path)? != FilesystemDecision::Deny
            {
                return Err(LinuxBackendError::PolicyLoweringMismatch {
                    path,
                    expected: PolicyLoweringExpectation::DenyGlobMatch,
                });
            }
            insert_mount(&mut mounts, path, Mount::Deny);
        }
    }
    reject_unsafe_bind_symlinks(&mounts)?;
    let mut protected_create_paths = BTreeSet::new();
    let mut pinned_sources = apply_protected_paths(
        backend,
        prepared,
        &protected_paths,
        &mut mounts,
        &mut protected_create_paths,
    )?;
    let shared_state_root = synthetic::shared_state_root();
    reject_reserved_runtime_paths(&mounts, &shared_state_root)?;
    if mounts
        .iter()
        .any(|(path, mount)| mount.is_bind() && is_within(&shared_state_root, path))
    {
        insert_mount(&mut mounts, shared_state_root, Mount::Deny);
    }
    pins::mirror_read_denials(&mut mounts, &mut pinned_sources)?;

    let writable_roots = mounts
        .iter()
        .filter(|(_, mount)| **mount == Mount::Write)
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let mut synthetic_targets = Vec::new();
    materialize_missing_masks(&writable_roots, &mut mounts, &mut synthetic_targets)?;

    let mask_pins = pins::MaskPins::capture(&mounts)?;
    pins::anchor_nested_writes(&mut mounts, &writable_roots)?;
    let mut args = vec![BubblewrapFlag::Tmpfs.as_str().into(), "/".into()];
    let mut preserved_files = Vec::new();
    let mut masks = MaskPlan::default();
    if let Some(mount) = mounts.get(Path::new("/")).copied() {
        match mount {
            Mount::Read | Mount::Write => add_bind(
                &mut args,
                Path::new("/"),
                mount.access(),
                None,
                &mut preserved_files,
            )?,
            Mount::ReadOnly => add_bind(
                &mut args,
                Path::new("/"),
                Access::Read,
                None,
                &mut preserved_files,
            )?,
            Mount::Deny => {}
        }
    }
    append_dev(&mut args, false);

    let mut ordered_mounts = mounts
        .iter()
        .filter(|(path, _)| path.as_path() != Path::new("/"))
        .map(|(path, mount)| (path.clone(), *mount))
        .collect::<Vec<_>>();
    // BTreeMap already supplies the path tie breaker.
    ordered_mounts.sort_by_cached_key(|(path, _)| path.components().count());
    for (path, mount) in &ordered_mounts {
        // Bubblewrap 0.12 rejects mount destinations that are symlinks.  A
        // parent bind with the same effective access already carries nested
        // paths, including merged-/usr aliases such as `/bin -> /usr/bin`.
        // Avoid issuing a redundant child mount so the alias remains visible
        // without mounting over its symlink destination.
        if is_redundant_bind(path, *mount, &mounts) {
            continue;
        }
        if mount.is_bind() {
            add_bind(
                &mut args,
                path,
                mount.access(),
                pinned_sources.remove(path),
                &mut preserved_files,
            )?;
        } else {
            add_mask(
                &mut args,
                path,
                *mount,
                &writable_roots,
                &ordered_mounts,
                &mut preserved_files,
                &mut masks,
            )?;
        }
    }
    // Bubblewrap creates a file's mount point during the bind itself.
    // Seal each private tmpfs only after those binds. --remount-ro is
    // nonrecursive, so explicitly writable file mounts remain writable.
    for path in masks.pending_seals.into_iter().rev() {
        args.extend([
            BubblewrapFlag::RemountReadOnly.as_str().into(),
            path.into_os_string(),
        ]);
    }
    append_private_runtime(
        &mut args,
        backend.hardening_helper_file(),
        gateway_mount,
        &mut preserved_files,
    )?;
    Ok(FilesystemPlan {
        args,
        preserved_files,
        mask_pins,
        synthetic_targets,
        protected_create_paths: protected_create_paths.into_iter().collect(),
    })
}

fn add_scope_mount<'a>(
    backend: &LinuxBackend,
    prepared: &PreparedBackendRequest<'a, LinuxBackend>,
    path: &Path,
    missing: MissingPathBehavior,
    mounts: &mut BTreeMap<PathBuf, Mount>,
) -> Result<(), LinuxBackendError> {
    let decision = prepared.filesystem_access_for_path(backend, path)?;
    let mount = match decision {
        FilesystemDecision::Read => Mount::Read,
        FilesystemDecision::Write => Mount::Write,
        FilesystemDecision::Deny => Mount::Deny,
        FilesystemDecision::ExternallyEnforced => {
            return Err(LinuxBackendError::UnsupportedCapability {
                capability: BackendCapability::FilesystemExternal,
            });
        }
    };
    add_existing_scope(path, mount, missing, mounts)?;
    if mount == Mount::Deny
        && let Ok(canonical) = fs::canonicalize(path)
        && canonical != path
    {
        insert_mount(mounts, canonical, Mount::Deny);
    }
    Ok(())
}

fn add_existing_scope(
    path: &Path,
    mount: Mount,
    missing: MissingPathBehavior,
    mounts: &mut BTreeMap<PathBuf, Mount>,
) -> Result<(), LinuxBackendError> {
    validate_mount_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => insert_mount(mounts, path.to_path_buf(), mount),
        Err(source)
            if missing == MissingPathBehavior::Skip
                && source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(source) => {
            return Err(LinuxBackendError::FilesystemLoweringFailed {
                path: path.to_path_buf(),
                source: FilesystemLoweringError::Metadata {
                    operation: FilesystemMetadataOperation::Scope,
                    source,
                },
            });
        }
    }
    Ok(())
}

fn add_read_only_path<'a>(
    backend: &LinuxBackend,
    prepared: &PreparedBackendRequest<'a, LinuxBackend>,
    path: &Path,
    mounts: &mut BTreeMap<PathBuf, Mount>,
) -> Result<(), LinuxBackendError> {
    match prepared.filesystem_access_for_path(backend, path)? {
        FilesystemDecision::Deny => insert_mount(mounts, path.to_path_buf(), Mount::Deny),
        FilesystemDecision::Read => insert_mount(mounts, path.to_path_buf(), Mount::ReadOnly),
        FilesystemDecision::Write => {}
        FilesystemDecision::ExternallyEnforced => {
            return Err(LinuxBackendError::UnsupportedCapability {
                capability: BackendCapability::FilesystemExternal,
            });
        }
    }
    Ok(())
}

fn apply_protected_paths<'a>(
    backend: &LinuxBackend,
    prepared: &PreparedBackendRequest<'a, LinuxBackend>,
    protected_paths: &BTreeSet<PathBuf>,
    mounts: &mut BTreeMap<PathBuf, Mount>,
    protected_create_paths: &mut BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, File>, LinuxBackendError> {
    let mut writable_files = BTreeMap::new();
    let writable_roots = mounts
        .iter()
        .filter(|(_, mount)| **mount == Mount::Write)
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    for root in writable_roots {
        if let Some(file) = pins::pin_writable_file(&root)? {
            writable_files.insert(root, file);
            continue;
        }
        for protected in protected_paths {
            let path = root.join(protected);
            if let Some(symlink) = first_writable_symlink(&path, std::slice::from_ref(&root)) {
                return Err(writable_symlink_error(&path, &symlink));
            }
            if should_monitor_missing_git(&root, protected, &path) {
                protected_create_paths.insert(path);
            } else {
                add_read_only_path(backend, prepared, &path, mounts)?;
            }
        }
    }
    Ok(writable_files)
}

fn reject_unsafe_bind_symlinks(mounts: &BTreeMap<PathBuf, Mount>) -> Result<(), LinuxBackendError> {
    let writable_roots = mounts
        .iter()
        .filter(|(_, mount)| **mount == Mount::Write)
        .map(|(path, _)| path.as_path())
        .collect::<Vec<_>>();
    if writable_roots.iter().any(|root| *root == Path::new("/")) {
        return Ok(());
    }

    for (path, mount) in mounts.iter().filter(|(_, mount)| mount.is_bind()) {
        let under_writable_root = writable_roots.iter().any(|root| is_within(path, root));
        if (*mount == Mount::Write || under_writable_root)
            && let Some(symlink) = first_symlink_component(path)
        {
            return Err(LinuxBackendError::FilesystemLoweringFailed {
                path: path.clone(),
                source: FilesystemLoweringError::WritableSymlinkMount { symlink },
            });
        }
    }
    Ok(())
}

fn first_symlink_component(path: &Path) -> Option<PathBuf> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if fs::symlink_metadata(&current)
            .ok()?
            .file_type()
            .is_symlink()
        {
            return Some(current);
        }
    }
    None
}

fn should_monitor_missing_git(root: &Path, protected: &Path, path: &Path) -> bool {
    protected == Path::new(".git")
        && matches!(
            fs::symlink_metadata(path),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound
        )
        && fs::canonicalize(root)
            .unwrap_or_else(|_| root.to_path_buf())
            .ancestors()
            .skip(1)
            .any(ancestor_has_git_metadata)
}

fn ancestor_has_git_metadata(ancestor: &Path) -> bool {
    let git = ancestor.join(".git");
    let Ok(metadata) = fs::symlink_metadata(&git) else {
        return false;
    };
    if metadata.is_dir() {
        return fs::symlink_metadata(git.join("HEAD")).is_ok();
    }
    metadata.is_file()
        && fs::read_to_string(git)
            .is_ok_and(|contents| contents.trim_start().starts_with("gitdir:"))
}

fn materialize_missing_masks(
    writable_roots: &[PathBuf],
    mounts: &mut BTreeMap<PathBuf, Mount>,
    synthetic_targets: &mut Vec<SyntheticMountTarget>,
) -> Result<(), LinuxBackendError> {
    for path in mounts
        .iter()
        .filter(|(_, mount)| mount.is_mask())
        .map(|(path, _)| path)
    {
        if let Some(symlink) = first_writable_symlink(path, writable_roots) {
            return Err(writable_symlink_error(path, &symlink));
        }
    }
    let setup_lock = SetupLock::acquire()?;
    let mask_paths = mounts
        .iter()
        .filter(|(_, mount)| mount.is_mask())
        .map(|(path, mount)| (path.clone(), *mount))
        .collect::<Vec<_>>();
    let mut missing_masks = Vec::new();
    for (path, mount) in mask_paths {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                if let Some(target) = SyntheticMountTarget::join(&path, &setup_lock)? {
                    synthetic_targets.push(target);
                }
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                missing_masks.push((path, mount));
            }
            Err(source) => {
                return Err(LinuxBackendError::FilesystemLoweringFailed {
                    path,
                    source: FilesystemLoweringError::Metadata {
                        operation: FilesystemMetadataOperation::Mask,
                        source,
                    },
                });
            }
        }
    }
    for (path, mount) in missing_masks {
        let Some(first_missing) = first_missing_component(&path)? else {
            continue;
        };
        if !writable_roots
            .iter()
            .any(|root| is_within(&first_missing, root))
        {
            mounts.remove(&path);
            continue;
        }
        validate_mount_path(&first_missing)?;
        if first_missing == path {
            mounts.remove(&path);
            let target = SyntheticMountTarget::create(&first_missing, &setup_lock)?;
            insert_mount(mounts, target.path().to_path_buf(), mount);
            synthetic_targets.push(target);
        }
    }
    prune_redundant_denied_descendants(mounts);
    Ok(())
}

fn prune_redundant_denied_descendants(mounts: &mut BTreeMap<PathBuf, Mount>) {
    let denied = mounts
        .iter()
        .filter(|(_, mount)| **mount == Mount::Deny)
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    for path in denied {
        // An intervening bind exposes its own contents, including any
        // paths that still need an explicit mask inside that bind.
        if nearest_mount(&path, mounts) == Some(Mount::Deny) {
            mounts.remove(&path);
        }
    }
}

fn first_missing_component(path: &Path) -> Result<Option<PathBuf>, LinuxBackendError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(_) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(current));
            }
            Err(source) => {
                return Err(LinuxBackendError::FilesystemLoweringFailed {
                    path: current,
                    source: FilesystemLoweringError::Metadata {
                        operation: FilesystemMetadataOperation::WritableSymlinkAncestor,
                        source,
                    },
                });
            }
        }
    }
    Ok(None)
}

fn insert_mount(mounts: &mut BTreeMap<PathBuf, Mount>, path: PathBuf, mount: Mount) {
    let path = normalize_lexical_path(&path).into_owned();
    mounts
        .entry(path)
        .and_modify(|current| *current = stricter_mount(*current, mount))
        .or_insert(mount);
}

fn stricter_mount(left: Mount, right: Mount) -> Mount {
    match (left, right) {
        (Mount::Deny, _) | (_, Mount::Deny) => Mount::Deny,
        (Mount::ReadOnly, _) | (_, Mount::ReadOnly) => Mount::ReadOnly,
        (Mount::Read, _) | (_, Mount::Read) => Mount::Read,
        (Mount::Write, Mount::Write) => Mount::Write,
    }
}

fn validate_mount_path(path: &Path) -> Result<(), LinuxBackendError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::InvalidMountTarget,
        })
    } else {
        Ok(())
    }
}

fn reject_reserved_runtime_paths(
    mounts: &BTreeMap<PathBuf, Mount>,
    shared_state_root: &Path,
) -> Result<(), LinuxBackendError> {
    let runtime = Path::new(PRIVATE_RUNTIME_ROOT);
    if let Some(path) = mounts.keys().find(|path| {
        path.as_path() != Path::new("/")
            && (is_within(path, Path::new("/proc"))
                || is_within(path, runtime)
                || is_within(runtime, path.as_path())
                || is_within(path, shared_state_root))
    }) {
        return Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.clone(),
            source: FilesystemLoweringError::ReservedRuntimePath,
        });
    }
    Ok(())
}

fn append_dev(args: &mut Vec<OsString>, restore_shared_memory: bool) {
    args.extend([BubblewrapFlag::Devices.as_str().into(), "/dev".into()]);
    if restore_shared_memory {
        args.extend([
            BubblewrapFlag::BindTry.as_str().into(),
            "/dev/shm".into(),
            "/dev/shm".into(),
        ]);
    }
}

fn append_shared_state_mask(args: &mut Vec<OsString>) {
    let state = synthetic::shared_state_root();
    args.extend([
        BubblewrapFlag::Permissions.as_str().into(),
        "000".into(),
        BubblewrapFlag::Tmpfs.as_str().into(),
        state.as_os_str().into(),
        BubblewrapFlag::RemountReadOnly.as_str().into(),
        state.into_os_string(),
    ]);
}

fn append_private_runtime(
    args: &mut Vec<OsString>,
    helper: &File,
    gateway_mount: Option<&File>,
    preserved_files: &mut Vec<File>,
) -> Result<(), LinuxBackendError> {
    args.extend([
        BubblewrapFlag::Directory.as_str().into(),
        PRIVATE_RUNTIME_ROOT.into(),
    ]);
    args.extend(["--chmod".into(), "0500".into(), PRIVATE_RUNTIME_ROOT.into()]);
    add_executable_snapshot(
        args,
        helper,
        Path::new(IN_SANDBOX_HELPER_PATH),
        preserved_files,
    )?;
    if let Some(gateway_mount) = gateway_mount {
        let gateway_directory = Path::new(IN_SANDBOX_GATEWAY_SOCKET)
            .parent()
            .ok_or_else(|| LinuxBackendError::FilesystemLoweringFailed {
                path: PathBuf::from(IN_SANDBOX_GATEWAY_SOCKET),
                source: FilesystemLoweringError::GatewaySocketParentMissing,
            })?;
        args.extend([
            BubblewrapFlag::Directory.as_str().into(),
            gateway_directory.as_os_str().into(),
        ]);
        let file = gateway_mount.try_clone().map_err(|source| {
            LinuxBackendError::FilesystemLoweringFailed {
                path: PathBuf::from(IN_SANDBOX_GATEWAY_SOCKET),
                source: FilesystemLoweringError::OpenSource { source },
            }
        })?;
        args.extend([
            BubblewrapFlag::ReadOnlyBindFd.as_str().into(),
            file.as_raw_fd().to_string().into(),
            IN_SANDBOX_GATEWAY_SOCKET.into(),
        ]);
        preserved_files.push(file);
    }
    Ok(())
}

fn add_bind(
    args: &mut Vec<OsString>,
    path: &Path,
    access: Access,
    pinned: Option<File>,
    preserved_files: &mut Vec<File>,
) -> Result<(), LinuxBackendError> {
    if access == Access::Read
        && let Some(file) = pinned
    {
        return add_bind_fd(args, file, path, access, preserved_files);
    }
    if access == Access::Deny {
        return Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_owned(),
            source: FilesystemLoweringError::DenyCanonicalBind,
        });
    }
    let canonical =
        fs::canonicalize(path).map_err(|source| LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::Canonicalize { source },
        })?;
    if canonical == path {
        let file = match pinned {
            Some(file) => file,
            None => open_mount_source(path)?,
        };
        add_bind_fd(args, file, path, access, preserved_files)
    } else if access == Access::ReadWrite {
        Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_owned(),
            source: FilesystemLoweringError::WritableSymlinkMount {
                symlink: first_symlink_component(path).unwrap_or_else(|| path.to_owned()),
            },
        })
    } else {
        // The caller has already rejected writable symlink paths.  For a
        // read-only alias that is not covered by an ancestor bind, use the
        // canonical source explicitly; Bubblewrap validates the destination
        // and will fail closed if the layout cannot be constructed safely.
        args.extend([
            BubblewrapFlag::ReadOnlyBind.as_str().into(),
            canonical.into_os_string(),
            path.as_os_str().into(),
        ]);
        Ok(())
    }
}

fn add_bind_fd(
    args: &mut Vec<OsString>,
    file: File,
    destination: &Path,
    access: Access,
    preserved_files: &mut Vec<File>,
) -> Result<(), LinuxBackendError> {
    let descriptor = file.as_raw_fd();
    args.extend([
        match access {
            Access::Read => BubblewrapFlag::ReadOnlyBindFd.as_str().into(),
            Access::ReadWrite => BubblewrapFlag::BindFd.as_str().into(),
            Access::Deny => {
                return Err(LinuxBackendError::FilesystemLoweringFailed {
                    path: destination.to_path_buf(),
                    source: FilesystemLoweringError::DenyDescriptorBind,
                });
            }
        },
        descriptor.to_string().into(),
        destination.as_os_str().into(),
    ]);
    preserved_files.push(file);
    Ok(())
}

fn add_executable_snapshot(
    args: &mut Vec<OsString>,
    source: &File,
    destination: &Path,
    preserved_files: &mut Vec<File>,
) -> Result<(), LinuxBackendError> {
    let file = File::open(format!("/proc/self/fd/{}", source.as_raw_fd())).map_err(|source| {
        LinuxBackendError::FilesystemLoweringFailed {
            path: destination.to_path_buf(),
            source: FilesystemLoweringError::OpenExecutableSnapshot { source },
        }
    })?;
    let descriptor = file.as_raw_fd();
    args.extend([
        BubblewrapFlag::Permissions.as_str().into(),
        "0500".into(),
        BubblewrapFlag::ReadOnlyBindData.as_str().into(),
        descriptor.to_string().into(),
        destination.as_os_str().into(),
    ]);
    preserved_files.push(file);
    Ok(())
}

fn open_mount_source(path: &Path) -> Result<File, LinuxBackendError> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::SourceContainsNul,
        }
    })?;
    #[allow(unsafe_code)]
    let descriptor = unsafe { libc::open(path_bytes.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if descriptor < 0 {
        return Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::OpenSource {
                source: std::io::Error::last_os_error(),
            },
        });
    }
    #[allow(unsafe_code)]
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn add_mask(
    args: &mut Vec<OsString>,
    path: &Path,
    mount: Mount,
    writable_roots: &[PathBuf],
    ordered_mounts: &[(PathBuf, Mount)],
    preserved_files: &mut Vec<File>,
    masks: &mut MaskPlan,
) -> Result<(), LinuxBackendError> {
    if path == Path::new("/") {
        return Err(LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::RootCannotBeMasked,
        });
    }
    if let Some(symlink) = first_writable_symlink(path, writable_roots) {
        return Err(writable_symlink_error(path, &symlink));
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            let Some(first_missing) = first_missing_component(path)? else {
                return Err(LinuxBackendError::FilesystemLoweringFailed {
                    path: path.to_path_buf(),
                    source: FilesystemLoweringError::Metadata {
                        operation: FilesystemMetadataOperation::Mask,
                        source,
                    },
                });
            };
            append_missing_mount_parent_dirs(
                args,
                path,
                &first_missing,
                &mut masks.virtual_parents,
            );
            return add_empty_mask_file(
                args,
                path,
                if mount == Mount::ReadOnly {
                    "0500"
                } else {
                    "000"
                },
                preserved_files,
            );
        }
        Err(source) => {
            return Err(LinuxBackendError::FilesystemLoweringFailed {
                path: path.to_path_buf(),
                source: FilesystemLoweringError::Metadata {
                    operation: FilesystemMetadataOperation::Mask,
                    source,
                },
            });
        }
    };
    if metadata.file_type().is_symlink() && mount == Mount::Deny {
        return Ok(());
    }
    if mount == Mount::ReadOnly {
        add_bind(args, path, Access::Read, None, preserved_files)?;
    } else if metadata.is_dir() {
        let targets = descendant_mount_targets(path, ordered_mounts)?;
        args.extend([
            BubblewrapFlag::Permissions.as_str().into(),
            if targets.traversable { "111" } else { "000" }.into(),
            BubblewrapFlag::Tmpfs.as_str().into(),
            path.as_os_str().into(),
        ]);
        for target in targets.directories {
            args.extend([
                BubblewrapFlag::Permissions.as_str().into(),
                "111".into(),
                BubblewrapFlag::Directory.as_str().into(),
                target.into_os_string(),
            ]);
        }
        if targets.has_files {
            masks.pending_seals.push(path.to_path_buf());
        } else {
            args.extend([
                BubblewrapFlag::RemountReadOnly.as_str().into(),
                path.as_os_str().into(),
            ]);
        }
    } else {
        add_empty_mask_file(args, path, "000", preserved_files)?;
    }
    Ok(())
}

fn add_empty_mask_file(
    args: &mut Vec<OsString>,
    path: &Path,
    permissions: &str,
    preserved_files: &mut Vec<File>,
) -> Result<(), LinuxBackendError> {
    let file =
        File::open("/dev/null").map_err(|source| LinuxBackendError::FilesystemLoweringFailed {
            path: path.to_path_buf(),
            source: FilesystemLoweringError::EmptyMaskSource { source },
        })?;
    let descriptor = file.as_raw_fd();
    args.extend([
        BubblewrapFlag::Permissions.as_str().into(),
        permissions.into(),
        BubblewrapFlag::ReadOnlyBindData.as_str().into(),
        descriptor.to_string().into(),
        path.as_os_str().into(),
    ]);
    preserved_files.push(file);
    Ok(())
}

fn append_missing_mount_parent_dirs(
    args: &mut Vec<OsString>,
    mount_target: &Path,
    first_missing: &Path,
    virtual_mount_parent_dirs: &mut BTreeSet<PathBuf>,
) {
    let Some(parent) = mount_target.parent() else {
        return;
    };
    if !is_within(parent, first_missing) {
        return;
    }

    let Ok(relative_parent) = parent.strip_prefix(first_missing) else {
        return;
    };
    let mut directory = first_missing.to_path_buf();
    if virtual_mount_parent_dirs.insert(directory.clone()) {
        args.extend([
            BubblewrapFlag::Directory.as_str().into(),
            directory.clone().into_os_string(),
        ]);
    }
    for component in relative_parent.components() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        directory.push(part);
        if virtual_mount_parent_dirs.insert(directory.clone()) {
            args.extend([
                BubblewrapFlag::Directory.as_str().into(),
                directory.clone().into_os_string(),
            ]);
        }
    }
}

fn writable_symlink_error(path: &Path, symlink: &Path) -> LinuxBackendError {
    LinuxBackendError::FilesystemLoweringFailed {
        path: path.to_path_buf(),
        source: FilesystemLoweringError::WritableSymlink {
            symlink: symlink.to_path_buf(),
        },
    }
}

fn descendant_mount_targets(
    masked_path: &Path,
    ordered_mounts: &[(PathBuf, Mount)],
) -> Result<MaskTargets, LinuxBackendError> {
    let mut directories = BTreeSet::new();
    let mut has_files = false;
    let mut traversable = false;
    for (path, mount) in ordered_mounts
        .iter()
        .filter(|(path, _)| path != masked_path && is_within(path, masked_path))
    {
        traversable |= mount.effective_bind_access().is_some();
        let metadata =
            fs::metadata(path).map_err(|source| LinuxBackendError::FilesystemLoweringFailed {
                path: path.clone(),
                source: FilesystemLoweringError::Metadata {
                    operation: FilesystemMetadataOperation::DescendantMount,
                    source,
                },
            })?;
        let target = if metadata.is_dir() {
            path.as_path()
        } else {
            has_files = true;
            path.parent().unwrap_or(masked_path)
        };
        let mut current = target.to_path_buf();
        let mut reversed = Vec::new();
        while current != masked_path && is_within(&current, masked_path) {
            reversed.push(current.clone());
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent.to_path_buf();
        }
        directories.extend(reversed.into_iter().rev());
    }
    let mut directories = directories.into_iter().collect::<Vec<_>>();
    directories.sort_by(|left, right| {
        left.components()
            .count()
            .cmp(&right.components().count())
            .then_with(|| left.cmp(right))
    });
    Ok(MaskTargets {
        directories,
        has_files,
        traversable,
    })
}

fn first_writable_symlink(path: &Path, writable_roots: &[PathBuf]) -> Option<PathBuf> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current).ok()?;
        if metadata.file_type().is_symlink()
            && writable_roots
                .iter()
                .any(|root| is_within(&current, root) && current != *root)
        {
            return Some(current);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_nested_mount_with_same_read_access() {
        let mounts = BTreeMap::from([
            (PathBuf::from("/"), Mount::Read),
            (PathBuf::from("/bin"), Mount::Read),
        ]);

        assert!(is_redundant_bind(Path::new("/bin"), Mount::Read, &mounts));
    }

    #[test]
    fn keeps_nested_mount_when_access_is_narrowed_or_widened() {
        let read_parent = BTreeMap::from([
            (PathBuf::from("/"), Mount::Read),
            (PathBuf::from("/workspace"), Mount::Write),
        ]);
        let write_parent = BTreeMap::from([
            (PathBuf::from("/"), Mount::Write),
            (PathBuf::from("/etc"), Mount::Read),
        ]);

        assert!(!is_redundant_bind(
            Path::new("/workspace"),
            Mount::Write,
            &read_parent
        ));
        assert!(!is_redundant_bind(
            Path::new("/etc"),
            Mount::Read,
            &write_parent
        ));
    }

    #[test]
    fn does_not_skip_denied_descendants() {
        let mounts = BTreeMap::from([
            (PathBuf::from("/"), Mount::Read),
            (PathBuf::from("/etc"), Mount::Deny),
        ]);

        assert!(!is_redundant_bind(Path::new("/etc"), Mount::Deny, &mounts));
    }
}
