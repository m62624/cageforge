// SPDX-License-Identifier: Apache-2.0

//! Transactional handle-based Windows filesystem ACL enforcement.

mod entries;
mod leaf_batch;
mod leaf_recovery;
mod materialization;
mod ntfs;
mod planning;
mod prune;
mod readers;
mod recovery;
mod recreated;
mod verification;
mod watch;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fs;
use std::mem::{offset_of, size_of};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use cageforge_path::{NativePathKey, NativeRootIndex, is_within, paths_equal};
use thiserror::Error;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, DENY_ACCESS, GetSecurityInfo, SE_FILE_OBJECT, SET_ACCESS,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorControl, InitializeAcl, IsValidSid, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};

use crate::ValidatedPathError;
use crate::capability::state::{
    CapabilityRole, CapabilityStateError, ManagedAclObject, ManagedAclParent, PersistedDacl,
    PersistedFileIdentity,
};
use crate::capability::state_runtime::{
    AclMutationRecovery, CapabilityStateTransitionError, dacl_fingerprint,
};
use crate::capability::store::{
    CapabilityStateSession, CapabilityStateStore, CapabilityStateStoreError,
};
use crate::filesystem::path::{PathBuffers, ValidatedPath};
use crate::filesystem::plan::{FilesystemPlan, FilesystemPlanAccess, MissingFilesystemTargetKind};
use entries::{
    ace, acl_information, canonical_acl, dacl_is_strictly_inherited, filter_acl, verify_entry,
    verify_exact_entries, verify_sid_absent,
};
pub(crate) use leaf_recovery::recover_leaf_prefix;
use materialization::{
    MaterializedMissingPaths, recover_pending_materialization_removal, remove_materialized_object,
};
pub(crate) use prune::project_id;
use recovery::{
    recover_pending_acl_mutation, recover_pending_inherited_acl_release, restore_managed_acls,
};
pub(crate) use watch::TreeCache;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const WRITE_ALLOW_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
const READ_ALLOW_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const WRITE_DENY_MASK: u32 = FILE_GENERIC_WRITE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER;
// Generic write includes SYNCHRONIZE and READ_CONTROL, which readers also request.
const FILE_POLICY_WRITE_DENY_MASK: u32 = WRITE_DENY_MASK & !FILE_GENERIC_READ;
const SUBTREE_INHERITANCE: u32 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
const MATERIALIZATION_MARKER_NAME: &str = ".cageforge-materialized-path";

struct PreparedAclPlan {
    large_read_root: bool,
    watch: Option<watch::Watch>,
    operations: Vec<AclOperation>,
    readers: readers::ReaderBudget,
}

struct AclOperation {
    path: AclOperationPath,
    rules: Rc<CompiledAcl>,
    reuse: bool,
}

struct AclPlanBuilder<'plan> {
    filesystem: &'plan FilesystemPlan,
    authorities: &'plan FilesystemAuthorities,
    group_sid: &'plan str,
    foundation: BTreeMap<NativePathKey, PendingAclOperation>,
    denies: BTreeMap<NativePathKey, PendingAclOperation>,
    write_roots: Vec<PathBuf>,
}

struct PreparedAclOperation {
    path: ValidatedPath,
    retain_path: bool,
    inherited_continuation: bool,
    entries: Rc<[PreparedAclEntry]>,
    remove_sids: Rc<[LocalSid]>,
    protect_dacl: bool,
    original: SecurityDescriptor,
}

struct CompiledAcl {
    directory: Rc<[PreparedAclEntry]>,
    file: Rc<[PreparedAclEntry]>,
    remove_sids: Rc<[LocalSid]>,
    protect_dacl: bool,
}

struct PendingAclOperation {
    path: PathBuf,
    entries: BTreeMap<(String, u8), AclEntry>,
    remove_sids: BTreeSet<String>,
    protect_dacl: bool,
    excluded_roots: BTreeMap<NativePathKey, PathBuf>,
}

struct PreparedAclEntry {
    declaration: AclEntry,
    sid: Rc<LocalSid>,
}

pub(crate) struct FilesystemAclEnforcement {
    authorities: FilesystemAuthorities,
    retained_paths: Vec<ValidatedPath>,
}

struct AclEntry {
    sid: String,
    mode: AclAccessMode,
    mask: u32,
    inheritance: AclInheritance,
}

enum AclRestoreOutcome {
    Restored,
    WaitForParent(PersistedFileIdentity),
    Deferred { blocker: AclRestoreBlocker },
}

#[derive(Debug, Error)]
pub(crate) enum FilesystemAclError {
    #[error("unknown Windows project ID")]
    UnknownProject,
    #[error("cannot isolate project permissions for selective cleanup")]
    UnassignedProject,
    #[error("failed to derive the filesystem policy SID: {code:#x}")]
    FilePolicySid { code: u32 },
    #[error(transparent)]
    CapabilityState(#[from] CapabilityStateStoreError),
    #[error(transparent)]
    CapabilityModel(#[from] CapabilityStateError),
    #[error(transparent)]
    CapabilityTransition(#[from] CapabilityStateTransitionError),
    #[error(transparent)]
    InvalidPath(#[from] ValidatedPathError),
    #[error("capability state returned {actual} authorities for {expected} filesystem roles")]
    AuthorityCount { expected: usize, actual: usize },
    #[error("no write-root capability SID exists for {path:?}")]
    MissingWriteAuthority { path: PathBuf },
    #[error("invalid {component} SID {sid:?}: Windows error {code}")]
    SidParse {
        component: &'static str,
        sid: String,
        code: u32,
    },
    #[error("failed to read the DACL for {path:?}: Windows error {code}")]
    DescriptorRead { path: PathBuf, code: u32 },
    #[error("Windows returned a null DACL for filesystem target {path:?}")]
    NullDacl { path: PathBuf },
    #[error("Windows returned a null owner SID for filesystem target {path:?}")]
    NullOwner { path: PathBuf },
    #[error("Windows returned an invalid complete DACL snapshot for {path:?}")]
    InvalidDaclSnapshot { path: PathBuf },
    #[error("failed to inspect the DACL for {path:?}: Windows error {code}")]
    AclInspect { path: PathBuf, code: u32 },
    #[error("failed to read ACE {index} from the DACL for {path:?}: Windows error {code}")]
    AceRead {
        path: PathBuf,
        index: u32,
        code: u32,
    },
    #[error("DACL for {path:?} contains malformed ACE {index}")]
    MalformedAce { path: PathBuf, index: u32 },
    #[error("DACL for {path:?} contains the profile guard in unsupported ACE type {ace_type:#x}")]
    UnsupportedGuardAce { path: PathBuf, ace_type: u8 },
    #[error("failed to initialize a filtered DACL for {path:?}: Windows error {code}")]
    AclInitialize { path: PathBuf, code: u32 },
    #[error("filtered DACL for {path:?} exceeds the Windows ACL size representation")]
    AclSizeOverflow { path: PathBuf },
    #[error(
        "failed to preserve ACE {index} while filtering the DACL for {path:?}: Windows error {code}"
    )]
    AceCopy {
        path: PathBuf,
        index: u32,
        code: u32,
    },
    #[error("failed to build the canonical DACL for {path:?}: Windows error {code}")]
    AclBuild { path: PathBuf, code: u32 },
    #[error("failed to apply the canonical DACL to {path:?}: Windows error {code}")]
    AclApply { path: PathBuf, code: u32 },
    #[error("failed to read DACL control flags for {path:?}: Windows error {code}")]
    DescriptorControl { path: PathBuf, code: u32 },
    #[error("DACL protection state differs after read-back for {path:?}")]
    ProtectionMismatch { path: PathBuf },
    #[error("complete DACL bytes differ after read-back for {path:?}")]
    DescriptorSnapshotMismatch { path: PathBuf },
    #[error(
        "managed ACL restoration cannot make progress without changing an inheritance dependency: {blockers:?}"
    )]
    AclRestoreDependency { blockers: Vec<AclRestoreBlocker> },
    #[error("effective {mode} ACE for SID {sid} on {path:?} differs from mask {expected:#x}")]
    AceMismatch {
        path: PathBuf,
        sid: String,
        mode: &'static str,
        expected: u32,
    },
    #[error("filesystem ACL scan encountered reparse point {path:?}")]
    ReparsePoint { path: PathBuf },
    #[error("failed to generate a cryptographically random missing-path marker: {source}")]
    MaterializationRandom {
        #[source]
        source: getrandom::Error,
    },
    #[error("failed to build the owner-only materialization descriptor: Windows error {code}")]
    MaterializationDescriptor { code: u32 },
    #[error("materialization target {path:?} is not below its validated anchor {anchor:?}")]
    MaterializationOutsideAnchor { path: PathBuf, anchor: PathBuf },
    #[error("missing-path materialization target {path:?} has no validated existing anchor")]
    MaterializationMissingAnchor { path: PathBuf },
    #[error("failed to inspect missing-path materialization target {path:?}: {source}")]
    MaterializationMetadata {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("missing filesystem target changed before materialization at {path:?}")]
    MaterializationRace { path: PathBuf },
    #[error("failed to create protected missing-path directory {path:?}: Windows error {code}")]
    MaterializationCreate { path: PathBuf, code: u32 },
    #[error("failed to create protected missing-path marker {path:?}: Windows error {code}")]
    MaterializationMarkerCreate { path: PathBuf, code: u32 },
    #[error("failed to write protected missing-path marker {path:?}: {source}")]
    MaterializationMarkerWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read protected missing-path marker {path:?}: {source}")]
    MaterializationMarkerRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("protected missing-path marker content differs at {path:?}")]
    MaterializationMarkerMismatch { path: PathBuf },
    #[error("protected materialized object owner differs at {path:?}")]
    MaterializationOwnerMismatch { path: PathBuf },
    #[error("capability-state materialization resolution returned {actual} for {path:?}")]
    MaterializationOutcome { path: PathBuf, actual: &'static str },
    #[error("materialized directory contains an unexpected entry and cannot be removed: {path:?}")]
    MaterializationNotEmpty { path: PathBuf },
    #[error("failed to arm exact materialized object {path:?} for deletion: Windows error {code}")]
    MaterializationRemove { path: PathBuf, code: u32 },
    #[error("materialized object remains present after handle-based deletion: {path:?}")]
    MaterializationRemoveReadBack { path: PathBuf },
    #[error("failed to enumerate filesystem ACL subtree {path:?}: {source}")]
    Enumerate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to inspect filesystem ACL subtree entry {path:?}: {source}")]
    Metadata {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "filesystem ACL mutation failed ({original}); rollback of {path:?} also failed with Windows error {code}"
    )]
    Rollback {
        path: PathBuf,
        code: u32,
        original: Box<FilesystemAclError>,
    },
    #[error(
        "filesystem ACL mutation failed ({original}); journal reconciliation also failed ({recovery})"
    )]
    JournalRecovery {
        original: Box<FilesystemAclError>,
        recovery: Box<FilesystemAclError>,
    },
}

struct ReadAuthority {
    package: String,
    tag: String,
    sid: String,
}

pub(crate) struct FilesystemAuthorities {
    read_roots: BTreeMap<NativePathKey, ReadAuthority>,
    package_tag: String,
    file_access_sid: String,
    read_base_sid: String,
    profile_guard_sid: String,
    write_root_sids: BTreeMap<NativePathKey, String>,
    token_sids: Vec<String>,
}

enum AclOperationPath {
    Pinned(ValidatedPath),
    Discovered(PathBuf),
}

struct SecurityDescriptor {
    descriptor: PSECURITY_DESCRIPTOR,
    dacl: *mut ACL,
    owner: *mut c_void,
}

struct LocalSid(*mut c_void);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AclAccessMode {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AclInheritance {
    Exact,
    Subtree,
}

#[derive(Debug)]
pub(crate) struct AclRestoreBlocker {
    path: PathBuf,
    expected: String,
    actual: String,
}

struct AppliedAclOperation {
    path: PathBuf,
    identity: PersistedFileIdentity,
    original: Arc<PersistedDacl>,
}

struct LocalAcl(*mut ACL);

struct OwnedAclBuffer {
    storage: Vec<u32>,
}

impl PreparedAclPlan {
    fn apply(
        self,
        state: &mut CapabilityStateSession<'_>,
    ) -> Result<(Vec<ValidatedPath>, Option<watch::Watch>), FilesystemAclError> {
        let mut watch = self.watch;
        let mut buffers = PathBuffers::default();
        let mut remaining = self.operations.into_iter();
        let mut readers = self.readers;
        let mut applied = Vec::new();
        let mut retained_paths = Vec::new();
        let mut schedule = verification::Schedule::new(remaining.as_slice());
        let mut leaves = leaf_batch::Writer::default();
        while !remaining.as_slice().is_empty() {
            let pending = remaining.as_slice();
            match schedule.verify_pending(pending, state, &mut readers, watch.as_ref()) {
                Ok(Some(batch)) => {
                    schedule.accept(batch.limit, batch.verified);
                    applied.extend(batch.records);
                    if batch.verified > 0 {
                        remaining.nth(batch.verified - 1);
                    }
                    if batch.verified == batch.limit {
                        continue;
                    }
                }
                Ok(None) => {}
                Err(error) => return Err(rollback(&applied, state, error)),
            }
            if leaves.ready(remaining.as_slice()) {
                match leaves.apply(remaining.as_slice(), state, &mut applied, watch.as_mut()) {
                    Ok(0) => {}
                    Ok(count) => {
                        remaining.nth(count - 1);
                        continue;
                    }
                    Err(error) => return Err(rollback(&applied, state, error)),
                }
            }
            let Some(operation) = remaining.next() else {
                break;
            };
            let reuse = operation.reuse;
            let operation = match operation.prepare(&mut buffers) {
                Ok(Some(operation)) => operation,
                Ok(None) => {
                    watch = None;
                    continue;
                }
                Err(error) => return Err(rollback(&applied, state, error)),
            };
            if !operation.retain_path
                && let Some(observation) = &mut watch
            {
                observation.observe(&operation.path);
            }
            match operation.apply(state, reuse) {
                Ok(Some(record)) => applied.push(record),
                Ok(None) => {}
                Err(error) => return Err(rollback(&applied, state, error)),
            }
            if let Some(path) = operation.into_retained_path() {
                retained_paths.push(path);
            }
        }
        Ok((retained_paths, watch))
    }
}

impl<'plan> AclPlanBuilder<'plan> {
    fn new(
        filesystem: &'plan FilesystemPlan,
        authorities: &'plan FilesystemAuthorities,
        group_sid: &'plan str,
    ) -> Self {
        let write_roots = filesystem
            .targets()
            .iter()
            .filter(|target| target.access() == FilesystemPlanAccess::WriteRoot)
            .map(|target| target.path().final_path().to_path_buf())
            .collect();
        Self {
            filesystem,
            authorities,
            group_sid,
            foundation: BTreeMap::new(),
            denies: BTreeMap::new(),
            write_roots,
        }
    }

    fn collect(&mut self) -> Result<(), FilesystemAclError> {
        for target in self.filesystem.targets() {
            let path = target.path().final_path();
            match target.access() {
                FilesystemPlanAccess::PlatformReadRoot => {}
                FilesystemPlanAccess::ReadRoot => {
                    let entries = self.read_entries(path);
                    self.insert_foundation(path, entries, true, self.inherited_write_sids(path));
                }
                FilesystemPlanAccess::WriteRoot => {
                    let write_sid = self.authorities.write_sid(path).ok_or_else(|| {
                        FilesystemAclError::MissingWriteAuthority {
                            path: path.to_path_buf(),
                        }
                    })?;
                    let entries = vec![
                        AclEntry::allow(self.group_sid, WRITE_ALLOW_MASK),
                        AclEntry::allow(&self.authorities.file_access_sid, WRITE_ALLOW_MASK),
                        AclEntry::allow(&self.authorities.read_base_sid, READ_ALLOW_MASK),
                        AclEntry::allow(write_sid, WRITE_ALLOW_MASK),
                    ];
                    self.insert_foundation(
                        path,
                        entries,
                        true,
                        vec![self.authorities.profile_guard_sid.clone()],
                    );
                }
                FilesystemPlanAccess::ReadOnly => {
                    // The protected DACL cannot inherit the foundation's read grant.
                    self.insert_restriction(
                        path,
                        WRITE_DENY_MASK,
                        FILE_POLICY_WRITE_DENY_MASK,
                        self.read_entries(path),
                    );
                }
                FilesystemPlanAccess::Deny => {
                    self.insert_deny(path, FILE_ALL_ACCESS, FILE_ALL_ACCESS);
                }
            }
        }
        for target in self.filesystem.missing_targets() {
            match target.kind() {
                MissingFilesystemTargetKind::SkippedScope => {}
                MissingFilesystemTargetKind::ReadOnly => {
                    self.insert_deny(target.path(), WRITE_DENY_MASK, FILE_POLICY_WRITE_DENY_MASK);
                }
                MissingFilesystemTargetKind::Protected => {
                    // The file policy SID survives materialization. Its restriction must
                    // match the same path on the next launch. The creation guard
                    // still protects the new directory and its journal marker.
                    let policy_mask = if target.is_protected_read_only() {
                        FILE_POLICY_WRITE_DENY_MASK
                    } else {
                        FILE_ALL_ACCESS
                    };
                    self.insert_deny(target.path(), FILE_ALL_ACCESS, policy_mask);
                }
            }
        }
        Ok(())
    }

    fn collect_materialized_foundations(
        &mut self,
        directories: &[PathBuf],
    ) -> Result<(), FilesystemAclError> {
        for directory in directories {
            let Some(root) = self
                .write_roots
                .iter()
                .filter(|root| is_within(directory, root))
                .max_by_key(|root| root.components().count())
            else {
                return Err(FilesystemAclError::MaterializationOutsideAnchor {
                    path: directory.clone(),
                    anchor: self.filesystem.profile_anchor().to_path_buf(),
                });
            };
            let write_sid = self
                .authorities
                .write_sid(root)
                .ok_or_else(|| FilesystemAclError::MissingWriteAuthority { path: root.clone() })?;
            let mut entries = vec![
                AclEntry::allow(self.group_sid, WRITE_ALLOW_MASK),
                AclEntry::allow(&self.authorities.read_base_sid, READ_ALLOW_MASK),
                AclEntry::allow(write_sid, WRITE_ALLOW_MASK),
            ];
            // The package restriction already owns this subtree. Grant write only
            // on intermediate directories between the write root and that boundary.
            if !self.denies.values().any(|boundary| {
                is_within(&boundary.path, root) && is_within(directory, &boundary.path)
            }) {
                entries.push(AclEntry::allow(
                    &self.authorities.file_access_sid,
                    WRITE_ALLOW_MASK,
                ));
            }
            self.insert_foundation(
                directory,
                entries,
                true,
                vec![self.authorities.profile_guard_sid.clone()],
            );
        }
        Ok(())
    }

    fn insert_foundation(
        &mut self,
        path: &Path,
        entries: Vec<AclEntry>,
        protect_dacl: bool,
        remove_sids: Vec<String>,
    ) {
        merge_pending(
            &mut self.foundation,
            path,
            entries,
            protect_dacl,
            remove_sids,
            Vec::new(),
        );
    }

    fn read_entries(&self, path: &Path) -> Vec<AclEntry> {
        let sid = self
            .authorities
            .read_roots
            .get(&NativePathKey::new(path))
            .map_or(&self.authorities.file_access_sid, |root| &root.sid);
        vec![
            AclEntry::allow(self.group_sid, READ_ALLOW_MASK),
            AclEntry::allow(sid, READ_ALLOW_MASK),
            AclEntry::allow(&self.authorities.read_base_sid, READ_ALLOW_MASK),
        ]
    }

    fn insert_deny(&mut self, path: &Path, guard_mask: u32, policy_mask: u32) {
        self.insert_restriction(path, guard_mask, policy_mask, Vec::new());
    }

    fn insert_restriction(
        &mut self,
        path: &Path,
        guard_mask: u32,
        policy_mask: u32,
        mut entries: Vec<AclEntry>,
    ) {
        let guard_deny = AclEntry::deny(&self.authorities.profile_guard_sid, guard_mask);
        let policy_deny = AclEntry::deny(&self.authorities.file_access_sid, policy_mask);
        entries.extend([guard_deny, policy_deny]);
        let inherited_write_sids = self.inherited_write_sids(path);
        let exclusions = self
            .write_roots
            .iter()
            .filter(|root| is_within(root, path))
            .cloned()
            .collect::<Vec<_>>();
        merge_pending(
            &mut self.denies,
            path,
            entries,
            true,
            inherited_write_sids,
            exclusions,
        );
    }

    fn inherited_write_sids(&self, path: &Path) -> Vec<String> {
        self.write_roots
            .iter()
            .filter(|root| !paths_equal(path, root) && is_within(path, root))
            .filter_map(|root| self.authorities.write_sid(root))
            .map(ToOwned::to_owned)
            .collect()
    }
}

#[allow(unsafe_code)]
impl PreparedAclOperation {
    fn into_retained_path(self) -> Option<ValidatedPath> {
        self.retain_path.then_some(self.path)
    }

    fn apply(
        &self,
        state: &mut CapabilityStateSession<'_>,
        require_current_managed_acl: bool,
    ) -> Result<Option<AppliedAclOperation>, FilesystemAclError> {
        let before = self.original.snapshot(&self.path)?;
        let identity = persisted_identity(&self.path);
        let rollback_record = || AppliedAclOperation {
            path: self.path.final_path().to_owned(),
            identity: identity.clone(),
            original: Arc::new(before.clone()),
        };
        // Unprotected children can change indirectly when restoring an ancestor.
        // An unchanged protected DACL needs no rollback allocation.
        let unchanged = || Ok((!before.is_protected()).then(rollback_record));
        if self.is_current_managed_acl_snapshot(state, &identity, &before)? {
            return unchanged();
        }
        if require_current_managed_acl {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: self.path.final_path().to_path_buf(),
            });
        }
        if self.inherited_continuation
            && self.inherits_verified_managed_boundary(
                state,
                &before,
                None,
                &mut verification::AncestorLookup::Standard,
            )?
        {
            return unchanged();
        }
        let inherited_parent = if self.inherited_continuation {
            self.inherited_managed_parent(state, &before)?
        } else {
            None
        };
        let filtered;
        let base = if self.protect_dacl || !self.remove_sids.is_empty() {
            filtered = filter_acl(&self.path, self.original.dacl, &self.remove_sids)?;
            filtered.as_ptr()
        } else {
            self.original.dacl
        };
        let acl = canonical_acl(&self.path, base, &self.entries)?;
        let protected = self.protect_dacl || before.is_protected();
        let after = acl.snapshot(protected)?;
        if before == after {
            self.verify_root(&after)?;
            return unchanged();
        }
        if let Some(parent) = inherited_parent {
            state.begin_inherited_acl_mutation(
                self.path.final_path().to_path_buf(),
                identity.clone(),
                before.clone(),
                after.clone(),
                parent,
            )?;
        } else {
            state.begin_acl_mutation(
                self.path.final_path().to_path_buf(),
                identity.clone(),
                before.clone(),
                after.clone(),
            )?;
        }
        let security_information = DACL_SECURITY_INFORMATION
            | if self.protect_dacl {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                0
            };
        let status = unsafe {
            SetSecurityInfo(
                self.path.raw_handle(),
                SE_FILE_OBJECT,
                security_information,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl.0,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            let error = FilesystemAclError::AclApply {
                path: self.path.final_path().to_path_buf(),
                code: status,
            };
            return Err(self.reconcile_failed_mutation(state, &identity, error));
        }
        let actual = match self.verify_root(&after) {
            Ok(actual) => actual,
            Err(error) => return Err(self.restore_failed_mutation(state, &identity, error)),
        };
        if state.confirm_verified_acl(&self.path, &identity, &actual)? != AclMutationRecovery::Next
        {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: self.path.final_path().to_path_buf(),
            });
        }
        Ok(Some(rollback_record()))
    }

    fn is_current_managed_acl(
        &self,
        state: &CapabilityStateSession<'_>,
    ) -> Result<bool, FilesystemAclError> {
        let descriptor = self.original.snapshot(&self.path)?;
        let identity = persisted_identity(&self.path);
        self.is_current_managed_acl_snapshot(state, &identity, &descriptor)
    }

    fn is_current_managed_acl_snapshot(
        &self,
        state: &CapabilityStateSession<'_>,
        identity: &PersistedFileIdentity,
        descriptor: &PersistedDacl,
    ) -> Result<bool, FilesystemAclError> {
        if !state.matches_current_acl(self.path.final_path(), identity, descriptor)?
            || (self.protect_dacl && !descriptor.is_protected())
        {
            return Ok(false);
        }
        match self.verify_exact_current_root(descriptor) {
            Ok(_) => Ok(true),
            Err(FilesystemAclError::AceMismatch { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn inherits_verified_managed_boundary(
        &self,
        state: &CapabilityStateSession<'_>,
        descriptor: &PersistedDacl,
        siblings: Option<(&Path, &ManagedAclObject)>,
        lookup: &mut verification::AncestorLookup<'_>,
    ) -> Result<bool, FilesystemAclError> {
        if descriptor.is_protected() {
            return Ok(false);
        }
        // A batch borrows an immutable state. Only the nearest journal
        // entry is shared. Verify the live parent and its DACL below.
        let ancestor = match siblings {
            Some((directory, record))
                if self.path.final_path().parent().map(Path::as_os_str)
                    == Some(directory.as_os_str()) =>
            {
                record
            }
            _ => {
                let Some(record) = state.managed_ancestor(self.path.final_path()) else {
                    return Ok(false);
                };
                record
            }
        };
        let fresh;
        let ancestor_path = match lookup {
            verification::AncestorLookup::Direct(directory)
                if directory.final_path().as_os_str() == ancestor.path().as_os_str()
                    && self.path.final_path().parent().map(Path::as_os_str)
                        == Some(ancestor.path().as_os_str())
                    && directory.is_current_directory()? =>
            {
                *directory
            }
            verification::AncestorLookup::Nested { root, buffers }
                if root.final_path().as_os_str() == ancestor.path().as_os_str() =>
            {
                fresh = root.reopen_acl_ancestor(buffers)?;
                &fresh
            }
            _ => {
                fresh = ValidatedPath::open_for_acl(ancestor.path())?;
                &fresh
            }
        };
        let ancestor_identity = persisted_identity(ancestor_path);
        if &ancestor_identity != ancestor.identity() {
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: ancestor.path().to_path_buf(),
            }
            .into());
        }
        let ancestor_current = SecurityDescriptor::read(ancestor_path)?.snapshot(ancestor_path)?;
        if &ancestor_current != ancestor.current() {
            return Err(CapabilityStateTransitionError::AclBeforeMismatch {
                path: ancestor.path().to_path_buf(),
                expected: dacl_fingerprint(ancestor.current()),
                actual: dacl_fingerprint(&ancestor_current),
            }
            .into());
        }
        match verify_exact_entries(&self.path, self.original.dacl, &self.entries, true) {
            Ok(()) => {}
            Err(FilesystemAclError::AceMismatch { .. }) => return Ok(false),
            Err(error) => return Err(error),
        }
        for sid in self.remove_sids.iter() {
            match verify_sid_absent(&self.path, self.original.dacl, sid) {
                Ok(()) => {}
                Err(FilesystemAclError::AceMismatch { .. }) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    fn inherited_managed_parent(
        &self,
        state: &CapabilityStateSession<'_>,
        descriptor: &PersistedDacl,
    ) -> Result<Option<ManagedAclParent>, FilesystemAclError> {
        if descriptor.is_protected() || !dacl_is_strictly_inherited(&self.path, self.original.dacl)?
        {
            return Ok(None);
        }
        let Some(ancestor) = state.managed_ancestor(self.path.final_path()) else {
            return Ok(None);
        };
        let ancestor_path = ValidatedPath::open_for_acl(ancestor.path())?;
        let ancestor_identity = persisted_identity(&ancestor_path);
        if &ancestor_identity != ancestor.identity() {
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: ancestor.path().to_path_buf(),
            }
            .into());
        }
        let ancestor_current =
            SecurityDescriptor::read(&ancestor_path)?.snapshot(&ancestor_path)?;
        if &ancestor_current != ancestor.current() {
            return Err(CapabilityStateTransitionError::AclBeforeMismatch {
                path: ancestor.path().to_path_buf(),
                expected: dacl_fingerprint(ancestor.current()),
                actual: dacl_fingerprint(&ancestor_current),
            }
            .into());
        }
        Ok(Some(ManagedAclParent::new(
            ancestor.path().to_path_buf(),
            ancestor.identity().clone(),
            ancestor.original().clone(),
        )))
    }

    fn verify_root(&self, expected: &PersistedDacl) -> Result<PersistedDacl, FilesystemAclError> {
        let descriptor = SecurityDescriptor::read(&self.path)?;
        let actual = descriptor.snapshot(&self.path)?;
        if expected.is_protected() != actual.is_protected() {
            return Err(FilesystemAclError::ProtectionMismatch {
                path: self.path.final_path().to_path_buf(),
            });
        }
        if entries::has_paired_trustee(&self.entries) {
            verify_exact_entries(&self.path, descriptor.dacl, &self.entries, false)?;
        } else {
            for entry in self.entries.iter() {
                verify_entry(&self.path, descriptor.dacl, entry, true)?;
            }
        }
        for sid in self.remove_sids.iter() {
            verify_sid_absent(&self.path, descriptor.dacl, sid)?;
        }
        if &actual != expected {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: self.path.final_path().to_path_buf(),
            });
        }
        Ok(actual)
    }

    fn verify_exact_current_root(
        &self,
        expected: &PersistedDacl,
    ) -> Result<PersistedDacl, FilesystemAclError> {
        let descriptor = SecurityDescriptor::read(&self.path)?;
        let actual = descriptor.snapshot(&self.path)?;
        if &actual != expected || (self.protect_dacl && !actual.is_protected()) {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: self.path.final_path().to_path_buf(),
            });
        }
        verify_exact_entries(&self.path, descriptor.dacl, &self.entries, false)?;
        for sid in self.remove_sids.iter() {
            verify_sid_absent(&self.path, descriptor.dacl, sid)?;
        }
        Ok(actual)
    }

    fn restore(&self) -> Result<(), u32> {
        let protected = self
            .original
            .is_protected(&self.path)
            .map_err(|error| match error {
                FilesystemAclError::DescriptorControl { code, .. } => code,
                _ => 0,
            })?;
        let security_information = DACL_SECURITY_INFORMATION
            | if protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        let status = unsafe {
            SetSecurityInfo(
                self.path.raw_handle(),
                SE_FILE_OBJECT,
                security_information,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                self.original.dacl,
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(status)
        }
    }

    fn reconcile_failed_mutation(
        &self,
        state: &mut CapabilityStateSession<'_>,
        identity: &PersistedFileIdentity,
        original: FilesystemAclError,
    ) -> FilesystemAclError {
        let recovery = SecurityDescriptor::read(&self.path)
            .and_then(|descriptor| descriptor.snapshot(&self.path))
            .and_then(|actual| {
                state
                    .resolve_acl_mutation(identity, &actual)
                    .map(|_| ())
                    .map_err(Into::into)
            });
        match recovery {
            Ok(()) => original,
            Err(recovery) => FilesystemAclError::JournalRecovery {
                original: Box::new(original),
                recovery: Box::new(recovery),
            },
        }
    }

    fn restore_failed_mutation(
        &self,
        state: &mut CapabilityStateSession<'_>,
        identity: &PersistedFileIdentity,
        original: FilesystemAclError,
    ) -> FilesystemAclError {
        if let Err(code) = self.restore() {
            return FilesystemAclError::Rollback {
                path: self.path.final_path().to_path_buf(),
                code,
                original: Box::new(original),
            };
        }
        self.reconcile_failed_mutation(state, identity, original)
    }
}

impl PendingAclOperation {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            entries: BTreeMap::new(),
            remove_sids: BTreeSet::new(),
            protect_dacl: false,
            excluded_roots: BTreeMap::new(),
        }
    }

    fn merge(
        &mut self,
        entries: Vec<AclEntry>,
        protect_dacl: bool,
        remove_sids: Vec<String>,
        excluded_roots: Vec<PathBuf>,
    ) {
        for entry in entries {
            let key = (entry.sid.clone(), entry.mode.key());
            if let Some(existing) = self.entries.get_mut(&key) {
                existing.mask |= entry.mask;
                if entry.inheritance == AclInheritance::Subtree {
                    existing.inheritance = AclInheritance::Subtree;
                }
            } else {
                self.entries.insert(key, entry);
            }
        }
        self.remove_sids.extend(remove_sids);
        self.protect_dacl |= protect_dacl;
        for root in excluded_roots {
            self.excluded_roots
                .entry(NativePathKey::new(&root))
                .or_insert(root);
        }
    }
}

impl FilesystemAclEnforcement {
    pub(crate) fn apply(
        filesystem: &FilesystemPlan,
        directory: &Path,
        mut state: CapabilityStateSession<'_>,
        group_sid: &str,
        uses_file_capability: bool,
        session: bool,
        cache: Option<&TreeCache>,
    ) -> Result<(Self, bool), FilesystemAclError> {
        recover_pending_acl_mutation(&mut state)?;
        recover_pending_inherited_acl_release(&mut state)?;
        let materialized = MaterializedMissingPaths::apply(filesystem, &mut state)?;
        let observation = cache.zip(state.verified_index());
        let authorities =
            FilesystemAuthorities::load(filesystem, &mut state, uses_file_capability, session)?;
        let project = ValidatedPath::open_file_for_readback(directory)?;
        let owner = crate::capability::state::ProjectUse {
            root: project.final_path().to_path_buf(),
            identity: persisted_identity(&project),
            profile: filesystem.profile_sha256().to_owned(),
            package: filesystem.package_policy_sha256().to_owned(),
            capability: uses_file_capability,
        };
        for root in authorities.read_roots.values() {
            state.track_project(crate::capability::state::ProjectUse {
                package: root.package.clone(),
                capability: true,
                ..owner.clone()
            })?;
        }
        state.track_project(owner)?;
        let prepared = PreparedAclPlan::build(
            filesystem,
            &materialized.directories,
            &authorities,
            group_sid,
            &state,
            observation,
        )?;
        let large_read_root = prepared.large_read_root;
        let (mut retained_paths, watch) = prepared.apply(&mut state)?;
        retained_paths.extend(materialized.retained_paths);
        let warm_after_checkpoint = large_read_root && state.has_writes();
        let proof = state.finish_observed()?;
        if let (Some(cache), Some(watch), Some(proof)) = (cache, watch, proof) {
            cache.publish(watch, proof);
        }
        Ok((
            Self {
                authorities,
                retained_paths,
            },
            warm_after_checkpoint,
        ))
    }

    pub(crate) fn token_sids(&self) -> &[String] {
        self.authorities.token_sids()
    }

    pub(crate) fn file_tags(&self) -> Vec<String> {
        let mut tags: Vec<_> = self
            .authorities
            .read_roots
            .values()
            .map(|root| root.tag.clone())
            .collect();
        tags.sort_unstable();
        tags
    }

    pub(crate) fn package_tag(&self) -> &str {
        &self.authorities.package_tag
    }

    pub(crate) fn release(self) {
        let Self {
            authorities,
            retained_paths,
        } = self;
        drop(retained_paths);
        drop(authorities);
    }

    pub(crate) fn cleanup_persistent(
        state_store: &CapabilityStateStore,
    ) -> Result<(), FilesystemAclError> {
        let mut state = state_store.begin()?;
        recover_pending_acl_mutation(&mut state)?;
        recover_pending_inherited_acl_release(&mut state)?;
        restore_managed_acls(&mut state)?;
        let owner_sid = state.owner_sid().to_string();
        let owner = LocalSid::parse("materialization owner", &owner_sid)?;
        let mut recovered_creation = MaterializedMissingPaths {
            retained_paths: Vec::new(),
            directories: Vec::new(),
        };
        recovered_creation.recover_pending(&mut state, &owner)?;
        drop(recovered_creation);
        recover_pending_materialization_removal(&mut state, &owner)?;
        let mut materialized = state.materialized_objects().to_vec();
        materialized.sort_by_key(|object| std::cmp::Reverse(object.path().components().count()));
        for object in materialized {
            remove_materialized_object(&mut state, &object, &owner)?;
        }
        if !state.filesystem_cleanup_complete() {
            return Err(CapabilityStateTransitionError::InvalidMaterializationRemoval.into());
        }
        state.forget_projects(None)?;
        state.finish()?;
        Ok(())
    }
}

impl AclEntry {
    fn allow(sid: &str, mask: u32) -> Self {
        Self {
            sid: sid.to_string(),
            mode: AclAccessMode::Allow,
            mask,
            inheritance: AclInheritance::Subtree,
        }
    }

    fn deny(sid: &str, mask: u32) -> Self {
        Self {
            sid: sid.to_string(),
            mode: AclAccessMode::Deny,
            mask,
            inheritance: AclInheritance::Subtree,
        }
    }
}

impl Clone for AclEntry {
    fn clone(&self) -> Self {
        Self {
            sid: self.sid.clone(),
            mode: self.mode,
            mask: self.mask,
            inheritance: self.inheritance,
        }
    }
}

impl FilesystemAuthorities {
    fn load(
        filesystem: &FilesystemPlan,
        state: &mut CapabilityStateSession<'_>,
        uses_file_capability: bool,
        session: bool,
    ) -> Result<Self, FilesystemAclError> {
        let mut declarations = vec![(
            filesystem.profile_anchor().to_path_buf(),
            CapabilityRole::ProfileGuard,
        )];
        let mut write_roots = Vec::new();
        for target in filesystem.targets() {
            if target.access() == FilesystemPlanAccess::WriteRoot {
                let path = target.path().final_path().to_path_buf();
                declarations.push((path.clone(), CapabilityRole::WriteRoot));
                write_roots.push(path);
            }
        }
        let sids = state.ensure_authorities(filesystem.profile_sha256(), declarations)?;
        let expected = write_roots.len() + 1;
        if sids.len() != expected {
            return Err(FilesystemAclError::AuthorityCount {
                expected,
                actual: sids.len(),
            });
        }
        let profile_guard_sid = sids[0].clone();
        let mut write_root_sids = BTreeMap::new();
        for (path, sid) in write_roots.into_iter().zip(sids.into_iter().skip(1)) {
            write_root_sids.insert(NativePathKey::new(&path), sid);
        }
        let read_base_sid = state.read_base_sid()?;
        let mut read_roots = BTreeMap::new();
        if session {
            // Direct and Proxy require the composite file capability for denies.
            // Offline tokens retain the full package SID alongside any read tags.
            for (key, package) in filesystem.read_packages(!uses_file_capability) {
                let (tag, sid) = Self::file_identity(&read_base_sid, &package, true)?;
                read_roots.insert(key, ReadAuthority { package, tag, sid });
            }
        }
        let (package_tag, file_access_sid) = Self::file_identity(
            &read_base_sid,
            filesystem.package_policy_sha256(),
            uses_file_capability,
        )?;
        let mut token_sids = vec![read_base_sid.clone(), profile_guard_sid.clone()];
        token_sids.extend(write_root_sids.values().cloned());
        token_sids.sort_unstable();
        token_sids.dedup();
        Ok(Self {
            read_roots,
            package_tag,
            file_access_sid,
            read_base_sid,
            profile_guard_sid,
            write_root_sids,
            token_sids,
        })
    }

    fn file_identity(
        read_base_sid: &str,
        package: &str,
        uses_file_capability: bool,
    ) -> Result<(String, String), FilesystemAclError> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"cageforge-windows-package-v1\0");
        hash.update(read_base_sid.as_bytes());
        hash.update([0]);
        hash.update(package.as_bytes());
        let package_tag: String = hash.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let file_access_sid = if uses_file_capability {
            crate::named_capability::NamedCapability::for_files(&package_tag)
                .and_then(|capability| capability.sid_string())
                .map_err(|code| FilesystemAclError::FilePolicySid { code })?
        } else {
            derive_package_sid(&package_tag)?
        };
        Ok((package_tag, file_access_sid))
    }

    fn write_sid(&self, path: &Path) -> Option<&str> {
        self.write_root_sids
            .get(&NativePathKey::new(path))
            .map(String::as_str)
    }

    pub(crate) fn token_sids(&self) -> &[String] {
        &self.token_sids
    }
}

#[allow(unsafe_code)]
impl SecurityDescriptor {
    fn read(path: &ValidatedPath) -> Result<Self, FilesystemAclError> {
        let mut descriptor = std::ptr::null_mut();
        let mut dacl = std::ptr::null_mut();
        let mut owner = std::ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                path.raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(FilesystemAclError::DescriptorRead {
                path: path.final_path().to_path_buf(),
                code: status,
            });
        }
        if descriptor.is_null() || dacl.is_null() || owner.is_null() {
            if !descriptor.is_null() {
                unsafe {
                    LocalFree(descriptor as HLOCAL);
                }
            }
            return Err(if owner.is_null() {
                FilesystemAclError::NullOwner {
                    path: path.final_path().to_path_buf(),
                }
            } else {
                FilesystemAclError::NullDacl {
                    path: path.final_path().to_path_buf(),
                }
            });
        }
        Ok(Self {
            descriptor,
            dacl,
            owner,
        })
    }

    fn is_protected(&self, path: &ValidatedPath) -> Result<bool, FilesystemAclError> {
        let mut control = 0;
        let mut revision = 0;
        if unsafe { GetSecurityDescriptorControl(self.descriptor, &mut control, &mut revision) }
            == 0
        {
            return Err(FilesystemAclError::DescriptorControl {
                path: path.final_path().to_path_buf(),
                code: unsafe { GetLastError() },
            });
        }
        Ok(control & SE_DACL_PROTECTED != 0)
    }

    fn snapshot(&self, path: &ValidatedPath) -> Result<PersistedDacl, FilesystemAclError> {
        snapshot_dacl(path, self.dacl, self.is_protected(path)?)
    }

    fn verify_owner(
        &self,
        path: &ValidatedPath,
        expected: &LocalSid,
    ) -> Result<(), FilesystemAclError> {
        if unsafe { EqualSid(self.owner, expected.0) } == 0 {
            Err(FilesystemAclError::MaterializationOwnerMismatch {
                path: path.final_path().to_path_buf(),
            })
        } else {
            Ok(())
        }
    }
}

#[allow(unsafe_code)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.descriptor.is_null() {
            unsafe {
                LocalFree(self.descriptor as HLOCAL);
            }
        }
    }
}

#[allow(unsafe_code)]
impl LocalSid {
    fn parse(component: &'static str, value: &str) -> Result<Self, FilesystemAclError> {
        if value.contains('\0') {
            return Err(FilesystemAclError::SidParse {
                component,
                sid: value.to_string(),
                code: 0,
            });
        }
        let wide = value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut sid = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0
            || unsafe { IsValidSid(sid) } == 0
        {
            let code = unsafe { GetLastError() };
            if !sid.is_null() {
                unsafe {
                    LocalFree(sid as HLOCAL);
                }
            }
            return Err(FilesystemAclError::SidParse {
                component,
                sid: value.to_string(),
                code,
            });
        }
        Ok(Self(sid))
    }

    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.0.cast::<u8>(), GetLengthSid(self.0) as usize) }
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

impl AclAccessMode {
    const fn key(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Deny => 1,
        }
    }

    const fn native(self) -> i32 {
        match self {
            Self::Allow => SET_ACCESS,
            Self::Deny => DENY_ACCESS,
        }
    }

    const fn ace_type(self) -> u8 {
        match self {
            Self::Allow => ACCESS_ALLOWED_ACE_TYPE,
            Self::Deny => ACCESS_DENIED_ACE_TYPE,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

impl AclInheritance {
    const fn native(self) -> u32 {
        match self {
            Self::Exact => 0,
            Self::Subtree => SUBTREE_INHERITANCE,
        }
    }
}

impl std::fmt::Display for AclRestoreBlocker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "path={:?}; expected={}; actual={}",
            self.path, self.expected, self.actual
        )
    }
}

impl AppliedAclOperation {
    fn rollback(&self, state: &mut CapabilityStateSession<'_>) -> Result<(), FilesystemAclError> {
        let path = ValidatedPath::open_for_acl(&self.path)?;
        let identity = persisted_identity(&path);
        if identity != self.identity {
            return Err(CapabilityStateTransitionError::AclObjectIdentityMismatch {
                path: self.path.clone(),
            }
            .into());
        }
        let current = SecurityDescriptor::read(&path)?.snapshot(&path)?;
        let target = self.original.as_ref();
        if &current == target {
            return Ok(());
        }
        state.begin_acl_mutation(
            path.final_path().to_path_buf(),
            identity.clone(),
            current,
            target.clone(),
        )?;
        apply_persisted_dacl(&path, target)?;
        let actual = SecurityDescriptor::read(&path)?.snapshot(&path)?;
        if &actual != target {
            return Err(FilesystemAclError::DescriptorSnapshotMismatch {
                path: path.final_path().to_path_buf(),
            });
        }
        state.resolve_acl_mutation(&identity, &actual)?;
        Ok(())
    }
}

impl LocalAcl {
    fn snapshot(&self, protected: bool) -> Result<PersistedDacl, FilesystemAclError> {
        snapshot_acl_pointer(self.0, protected)
    }
}

#[allow(unsafe_code)]
impl Drop for LocalAcl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

#[allow(unsafe_code)]
impl OwnedAclBuffer {
    fn new(bytes: usize, revision: u32, path: &Path) -> Result<Self, FilesystemAclError> {
        let bytes = u32::try_from(bytes).map_err(|_| FilesystemAclError::AclSizeOverflow {
            path: path.to_path_buf(),
        })?;
        let words = bytes.div_ceil(size_of::<u32>() as u32);
        let mut storage = vec![0u32; words as usize];
        if unsafe { InitializeAcl(storage.as_mut_ptr().cast(), bytes, revision) } == 0 {
            return Err(FilesystemAclError::AclInitialize {
                path: path.to_path_buf(),
                code: unsafe { GetLastError() },
            });
        }
        Ok(Self { storage })
    }

    fn from_persisted(snapshot: &PersistedDacl) -> Self {
        let mut storage = vec![0u32; snapshot.bytes().len().div_ceil(size_of::<u32>())];
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::copy_nonoverlapping(
                snapshot.bytes().as_ptr(),
                storage.as_mut_ptr().cast::<u8>(),
                snapshot.bytes().len(),
            );
        }
        Self { storage }
    }

    fn as_ptr(&self) -> *mut ACL {
        self.storage.as_ptr().cast_mut().cast()
    }
}

#[allow(unsafe_code)]
fn derive_package_sid(tag: &str) -> Result<String, FilesystemAclError> {
    use windows_sys::Win32::Security::{
        FreeSid, Isolation::DeriveAppContainerSidFromAppContainerName,
    };
    let name = format!("Cageforge.{tag}")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut sid = std::ptr::null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr < 0 {
        return Err(FilesystemAclError::FilePolicySid { code: hr as u32 });
    }
    let string = crate::win::sid_to_string(sid);
    unsafe {
        FreeSid(sid);
    }
    string.map_err(|code| FilesystemAclError::FilePolicySid { code })
}

fn entries_for_existing_path(entries: &[AclEntry], is_directory: bool) -> Vec<AclEntry> {
    entries
        .iter()
        .map(|entry| AclEntry {
            sid: entry.sid.clone(),
            mode: entry.mode,
            mask: entry.mask,
            inheritance: if is_directory {
                entry.inheritance
            } else {
                AclInheritance::Exact
            },
        })
        .collect()
}

fn nested_acl_boundaries(
    root: &Path,
    foundations: &BTreeMap<NativePathKey, PendingAclOperation>,
    denies: &BTreeMap<NativePathKey, PendingAclOperation>,
) -> Vec<PathBuf> {
    let key = NativePathKey::new(root);
    key.subtree_in(foundations)
        .chain(key.subtree_in(denies))
        .map(|operation| operation.path.as_path())
        .filter(|candidate| !paths_equal(candidate, root) && is_within(candidate, root))
        .map(Path::to_path_buf)
        .collect()
}

#[allow(unsafe_code)]
fn apply_persisted_dacl(
    path: &ValidatedPath,
    descriptor: &PersistedDacl,
) -> Result<(), FilesystemAclError> {
    let acl = OwnedAclBuffer::from_persisted(descriptor);
    let security_information = DACL_SECURITY_INFORMATION
        | if descriptor.is_protected() {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    let status = unsafe {
        SetSecurityInfo(
            path.raw_handle(),
            SE_FILE_OBJECT,
            security_information,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl.as_ptr(),
            std::ptr::null_mut(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(FilesystemAclError::AclApply {
            path: path.final_path().to_path_buf(),
            code: status,
        })
    }
}

#[allow(unsafe_code)]
fn dacl_entry_summary(
    path: &ValidatedPath,
    descriptor: &PersistedDacl,
) -> Result<String, FilesystemAclError> {
    let acl = OwnedAclBuffer::from_persisted(descriptor);
    let information = acl_information(path, acl.as_ptr())?;
    let mut entries = Vec::with_capacity(information.AceCount as usize);
    for index in 0..information.AceCount {
        let raw = ace(path, acl.as_ptr(), index)?;
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        let mask = if matches!(
            header.AceType,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE
        ) && (header.AceSize as usize) >= size_of::<ACCESS_ALLOWED_ACE>()
        {
            unsafe { (*raw.cast::<ACCESS_ALLOWED_ACE>()).Mask }
        } else {
            0
        };
        entries.push(format!(
            "type={:#x}/flags={:#x}/mask={mask:#x}",
            header.AceType, header.AceFlags
        ));
    }
    Ok(format!("entries=[{}]", entries.join(",")))
}

fn persisted_identity(path: &ValidatedPath) -> PersistedFileIdentity {
    PersistedFileIdentity::new(
        path.identity().volume_serial_number(),
        *path.identity().file_id(),
    )
}

fn snapshot_dacl(
    path: &ValidatedPath,
    dacl: *mut ACL,
    protected: bool,
) -> Result<PersistedDacl, FilesystemAclError> {
    snapshot_acl_pointer(dacl, protected).map_err(|error| match error {
        FilesystemAclError::CapabilityModel(CapabilityStateError::InvalidDacl) => {
            FilesystemAclError::InvalidDaclSnapshot {
                path: path.final_path().to_path_buf(),
            }
        }
        other => other,
    })
}

#[allow(unsafe_code)]
fn snapshot_acl_pointer(
    dacl: *mut ACL,
    protected: bool,
) -> Result<PersistedDacl, FilesystemAclError> {
    if dacl.is_null() {
        return Err(CapabilityStateError::InvalidDacl.into());
    }
    let mut information = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut information).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(CapabilityStateError::InvalidDacl.into());
    }
    let length = usize::try_from(information.AclBytesInUse)
        .map_err(|_| CapabilityStateError::InvalidDacl)?;
    if length < size_of::<ACL>() || length > u16::MAX as usize {
        return Err(CapabilityStateError::InvalidDacl.into());
    }
    let mut bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), length) }.to_vec();
    let acl_size_offset = offset_of!(ACL, AclSize);
    bytes[acl_size_offset..acl_size_offset + size_of::<u16>()]
        .copy_from_slice(&(length as u16).to_ne_bytes());
    PersistedDacl::new(bytes, protected).map_err(Into::into)
}

fn merge_pending(
    operations: &mut BTreeMap<NativePathKey, PendingAclOperation>,
    path: &Path,
    entries: Vec<AclEntry>,
    protect_dacl: bool,
    remove_sids: Vec<String>,
    excluded_roots: Vec<PathBuf>,
) {
    operations
        .entry(NativePathKey::new(path))
        .or_insert_with(|| PendingAclOperation::new(path.to_path_buf()))
        .merge(entries, protect_dacl, remove_sids, excluded_roots);
}

fn visit_subtree(
    root: &Path,
    excluded_roots: &[PathBuf],
    mut visit: impl FnMut(NativePathKey, PathBuf),
) -> Result<bool, FilesystemAclError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| FilesystemAclError::Metadata {
        path: root.to_path_buf(),
        source,
    })?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(FilesystemAclError::ReparsePoint {
            path: root.to_path_buf(),
        });
    }
    if !metadata.is_dir() {
        return Ok(false);
    }
    let mut complete = true;
    let excluded = NativeRootIndex::new(
        excluded_roots
            .iter()
            .map(|path| (NativePathKey::new(path), ()))
            .collect(),
        usize::MAX,
    );
    let mut stack = vec![root.to_path_buf()];
    while let Some(parent) = stack.pop() {
        let entries = match fs::read_dir(&parent) {
            Ok(entries) => entries,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                complete = false;
                continue;
            }
            Err(source) => {
                return Err(FilesystemAclError::Enumerate {
                    path: parent.clone(),
                    source,
                });
            }
        };
        let mut children = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| FilesystemAclError::Enumerate {
                path: parent.clone(),
                source,
            })?;
            let child = entry.path();
            let key = NativePathKey::new(&child);
            if excluded.nearest(&key).is_some() {
                complete = false;
                continue;
            }
            let metadata = entry
                .metadata()
                .map_err(|source| FilesystemAclError::Metadata {
                    path: child.clone(),
                    source,
                })?;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                complete = false;
                continue;
            }
            if !metadata.is_dir() {
                visit(key, child);
                continue;
            }
            children.push((key, child));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (key, child) in children.into_iter().rev() {
            stack.push(child.clone());
            visit(key, child);
        }
    }
    Ok(complete)
}

fn open_discovered_acl_path(
    path: &Path,
    buffers: &mut PathBuffers,
) -> Result<Option<ValidatedPath>, FilesystemAclError> {
    match ValidatedPath::open_acl_buffered(path, buffers) {
        Ok(path) => Ok(Some(path)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn rollback(
    operations: &[AppliedAclOperation],
    state: &mut CapabilityStateSession<'_>,
    original: FilesystemAclError,
) -> FilesystemAclError {
    for operation in operations.iter().rev() {
        if let Err(recovery) = operation.rollback(state) {
            return FilesystemAclError::JournalRecovery {
                original: Box::new(original),
                recovery: Box::new(recovery),
            };
        }
    }
    original
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use cageforge_path::NativePathKey;
    use pretty_assertions::assert_eq;
    use windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD;

    use super::{
        AclAccessMode, AclEntry, AclInheritance, PendingAclOperation, READ_ALLOW_MASK,
        WRITE_ALLOW_MASK, entries_for_existing_path, materialization::materialization_components,
        nested_acl_boundaries, open_discovered_acl_path, visit_subtree,
    };

    #[test]
    fn overlapping_allow_requirements_merge_independently_of_order() {
        let mut first = PendingAclOperation::new(PathBuf::from(r"C:\workspace"));
        first.merge(
            vec![AclEntry::allow("S-1-5-21-1", READ_ALLOW_MASK)],
            false,
            Vec::new(),
            Vec::new(),
        );
        first.merge(
            vec![AclEntry::allow("S-1-5-21-1", WRITE_ALLOW_MASK)],
            false,
            Vec::new(),
            Vec::new(),
        );
        let mut second = PendingAclOperation::new(PathBuf::from(r"C:\workspace"));
        second.merge(
            vec![AclEntry::allow("S-1-5-21-1", WRITE_ALLOW_MASK)],
            false,
            Vec::new(),
            Vec::new(),
        );
        second.merge(
            vec![AclEntry::allow("S-1-5-21-1", READ_ALLOW_MASK)],
            false,
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(allow_mask(&first), READ_ALLOW_MASK | WRITE_ALLOW_MASK);
        assert_eq!(allow_mask(&first), allow_mask(&second));
    }

    #[test]
    fn writable_root_grant_cannot_delete_unprotected_children() {
        assert_eq!(WRITE_ALLOW_MASK & FILE_DELETE_CHILD, 0);
    }

    #[test]
    fn sid_must_fit_inside_the_ace_before_native_validation() {
        let mut ace = vec![0u8; 16];
        ace[5] = 1;
        assert!(crate::acl_contract::sid_fits_ace_bytes(&ace, 4));
        assert!(!crate::acl_contract::sid_fits_ace_bytes(&ace[..15], 4));
        assert!(!crate::acl_contract::sid_fits_ace_bytes(&ace, 9));
    }

    #[test]
    fn existing_file_acl_entries_do_not_retain_directory_inheritance() {
        let entries =
            entries_for_existing_path(&[AclEntry::allow("S-1-5-21-1", READ_ALLOW_MASK)], false);

        assert_eq!(entries[0].inheritance, AclInheritance::Exact);
        assert_eq!(entries[0].mask, READ_ALLOW_MASK);
    }

    #[test]
    fn existing_directory_acl_entries_remain_inheritable() {
        let entries =
            entries_for_existing_path(&[AclEntry::allow("S-1-5-21-1", READ_ALLOW_MASK)], true);

        assert_eq!(entries[0].inheritance, AclInheritance::Subtree);
        assert_eq!(entries[0].mask, READ_ALLOW_MASK);
    }

    fn subtree_paths(
        root: &std::path::Path,
        excluded: &[PathBuf],
    ) -> Result<Vec<PathBuf>, super::FilesystemAclError> {
        let mut paths = Vec::new();
        visit_subtree(root, excluded, |_, path| paths.push(path))?;
        Ok(paths)
    }

    #[test]
    fn subtree_enumeration_excludes_the_complete_writable_boundary() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let denied = temporary.path().join("denied");
        let sibling = denied.join("sibling");
        let writable = denied.join("writable");
        let writable_child = writable.join("child");
        std::fs::create_dir_all(&sibling).expect("denied sibling");
        std::fs::create_dir_all(&writable_child).expect("writable child");

        let paths = subtree_paths(&denied, std::slice::from_ref(&writable))
            .expect("enumerate denied subtree");

        assert!(paths.contains(&sibling));
        assert!(!paths.contains(&writable));
        assert!(!paths.contains(&writable_child));
    }

    #[test]
    fn broader_allow_scan_excludes_more_specific_acl_boundaries() {
        let workspace = PathBuf::from(r"C:\workspace");
        let minimal = workspace.join("runtime");
        let protected = workspace.join("protected");
        let unrelated = PathBuf::from(r"C:\other");
        let mut foundations = BTreeMap::new();
        for path in [&workspace, &minimal, &unrelated] {
            foundations.insert(
                NativePathKey::new(path),
                PendingAclOperation::new(path.clone()),
            );
        }
        let mut denies = BTreeMap::new();
        denies.insert(
            NativePathKey::new(&protected),
            PendingAclOperation::new(protected.clone()),
        );

        let exclusions = nested_acl_boundaries(&workspace, &foundations, &denies);

        assert_eq!(exclusions, vec![minimal, protected]);
    }

    #[test]
    fn subtree_enumeration_does_not_follow_or_adopt_a_child_reparse_point() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let root = temporary.path().join("root");
        let outside = temporary.path().join("outside");
        let outside_child = outside.join("secret.txt");
        let junction = root.join("junction");
        std::fs::create_dir(&root).expect("scan root");
        std::fs::create_dir(&outside).expect("external target");
        std::fs::write(&outside_child, b"secret").expect("external fixture");
        std::os::windows::fs::symlink_dir(&outside, &junction).expect("directory reparse point");

        let paths = subtree_paths(&root, &[]).expect("enumerate without following reparse point");

        assert!(!paths.contains(&junction));
        assert!(!paths.contains(&outside_child));
        assert!(subtree_paths(&junction, &[]).is_err());
    }

    #[test]
    fn vanished_descendant_is_absent_but_other_validation_errors_fail_closed() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let vanished = temporary.path().join("vanished.txt");

        assert!(
            open_discovered_acl_path(&vanished, &mut super::PathBuffers::default())
                .expect("missing descendant is not an ACL target")
                .is_none()
        );
        assert!(
            open_discovered_acl_path(
                PathBuf::from("relative").as_path(),
                &mut super::PathBuffers::default()
            )
            .is_err()
        );
    }

    #[test]
    fn materialization_components_are_parent_first_and_use_native_identity() {
        assert_eq!(
            materialization_components(
                PathBuf::from(r"C:\Workspace").as_path(),
                PathBuf::from(r"c:\workspace\missing\leaf").as_path(),
            )
            .expect("validated descendants"),
            vec![
                PathBuf::from(r"c:\workspace\missing"),
                PathBuf::from(r"c:\workspace\missing\leaf"),
            ]
        );
    }

    #[test]
    fn materialization_components_reject_parent_traversal_and_external_paths() {
        for target in [
            PathBuf::from(r"C:\Workspace\..\outside"),
            PathBuf::from(r"D:\outside"),
        ] {
            assert!(
                materialization_components(PathBuf::from(r"C:\Workspace").as_path(), &target)
                    .is_err()
            );
        }
    }

    fn allow_mask(operation: &PendingAclOperation) -> u32 {
        operation
            .entries
            .get(&("S-1-5-21-1".to_string(), AclAccessMode::Allow.key()))
            .expect("merged allow entry")
            .mask
    }
}
