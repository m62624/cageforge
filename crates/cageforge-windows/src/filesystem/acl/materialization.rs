// SPDX-License-Identifier: Apache-2.0

//! Create, pin and verify missing paths. Cleanup checks the same marker and file identity.

use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};

use cageforge_path::{is_within, paths_equal};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
    SetFileInformationByHandle,
};

use super::{
    FilesystemAclError, LocalSid, MATERIALIZATION_MARKER_NAME, SecurityDescriptor, ntfs,
    persisted_identity, snapshot_acl_pointer,
};
use crate::capability::state::{MaterializationRemovalPhase, MaterializedObject, PersistedDacl};
use crate::capability::state_runtime::{
    CapabilityStateTransitionError, MaterializationEvidence, MaterializationRecovery,
};
use crate::capability::store::CapabilityStateSession;
use crate::filesystem::path::ValidatedPath;
use crate::filesystem::plan::{FilesystemPlan, MissingFilesystemTargetKind};
use crate::native_strings::wide_path;

struct CreationSecurityDescriptor {
    descriptor: LocalSecurityDescriptor,
    snapshot: PersistedDacl,
}

struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

pub(super) struct MaterializedMissingPaths {
    pub(super) retained_paths: Vec<ValidatedPath>,
    pub(super) directories: Vec<PathBuf>,
}

struct VerifiedMaterialization {
    evidence: MaterializationEvidence,
    retained_paths: [ValidatedPath; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreationDescriptorKind {
    Directory,
    Marker,
}

#[allow(unsafe_code)]
impl CreationSecurityDescriptor {
    fn new(owner_sid: &str, kind: CreationDescriptorKind) -> Result<Self, FilesystemAclError> {
        let sddl = kind.sddl(owner_sid);
        let wide = sddl
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
            || descriptor.is_null()
        {
            return Err(FilesystemAclError::MaterializationDescriptor {
                code: unsafe { GetLastError() },
            });
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        if unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
        } == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(FilesystemAclError::MaterializationDescriptor {
                code: unsafe { GetLastError() },
            });
        }
        let snapshot = snapshot_acl_pointer(dacl, true)?;
        Ok(Self {
            descriptor,
            snapshot,
        })
    }

    fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: 0,
        }
    }
}

#[allow(unsafe_code)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

impl MaterializedMissingPaths {
    pub(super) fn apply(
        filesystem: &FilesystemPlan,
        state: &mut CapabilityStateSession<'_>,
    ) -> Result<Self, FilesystemAclError> {
        let owner_sid = state.owner_sid().to_string();
        let owner = LocalSid::parse("materialization owner", &owner_sid)?;
        let directory_descriptor =
            CreationSecurityDescriptor::new(&owner_sid, CreationDescriptorKind::Directory)?;
        let marker_descriptor =
            CreationSecurityDescriptor::new(&owner_sid, CreationDescriptorKind::Marker)?;
        let mut materialized = Self {
            retained_paths: Vec::new(),
            directories: Vec::new(),
        };
        materialized.recover_pending(state, &owner)?;
        for target in filesystem.missing_targets() {
            if target.kind() == MissingFilesystemTargetKind::SkippedScope {
                continue;
            }
            let anchor = target.anchor().ok_or_else(|| {
                FilesystemAclError::MaterializationMissingAnchor {
                    path: target.path().to_path_buf(),
                }
            })?;
            for path in materialization_components(anchor.final_path(), target.path())? {
                materialized.retain_or_create(
                    state,
                    &path,
                    &owner,
                    &directory_descriptor,
                    &marker_descriptor,
                )?;
            }
        }
        Ok(materialized)
    }

    pub(super) fn recover_pending(
        &mut self,
        state: &mut CapabilityStateSession<'_>,
        owner: &LocalSid,
    ) -> Result<(), FilesystemAclError> {
        let Some(pending) = state.pending_materialization() else {
            return Ok(());
        };
        let path = pending.path().to_path_buf();
        let descriptor = pending.descriptor().clone();
        let marker_path = pending.marker_path().to_path_buf();
        let marker_descriptor = pending.marker_descriptor().clone();
        let marker_nonce = *pending.marker_nonce();
        match fs::symlink_metadata(&path) {
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                let outcome = state.resolve_materialization(None)?;
                if outcome != MaterializationRecovery::Absent {
                    return Err(FilesystemAclError::MaterializationOutcome {
                        path,
                        actual: materialization_outcome_label(outcome),
                    });
                }
            }
            Err(source) => {
                return Err(FilesystemAclError::MaterializationMetadata { path, source });
            }
            Ok(_) => {
                let verified = verify_materialization(
                    &path,
                    &descriptor,
                    &marker_path,
                    &marker_descriptor,
                    &marker_nonce,
                    owner,
                )?;
                let outcome = state.resolve_materialization(Some(verified.evidence))?;
                if outcome != MaterializationRecovery::Present {
                    return Err(FilesystemAclError::MaterializationOutcome {
                        path,
                        actual: materialization_outcome_label(outcome),
                    });
                }
                self.directories.push(path);
                self.retained_paths.extend(verified.retained_paths);
            }
        }
        Ok(())
    }

    fn retain_or_create(
        &mut self,
        state: &mut CapabilityStateSession<'_>,
        path: &Path,
        owner: &LocalSid,
        directory_descriptor: &CreationSecurityDescriptor,
        marker_descriptor: &CreationSecurityDescriptor,
    ) -> Result<(), FilesystemAclError> {
        if self
            .directories
            .iter()
            .any(|existing| paths_equal(existing, path))
        {
            return Ok(());
        }
        if let Some(recorded) = state.materialized_object(path).cloned() {
            let verified = verify_recorded_materialization(&recorded, owner)?;
            self.directories.push(path.to_path_buf());
            self.retained_paths.extend(verified.retained_paths);
            return Ok(());
        }
        match fs::symlink_metadata(path) {
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(FilesystemAclError::MaterializationMetadata {
                    path: path.to_path_buf(),
                    source,
                });
            }
            Ok(_) => {
                return Err(FilesystemAclError::MaterializationRace {
                    path: path.to_path_buf(),
                });
            }
        }
        let retained_paths = create_materialized_component(
            state,
            path,
            owner,
            directory_descriptor,
            marker_descriptor,
        )?;
        self.directories.push(path.to_path_buf());
        self.retained_paths.extend(retained_paths);
        Ok(())
    }
}

impl CreationDescriptorKind {
    fn sddl(self, owner_sid: &str) -> String {
        match self {
            Self::Directory => {
                format!("O:{owner_sid}D:P(A;OICI;FA;;;{owner_sid})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
            }
            Self::Marker => {
                format!("O:{owner_sid}D:P(A;;FA;;;{owner_sid})(A;;FA;;;BA)(A;;FA;;;SY)")
            }
        }
    }
}

pub(super) fn materialization_components(
    anchor: &Path,
    target: &Path,
) -> Result<Vec<PathBuf>, FilesystemAclError> {
    if !is_within(target, anchor) {
        return Err(FilesystemAclError::MaterializationOutsideAnchor {
            path: target.to_path_buf(),
            anchor: anchor.to_path_buf(),
        });
    }
    let mut components = Vec::new();
    let mut candidate = target;
    while !paths_equal(candidate, anchor) {
        components.push(candidate.to_path_buf());
        let Some(parent) = candidate.parent() else {
            return Err(FilesystemAclError::MaterializationOutsideAnchor {
                path: target.to_path_buf(),
                anchor: anchor.to_path_buf(),
            });
        };
        candidate = parent;
    }
    components.reverse();
    Ok(components)
}

#[allow(unsafe_code)]
fn create_materialized_component(
    state: &mut CapabilityStateSession<'_>,
    path: &Path,
    owner: &LocalSid,
    directory_descriptor: &CreationSecurityDescriptor,
    marker_descriptor: &CreationSecurityDescriptor,
) -> Result<[ValidatedPath; 2], FilesystemAclError> {
    let marker_path = path.join(MATERIALIZATION_MARKER_NAME);
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|source| FilesystemAclError::MaterializationRandom { source })?;
    if nonce.iter().all(|byte| *byte == 0) {
        nonce[0] = 1;
    }
    state.begin_materialization(
        path.to_path_buf(),
        directory_descriptor.snapshot.clone(),
        marker_path.clone(),
        marker_descriptor.snapshot.clone(),
        nonce,
    )?;

    let path_wide = wide_path(path);
    let directory_attributes = directory_descriptor.security_attributes();
    if unsafe { CreateDirectoryW(path_wide.as_ptr(), &raw const directory_attributes) } == 0 {
        let code = unsafe { GetLastError() };
        return Err(if code == ERROR_ALREADY_EXISTS {
            FilesystemAclError::MaterializationRace {
                path: path.to_path_buf(),
            }
        } else {
            FilesystemAclError::MaterializationCreate {
                path: path.to_path_buf(),
                code,
            }
        });
    }
    let retained_directory = ValidatedPath::open_for_acl(path)?;

    let marker_wide = wide_path(&marker_path);
    let marker_attributes = marker_descriptor.security_attributes();
    let marker_handle = unsafe {
        CreateFileW(
            marker_wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const marker_attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if marker_handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        return Err(if code == ERROR_ALREADY_EXISTS {
            FilesystemAclError::MaterializationRace { path: marker_path }
        } else {
            FilesystemAclError::MaterializationMarkerCreate {
                path: marker_path,
                code,
            }
        });
    }
    let mut marker_file = unsafe { File::from_raw_handle(marker_handle as RawHandle) };
    marker_file
        .write_all(&nonce)
        .and_then(|()| marker_file.sync_all())
        .map_err(|source| FilesystemAclError::MaterializationMarkerWrite {
            path: marker_path.clone(),
            source,
        })?;

    let verified = verify_materialization(
        path,
        &directory_descriptor.snapshot,
        &marker_path,
        &marker_descriptor.snapshot,
        &nonce,
        owner,
    )?;
    drop(marker_file);
    drop(retained_directory);
    let VerifiedMaterialization {
        evidence,
        retained_paths,
    } = verified;
    let outcome = state.resolve_materialization(Some(evidence))?;
    if outcome != MaterializationRecovery::Present {
        return Err(FilesystemAclError::MaterializationOutcome {
            path: path.to_path_buf(),
            actual: materialization_outcome_label(outcome),
        });
    }
    Ok(retained_paths)
}

fn verify_recorded_materialization(
    recorded: &crate::capability::state::MaterializedObject,
    owner: &LocalSid,
) -> Result<VerifiedMaterialization, FilesystemAclError> {
    let verified = verify_materialization(
        recorded.path(),
        recorded.descriptor(),
        recorded.marker_path(),
        recorded.marker_descriptor(),
        recorded.marker_nonce(),
        owner,
    )?;
    if &persisted_identity(&verified.retained_paths[0]) != recorded.identity()
        || &persisted_identity(&verified.retained_paths[1]) != recorded.marker_identity()
    {
        return Err(FilesystemAclError::CapabilityTransition(
            CapabilityStateTransitionError::MaterializationDrift {
                path: recorded.path().to_path_buf(),
            },
        ));
    }
    Ok(verified)
}

fn verify_materialization(
    path: &Path,
    expected_descriptor: &PersistedDacl,
    marker_path: &Path,
    expected_marker_descriptor: &PersistedDacl,
    expected_nonce: &[u8; 32],
    owner: &LocalSid,
) -> Result<VerifiedMaterialization, FilesystemAclError> {
    let directory = ValidatedPath::open_for_acl(path)?;
    let marker = ValidatedPath::open_file_for_readback(marker_path)?;
    let descriptor = SecurityDescriptor::read(&directory)?;
    descriptor.verify_owner(&directory, owner)?;
    if descriptor.snapshot(&directory)? != *expected_descriptor {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: path.to_path_buf(),
        });
    }
    let marker_security = SecurityDescriptor::read(&marker)?;
    marker_security.verify_owner(&marker, owner)?;
    if marker_security.snapshot(&marker)? != *expected_marker_descriptor {
        return Err(FilesystemAclError::DescriptorSnapshotMismatch {
            path: marker_path.to_path_buf(),
        });
    }
    verify_marker_handle_contents(&marker, expected_nonce)?;
    let evidence = MaterializationEvidence::new(
        persisted_identity(&directory),
        expected_descriptor.clone(),
        persisted_identity(&marker),
        expected_marker_descriptor.clone(),
        *expected_nonce,
    );
    Ok(VerifiedMaterialization {
        evidence,
        retained_paths: [directory, marker],
    })
}

const fn materialization_outcome_label(outcome: MaterializationRecovery) -> &'static str {
    match outcome {
        MaterializationRecovery::Absent => "absent",
        MaterializationRecovery::Present => "present",
    }
}

pub(super) fn recover_pending_materialization_removal(
    state: &mut CapabilityStateSession<'_>,
    owner: &LocalSid,
) -> Result<(), FilesystemAclError> {
    let Some(pending) = state.pending_materialization_removal() else {
        return Ok(());
    };
    let object = pending.object().clone();
    require_released_acls(state, &object)?;
    match pending.phase() {
        MaterializationRemovalPhase::MarkerDeleteArmed => {
            continue_marker_removal(state, &object, owner)
        }
        MaterializationRemovalPhase::DirectoryDeleteArmed => {
            continue_directory_removal(state, &object, owner)
        }
    }
}

// A retained ACL row or identity conflict still needs this object as
// evidence. This also applies to a removal armed by a previous version.
fn require_released_acls(
    state: &CapabilityStateSession<'_>,
    object: &MaterializedObject,
) -> Result<(), FilesystemAclError> {
    if state
        .checked_acl_object(object.path(), object.identity(), object.descriptor())?
        .is_some()
        || state
            .checked_acl_object(
                object.marker_path(),
                object.marker_identity(),
                object.marker_descriptor(),
            )?
            .is_some()
    {
        return Err(CapabilityStateTransitionError::MaterializationDrift {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    Ok(())
}

pub(super) fn remove_materialized_object(
    state: &mut CapabilityStateSession<'_>,
    object: &MaterializedObject,
    owner: &LocalSid,
) -> Result<(), FilesystemAclError> {
    require_released_acls(state, object)?;
    let directory = match verify_materialized_directory_for_cleanup(object, owner) {
        Ok(directory) => directory,
        // A private temp tree can disappear before uninstall. A missing
        // marker in a live directory still fails the normal checks below.
        Err(FilesystemAclError::InvalidPath(error))
            if error.is_not_found() && ntfs::confirmed_materialization_deleted(object) =>
        {
            state.retire_deleted_materialization(object)?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let marker = verify_materialized_marker_for_cleanup(object, owner)?;
    // Leave the marker intact when the user has stored files here. Do
    // this before arming an intent so unrelated directories can be removed.
    verify_directory_contents(object.path(), Some(object.marker_path()))?;
    state.begin_materialization_removal(object.path())?;
    delete_validated_path(marker, object.marker_path())?;
    state.arm_materialized_directory_removal(object.identity())?;
    remove_empty_materialized_directory(state, object, directory)
}

fn continue_marker_removal(
    state: &mut CapabilityStateSession<'_>,
    object: &MaterializedObject,
    owner: &LocalSid,
) -> Result<(), FilesystemAclError> {
    let directory = verify_materialized_directory_for_cleanup(object, owner)?;
    match fs::symlink_metadata(object.marker_path()) {
        Ok(_) => {
            let marker = verify_materialized_marker_for_cleanup(object, owner)?;
            verify_directory_contents(object.path(), Some(object.marker_path()))?;
            delete_validated_path(marker, object.marker_path())?;
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(FilesystemAclError::MaterializationMetadata {
                path: object.marker_path().to_path_buf(),
                source,
            });
        }
    }
    state.arm_materialized_directory_removal(object.identity())?;
    remove_empty_materialized_directory(state, object, directory)
}

fn continue_directory_removal(
    state: &mut CapabilityStateSession<'_>,
    object: &MaterializedObject,
    owner: &LocalSid,
) -> Result<(), FilesystemAclError> {
    match fs::symlink_metadata(object.path()) {
        Err(source)
            if source.kind() == std::io::ErrorKind::NotFound
                && ntfs::confirmed_materialization_deleted(object) =>
        {
            state.resolve_materialization_removal(object.identity())?;
            Ok(())
        }
        Err(source) => Err(FilesystemAclError::MaterializationMetadata {
            path: object.path().to_path_buf(),
            source,
        }),
        Ok(_) => {
            let directory = verify_materialized_directory_for_cleanup(object, owner)?;
            remove_empty_materialized_directory(state, object, directory)
        }
    }
}

fn remove_empty_materialized_directory(
    state: &mut CapabilityStateSession<'_>,
    object: &MaterializedObject,
    directory: ValidatedPath,
) -> Result<(), FilesystemAclError> {
    verify_directory_contents(object.path(), None)?;
    delete_validated_path(directory, object.path())?;
    state.resolve_materialization_removal(object.identity())?;
    Ok(())
}

fn verify_directory_contents(
    path: &Path,
    allowed_marker: Option<&Path>,
) -> Result<(), FilesystemAclError> {
    let enumerate = |source| FilesystemAclError::Enumerate {
        path: path.to_path_buf(),
        source,
    };
    for entry in fs::read_dir(path).map_err(enumerate)? {
        let child = entry.map_err(enumerate)?.path();
        if allowed_marker.map(Path::as_os_str) != Some(child.as_os_str()) {
            return Err(FilesystemAclError::MaterializationNotEmpty {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn verify_materialized_directory_for_cleanup(
    object: &MaterializedObject,
    owner: &LocalSid,
) -> Result<ValidatedPath, FilesystemAclError> {
    let directory = ValidatedPath::open_for_cleanup(object.path())?;
    if &persisted_identity(&directory) != object.identity() {
        return Err(CapabilityStateTransitionError::MaterializationDrift {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    let descriptor = SecurityDescriptor::read(&directory)?;
    descriptor.verify_owner(&directory, owner)?;
    if descriptor.snapshot(&directory)? != *object.descriptor() {
        return Err(CapabilityStateTransitionError::MaterializationDrift {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    Ok(directory)
}

fn verify_materialized_marker_for_cleanup(
    object: &MaterializedObject,
    owner: &LocalSid,
) -> Result<ValidatedPath, FilesystemAclError> {
    let marker = ValidatedPath::open_file_for_cleanup(object.marker_path())?;
    if &persisted_identity(&marker) != object.marker_identity() {
        return Err(CapabilityStateTransitionError::MaterializationDrift {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    let descriptor = SecurityDescriptor::read(&marker)?;
    descriptor.verify_owner(&marker, owner)?;
    if descriptor.snapshot(&marker)? != *object.marker_descriptor() {
        return Err(CapabilityStateTransitionError::MaterializationDrift {
            path: object.path().to_path_buf(),
        }
        .into());
    }
    verify_marker_handle_contents(&marker, object.marker_nonce())?;
    Ok(marker)
}

fn verify_marker_handle_contents(
    marker: &ValidatedPath,
    expected_nonce: &[u8; 32],
) -> Result<(), FilesystemAclError> {
    let mut file = marker.try_clone_file().map_err(|source| {
        FilesystemAclError::MaterializationMarkerRead {
            path: marker.final_path().to_path_buf(),
            source,
        }
    })?;
    let mut contents = [0u8; 33];
    let mut length = 0;
    while length < contents.len() {
        let read = file.read(&mut contents[length..]).map_err(|source| {
            FilesystemAclError::MaterializationMarkerRead {
                path: marker.final_path().to_path_buf(),
                source,
            }
        })?;
        if read == 0 {
            break;
        }
        length += read;
    }
    if length == expected_nonce.len() && contents[..length] == expected_nonce[..] {
        Ok(())
    } else {
        Err(FilesystemAclError::MaterializationMarkerMismatch {
            path: marker.final_path().to_path_buf(),
        })
    }
}

#[allow(unsafe_code)]
fn delete_validated_path(
    path: ValidatedPath,
    expected_path: &Path,
) -> Result<(), FilesystemAclError> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            path.raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(FilesystemAclError::MaterializationRemove {
            path: expected_path.to_path_buf(),
            code: unsafe { GetLastError() },
        });
    }
    drop(path);
    match fs::symlink_metadata(expected_path) {
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(FilesystemAclError::MaterializationMetadata {
            path: expected_path.to_path_buf(),
            source,
        }),
        Ok(_) => Err(FilesystemAclError::MaterializationRemoveReadBack {
            path: expected_path.to_path_buf(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonempty_materializations_survive_uninstall_and_interrupted_marker_deletion() {
        use super::super::FilesystemAclEnforcement;
        use crate::capability::store::test_store;

        let (_dir, store) = test_store();
        let user = tempfile::tempdir().unwrap();
        let root = user.path().canonicalize().unwrap();
        let keep = root.join("keep");
        let empty = root.join("empty");
        let mut state = store.begin().unwrap();
        let sid = state.owner_sid().to_owned();
        let owner = LocalSid::parse("owner", &sid).unwrap();
        let descriptor = |kind| CreationSecurityDescriptor::new(&sid, kind).unwrap();
        for path in [&keep, &empty] {
            create_materialized_component(
                &mut state,
                path,
                &owner,
                &descriptor(CreationDescriptorKind::Directory),
                &descriptor(CreationDescriptorKind::Marker),
            )
            .unwrap();
        }
        state.finish().unwrap();

        let marker = keep.join(MATERIALIZATION_MARKER_NAME);
        let nonce = fs::read(&marker).unwrap();
        let data = keep.join("output");
        fs::write(&data, b"result").unwrap();
        let uninstall =
            || FilesystemAclEnforcement::cleanup_uninstall(&store, None, &mut |_, _| {}).unwrap();
        assert_eq!(uninstall(), (1, 1));
        assert!(!empty.exists());
        assert_eq!(fs::read(&marker).unwrap(), nonce);

        // Older uninstallers could arm a removal and delete the marker
        // before discovering the user's file. Replay must not delete it.
        let mut state = store.begin().unwrap();
        assert!(state.pending_materialization_removal().is_none());
        let id = state.materialized_objects()[0].identity().clone();
        state.begin_materialization_removal(&keep).unwrap();
        state.finish().unwrap();
        assert_eq!(uninstall(), (0, 1));
        assert_eq!(fs::read(&marker).unwrap(), nonce);
        let mut state = store.begin().unwrap();
        fs::remove_file(marker).unwrap();
        state.arm_materialized_directory_removal(&id).unwrap();
        state.finish().unwrap();
        assert_eq!(uninstall(), (0, 1));
        assert_eq!(fs::read(&data).unwrap(), b"result");
        fs::remove_file(data).unwrap();
        assert_eq!(uninstall(), (1, 0));
        assert!(!keep.exists());
        assert_eq!(uninstall(), (0, 0));
    }
}
