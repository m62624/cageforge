// SPDX-License-Identifier: Apache-2.0

//! The elevated helper checks only setup-owned files. Project ACLs are
//! recovered by the original caller, before handing off the lifecycle lease.

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle,
};

use super::{
    NativeSetupFailure, NativeSetupResult, database_failure, setup_path_exists, state_files,
};
use crate::capability_state::{CAPABILITY_STATE_NAME, database::DatabaseError, storage};
use crate::setup_protocol::{
    CREDENTIALS_FILE, SETUP_MARKER_FILE, SetupFailureCode, SetupRequest, SetupStage,
};

// The installation must not adopt unresolved SIDs after an interrupted teardown.
const RETIRING: &str = "RetiringNamespace";

pub(super) struct Checkpoint {
    namespace: Option<String>,
    live: Option<[u8; 32]>,
    destination: Option<PathBuf>,
    retained: bool,
}

impl Checkpoint {
    pub(super) fn allow_install(lease: &super::registry::OwnerSetupLease) -> NativeSetupResult<()> {
        if lease.read_grant(RETIRING)?.is_some() {
            return Err(NativeSetupFailure::new(
                SetupStage::Uninstall,
                SetupFailureCode::Cleanup,
                None,
                "finish the interrupted uninstall before installing again",
            ));
        }
        Ok(())
    }

    pub(super) fn verify(
        request: &SetupRequest,
        lease: &super::registry::OwnerSetupLease,
    ) -> NativeSetupResult<Self> {
        let proof = request.cleanup.as_ref().ok_or_else(changed)?;
        let path = request.state_directory.join(CAPABILITY_STATE_NAME);
        let marker = path.with_file_name(SETUP_MARKER_FILE);
        let fingerprint = if setup_path_exists(&marker)? {
            let file = super::open_existing_capability_file(request, &marker)?;
            Some(crate::setup_protocol::marker_digest(&file).map_err(|_| changed())?)
        } else {
            None
        };
        if fingerprint != proof.marker {
            return Err(changed());
        }
        let mut namespace = None;
        let destination = if let Some(digest) = proof.database {
            let files = state_files(request, &path);
            // Recheck under the elevated lease before removing any resources.
            // A stale legacy copy must never seed the next installation.
            files.require_settled_files().map_err(database_failure)?;
            let (state, db) = files.open(None).map_err(database_failure)?;
            if db.cleanup_digest().map_err(database_failure)? != digest
                || proof.deferred == state.filesystem_cleanup_complete()
                || !state.named_pipe_acls.is_empty()
                || state.pending_acl_mutation.is_some()
                || state.pending_inherited_acl_release.is_some()
                || state.pending_materialization.is_some()
            {
                return Err(changed());
            }
            if let Some(saved) = lease.read_grant(RETIRING)?
                && saved != state.namespace_sid
            {
                return Err(changed());
            }
            namespace = Some(state.namespace_sid.clone());
            if proof.deferred {
                let saved = lease.group_sid()?;
                if let (Some(old), Some(current)) = (&saved, &proof.group_sid)
                    && old != current
                {
                    return Err(changed());
                }
                let name = state
                    .retired_name(saved.or_else(|| proof.group_sid.clone()).as_deref())
                    .map_err(database_failure)?;
                let target = path.with_file_name(name);
                if setup_path_exists(&target)?
                    || setup_path_exists(&target.with_extension("db-journal"))?
                    || setup_path_exists(&target.with_extension("intent"))?
                {
                    return Err(changed());
                }
                Some(target)
            } else {
                None
            }
        } else {
            // The last retry may have been interrupted after removing an
            // empty journal. Never let a stale retry remove a new setup.
            if proof.deferred
                || setup_path_exists(&path)?
                || setup_path_exists(&path.with_extension("json"))?
                || setup_path_exists(&path.with_extension("json.backup"))?
                || setup_path_exists(&path.with_file_name(SETUP_MARKER_FILE))?
                || setup_path_exists(&path.with_file_name(CREDENTIALS_FILE))?
            {
                return Err(changed());
            }
            None
        };
        let mut retained = destination.is_some();
        for (archive, group) in
            storage::retired_databases(&request.state_directory).map_err(database_failure)?
        {
            let files = state_files(request, &archive);
            let (remaining, db) = files
                .read_retired(group.as_deref())
                .map_err(database_failure)?;
            if remaining == 0 {
                let digest = db.cleanup_digest().map_err(database_failure)?;
                drop(db);
                retire(request, &archive, digest, None)?;
            } else {
                retained = true;
            }
        }
        Ok(Self {
            namespace,
            live: proof.database,
            destination,
            retained,
        })
    }

    pub(super) fn begin(&self, lease: &super::registry::OwnerSetupLease) -> NativeSetupResult<()> {
        if let Some(namespace) = &self.namespace {
            lease.record_grant(RETIRING, namespace)?;
        }
        Ok(())
    }

    pub(super) fn live(&self) -> bool {
        self.live.is_some()
    }

    pub(super) fn finish(
        &self,
        request: &SetupRequest,
        lease: &super::registry::OwnerSetupLease,
    ) -> NativeSetupResult<bool> {
        if let Some(digest) = self.live {
            let path = request.state_directory.join(CAPABILITY_STATE_NAME);
            retire(request, &path, digest, self.destination.as_deref())?;
        }
        lease.forget_grant(RETIRING)?;
        Ok(self.retained)
    }
}

fn changed() -> NativeSetupFailure {
    NativeSetupFailure::new(
        SetupStage::Uninstall,
        SetupFailureCode::Cleanup,
        None,
        "the protected cleanup checkpoint changed before setup removal",
    )
}

fn retire(
    request: &SetupRequest,
    path: &Path,
    digest: [u8; 32],
    destination: Option<&Path>,
) -> NativeSetupResult<()> {
    let db = state_files(request, path)
        .retire_handle(digest)
        .map_err(database_failure)?;
    match destination {
        Some(target) => rename(&db, target),
        None => storage::delete(&db),
    }
    .map_err(|e| database_failure(DatabaseError::Io(e)))
}

// Rename the exact, single-link handle. A destination collision must fail.
// A zeroed FILE_RENAME_INFO selects an absolute path and no replacement.
#[allow(unsafe_code)]
fn rename(file: &File, path: &Path) -> io::Result<()> {
    let name: Vec<u16> = path.as_os_str().encode_wide().collect();
    let bytes = size_of_val(name.as_slice());
    let length = size_of::<FILE_RENAME_INFO>() + bytes;
    let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        (*info).FileNameLength = bytes.try_into().map_err(io::Error::other)?;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
        if SetFileInformationByHandle(
            file.as_raw_handle() as _,
            FileRenameInfo,
            info.cast(),
            length.try_into().map_err(io::Error::other)?,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
