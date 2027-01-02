// SPDX-License-Identifier: Apache-2.0

mod accounts;
mod cleanup;
mod credentials;
mod firewall;
#[path = "../../setup/maintenance/files.rs"]
mod maintenance_files;
mod pinned;
mod profiles;
mod read_access;
mod registry;
mod resources;
mod rights;
mod security;
mod trace_service;
mod volume_sync;
mod wfp;

use std::fs::{self, File};
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GetLastError,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
};
use zeroize::Zeroizing;

use crate::capability_lock::{CapabilityLock, CapabilityLockError, LockWait::Immediate};
use crate::capability_state::{
    self, CapabilityState,
    database::DatabaseError,
    storage::{self, Files},
};
use crate::runner_installation::{COMMAND_RUNNER_NAME, RUNNER_MANIFEST_NAME};
use crate::setup_protocol::SETUP_HELPER_NAME;
use crate::setup_protocol::{SetupFailureCode, SetupOperation, SetupRequest, SetupStage};
use crate::setup_state::{
    SETUP_STATE_VERSION, SetupMarker, SetupMarkerAccounts, WindowsSetupTarget,
};

pub(super) type NativeSetupResult<T> = Result<T, NativeSetupFailure>;

pub(super) struct NativeSetupFailure {
    pub(super) stage: SetupStage,
    pub(super) code: SetupFailureCode,
    pub(super) native_code: Option<u32>,
    pub(super) detail: String,
}

pub(super) struct ProvisionedAccounts {
    pub(super) offline_name: String,
    pub(super) offline_sid: String,
    pub(super) offline_password: Zeroizing<String>,
    pub(super) online_name: String,
    pub(super) online_sid: String,
    pub(super) online_password: Zeroizing<String>,
    pub(super) group_name: String,
    pub(super) group_sid: String,
}

impl NativeSetupFailure {
    pub(super) fn new(
        stage: SetupStage,
        code: SetupFailureCode,
        native_code: Option<u32>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            code,
            native_code,
            detail: detail.into(),
        }
    }
}

pub(super) fn execute(
    request: &SetupRequest,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<()> {
    progress(SetupStage::Elevation, "validating elevated setup identity");
    security::require_elevated()?;
    progress(SetupStage::Request, "validating setup request boundary");
    security::validate_request_boundary(request)?;
    match request.operation {
        SetupOperation::Install => install(request, WindowsSetupTarget::Both, progress),
        SetupOperation::InstallAcl => install(request, WindowsSetupTarget::Acl, progress),
        SetupOperation::InstallMxc => install(request, WindowsSetupTarget::Mxc, progress),
        SetupOperation::Uninstall => uninstall(request),
    }
}

const INSTALLED_BACKENDS: &str = "InstalledBackends";

fn installed_backends(
    lease: &registry::OwnerSetupLease,
    request: &SetupRequest,
) -> NativeSetupResult<Option<WindowsSetupTarget>> {
    use WindowsSetupTarget::{Acl, Both, Mxc};
    match lease.read_grant(INSTALLED_BACKENDS)?.as_deref() {
        Some("acl") => Ok(Some(Acl)),
        Some("mxc") => Ok(Some(Mxc)),
        Some("both") => Ok(Some(Both)),
        // The last release before backend selection installed only ACL.
        // Add the MXC receiver only when the new request includes it.
        None if lease.read_grant("OfflineAccountView")?.is_some()
            || lease.read_grant("OnlineAccountView")?.is_some()
            || setup_path_exists(
                &request
                    .state_directory
                    .join(crate::setup_protocol::CREDENTIALS_FILE),
            )? =>
        {
            Ok(Some(Acl))
        }
        None => Ok(None),
        _ => Err(NativeSetupFailure::new(
            SetupStage::StateDirectory,
            SetupFailureCode::SetupRegistryRead,
            None,
            "invalid installed backend set",
        )),
    }
}

fn install(
    request: &SetupRequest,
    requested: WindowsSetupTarget,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<()> {
    progress(
        SetupStage::StateDirectory,
        "preparing protected state directory",
    );
    security::prepare_state_directory(&request.state_directory, &request.owner_sid)?;
    let _directory = security::pin_state_directory(&request.state_directory, &request.owner_sid)?;
    let owner_setup_lease = registry::claim(request)?;
    cleanup::Checkpoint::allow_install(&owner_setup_lease)?;
    let (lifecycle_guard, mutation_guard) = acquire_install_lifecycle_guard(request)?;
    progress(
        SetupStage::CapabilityState,
        "creating and verifying protected capability-SID state",
    );
    prepare_capability_state(request)?;
    drop(mutation_guard);
    progress(SetupStage::Request, "verifying helper resources");
    let resources = resources::verify(request)?;
    let marker_path = request
        .state_directory
        .join(crate::setup_protocol::SETUP_MARKER_FILE);
    // Record the union under the owner mutex before changing any resource.
    // A failed or interrupted upgrade must still be completely removable.
    let previous = installed_backends(&owner_setup_lease, request)?;
    let target = match previous {
        Some(old) if old != requested => WindowsSetupTarget::Both,
        _ => requested,
    };
    if target.includes_acl() {
        profiles::check_group_before_install(&owner_setup_lease, request)?;
    }
    owner_setup_lease.record_grant(
        INSTALLED_BACKENDS,
        match target {
            WindowsSetupTarget::Acl => "acl",
            WindowsSetupTarget::Mxc => "mxc",
            WindowsSetupTarget::Both => "both",
        },
    )?;
    if target.includes_acl() {
        // Only create the missing template. A repeat never parses or
        // overwrites user edits, including an invalid document.
        let path = request.state_directory.join(maintenance_files::NAME);
        let files = state_files(request, &path);
        maintenance_files::discard_pending(&files).map_err(maintenance_failure)?;
        if maintenance_files::open(&files, 0)
            .map_err(maintenance_failure)?
            .is_none()
        {
            maintenance_files::publish(&files, maintenance_files::TEMPLATE, None)
                .map_err(maintenance_failure)?;
        }
    }
    match fs::remove_file(&marker_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(NativeSetupFailure::new(
                SetupStage::Marker,
                SetupFailureCode::MarkerWrite,
                error.raw_os_error().map(|code| code as u32),
                format!("failed to remove stale marker {marker_path:?}: {error}"),
            ));
        }
    }

    if !target.includes_acl() {
        progress(
            SetupStage::StateDirectory,
            "preparing the protected MXC receiver",
        );
        let manifest = resources::stage(request, None, &resources)?;
        let policy = firewall::install_and_verify(request, None, true, progress)?;
        return write_marker(
            request,
            target,
            None,
            String::new(),
            manifest,
            policy,
            String::new(),
        );
    }
    progress(
        SetupStage::OfflineAccount,
        "provisioning dedicated sandbox accounts",
    );
    let accounts = accounts::provision(request, &owner_setup_lease)?;
    progress(
        SetupStage::StateDirectory,
        "staging protected helper resources and runner manifest",
    );
    let runner_manifest_sha256 = resources::stage(request, Some(&accounts), &resources)?;
    progress(
        SetupStage::AccountRights,
        "applying offline account logon rights",
    );
    rights::apply_and_verify(&accounts.offline_sid)?;
    progress(
        SetupStage::AccountRights,
        "applying online account logon rights",
    );
    rights::apply_and_verify(&accounts.online_sid)?;
    rights::owner_view(
        &owner_setup_lease,
        "OfflineAccountView",
        &request.owner_sid,
        Some(&accounts.offline_sid),
    )?;
    rights::owner_view(
        &owner_setup_lease,
        "OnlineAccountView",
        &request.owner_sid,
        Some(&accounts.online_sid),
    )?;
    progress(
        SetupStage::Credentials,
        "writing protected sandbox credentials",
    );
    let credential_sha256 = credentials::write_protected(request, &accounts)?;
    progress(
        SetupStage::Firewall,
        "installing and verifying firewall policy",
    );
    let firewall_policy_id = firewall::install_and_verify(
        request,
        Some(&accounts.offline_sid),
        target.includes_mxc(),
        progress,
    )?;
    progress(SetupStage::Wfp, "installing WFP policy");
    let wfp_provider_id = wfp::install_and_verify(
        &owner_setup_lease,
        &request.owner_sid,
        &accounts.offline_name,
        &accounts.offline_sid,
        crate::firewall_contract::proxy_port_pair_for_state_directory(&request.state_directory),
        progress,
    )?;
    progress(SetupStage::Marker, "committing verified setup marker");
    let volume = volume_sync::Change::begin(&request.owner_sid, true)?;
    if let Err(error) = trace_service::install(
        &request.owner_sid,
        &owner_setup_lease,
        &resources.helper_bytes,
    ) {
        volume.rollback()?;
        return Err(error);
    }
    let result = write_marker(
        request,
        target,
        Some(accounts),
        credential_sha256,
        runner_manifest_sha256,
        firewall_policy_id,
        wfp_provider_id,
    );
    if result.is_err() {
        volume.rollback()?;
        trace_service::remove(&request.owner_sid, &owner_setup_lease)?;
    }
    drop(lifecycle_guard);
    drop(owner_setup_lease);
    result
}

fn write_marker(
    request: &SetupRequest,
    backends: WindowsSetupTarget,
    accounts: Option<ProvisionedAccounts>,
    credential_sha256: String,
    runner_manifest_sha256: String,
    firewall_policy_id: String,
    wfp_provider_id: String,
) -> NativeSetupResult<()> {
    let marker = SetupMarker {
        version: SETUP_STATE_VERSION,
        owner_sid: request.owner_sid.clone(),
        backends: Some(backends),
        accounts: accounts.map(|accounts| SetupMarkerAccounts {
            offline_name: accounts.offline_name,
            offline_sid: accounts.offline_sid,
            online_name: accounts.online_name,
            online_sid: accounts.online_sid,
            group_name: accounts.group_name,
            group_sid: accounts.group_sid,
        }),
        proxy_ports: request.proxy_ports.clone(),
        firewall_policy_id,
        wfp_provider_id,
        setup_helper_sha256: request.setup_helper_sha256.clone(),
        command_runner_sha256: request.command_runner_sha256.clone(),
        runner_manifest_sha256,
        credential_sha256,
    };
    let encoded = serde_json::to_vec(&marker).map_err(|error| {
        NativeSetupFailure::new(
            SetupStage::Marker,
            SetupFailureCode::MarkerSerialize,
            None,
            format!("failed to encode the completed setup marker: {error}"),
        )
    })?;
    let path = request
        .state_directory
        .join(crate::setup_protocol::SETUP_MARKER_FILE);
    security::replace_owner_file(
        &path,
        &request.owner_sid,
        &encoded,
        security::ProtectedFileWriteContext::new(
            SetupStage::Marker,
            SetupFailureCode::MarkerAcl,
            SetupFailureCode::MarkerWrite,
            "completed setup marker",
        ),
    )
}

fn state_files<'a>(request: &'a SetupRequest, path: &'a Path) -> Files<'a> {
    Files {
        path,
        owner: &request.owner_sid,
        verify: |path, file, owner| {
            security::verify_open_owner_file(path, file, owner)
                .map_err(|e| std::io::Error::other(e.detail))
        },
    }
}

fn mutation_guard(pinned: &File) -> NativeSetupResult<CapabilityLock> {
    let lock = pinned.try_clone().map_err(|e| database_failure(e.into()))?;
    CapabilityLock::acquire_file(lock, 0, true, Immediate, "setup capability state").map_err(|e| {
        NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::CapabilityStateRead,
            capability_lock_native_code(&e),
            e.to_string(),
        )
    })
}

fn prepare_capability_state(request: &SetupRequest) -> NativeSetupResult<()> {
    let path = request
        .state_directory
        .join(capability_state::CAPABILITY_STATE_NAME);
    let marker = request
        .state_directory
        .join(crate::setup_protocol::SETUP_MARKER_FILE);
    let fresh = if setup_path_exists(&marker)? {
        None
    } else {
        Some(CapabilityState::fresh as fn() -> _)
    };
    let (mut state, file) = state_files(request, &path)
        .open(fresh)
        .map_err(database_failure)?;
    if !state.setup_reconciliation_safe() {
        return Err(NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::CapabilityStateDecode,
            None,
            "refusing setup reconciliation while capability state contains an interrupted filesystem transaction",
        ));
    }
    file.upgrade_maintenance(&mut state)
        .map_err(database_failure)
}

fn acquire_install_lifecycle_guard(
    request: &SetupRequest,
) -> NativeSetupResult<(CapabilityLock, CapabilityLock)> {
    let lock_path = request
        .state_directory
        .join(crate::capability_state::CAPABILITY_LOCK_NAME);
    let lock_file = match fs::symlink_metadata(&lock_path) {
        Ok(_) => open_existing_capability_file(request, &lock_path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match security::create_new_protected_file(&lock_path, &request.owner_sid) {
                Ok(lock) => {
                    lock.sync_all().map_err(|error| {
                        NativeSetupFailure::new(
                            SetupStage::CapabilityState,
                            SetupFailureCode::CapabilityStateWrite,
                            error.raw_os_error().map(|code| code as u32),
                            format!(
                                "failed to flush new capability-SID lock file {lock_path:?}: {error}"
                            ),
                        )
                    })?;
                    lock
                }
                Err(failure)
                    if matches!(
                        failure.native_code,
                        Some(ERROR_FILE_EXISTS) | Some(ERROR_ALREADY_EXISTS)
                    ) =>
                {
                    open_existing_capability_file(request, &lock_path)?
                }
                Err(failure) => {
                    return Err(NativeSetupFailure::new(
                        SetupStage::CapabilityState,
                        SetupFailureCode::CapabilityStateAcl,
                        failure.native_code,
                        failure.detail,
                    ));
                }
            }
        }
        Err(error) => {
            return Err(NativeSetupFailure::new(
                SetupStage::CapabilityState,
                SetupFailureCode::CapabilityStateRead,
                error.raw_os_error().map(|code| code as u32),
                format!("failed to inspect capability-SID lock file {lock_path:?}: {error}"),
            ));
        }
    };
    let lifecycle = CapabilityLock::acquire_file(
        lock_file.try_clone().map_err(|e|database_failure(e.into()))?,
        1,
        true,
        Immediate,
        "elevated setup-install exclusion",
    )
    .map_err(|error| match error {
        CapabilityLockError::Acquire {
            code: ERROR_LOCK_VIOLATION,
            ..
        } => NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::ActiveSandboxes,
            Some(ERROR_LOCK_VIOLATION),
            "refusing to reconcile Windows setup while a sandbox child or another setup lifecycle is active",
        ),
        error => NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::CapabilityStateRead,
            capability_lock_native_code(&error),
            error.to_string(),
        ),
    })?;
    Ok((lifecycle, mutation_guard(&lock_file)?))
}

fn open_existing_capability_file(
    request: &SetupRequest,
    path: &std::path::Path,
) -> NativeSetupResult<File> {
    let pinned = crate::setup_pinned_file::open_for_readback(path, true).map_err(|error| {
        NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::CapabilityStateRead,
            None,
            format!("protected capability-state path {path:?} is unsafe: {error}"),
        )
    })?;
    security::verify_owner_file(path, &request.owner_sid)?;
    Ok(pinned)
}

fn setup_path_exists(path: &std::path::Path) -> NativeSetupResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(NativeSetupFailure::new(
            SetupStage::CapabilityState,
            SetupFailureCode::CapabilityStateRead,
            error.raw_os_error().map(|code| code as u32),
            format!("failed to inspect capability setup path {path:?}: {error}"),
        )),
    }
}

fn database_failure(error: DatabaseError) -> NativeSetupFailure {
    let (code, native) = match &error {
        DatabaseError::State(capability_state::CapabilityStateError::Random { .. }) => {
            (SetupFailureCode::CapabilityStateRandom, None)
        }
        DatabaseError::Pin(_) => (SetupFailureCode::CapabilityStateAcl, None),
        DatabaseError::Io(e) => (
            SetupFailureCode::CapabilityStateRead,
            e.raw_os_error().map(|n| n as u32),
        ),
        DatabaseError::Engine(_) => (SetupFailureCode::CapabilityStateWrite, None),
        _ => (SetupFailureCode::CapabilityStateDecode, None),
    };
    NativeSetupFailure::new(SetupStage::CapabilityState, code, native, error.to_string())
}

fn maintenance_failure(error: DatabaseError) -> NativeSetupFailure {
    let mut failure = database_failure(error);
    failure.detail = format!(
        "cannot verify or update protected maintenance.toml: {}",
        failure.detail
    );
    failure
}

// A verified backend pins both files even between commands. Reserve deletion
// before touching users or network rules and keep the same handles until removal.
fn reserve_runner_files(bin: &Path) -> NativeSetupResult<Vec<(File, PathBuf)>> {
    let mut files = Vec::new();
    for name in [COMMAND_RUNNER_NAME, RUNNER_MANIFEST_NAME] {
        let path = bin.join(name);
        let file = match pinned::open_for_cleanup(&path) {
            Ok(file) => file,
            // An interrupted uninstall may already have removed either file.
            Err(crate::SetupPinnedFileError::Open {
                code: ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND,
                ..
            }) => continue,
            Err(error) => {
                let native = match &error {
                    crate::SetupPinnedFileError::Open { code, .. } => Some(*code),
                    _ => None,
                };
                let code = if native == Some(ERROR_SHARING_VIOLATION) {
                    SetupFailureCode::ActiveSandboxes
                } else {
                    SetupFailureCode::Cleanup
                };
                return Err(NativeSetupFailure::new(
                    SetupStage::Uninstall,
                    code,
                    native,
                    error.to_string(),
                ));
            }
        };
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(NativeSetupFailure::new(
                SetupStage::Uninstall,
                SetupFailureCode::Cleanup,
                None,
                format!("expected a protected runner file at {path:?}"),
            ));
        }
        files.push((file, path));
    }
    Ok(files)
}

fn uninstall(request: &SetupRequest) -> NativeSetupResult<()> {
    let directory = security::pin_state_directory(&request.state_directory, &request.owner_sid)?;
    let owner_setup_lease = registry::claim(request)?;
    let lock_path = request
        .state_directory
        .join(crate::capability_state::CAPABILITY_LOCK_NAME);
    let pinned_lock = pinned::open_for_cleanup(&lock_path).map_err(|error| {
        NativeSetupFailure::new(
            SetupStage::Uninstall,
            SetupFailureCode::Cleanup,
            None,
            format!("protected capability lock path {lock_path:?} is unsafe: {error}"),
        )
    })?;
    security::verify_open_owner_file(&lock_path, &pinned_lock, &request.owner_sid)?;
    let lock_file = pinned_lock.try_clone().map_err(|error| {
        NativeSetupFailure::new(
            SetupStage::Uninstall,
            SetupFailureCode::Cleanup,
            error.raw_os_error().map(|code| code as u32),
            format!("failed to clone pinned capability lock handle {lock_path:?}: {error}"),
        )
    })?;
    let uninstall_guard = match CapabilityLock::acquire_file(
        lock_file,
        1,
        true,
        Immediate,
        "elevated setup-uninstall exclusion",
    ) {
        Err(CapabilityLockError::Acquire {
            code: ERROR_LOCK_VIOLATION,
            ..
        }) => {
            return Err(NativeSetupFailure::new(
                SetupStage::Uninstall,
                SetupFailureCode::ActiveSandboxes,
                Some(ERROR_LOCK_VIOLATION),
                "refusing to remove Windows setup while a sandbox child is active",
            ));
        }
        Err(error) => {
            return Err(NativeSetupFailure::new(
                SetupStage::Uninstall,
                SetupFailureCode::Cleanup,
                capability_lock_native_code(&error),
                error.to_string(),
            ));
        }
        Ok(guard) => guard,
    };
    let mutation = mutation_guard(&pinned_lock)?;
    let checkpoint = cleanup::Checkpoint::verify(request, &owner_setup_lease)?;
    let backends = installed_backends(&owner_setup_lease, request)?;
    if !checkpoint.live() && backends.is_some() {
        return Err(database_failure(DatabaseError::Invalid));
    }
    let bin = request
        .state_directory
        .join(crate::setup_protocol::SETUP_BIN_DIR);
    let runner_files = if checkpoint.live() {
        reserve_runner_files(&bin)?
    } else {
        Vec::new()
    };
    let config_path = request.state_directory.join(maintenance_files::NAME);
    let config_files = state_files(request, &config_path);
    let has_acl = backends.is_some_and(WindowsSetupTarget::includes_acl);
    let config = if has_acl {
        maintenance_files::discard_pending(&config_files).map_err(maintenance_failure)?;
        maintenance_files::open(
            &config_files,
            windows_sys::Win32::Storage::FileSystem::DELETE,
        )
        .map_err(maintenance_failure)?
    } else {
        None
    };
    let removal = if has_acl {
        // Keep the account SIDs and network controls intact if Windows
        // cannot unload a profile. The exclusive lease blocks new runners.
        Some(profiles::remove(&owner_setup_lease, request)?)
    } else {
        None
    };
    checkpoint.begin(&owner_setup_lease)?;
    if checkpoint.live() {
        firewall::remove(&request.owner_sid)?;
    }
    if let Some(removal) = removal {
        trace_service::remove(&request.owner_sid, &owner_setup_lease)?;
        wfp::remove(
            &owner_setup_lease,
            &request.owner_sid,
            crate::firewall_contract::proxy_port_pair_for_state_directory(&request.state_directory),
        )?;
        volume_sync::Change::begin(&request.owner_sid, false)?;
        rights::owner_view(
            &owner_setup_lease,
            "OfflineAccountView",
            &request.owner_sid,
            None,
        )?;
        rights::owner_view(
            &owner_setup_lease,
            "OnlineAccountView",
            &request.owner_sid,
            None,
        )?;
        accounts::remove(request, &removal)?;
    }
    if checkpoint.live() {
        for path in [
            request
                .state_directory
                .join(crate::setup_protocol::SETUP_MARKER_FILE),
            request
                .state_directory
                .join(crate::setup_protocol::CREDENTIALS_FILE),
            bin.join(SETUP_HELPER_NAME),
        ] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(NativeSetupFailure::new(
                        SetupStage::Uninstall,
                        SetupFailureCode::Cleanup,
                        error.raw_os_error().map(|code| code as u32),
                        format!("failed to remove setup file {path:?}: {error}"),
                    ));
                }
            }
        }
    }
    // Keep the lock and the machine binding until all setup files are gone.
    // A retry after retiring the database must not see a live backend.
    if checkpoint.live() {
        for (file, path) in runner_files {
            delete_pinned_setup_file(&file, &path)?;
        }
        remove_empty_directory(&bin)?;
        // Retain the owner's edits if earlier teardown steps need a retry.
        if let Some(file) = config {
            config_files
                .recheck(&config_path, &file)
                .map_err(maintenance_failure)?;
            storage::delete(&file).map_err(|error| maintenance_failure(error.into()))?;
        }
        owner_setup_lease.forget_grant(INSTALLED_BACKENDS)?;
    }
    let retained = checkpoint.finish(request, &owner_setup_lease)?;
    owner_setup_lease.clear()?;
    drop(mutation);
    if !retained {
        delete_pinned_setup_file(&pinned_lock, &lock_path)?;
    }
    drop(uninstall_guard);
    drop(pinned_lock);
    drop(directory);
    if !retained {
        remove_empty_directory(&request.state_directory)?;
    }
    Ok(())
}

fn remove_empty_directory(directory: &Path) -> NativeSetupResult<()> {
    match fs::remove_dir(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(NativeSetupFailure::new(
                SetupStage::Uninstall,
                SetupFailureCode::Cleanup,
                error.raw_os_error().map(|code| code as u32),
                format!("failed to remove empty setup directory {directory:?}: {error}"),
            ));
        }
    }
    Ok(())
}

fn capability_lock_native_code(error: &CapabilityLockError) -> Option<u32> {
    match error {
        CapabilityLockError::Acquire { code, .. } => Some(*code),
        CapabilityLockError::Timeout { .. } => None,
    }
}

#[allow(unsafe_code)]
fn delete_pinned_setup_file(path: &File, expected_path: &std::path::Path) -> NativeSetupResult<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            path.as_raw_handle() as _,
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(NativeSetupFailure::new(
            SetupStage::Uninstall,
            SetupFailureCode::Cleanup,
            Some(unsafe { GetLastError() }),
            format!("failed to delete pinned setup file {expected_path:?}"),
        ));
    }
    Ok(())
}
