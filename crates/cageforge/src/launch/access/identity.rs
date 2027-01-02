// SPDX-License-Identifier: Apache-2.0

//! Stable decision identity is separate from the live request handle.
//! The store receives a digest, never the argument or environment values.

use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Weak};

use super::{CommandRequest, PermissionSet, RunError, Sandbox};

#[derive(Clone)]
pub(super) struct Fingerprint {
    policy: Arc<PolicyCheckpoint>,
    pub(super) host: String,
    pub(super) digest: String,
    pub(super) resolved_program: bool,
    #[cfg(target_os = "windows")]
    pub(super) selected: crate::WindowsBackendMode,
}

// SHA-256 state at the boundary between the reviewed policy and the live
// command. Reusing this checkpoint never changes the bytes fed to the digest.
// Its owner and all preceding live inputs must match before it is used.
struct PolicyCheckpoint {
    generation: Weak<crate::launch::RuntimeState>,
    paths: [u8; 32],
    network: Option<[u8; 32]>,
    hash: Sha256,
}

fn field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

// Debug output omits values. Bind each assignment's native bytes to the
// approval without copying those bytes into a diagnostic or a store record.
fn overrides(hash: &mut Sha256, env: &crate::EnvironmentSpec) {
    hash.update((env.overrides().len() as u64).to_le_bytes());
    for (key, value) in env.overrides() {
        field(hash, key.as_encoded_bytes());
        match value {
            crate::EnvironmentOverride::Remove => hash.update([0]),
            crate::EnvironmentOverride::Set(text) => {
                hash.update([1]);
                field(hash, text.as_encoded_bytes());
            }
        }
    }
}

fn name(hash: &mut Sha256, path: &Path) {
    field(hash, path.as_os_str().as_encoded_bytes());
}

fn optional_name(hash: &mut Sha256, path: Option<&Path>) {
    hash.update([u8::from(path.is_some())]);
    if let Some(path) = path {
        name(hash, path);
    }
}

fn object(hash: &mut Sha256, path: &Path) -> Result<(), RunError> {
    name(hash, path);
    #[cfg(windows)]
    {
        let (volume, file) =
            cageforge_windows::approval_identity(path).map_err(|_| RunError::TargetChanged)?;
        hash.update(volume.to_le_bytes());
        hash.update(file);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).map_err(|_| RunError::TargetChanged)?;
        if meta.is_symlink() || (!meta.is_dir() && !meta.is_file()) {
            return Err(RunError::TargetChanged);
        }
        name(
            hash,
            &std::fs::canonicalize(path).map_err(|_| RunError::TargetChanged)?,
        );
        hash.update(meta.dev().to_le_bytes());
        hash.update(meta.ino().to_le_bytes());
    }
    Ok(())
}

pub(super) fn objects(set: &PermissionSet) -> Result<[u8; 32], RunError> {
    let mut hash = Sha256::new();
    for cap in set.filesystem() {
        object(&mut hash, Path::new(cap.path()))?;
    }
    Ok(hash.finalize().into())
}

fn digest(hash: Sha256) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    text
}

fn executable(hash: &mut Sha256, path: &Path) -> Result<(), RunError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => RunError::ApprovalProgramNotFound,
        _ => RunError::TargetChanged,
    })?;
    object(hash, &canonical)?;
    let mut input = std::fs::File::open(&canonical)?;
    if !input.metadata()?.is_file() {
        return Err(RunError::TargetChanged);
    }
    let mut content = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut input, &mut buffer)?;
        if n == 0 {
            break;
        }
        content.update(&buffer[..n]);
    }
    hash.update(content.finalize());
    Ok(())
}

// Compute once for the immutable approval. Different edits can lead to
// the same candidate. Bind the previous and initial policies, each
// canonical selector and the exact disjoint changes shown in the review.
// Formatting a policy never includes the lazy index or its traversal order.
pub(super) fn network_change(
    base: &Sandbox,
    requested: &[crate::DomainRule],
    dns_reopened: &std::collections::BTreeSet<String>,
    items: &[super::PermissionChange],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    field(&mut hash, b"network-change-v1");
    field(
        &mut hash,
        format!("{:?}", base.0.initial.network()).as_bytes(),
    );
    field(
        &mut hash,
        format!("{:?}", base.0.policy.network()).as_bytes(),
    );
    field(&mut hash, format!("{requested:?}").as_bytes());
    field(&mut hash, format!("{dns_reopened:?}").as_bytes());
    for change in items {
        if matches!(change, super::PermissionChange::Domain { .. }) {
            field(&mut hash, format!("{change:?}").as_bytes());
        }
    }
    hash.finalize().into()
}

impl Fingerprint {
    pub(super) fn read(
        sandbox: &Sandbox,
        changes: &super::Changes,
        command: Option<&CommandRequest>,
    ) -> Result<Self, RunError> {
        let state = &sandbox.0;
        let mut hash = path_binding(sandbox, changes)?;
        let paths = hash.clone().finalize().into();
        #[cfg(feature = "config")]
        if let Some((document, source)) = &state.profile {
            hash.update([1]);
            hash.update(document);
            field(&mut hash, source.profile().as_bytes());
            field(&mut hash, format!("{:?}", source.platform()).as_bytes());
            optional_name(&mut hash, source.config_path());
        } else {
            hash.update([0]);
        }
        // Bind the exact requested policy, including deny rules that have
        // no matching positive permission in the preflight projection.
        field(&mut hash, format!("{:?}", state.policy).as_bytes());
        // Preserve existing console fingerprints byte for byte. A private
        // display must be reviewed even when every file and digest matches.
        if sandbox.linux_gui() != crate::LinuxGuiMode::Disabled {
            field(&mut hash, b"linux-private-display-v1");
            field(&mut hash, sandbox.linux_gui().as_str().as_bytes());
        }
        if let Some(network) = &changes.network {
            field(&mut hash, &network.identity);
        }
        field(&mut hash, format!("{:?}", state.approval).as_bytes());
        field(&mut hash, format!("{:?}", state.temp).as_bytes());
        field(&mut hash, format!("{:?}", sandbox.gateway()).as_bytes());
        #[cfg(target_os = "windows")]
        let selected = {
            let selected = cageforge_windows::WindowsBackend::select_mode(state.config.backend())
                .map_err(|err| crate::RuntimeInputError::Windows(Box::new(err)))?;
            field(&mut hash, format!("{selected:?}").as_bytes());
            selected
        };
        field(&mut hash, format!("{:?}", state.system).as_bytes());
        field(&mut hash, format!("{:?}", state.ceiling).as_bytes());
        let layers = state.ceiling.layers();
        hash.update((layers.len() as u64).to_le_bytes());
        for layer in layers {
            overrides(&mut hash, layer.environment());
        }
        let context = &state.context;
        optional_name(&mut hash, context.current_directory());
        optional_name(&mut hash, context.tmpdir());
        optional_name(&mut hash, context.slash_tmp());
        for group in [
            context.workspace_roots(),
            context.root_paths(),
            context.minimal_paths(),
        ] {
            hash.update((group.len() as u64).to_le_bytes());
            for root in group {
                name(&mut hash, root);
            }
        }
        // Preserve the v2 fingerprint of existing Linux and Windows approvals.
        // The fourth path group was always empty on those platforms.
        #[cfg(not(target_os = "macos"))]
        hash.update(0_u64.to_le_bytes());
        let policy = Arc::new(PolicyCheckpoint {
            generation: Arc::downgrade(state),
            paths,
            network: changes.network.as_ref().map(|update| update.identity),
            hash: hash.clone(),
        });
        let (host, digest, resolved_program) = live_fields(hash, command)?;
        Ok(Self {
            policy,
            host,
            digest,
            resolved_program,
            #[cfg(target_os = "windows")]
            selected,
        })
    }

    pub(super) fn matches(
        &self,
        sandbox: &Sandbox,
        changes: &super::Changes,
        command: Option<&CommandRequest>,
    ) -> Result<bool, RunError> {
        let policy = &self.policy;
        if !policy.generation.ptr_eq(&Arc::downgrade(&sandbox.0))
            || policy.network != changes.network.as_ref().map(|update| update.identity)
        {
            return Ok(false);
        }
        let paths: [u8; 32] = path_binding(sandbox, changes)?.finalize().into();
        if paths != policy.paths {
            return Ok(false);
        }
        #[cfg(target_os = "windows")]
        if cageforge_windows::WindowsBackend::select_mode(sandbox.0.config.backend())
            .map_err(|err| crate::RuntimeInputError::Windows(Box::new(err)))?
            != self.selected
        {
            return Ok(false);
        }
        let (host, digest, resolved) = live_fields(policy.hash.clone(), command)?;
        Ok(host == self.host && digest == self.digest && resolved == self.resolved_program)
    }
}

fn path_binding(sandbox: &Sandbox, changes: &super::Changes) -> Result<Sha256, RunError> {
    sandbox.verify_objects()?;
    let mut hash = Sha256::new();
    hash.update(b"cageforge.approval.v2\0");
    // Changes to either side of a mixed decision invalidate the grant.
    // A denied path can be absent at review time. Bind its absence too.
    for item in &changes.items {
        if let super::PermissionChange::Path { path, after, .. } = item {
            match std::fs::symlink_metadata(path) {
                Err(err)
                    if *after == crate::Access::Deny
                        && err.kind() == std::io::ErrorKind::NotFound =>
                {
                    hash.update([0]);
                    name(&mut hash, path);
                }
                Ok(_) => {
                    hash.update([1]);
                    object(&mut hash, path)?;
                }
                Err(_) => return Err(RunError::TargetChanged),
            }
        }
    }
    Ok(hash)
}

fn live_fields(
    mut hash: Sha256,
    command: Option<&CommandRequest>,
) -> Result<(String, String, bool), RunError> {
    let mut resolved_program = false;
    if let Some(request) = command {
        let command = request.command();
        let program = Path::new(command.program());
        name(&mut hash, program);
        if program.is_absolute() {
            executable(&mut hash, program)?;
            resolved_program = true;
        }
        hash.update((command.args().len() as u64).to_le_bytes());
        for arg in command.args() {
            field(&mut hash, arg.as_encoded_bytes());
        }
        optional_name(&mut hash, request.working_directory());
        field(&mut hash, format!("{:?}", request.stdio()).as_bytes());
        field(
            &mut hash,
            format!("{:?}", request.timeout_policy()).as_bytes(),
        );
        let env = request.environment();
        field(&mut hash, format!("{:?}", env.base()).as_bytes());
        field(&mut hash, format!("{:?}", env.filters()).as_bytes());
        overrides(&mut hash, env);
        if env.base() != crate::EnvironmentBase::None {
            for (key, value) in std::env::vars_os().collect::<std::collections::BTreeMap<_, _>>() {
                field(&mut hash, key.as_encoded_bytes());
                field(&mut hash, value.as_encoded_bytes());
            }
        }
    }
    let mut host = Sha256::new();
    object(&mut host, &std::env::current_exe()?)?;
    Ok((digest(host), digest(hash), resolved_program))
}

#[cfg(test)]
mod tests {
    use super::{Fingerprint, Sandbox};
    use crate::DomainAccess::Allow;

    #[test]
    fn checkpoint_retains_live_inputs_and_belongs_to_one_immutable_generation() {
        let make = || {
            Sandbox::builder()
                .net("8.0.0.0/8:443", Allow)
                .build()
                .unwrap()
        };
        let sandbox = make();
        let command = sandbox.command("tool").arg("original").plan().unwrap();
        let changed = sandbox.command("tool").arg("different").plan().unwrap();
        let changes = super::super::Changes::default();
        let request = Some(command.command());
        let reviewed = Fingerprint::read(&sandbox, &changes, request).unwrap();
        assert_eq!(
            sandbox
                .policy()
                .network()
                .decision_for_domain("8.8.8.8:443")
                .unwrap(),
            crate::NetworkDecision::Allow
        );
        assert!(
            reviewed
                .matches(&sandbox.clone(), &changes, request)
                .unwrap()
        );
        let fresh = Fingerprint::read(&sandbox, &changes, request).unwrap();
        assert_eq!(reviewed.digest, fresh.digest);
        assert!(
            !reviewed
                .matches(&sandbox, &changes, Some(changed.command()))
                .unwrap()
        );
        assert!(!reviewed.matches(&make(), &changes, request).unwrap());
    }
}
