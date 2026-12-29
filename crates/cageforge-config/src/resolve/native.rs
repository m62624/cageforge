// SPDX-License-Identifier: Apache-2.0

//! A host can construct an in-memory document containing non-Unicode names.
//! Resolve typed path fields before validating or merging any declaration.
//! File loaders never interpret references or consult this table.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::{Config, ConfigError, PlatformId, ResolvedProfile};
use crate::model::{RawConfig, RawFilesystemRule, RawSystemPaths, RawUnixSocketRule};

/// Native paths for one host-generated policy. Pair [Self::path] with
/// [Self::resolve] on the same value. Never interpolate paths into TOML
/// source. Serialize the returned strings as values in a trusted document.
///
/// This is only for hosts constructing policy in memory. For a configuration
/// file use [Config::from_file] instead.
#[derive(Default)]
pub struct NativePaths {
    names: HashMap<String, PathBuf>,
    invalid_path: bool,
}

impl NativePaths {
    /// Returns a string suitable for a literal path field, preserving the
    /// native spelling even if the path cannot be written as UTF-8.
    pub fn path(&mut self, path: &Path) -> String {
        self.invalid_path |= path.as_os_str().as_encoded_bytes().contains(&0);
        if let Some(text) = path.to_str() {
            return text.to_owned();
        }
        // NUL cannot occur in a filesystem name. Include the full native
        // spelling in the document identity, even across separate invocations.
        use std::fmt::Write;
        let mut key = String::from("\0");
        for byte in path.as_os_str().as_encoded_bytes() {
            write!(key, "{byte:02x}").expect("writing to a String");
        }
        self.names.insert(key.clone(), path.to_owned());
        key
    }

    /// Resolve the host's in-memory document for a platform. Non-Unicode paths require the current host. Only
    /// literal path fields participate. Arguments, patterns, environment
    /// values, names and permission settings remain ordinary TOML.
    pub fn resolve(
        self,
        source: &str,
        profile: &str,
        platform: PlatformId,
    ) -> Result<ResolvedProfile, ConfigError> {
        if self.invalid_path {
            return Err(super::invalid_value(profile, "path", "a path contains NUL"));
        }
        if !self.names.is_empty() && PlatformId::current().ok() != Some(platform) {
            return Err(super::invalid_value(
                profile,
                "platform",
                "a native path requires its host platform",
            ));
        }
        Config::from_source(source.to_owned(), None, Some(&self))
            .map_err(super::ReportedConfigError::into_error)?
            .resolve_for_platform(profile, platform)
    }

    fn replace(&self, path: &mut PathBuf) {
        if let Some(original) = path.to_str().and_then(|key| self.names.get(key)) {
            path.clone_from(original);
        }
    }

    fn files(
        &self,
        system: &mut Option<RawSystemPaths>,
        protected: &mut [PathBuf],
        rules: &mut [RawFilesystemRule],
    ) {
        if let Some(RawSystemPaths::Custom(paths)) = system {
            for path in paths {
                self.replace(path);
            }
        }
        for path in protected {
            self.replace(path);
        }
        for rule in rules {
            for path in rule.path.iter_mut().chain(&mut rule.read_only_subpaths) {
                self.replace(path);
            }
        }
    }

    fn sockets(&self, rules: &mut [RawUnixSocketRule], local: &mut [PathBuf]) {
        for rule in rules {
            self.replace(&mut rule.path);
        }
        for path in local {
            self.replace(path);
        }
    }

    pub(super) fn bind(&self, raw: &mut RawConfig) {
        if self.names.is_empty() {
            return;
        }
        for profile in raw.profiles.values_mut() {
            self.profile(
                profile.filesystem.as_mut(),
                profile.command.as_mut(),
                profile.runtime.as_mut(),
                profile.network.as_mut(),
                profile.local_ipc.as_mut(),
            );
            for overlay in profile.platforms.values_mut() {
                self.profile(
                    overlay.filesystem.as_mut(),
                    overlay.command.as_mut(),
                    overlay.runtime.as_mut(),
                    overlay.network.as_mut(),
                    overlay.local_ipc.as_mut(),
                );
            }
        }
        for owner in raw.ceilings.values_mut() {
            self.ceiling(
                owner.filesystem.as_mut(),
                owner.network.as_mut(),
                owner.local_ipc.as_mut(),
            );
            for overlay in owner.platforms.values_mut() {
                self.ceiling(
                    overlay.filesystem.as_mut(),
                    overlay.network.as_mut(),
                    overlay.local_ipc.as_mut(),
                );
            }
        }
    }

    fn profile(
        &self,
        files: Option<&mut crate::model::RawFilesystem>,
        command: Option<&mut crate::model::RawCommand>,
        runtime: Option<&mut crate::model::RawRuntime>,
        network: Option<&mut crate::model::RawNetwork>,
        ipc: Option<&mut crate::model::RawLocalIpc>,
    ) {
        if let Some(files) = files {
            self.files(
                &mut files.system,
                &mut files.additional_protected_paths,
                &mut files.paths,
            );
        }
        if let Some(command) = command {
            for path in command
                .program
                .iter_mut()
                .chain(&mut command.working_directory)
            {
                self.replace(path);
            }
        }
        if let Some(runtime) = runtime {
            for root in &mut runtime.executable_roots {
                self.replace(root);
            }
        }
        self.sockets(
            network
                .map(|n| n.unix_sockets.as_mut_slice())
                .unwrap_or_default(),
            ipc.map(|ipc| ipc.unix_sockets.as_mut_slice())
                .unwrap_or_default(),
        );
    }

    fn ceiling(
        &self,
        files: Option<&mut crate::model::CeilingFilesystem>,
        network: Option<&mut crate::model::CeilingNetwork>,
        ipc: Option<&mut crate::model::CeilingIpc>,
    ) {
        if let Some(files) = files {
            self.files(
                &mut files.system,
                files
                    .additional_protected_paths
                    .as_deref_mut()
                    .unwrap_or_default(),
                files.paths.as_deref_mut().unwrap_or_default(),
            );
        }
        self.sockets(
            network
                .and_then(|n| n.unix_sockets.as_deref_mut())
                .unwrap_or_default(),
            ipc.and_then(|ipc| ipc.unix_sockets.as_deref_mut())
                .unwrap_or_default(),
        );
    }
}
