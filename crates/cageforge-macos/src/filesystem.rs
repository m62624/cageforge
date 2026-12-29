// SPDX-License-Identifier: Apache-2.0

//! Effective filesystem lowering for macOS Seatbelt.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use cageforge_backend_api::{PreparedBackendRequest, SandboxBackend};
use cageforge_path::{NativePathKey, contains_parent_traversal, is_within, normalize_lexical_path};
use cageforge_policy::{Access, FilesystemDecision, FilesystemMode, FilesystemTarget};
use cageforge_policy_compose::{EffectiveFilesystemLayer, EffectivePathContext};

use crate::error::MacosFilesystemError;

/// Filesystem rules lowered into one immutable Seatbelt launch plan.
#[derive(Debug, Default)]
pub(crate) struct MacosFilesystemPlan {
    pub(crate) read_roots: Vec<PathBuf>,
    pub(crate) write_roots: Vec<PathBuf>,
    pub(crate) executable_roots: Vec<PathBuf>,
    pub(crate) denied_paths: Vec<PathBuf>,
    pub(crate) write_denied_paths: Vec<PathBuf>,
    pub(crate) denied_globs: Vec<String>,
    pub(crate) unrestricted: bool,
}

/// Collects both policy layers before the native profile is rendered.
struct FilesystemCollector<'scope, 'request, B: SandboxBackend> {
    backend: &'scope B,
    prepared: &'scope PreparedBackendRequest<'request, B>,
    context: &'scope EffectivePathContext,
    read_roots: BTreeSet<NativePathKey>,
    write_roots: BTreeSet<NativePathKey>,
    denied_paths: BTreeSet<NativePathKey>,
    write_denied_paths: BTreeSet<NativePathKey>,
    paths: Vec<PathBuf>,
    denied_globs: BTreeSet<String>,
    protected_relative_paths: Vec<PathBuf>,
}

impl MacosFilesystemPlan {
    /// Lowers every effective filesystem layer into concrete Seatbelt inputs.
    pub(crate) fn lower<'request, B: SandboxBackend>(
        backend: &B,
        prepared: &PreparedBackendRequest<'request, B>,
    ) -> Result<Self, MacosFilesystemError> {
        let sandbox = prepared.sandbox(backend)?;
        let mode = sandbox.filesystem().requirements().mode();
        if mode == FilesystemMode::External {
            return Err(MacosFilesystemError::ExternalOwnership);
        }

        let context = prepared.path_context(backend)?;
        let lowering = prepared.filesystem_lowering(backend)?;
        let mut collector = FilesystemCollector::new(backend, prepared, context);
        for layer in lowering.layers() {
            collector.collect_layer(layer)?;
        }
        collector.apply_protected_paths();

        let mut plan = collector.finish();
        plan.executable_roots = context
            .executable_roots()
            .iter()
            .map(|path| {
                let decision = prepared
                    .filesystem_access_for_path(backend, path)
                    .map_err(MacosFilesystemError::BackendContract)?;
                match decision {
                    FilesystemDecision::Read | FilesystemDecision::Write => {
                        validate_executable_root(path)
                    }
                    FilesystemDecision::Deny => {
                        Err(MacosFilesystemError::ExecutableRootNotReadable { path: path.clone() })
                    }
                    FilesystemDecision::ExternallyEnforced => {
                        Err(MacosFilesystemError::ExternalOwnership)
                    }
                }
            })
            .collect::<Result<_, _>>()?;
        plan.unrestricted = mode == FilesystemMode::Unrestricted;
        Ok(plan)
    }

    pub(crate) fn read_roots(&self) -> &[PathBuf] {
        &self.read_roots
    }

    pub(crate) fn write_roots(&self) -> &[PathBuf] {
        &self.write_roots
    }

    pub(crate) fn executable_roots(&self) -> &[PathBuf] {
        &self.executable_roots
    }

    pub(crate) fn denied_paths(&self) -> &[PathBuf] {
        &self.denied_paths
    }

    pub(crate) fn write_denied_paths(&self) -> &[PathBuf] {
        &self.write_denied_paths
    }

    pub(crate) fn denied_globs(&self) -> &[String] {
        &self.denied_globs
    }

    pub(crate) const fn unrestricted(&self) -> bool {
        self.unrestricted
    }
}

impl<'scope, 'request, B: SandboxBackend> FilesystemCollector<'scope, 'request, B> {
    fn new(
        backend: &'scope B,
        prepared: &'scope PreparedBackendRequest<'request, B>,
        context: &'scope EffectivePathContext,
    ) -> Self {
        Self {
            backend,
            prepared,
            context,
            read_roots: BTreeSet::new(),
            write_roots: BTreeSet::new(),
            denied_paths: BTreeSet::new(),
            write_denied_paths: BTreeSet::new(),
            paths: Vec::new(),
            denied_globs: BTreeSet::new(),
            protected_relative_paths: Vec::new(),
        }
    }

    fn collect_layer(
        &mut self,
        layer: EffectiveFilesystemLayer<'_>,
    ) -> Result<(), MacosFilesystemError> {
        if layer.mode() == FilesystemMode::External {
            return Err(MacosFilesystemError::ExternalOwnership);
        }

        for rule in layer.entries() {
            match rule.target() {
                FilesystemTarget::Scope(selector) => {
                    for policy_path in self.context.resolve(selector) {
                        let decision = self
                            .prepared
                            .filesystem_access_for_path(self.backend, &policy_path)?;
                        let native_path =
                            self.validate_concrete_path(policy_path, rule.missing_path_behavior())?;
                        let Some(native_path) = native_path else {
                            continue;
                        };
                        // A narrower grant in another layer can still cover a carve-out.
                        self.collect_read_only_subpaths(&native_path, rule.read_only_subpaths())?;
                        match decision {
                            FilesystemDecision::Read => self.insert_read(native_path),
                            FilesystemDecision::Write => self.insert_write(native_path),
                            FilesystemDecision::Deny if rule.access() == Access::Deny => {
                                self.insert_denied(native_path);
                            }
                            // The default denies an unmatched grant at this path. An
                            // explicit subtree deny would mask an allowed descendant.
                            FilesystemDecision::Deny => {}
                            FilesystemDecision::ExternallyEnforced => {
                                return Err(MacosFilesystemError::ExternalOwnership);
                            }
                        }
                    }
                }
                FilesystemTarget::Glob(pattern) => {
                    if rule.access() != Access::Deny {
                        return Err(MacosFilesystemError::NonDenyGlob {
                            pattern: pattern.as_str().to_owned(),
                        });
                    }
                    self.collect_glob(pattern.as_str(), pattern.is_absolute())?;
                }
            }
        }

        self.protected_relative_paths
            .extend(layer.protected_relative_paths().iter().cloned());
        Ok(())
    }

    fn apply_protected_paths(&mut self) {
        let roots: Vec<PathBuf> = self
            .paths
            .iter()
            .filter(|root| self.write_roots.contains(&NativePathKey::new(root)))
            .cloned()
            .collect();
        let protected = self.protected_relative_paths.clone();
        for root in roots {
            for relative in &protected {
                self.insert_denied(root.join(relative));
            }
        }
    }

    fn collect_read_only_subpaths(
        &mut self,
        write_root: &Path,
        selectors: &[cageforge_policy::PathSelector],
    ) -> Result<(), MacosFilesystemError> {
        for selector in selectors {
            for path in self.context.resolve(selector) {
                let native_path = normalize_macos_system_alias(path);
                if !is_within(&native_path, write_root) {
                    return Err(MacosFilesystemError::ReadOnlyOutsideRoot {
                        path: native_path,
                        root: write_root.to_path_buf(),
                    });
                }
                if self.contains_symlink(&native_path)? {
                    return Err(MacosFilesystemError::Symlink { path: native_path });
                }
                self.insert_write_denied(native_path);
            }
        }
        Ok(())
    }

    fn collect_glob(&mut self, pattern: &str, absolute: bool) -> Result<(), MacosFilesystemError> {
        if absolute {
            let pattern = normalize_macos_system_alias(PathBuf::from(pattern))
                .to_string_lossy()
                .into_owned();
            self.insert_denied_glob(pattern)?;
        } else {
            for root in self.context.workspace_roots() {
                let root = normalize_macos_system_alias(root.clone());
                let root_string = root
                    .to_str()
                    .ok_or_else(|| MacosFilesystemError::GlobRootNotUtf8 { path: root.clone() })?;
                let joined = if pattern.is_empty() {
                    root_string.to_owned()
                } else {
                    root.join(pattern)
                        .to_str()
                        .ok_or_else(|| MacosFilesystemError::GlobRootNotUtf8 {
                            path: root.clone(),
                        })?
                        .to_owned()
                };
                self.insert_denied_glob(joined)?;
            }
        }
        Ok(())
    }

    fn insert_denied_glob(&mut self, pattern: String) -> Result<(), MacosFilesystemError> {
        self.denied_globs.insert(pattern.clone());
        if let Some(canonical) = canonicalize_glob_static_prefix(&pattern)? {
            self.denied_globs.insert(canonical);
        }
        Ok(())
    }

    fn validate_concrete_path(
        &self,
        path: PathBuf,
        missing: cageforge_policy::MissingPathBehavior,
    ) -> Result<Option<PathBuf>, MacosFilesystemError> {
        let path = normalize_macos_system_alias(path);
        if !path.is_absolute() || contains_parent_traversal(&path) {
            return Err(MacosFilesystemError::InvalidScope { path });
        }
        let Some(existing) = self.first_missing_component(&path)? else {
            let canonical =
                fs::canonicalize(&path).map_err(|source| MacosFilesystemError::Metadata {
                    path: path.clone(),
                    source,
                })?;
            return Ok(Some(normalize_lexical_path(&canonical).into_owned()));
        };
        if existing == path {
            return match missing {
                cageforge_policy::MissingPathBehavior::Error => {
                    Err(MacosFilesystemError::RequiredPathMissing { path })
                }
                cageforge_policy::MissingPathBehavior::Skip => Ok(None),
            };
        }
        match missing {
            cageforge_policy::MissingPathBehavior::Error => {
                Err(MacosFilesystemError::RequiredPathMissing { path })
            }
            cageforge_policy::MissingPathBehavior::Skip => Ok(None),
        }
    }

    fn first_missing_component(
        &self,
        path: &Path,
    ) -> Result<Option<PathBuf>, MacosFilesystemError> {
        let mut current = PathBuf::from("/");
        for component in path.components() {
            let Component::Normal(value) = component else {
                continue;
            };
            current.push(value);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(MacosFilesystemError::Symlink { path: current });
                }
                Ok(_) => {}
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Some(path.to_path_buf()));
                }
                Err(source) => {
                    return Err(MacosFilesystemError::Metadata {
                        path: current,
                        source,
                    });
                }
            }
        }
        Ok(None)
    }

    fn contains_symlink(&self, path: &Path) -> Result<bool, MacosFilesystemError> {
        let mut current = PathBuf::from("/");
        for component in path.components() {
            let Component::Normal(value) = component else {
                continue;
            };
            current.push(value);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => return Ok(true),
                Ok(_) => {}
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(source) => {
                    return Err(MacosFilesystemError::Metadata {
                        path: current,
                        source,
                    });
                }
            }
        }
        Ok(false)
    }

    fn insert_read(&mut self, path: PathBuf) {
        let key = NativePathKey::new(&path);
        self.read_roots.insert(key);
        self.paths.push(path);
    }

    fn insert_write(&mut self, path: PathBuf) {
        let key = NativePathKey::new(&path);
        self.write_roots.insert(key.clone());
        self.read_roots.insert(key);
        self.paths.push(path);
    }

    fn insert_denied(&mut self, path: PathBuf) {
        self.denied_paths.insert(NativePathKey::new(&path));
        self.paths.push(path);
    }

    fn insert_write_denied(&mut self, path: PathBuf) {
        self.write_denied_paths.insert(NativePathKey::new(&path));
        self.paths.push(path);
    }

    fn finish(self) -> MacosFilesystemPlan {
        let mut paths = self.paths;
        paths.sort_by(|left, right| NativePathKey::new(left).cmp(&NativePathKey::new(right)));
        paths.dedup_by(|left, right| NativePathKey::new(left) == NativePathKey::new(right));
        let to_paths = |keys: BTreeSet<NativePathKey>| {
            keys.into_iter()
                .filter_map(|key| paths.iter().find(|path| NativePathKey::new(path) == key))
                .cloned()
                .collect()
        };
        MacosFilesystemPlan {
            read_roots: to_paths(self.read_roots),
            write_roots: to_paths(self.write_roots),
            executable_roots: Vec::new(),
            denied_paths: to_paths(self.denied_paths),
            write_denied_paths: to_paths(self.write_denied_paths),
            denied_globs: self.denied_globs.into_iter().collect(),
            unrestricted: false,
        }
    }
}

fn validate_executable_root(path: &Path) -> Result<PathBuf, MacosFilesystemError> {
    let path = normalize_macos_system_alias(path.to_path_buf());
    if !path.is_absolute() || contains_parent_traversal(&path) {
        return Err(MacosFilesystemError::InvalidExecutableRoot { path });
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let Component::Normal(value) = component else {
            continue;
        };
        current.push(value);
        let metadata = fs::symlink_metadata(&current).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                MacosFilesystemError::ExecutableRootMissing { path: path.clone() }
            } else {
                MacosFilesystemError::Metadata {
                    path: current.clone(),
                    source,
                }
            }
        })?;
        if metadata.file_type().is_symlink() {
            return Err(MacosFilesystemError::Symlink { path: current });
        }
    }
    let metadata = fs::metadata(&path).map_err(|source| MacosFilesystemError::Metadata {
        path: path.clone(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(MacosFilesystemError::ExecutableRootNotDirectory { path });
    }
    let canonical = fs::canonicalize(&path).map_err(|source| MacosFilesystemError::Metadata {
        path: path.clone(),
        source,
    })?;
    Ok(normalize_lexical_path(&normalize_macos_system_alias(canonical)).into_owned())
}

fn normalize_macos_system_alias(path: PathBuf) -> PathBuf {
    for (alias, canonical) in [
        ("/bin", "/usr/bin"),
        ("/sbin", "/usr/sbin"),
        ("/lib", "/usr/lib"),
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if path == Path::new(alias) {
            return PathBuf::from(canonical);
        }
        if let Ok(relative) = path.strip_prefix(alias) {
            return Path::new(canonical).join(relative);
        }
    }
    path
}

fn canonicalize_glob_static_prefix(pattern: &str) -> Result<Option<String>, MacosFilesystemError> {
    let first_glob_index = pattern.char_indices().find_map(|(index, character)| {
        matches!(character, '*' | '?' | '[' | ']' | '{' | '}').then_some(index)
    });
    let Some(first_glob_index) = first_glob_index else {
        let Ok(canonical) = fs::canonicalize(pattern) else {
            return Ok(None);
        };
        let canonical = normalize_macos_system_alias(canonical);
        let Some(canonical_text) = canonical.to_str() else {
            return Err(MacosFilesystemError::GlobCanonicalPathNotUtf8 { path: canonical });
        };
        return Ok((canonical_text != pattern).then_some(canonical_text.to_owned()));
    };

    let static_prefix = &pattern[..first_glob_index];
    let prefix_end = if static_prefix.ends_with('/') {
        static_prefix.len() - 1
    } else {
        static_prefix.rfind('/').unwrap_or(0)
    };
    if prefix_end == 0 {
        return Ok(None);
    }

    let Ok(canonical_root) = fs::canonicalize(&pattern[..prefix_end]) else {
        return Ok(None);
    };
    let canonical_root = normalize_macos_system_alias(canonical_root);
    let Some(canonical_root_text) = canonical_root.to_str() else {
        return Err(MacosFilesystemError::GlobCanonicalPathNotUtf8 {
            path: canonical_root,
        });
    };
    let normalized = format!("{canonical_root_text}{}", &pattern[prefix_end..]);
    Ok((normalized != pattern).then_some(normalized))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use cageforge_backend_api::{
        BackendCapabilities, BackendIdentity, BackendRequest, SandboxBackend,
    };
    use cageforge_command::{CommandRequest, EnvironmentSpec};
    use cageforge_policy::{
        Access, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathResolutionContext,
        PathSelector, SandboxPolicy,
    };
    use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
    use tempfile::TempDir;

    use super::{MacosFilesystemPlan, canonicalize_glob_static_prefix};
    use crate::network::MacosNetworkPlan;
    use crate::seatbelt::SeatbeltProfile;

    // Only the prepared policy and generated profile are under test.
    struct PlanBackend(BackendIdentity, BackendCapabilities);

    impl SandboxBackend for PlanBackend {
        fn identity(&self) -> &BackendIdentity {
            &self.0
        }

        fn capabilities(&self) -> BackendCapabilities {
            self.1.clone()
        }
    }

    #[test]
    fn file_grants_intersect_parent_rules_in_either_layer() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let cwd = base.join("cwd");
        let parent = base.join("project");
        let file = parent.join("shared λ.txt");
        std::fs::create_dir(&cwd).unwrap();
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(&file, b"allowed").unwrap();
        let context = PathResolutionContext::new()
            .with_current_directory(&cwd)
            .unwrap();
        let env = EnvironmentSpec::inherit_core();
        let cmd = CommandRequest::from_argv([std::ffi::OsStr::new("/bin/cat"), file.as_os_str()])
            .unwrap()
            .with_environment(env.clone());
        let policy = |path: &Path, access| {
            SandboxPolicy::new(
                FilesystemPolicy::restricted([
                    FilesystemRule::new(PathSelector::absolute(&cwd).unwrap(), Access::Read),
                    FilesystemRule::new(PathSelector::absolute(path).unwrap(), access),
                ]),
                NetworkPolicy::disabled(),
            )
        };

        let offline = MacosNetworkPlan::Disabled {
            unix: Default::default(),
        };
        let modes = [Access::Deny, Access::Read, Access::ReadWrite];
        for outer in modes {
            for inner in modes {
                let folder = policy(&parent, outer);
                let leaf = policy(&file, inner);
                let expected = outer.most_restrictive(inner);
                for (requested, owner) in [(&folder, &leaf), (&leaf, &folder)] {
                    let ceiling = PolicyCeiling::new(owner.clone(), env.clone());
                    let effective =
                        compose(CompositionRequest::new(requested, &env, &ceiling)).unwrap();
                    let request = BackendRequest::new(&cmd, &effective);
                    let backend =
                        PlanBackend(BackendIdentity::new(), request.required_capabilities());
                    let prepared = request.prepare_for(&backend, &context).unwrap();
                    let plan = MacosFilesystemPlan::lower(&backend, &prepared).unwrap();
                    assert!(!plan.read_roots().contains(&parent));
                    assert!(!plan.write_roots().contains(&parent));
                    assert_eq!(plan.denied_paths().contains(&parent), outer == Access::Deny);
                    assert_eq!(plan.denied_paths().contains(&file), inner == Access::Deny);
                    assert_eq!(plan.read_roots().contains(&file), expected.can_read());
                    assert_eq!(plan.write_roots().contains(&file), expected.can_write());

                    let profile = SeatbeltProfile::build(&plan, &offline).unwrap();
                    let literal = |prefix: &str| {
                        profile.definitions().iter().any(|d| {
                            let name = d.name();
                            d.value() == file
                                && name.starts_with(prefix)
                                && profile
                                    .policy()
                                    .contains(&format!(r#"(literal (param "{name}"))"#))
                        })
                    };
                    assert_eq!(literal("READ_ROOT_"), expected.can_read());
                    assert_eq!(literal("WRITE_ROOT_"), expected.can_write());
                }
            }
        }
    }

    #[test]
    fn canonicalizes_a_glob_static_prefix_through_a_symlink() {
        let root = TempDir::new().expect("root");
        let target = TempDir::new().expect("target");
        let link = root.path().join("link");
        symlink(target.path(), &link).expect("symlink");
        let pattern = format!("{}/**/*.secret", link.display());

        let canonical = canonicalize_glob_static_prefix(&pattern)
            .expect("canonical pattern")
            .expect("canonical path variant");
        assert_eq!(
            canonical,
            format!(
                "{}/**/*.secret",
                target
                    .path()
                    .canonicalize()
                    .expect("canonicalize target")
                    .display()
            )
        );
    }

    #[test]
    fn canonicalizes_a_brace_glob_static_prefix_through_a_symlink() {
        let root = TempDir::new().expect("root");
        let target = TempDir::new().expect("target");
        let link = root.path().join("link");
        symlink(target.path(), &link).expect("symlink");
        let pattern = format!("{}/{{one,two}}/secret", link.display());

        let canonical = canonicalize_glob_static_prefix(&pattern)
            .expect("canonical pattern")
            .expect("canonical path variant");
        assert_eq!(
            canonical,
            format!(
                "{}/{{one,two}}/secret",
                target
                    .path()
                    .canonicalize()
                    .expect("canonicalize target")
                    .display()
            )
        );
    }
}
