// SPDX-License-Identifier: Apache-2.0

//! Runtime inputs for resolving symbolic [`crate::PathSelector`] values.
//!
//! [`crate::PathResolutionContext`] is supplied by the harness or backend. It
//! stores declarations only and never discovers a workspace or follows links;
//! [`crate::FilesystemPolicy`] consumes it when evaluating a concrete path.

use crate::PathSelector;
use crate::PolicyError;
use cageforge_path::NativePathKey;
use std::collections::HashSet;
use std::path::Path;
use std::path::PathBuf;

/// Runtime paths needed to resolve platform-independent policy selectors.
///
/// The context tells selectors which paths to match. The rules in
/// [`crate::FilesystemPolicy`] determine access. Constructing a context never
/// reads the filesystem, follows symlinks, or infers a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathResolutionContext {
    root_paths: Vec<PathBuf>,
    root_keys: HashSet<NativePathKey>,
    workspace_roots: Vec<PathBuf>,
    workspace_root_keys: HashSet<NativePathKey>,
    minimal_paths: Vec<PathBuf>,
    minimal_path_keys: HashSet<NativePathKey>,
    executable_roots: Vec<PathBuf>,
    executable_root_keys: HashSet<NativePathKey>,
    temp: Temp,
    tmpdir: Option<PathBuf>,
    slash_tmp: Option<PathBuf>,
    current_directory: Option<PathBuf>,
}

/// Lifetime of a writable scratch directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Temp {
    /// Do not add any temporary directory to the policy.
    #[default]
    Disabled,
    /// Create a directory for one session or one standalone execution.
    /// Programs must use TEMP, TMP or TMPDIR. This does not grant the whole host temp path.
    /// MXC requires explicit OS socket access for this writable directory.
    /// Use ACL for Proxy with private storage. See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
    Private,
}

/// Read-only files for the system runtime. A custom list replaces both built-in sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SystemPaths {
    /// Use the minimum runtime for the platform.
    Minimal,
    /// Include system tools and libraries.
    #[default]
    Standard,
    /// Use only these absolute paths, subject to mandatory OS requirements.
    Custom(Vec<PathBuf>),
}

/// Windows execution engine chosen before validating the request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WindowsBackendMode {
    /// Use [MXC](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) when available. Otherwise use ACL.
    /// A rejected policy stops the launch. Auto never retries it with ACL.
    #[default]
    Auto,
    /// Run a [ProcessContainer](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) as the current user.
    /// Use exact paths. Only the command process can use MXC Proxy, which requires setup.
    Mxc,
    /// Use two installed accounts and the ACL journal. Supports globs and child proxy clients.
    ///
    /// **Warning:** Large projects can start more slowly than with MXC.
    /// See [ACL setup and warnings](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).
    Acl,
}

impl PathResolutionContext {
    /// Creates an empty context.
    pub fn new() -> Self {
        Self {
            root_paths: Vec::new(),
            root_keys: HashSet::new(),
            workspace_roots: Vec::new(),
            workspace_root_keys: HashSet::new(),
            minimal_paths: Vec::new(),
            minimal_path_keys: HashSet::new(),
            executable_roots: Vec::new(),
            executable_root_keys: HashSet::new(),
            temp: Temp::Disabled,
            tmpdir: None,
            slash_tmp: None,
            current_directory: None,
        }
    }

    /// Adds one absolute system root represented by the runtime environment.
    ///
    /// POSIX backends normally provide `/`. Windows backends may provide more
    /// than one drive or UNC root. The context never discovers these paths on
    /// its own.
    pub fn with_root(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let path = validated_absolute(path.into())?;
        if self.root_keys.insert(NativePathKey::new(&path)) {
            self.root_paths.push(path);
        }
        Ok(self)
    }

    /// Adds an absolute base directory for workspace selectors.
    ///
    /// Adding a root grants no access by itself. Existing workspace rules
    /// apply to every root you add.
    ///
    /// ```
    /// use cageforge_policy::{
    ///     Access, FilesystemDecision, FilesystemPolicy, FilesystemRule,
    ///     PathResolutionContext, PathSelector,
    /// };
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let root = std::env::current_dir()?;
    /// let paths = PathResolutionContext::new().with_workspace_root(&root)?;
    /// let file = root.join("job.log");
    ///
    /// let empty = FilesystemPolicy::restricted([]);
    /// assert_eq!(empty.access_for_path(&file, &paths)?, FilesystemDecision::Deny);
    ///
    /// let rule = FilesystemRule::new(PathSelector::workspace_root(), Access::Read);
    /// let files = FilesystemPolicy::restricted([rule]);
    /// assert_eq!(files.access_for_path(&file, &paths)?, FilesystemDecision::Read);
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_workspace_root(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let path = validated_absolute(path.into())?;
        if self.workspace_root_keys.insert(NativePathKey::new(&path)) {
            self.workspace_roots.push(path);
        }
        Ok(self)
    }

    /// Adds one absolute path required by ordinary process execution.
    pub fn with_minimal_path(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let path = validated_absolute(path.into())?;
        if self.minimal_path_keys.insert(NativePathKey::new(&path)) {
            self.minimal_paths.push(path);
        }
        Ok(self)
    }

    /// Adds one absolute runtime root whose executable files may be mapped by
    /// a backend that supports this capability.
    ///
    /// This declaration is intentionally separate from readable filesystem
    /// roots. Reading a runtime file does not by itself authorize the native
    /// loader to map it executable.
    pub fn with_executable_root(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        let path = validated_absolute(path.into())?;
        if self.executable_root_keys.insert(NativePathKey::new(&path)) {
            self.executable_roots.push(path);
        }
        Ok(self)
    }

    /// Selects the lifetime of the temporary directory. This grants no access.
    pub fn with_temp(mut self, temp: Temp) -> Self {
        self.temp = temp;
        self
    }

    /// Returns the temporary storage requested by the host.
    pub fn temp(&self) -> Temp {
        self.temp
    }

    /// Sets the platform temporary directory.
    pub fn with_tmpdir(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        self.tmpdir = Some(validated_absolute(path.into())?);
        Ok(self)
    }

    /// Sets the conventional `/tmp` directory when the platform provides it.
    pub fn with_slash_tmp(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        self.slash_tmp = Some(validated_absolute(path.into())?);
        Ok(self)
    }

    /// Sets the absolute runtime current directory used for command cwd
    /// resolution and for commands that otherwise inherit their cwd.
    ///
    /// This grants no access, leaves workspace roots unchanged and does
    /// not change the host process's working directory.
    pub fn with_current_directory(mut self, path: impl Into<PathBuf>) -> Result<Self, PolicyError> {
        self.current_directory = Some(validated_absolute(path.into())?);
        Ok(self)
    }

    /// Returns the configured workspace roots.
    pub fn workspace_roots(&self) -> &[PathBuf] {
        &self.workspace_roots
    }

    /// Returns the absolute system roots supplied by the runtime.
    pub fn root_paths(&self) -> &[PathBuf] {
        &self.root_paths
    }

    /// Returns the configured minimal runtime paths.
    pub fn minimal_paths(&self) -> &[PathBuf] {
        &self.minimal_paths
    }

    /// Returns runtime roots declared for native executable mapping.
    pub fn executable_roots(&self) -> &[PathBuf] {
        &self.executable_roots
    }

    /// Returns the configured platform temporary directory.
    pub fn tmpdir(&self) -> Option<&Path> {
        self.tmpdir.as_deref()
    }

    /// Returns the configured conventional `/tmp` directory.
    pub fn slash_tmp(&self) -> Option<&Path> {
        self.slash_tmp.as_deref()
    }

    /// Returns the absolute runtime directory used for relative command cwd
    /// values and for commands that inherit their cwd.
    pub fn current_directory(&self) -> Option<&Path> {
        self.current_directory.as_deref()
    }
}

impl SystemPaths {
    /// Collect individual paths without splitting their contents.
    /// The host validates each path when it binds the configuration.
    pub fn custom(paths: impl IntoIterator<Item = impl AsRef<Path>>) -> Self {
        Self::Custom(paths.into_iter().map(|p| p.as_ref().to_owned()).collect())
    }
}

impl WindowsBackendMode {
    /// Parse a Windows backend name from a CLI or binding.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "auto" => Some(Self::Auto),
            "acl" => Some(Self::Acl),
            "mxc" => Some(Self::Mxc),
            _ => None,
        }
    }
}

fn validated_absolute(path: PathBuf) -> Result<PathBuf, PolicyError> {
    PathSelector::absolute(path)?
        .path()
        .map(Path::to_path_buf)
        .ok_or_else(|| PolicyError::InvalidContext {
            message: "absolute path validation returned a non-absolute selector".to_string(),
        })
}
