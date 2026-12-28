// SPDX-License-Identifier: Apache-2.0

//! Narrowed runtime path context produced by [`crate::EffectiveSandbox`].
//!
//! The private constructor is intentional: callers should obtain this context
//! from the effective result rather than rebuilding a broader context by hand.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cageforge_policy::{PathPattern, PathResolutionContext, PathSelector};

/// A runtime path context created by [`crate::EffectiveSandbox::path_context`].
///
/// The constructor is intentionally private so a filesystem decision cannot
/// accidentally use a context with workspace roots broader than the composed
/// result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePathContext {
    context: PathResolutionContext,
    identity: ContextIdentity,
}

/// Identity shared by one effective sandbox and the contexts it creates.
///
/// The value is intentionally opaque. Pointer identity, rather than the
/// value stored in the token, binds a context to its originating composition.
#[derive(Debug, Clone)]
pub(crate) struct ContextIdentity(Arc<()>);

impl EffectivePathContext {
    pub(crate) fn new(context: PathResolutionContext, identity: ContextIdentity) -> Self {
        Self { context, identity }
    }

    /// Returns the bases used to resolve workspace selectors.
    /// Use [`crate::EffectiveFilesystemPolicy::access_for_path`] to check access.
    pub fn workspace_roots(&self) -> &[PathBuf] {
        self.context.workspace_roots()
    }

    /// Returns the system roots retained by the composed runtime context.
    pub fn root_paths(&self) -> &[PathBuf] {
        self.context.root_paths()
    }

    /// Returns the platform runtime paths retained by the composed context.
    pub fn minimal_paths(&self) -> &[PathBuf] {
        self.context.minimal_paths()
    }

    /// Returns runtime roots retained for native executable mapping.
    pub fn executable_roots(&self) -> &[PathBuf] {
        self.context.executable_roots()
    }

    /// Returns the host request for private temporary storage.
    pub fn temp(&self) -> cageforge_policy::Temp {
        self.context.temp()
    }

    /// Returns the platform temporary directory, if one was supplied.
    pub fn tmpdir(&self) -> Option<&std::path::Path> {
        self.context.tmpdir()
    }

    /// Returns the conventional `/tmp` directory, if one was supplied.
    pub fn slash_tmp(&self) -> Option<&std::path::Path> {
        self.context.slash_tmp()
    }

    /// Returns the absolute runtime directory used to resolve or inherit a
    /// command working directory.
    pub fn current_directory(&self) -> Option<&Path> {
        self.context.current_directory()
    }

    /// Resolves a symbolic selector through this bound effective context.
    pub fn resolve(&self, selector: &PathSelector) -> Vec<PathBuf> {
        selector.resolve(&self.context)
    }

    /// Returns the concrete scan roots for one validated filesystem pattern.
    ///
    /// Workspace patterns are resolved only through the roots retained by this
    /// effective context. Absolute patterns produce their own static prefix.
    /// The roots are lexical scan anchors, not filesystem authorization.
    pub fn glob_search_roots(&self, pattern: &PathPattern) -> Vec<PathBuf> {
        let prefix = pattern.literal_prefix();
        if pattern.is_absolute() {
            vec![prefix]
        } else {
            self.context
                .workspace_roots()
                .iter()
                .map(|root| root.join(&prefix))
                .collect()
        }
    }

    /// Tests a path pattern through this composition-bound runtime context.
    ///
    /// This method preserves workspace-root narrowing. It is a matcher used by
    /// native lowering and is not an authorization result; the final path must
    /// still be checked against the complete effective filesystem policy.
    pub fn pattern_matches(&self, pattern: &PathPattern, path: &Path) -> bool {
        pattern.matches_path(path, &self.context)
    }

    pub(crate) fn belongs_to(&self, identity: &ContextIdentity) -> bool {
        self.identity.matches(identity)
    }

    pub(crate) fn raw(&self) -> &PathResolutionContext {
        &self.context
    }
}

impl ContextIdentity {
    pub(crate) fn new() -> Self {
        Self(Arc::new(()))
    }

    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl PartialEq for ContextIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other)
    }
}

impl Eq for ContextIdentity {}
