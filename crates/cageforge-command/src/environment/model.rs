// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;

use wildmatch::WildMatch;

/// Environment construction rules for a command.
///
/// Overrides are kept in a sorted map for deterministic inspection and are
/// applied by a backend after selecting the requested base environment. A
/// value of [`EnvironmentOverride::Remove`] is distinct from setting an empty
/// string. Variable names are one logical, case-insensitive namespace, so a
/// later case variant replaces an earlier override.
#[derive(Clone)]
pub struct EnvironmentSpec {
    pub(super) base: EnvironmentBase,
    pub(super) rules: std::sync::Arc<EnvironmentRules>,
}

// A request snapshot shares the sorted maps, including compiled patterns.
// A later builder change copies them once, on the first write.
#[derive(Clone, Default)]
pub(super) struct EnvironmentRules {
    pub(super) overrides: BTreeMap<OsString, EnvironmentOverride>,
    pub(super) override_names: HashMap<EnvironmentNameKey, OsString>,
    pub(super) filters: BTreeMap<EnvironmentPattern, EnvironmentFilterAction>,
}

/// A case-insensitive identity key for an operating-system environment name.
///
/// Valid Unicode names use the portable case-insensitive Cageforge policy.
/// Malformed native strings retain their exact code units or bytes so distinct
/// names can never collide through lossy conversion. Backends and composition
/// layers can use this key to deduplicate names consistently with
/// [`EnvironmentSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvironmentNameKey(pub(super) EnvironmentNameIdentity);

/// A base environment selected by the process adapter.
///
/// The constructors encode the base that the variables represent. This keeps
/// an [`EnvironmentSpec`] from being applied to an arbitrarily broad map while
/// claiming that the map is empty or platform-core input.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvironmentInput {
    pub(super) base: EnvironmentBase,
    pub(super) variables: BTreeMap<OsString, OsString>,
}

/// A wildcard pattern matched against an environment variable name.
///
/// The pattern language is deliberately small and portable: `*` matches zero
/// or more Unicode scalar values and `?` matches one. Matching is
/// case-insensitive so the same policy is safe on POSIX and Windows hosts.
#[derive(Debug, Clone)]
pub struct EnvironmentPattern {
    pub(super) original: Box<str>,
    pub(super) canonical: CaseFoldedText,
    pub(super) matcher: WildMatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum EnvironmentNameIdentity {
    Folded(CaseFoldedText),
    #[cfg(unix)]
    NativeBytes(Vec<u8>),
    #[cfg(windows)]
    NativeWide(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct CaseFoldedText(pub(super) Vec<Vec<char>>);

/// An explicit change to one environment variable. Debug output omits values.
#[derive(Clone, PartialEq, Eq)]
pub enum EnvironmentOverride {
    /// Set the variable to the given value.
    Set(OsString),
    /// Remove the variable from the final environment.
    Remove,
}

/// The action applied to a matching environment-variable pattern.
///
/// Include and exclude are evaluated with named precedence rules; their enum
/// declaration order is not an environment authorization order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvironmentFilterAction {
    /// Retain matching variables when the include allowlist is active.
    Include,
    /// Remove matching variables with deny precedence over inclusion.
    Exclude,
}

/// Selects the base environment from which a command is launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentBase {
    /// Inherit every variable from the launching process.
    All,
    /// Inherit the platform's conservative set of core variables.
    Core,
    /// Start with no inherited variables.
    None,
}

/// A platform-selected snapshot used to construct a core environment input.
#[derive(Clone, PartialEq, Eq)]
pub struct CoreEnvironment {
    pub(super) variables: BTreeMap<OsString, OsString>,
}
