// SPDX-License-Identifier: Apache-2.0

//! Monotonic environment composition and backend-selected core variables.
//!
//! [`crate::EffectiveEnvironment`] applies requested and ceiling transforms,
//! while [`crate::CoreEnvironment`] marks a variable set selected by the
//! backend. The module never invents a platform's core-variable list.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;

use cageforge_command::{
    CommandError, EnvironmentBase, EnvironmentInput, EnvironmentNameKey, EnvironmentSpec,
};

use crate::CompositionError;

/// An environment transformation constrained by all portable specifications.
/// The component specifications remain private so a backend can apply only
/// the composed transformation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveEnvironment {
    requested: EnvironmentSpec,
    ceilings: Vec<EnvironmentSpec>,
}

/// The environment features a backend must be able to enforce for one
/// effective composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveEnvironmentRequirements {
    base: EnvironmentBase,
    filters: bool,
    overrides: bool,
}

impl EffectiveEnvironment {
    pub(crate) fn new(requested: EnvironmentSpec, ceilings: Vec<EnvironmentSpec>) -> Self {
        Self {
            requested,
            ceilings,
        }
    }

    pub(crate) fn with_request(&self, requested: &EnvironmentSpec) -> Self {
        Self::new(requested.clone(), self.ceilings.clone())
    }

    /// Returns the least permissive inherited-environment base.
    pub fn base(&self) -> EnvironmentBase {
        self.ceilings
            .iter()
            .map(EnvironmentSpec::base)
            .fold(self.requested.base(), least_permissive_base)
    }

    /// Returns the aggregate environment requirements for backend preflight.
    pub fn requirements(&self) -> EffectiveEnvironmentRequirements {
        EffectiveEnvironmentRequirements {
            base: self.base(),
            filters: !self.requested.filters().is_empty()
                || self
                    .ceilings
                    .iter()
                    .any(|limit| !limit.filters().is_empty()),
            overrides: !self.requested.overrides().is_empty()
                || self
                    .ceilings
                    .iter()
                    .any(|limit| !limit.overrides().is_empty()),
        }
    }

    /// Returns whether a command environment is the requested input used for
    /// this composition.
    pub fn requested_matches(&self, environment: &EnvironmentSpec) -> bool {
        self.requested == *environment
    }

    /// Applies all environment transformations without allowing the ceiling
    /// to introduce a variable absent from the requested result.
    ///
    /// The input carries the base selected by the backend. A broader base is
    /// rejected instead of being silently accepted.
    pub fn apply_to(
        &self,
        input: EnvironmentInput,
    ) -> Result<BTreeMap<OsString, OsString>, CompositionError> {
        if !base_is_at_most(input.base(), self.base()) {
            return Err(CompositionError::EnvironmentBaseTooPermissive {
                required: self.base(),
                supplied: input.base(),
            });
        }
        let requested = self
            .requested
            .apply_to(input)
            .map_err(environment_application_error)?;
        // Evaluate each filter on the same snapshot. A later specification
        // cannot restore a removal or substitute a different value.
        let mut effective = requested.variables().clone();
        for ceiling in &self.ceilings {
            if ceiling.filters().is_empty() && ceiling.overrides().is_empty() {
                continue;
            }
            let filtered = ceiling
                .apply_to(requested.clone())
                .map_err(environment_application_error)?;
            let permitted: HashSet<_> = filtered
                .variables()
                .iter()
                .map(|(name, value)| (EnvironmentNameKey::new(name), value))
                .collect();
            effective.retain(|name, value| {
                permitted.contains(&(EnvironmentNameKey::new(name), &*value))
            });
        }
        Ok(effective)
    }
}

impl EffectiveEnvironmentRequirements {
    /// Returns the least-permissive effective environment base.
    pub const fn base(self) -> EnvironmentBase {
        self.base
    }

    /// Returns whether include/exclude filters are present.
    pub const fn filters(self) -> bool {
        self.filters
    }

    /// Returns whether set/remove overrides are present.
    pub const fn overrides(self) -> bool {
        self.overrides
    }
}

fn environment_application_error(error: CommandError) -> CompositionError {
    match error {
        CommandError::EnvironmentBaseTooPermissive { required, supplied } => {
            CompositionError::EnvironmentBaseTooPermissive { required, supplied }
        }
        other => CompositionError::EnvironmentApplication { source: other },
    }
}

fn least_permissive_base(left: EnvironmentBase, right: EnvironmentBase) -> EnvironmentBase {
    match (left, right) {
        (EnvironmentBase::None, _) | (_, EnvironmentBase::None) => EnvironmentBase::None,
        (EnvironmentBase::Core, _) | (_, EnvironmentBase::Core) => EnvironmentBase::Core,
        (EnvironmentBase::All, EnvironmentBase::All) => EnvironmentBase::All,
    }
}

fn base_is_at_most(supplied: EnvironmentBase, required: EnvironmentBase) -> bool {
    match required {
        EnvironmentBase::None => supplied == EnvironmentBase::None,
        EnvironmentBase::Core => supplied != EnvironmentBase::All,
        EnvironmentBase::All => true,
    }
}
