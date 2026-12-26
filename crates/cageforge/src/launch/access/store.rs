// SPDX-License-Identifier: Apache-2.0

//! Explicit persistence for decisions outside a session. Store only the
//! identity and permissions, never the environment, arguments or explanation.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{LaunchGrant, LaunchRequest, now};
use crate::{
    ApprovalPersistence, GrantId, GrantPage, GrantPageRequest, PermissionScope, RevokeResult,
    RunError, StoreError,
};

/// The host's persistent decisions for exact launch requests.
pub struct PermissionStore(cageforge_permissions::PermissionStore);

impl PermissionStore {
    /// Open a trusted absolute path outside all writable sandbox paths.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        cageforge_permissions::PermissionStore::open(path).map(Self)
    }

    /// Return the path selected by the host.
    pub fn path(&self) -> &Path {
        self.0.path()
    }

    /// Look up the exact request. A match gives this request a fresh launch grant.
    pub fn get(&self, request: &LaunchRequest) -> Result<Option<LaunchGrant>, RunError> {
        let review = &request.review;
        if review.base.0.approval.persistence() != ApprovalPersistence::Persistent
            || !review.objects.resolved_program
        {
            return Err(RunError::ScopeMismatch);
        }
        review.check(Some(request.command()))?;
        let Some(decision) = self.0.get(&request.request)? else {
            return Ok(None);
        };
        // A subset must be reviewed as its own request. Never promote a
        // stored subset to a grant for the entire original policy.
        if decision.approved() != request.request.capabilities() || !decision.is_valid_at(now()) {
            return Ok(None);
        }
        Ok(Some(LaunchGrant {
            review: review.clone(),
            decision,
        }))
    }

    /// Save a persistent grant before consuming it. Other scopes cannot be saved.
    pub fn put(&self, grant: &LaunchGrant, request: &LaunchRequest) -> Result<(), RunError> {
        if !Arc::ptr_eq(&grant.review, &request.review) {
            return Err(RunError::ForeignGrant);
        }
        if grant.decision.scope() != PermissionScope::Persistent {
            return Err(RunError::ScopeMismatch);
        }
        grant.review.check(Some(request.command()))?;
        if !grant.decision.is_valid_at(now()) {
            return Err(crate::PreflightError::GrantExpired.into());
        }
        self.0.put(&grant.decision, &request.request)?;
        Ok(())
    }

    /// List one bounded page of decisions.
    pub fn list_page(&self, page: GrantPageRequest) -> Result<GrantPage, StoreError> {
        self.0.list_page(page)
    }

    /// Stop issuing new grants for this decision.
    pub fn revoke(&self, id: GrantId) -> Result<RevokeResult, StoreError> {
        self.0.revoke(id)
    }

    /// Forget every saved decision in this store.
    pub fn revoke_all(&self) -> Result<(), StoreError> {
        self.0.revoke_all()
    }
}
