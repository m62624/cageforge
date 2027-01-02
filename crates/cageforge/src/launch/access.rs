// SPDX-License-Identifier: Apache-2.0

//! The host approves an immutable target. A grant carries the original
//! request identity. Its lifetime never comes from caller-supplied text.

mod changes;
mod identity;
mod network;
mod policy;
mod store;

use changes::Changes;
pub use changes::PermissionChange;
pub use store::PermissionStore;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cageforge_permissions::{GrantAuthority as Issuer, approval_reason};

use super::{AuthorizedLaunch, Command, LaunchPlan, Sandbox};
use crate::{
    Access, ApprovalPersistence, BackendSession, Child, CommandRequest, FilesystemOperation,
    Output, PermissionError, PermissionMode, PermissionRequest, PermissionScope, PermissionSet,
    PreflightAccessError, PreflightError, RunError, SandboxPolicy, Session,
};
use identity::Fingerprint;

/// Creates an immutable request. A path argument always denotes one path.
pub struct RequestBuilder<T> {
    target: T,
    paths: Vec<(PathBuf, Access)>,
    domains: Vec<(String, crate::DomainAccess)>,
    offline: bool,
    network_limits: Option<crate::NetworkLimits>,
    reason: Option<String>,
}

/// A proposed grant or restriction for future commands of one open session.
///
/// Apply a [SessionGrant] with [Session::apply]. Restart an existing
/// service from the updated session if it needs the new access.
pub struct SessionRequest(Arc<Review>);

/// Additional access or preflight for one exact command.
pub struct LaunchRequest {
    plan: LaunchPlan,
    review: Arc<Review>,
    request: Arc<PermissionRequest>,
}

/// A single publication, bound to one session and its current policy.
pub struct SessionGrant(Arc<Review>);

/// A single launch. Only the reviewed command can consume this value.
pub struct LaunchGrant {
    review: Arc<Review>,
    decision: crate::PermissionGrant,
}

#[derive(Clone)]
struct Review {
    owner: Option<Weak<BackendSession>>,
    base: Sandbox,
    next: Sandbox,
    changes: Changes,
    reason: Option<String>,
    created: Instant,
    expiry: Option<u64>,
    objects: Fingerprint,
}

/// Trusted host interface. Call approve only after the user or host policy agrees.
#[derive(Default)]
pub struct GrantAuthority;

mod sealed {
    pub struct Host;

    pub trait Sealed {}
}

/// A request constructed and checked by Cageforge.
pub trait ApprovalRequest: sealed::Sealed {
    /// Only the matching target can use this grant.
    type Grant;

    #[doc(hidden)]
    fn issue(&self, host: sealed::Host, scope: PermissionScope) -> Result<Self::Grant, RunError>;
}

impl GrantAuthority {
    /// Create the host side of the approval interface.
    pub const fn new() -> Self {
        Self
    }

    /// Issue a grant after the host confirms the request.
    ///
    /// Approval alone starts no process and changes no permissions. Pass a
    /// session grant to [Session::apply] or a launch grant to [LaunchRequest::run]
    /// or [LaunchRequest::spawn]. The owner's limits determine
    /// [what the host can approve](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change).
    pub fn approve<R: ApprovalRequest>(
        &self,
        request: &R,
        scope: PermissionScope,
    ) -> Result<R::Grant, RunError> {
        request.issue(sealed::Host, scope)
    }
}

impl<T> RequestBuilder<T> {
    fn new(target: T) -> Self {
        Self {
            target,
            paths: Vec::new(),
            domains: Vec::new(),
            offline: false,
            network_limits: None,
            reason: None,
        }
    }

    /// Request Read, ReadWrite or Deny for one file or directory.
    /// A new approval can reverse a denial made through [Session::apply].
    /// An initial deny on this path or a parent still blocks access.
    ///
    /// Relative paths require exactly one workspace root. If the sandbox
    /// has none or several, use an absolute path to avoid [`RunError::MissingBase`].
    pub fn path(mut self, path: impl AsRef<Path>, access: Access) -> Self {
        self.paths.push((path.as_ref().to_owned(), access));
        self
    }

    /// Request the same access for each path using the rules of [`Self::path`].
    pub fn paths(
        mut self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
        access: Access,
    ) -> Self {
        self.paths
            .extend(paths.into_iter().map(|p| (p.as_ref().to_owned(), access)));
        self
    }

    /// Request access to a concrete host, IP address or CIDR prefix.
    /// Use `api.example.org:443`, `192.168.0.0/24:443` or
    /// `[fd12:3456::/48]:8000-8099`. Omit the port for all ports.
    /// Each owner must allow the full request. Keep wildcards in the
    /// initial policy. See [requesting a network range](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#requesting-a-network-range).
    ///
    /// With on-demand approval, an offline session can request one destination.
    /// An explicit deny in the initial policy blocks the request before approval.
    /// To reopen a port closed by [Session::apply], request `DomainAccess::Allow`
    /// for the same endpoint and apply a new grant.
    pub fn net(mut self, domain: impl Into<String>, access: crate::DomainAccess) -> Self {
        self.domains.push((domain.into(), access));
        self
    }

    /// Close IP access and discard previous IP grants. Keep local IPC unchanged.
    /// A later [Self::net] request opens only the approved destination.
    pub fn offline(mut self) -> Self {
        self.offline = true;
        self
    }

    /// Provide an optional, single-line explanation of up to 160 characters.
    pub fn reason(mut self, text: impl Into<String>) -> Self {
        self.reason = Some(text.into());
        self
    }
}

impl Session {
    /// Request a change for future commands in this session.
    ///
    /// Both granting and revoking access require on-demand approval.
    /// `build()` rejects changes that conflict with an initial deny or exceed
    /// the owner's ceiling. See [which permissions can change](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change).
    ///
    /// Review the request, call [GrantAuthority::approve] with session scope,
    /// then pass the grant to [Session::apply].
    pub fn request(&self) -> RequestBuilder<&Self> {
        RequestBuilder::new(self)
    }

    /// Apply an approved change to future commands in this session.
    ///
    /// [GrantAuthority::approve] alone leaves the session unchanged.
    /// A fresh grant can [reopen a port](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#changing-access)
    /// closed by a previous `apply`. Initial denies and owner limits still
    /// determine [which permissions can change](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change).
    ///
    /// [Session::network_usage] includes all running commands. A lower budget
    /// applies to their next payload chunk or new connection. A higher budget
    /// leaves their launch ceilings intact. See [session network limits](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#session-network-limits).
    ///
    /// The session stays open. This call does not wait for commands to exit.
    /// An unplanned [Session::command] uses the updated policy even if you
    /// created the builder earlier. Prepare saved plans and requests again.
    /// A script waiting for a signal stays active. It and any children it
    /// starts later keep the original rights. If the script has already
    /// exited, run it again only if it is safe to repeat the work.
    ///
    /// This preserves the owner's [private Linux display mode](Session::linux_gui).
    /// Each command gets a separate display when the mode is enabled.
    ///
    /// Retrying a denied operation in a running service uses its old rights.
    /// After this call succeeds, stop the service when safe and start it
    /// again from this session. Cageforge does not restart a service or
    /// repeat a failed operation.
    ///
    /// Check [`Session::is_idle`] now or use [`Session::wait_idle`] to wait without
    /// closing the session. To end it, use [`Session::close`] to wait for completion
    /// or [`Session::shutdown`] to terminate the remaining process trees.
    /// See the [waiting script example](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).
    ///
    /// To give access to only one new command, use [Command::request] and
    /// [LaunchRequest::spawn]. Other sessions keep their own permissions.
    ///
    /// ```compile_fail,E0308
    /// fn apply(session: &cageforge::Session, grant: cageforge::LaunchGrant) {
    ///     session.apply(grant).unwrap();
    /// }
    /// ```
    pub fn apply(&self, grant: SessionGrant) -> Result<(), RunError> {
        let review = grant.0;
        let owner = review.owner.as_ref().ok_or(RunError::ForeignGrant)?;
        if !owner.ptr_eq(&Arc::downgrade(&self.scope)) {
            return Err(RunError::ForeignGrant);
        }
        review.check(None)?;
        self.scope
            .publish(&review.base, review.next.clone(), || review.check(None))
    }
}

impl Command {
    /// Start an approval request. Calling `build` snapshots the session policy.
    pub fn request(self) -> RequestBuilder<Self> {
        RequestBuilder::new(self)
    }
}

impl LaunchPlan {
    /// Resolve the plan's engine preference for a preview. When a request
    /// exists, report the exact engine bound to its review. A foreign request
    /// is rejected. Grant consumption still verifies the current host.
    #[cfg(target_os = "windows")]
    pub fn selected_windows_backend(
        &self,
        request: Option<&LaunchRequest>,
    ) -> Result<crate::WindowsBackendMode, RunError> {
        if let Some(request) = request {
            self.check_request_target(request)?;
            return Ok(request.review.objects.selected);
        }
        crate::WindowsBackend::select_mode(self.windows_backend())
            .map_err(|error| crate::RuntimeInputError::Windows(Box::new(error)).into())
    }

    /// Check final streams and filesystem requirements before asking for
    /// approval. A proposed request must belong to this plan. Native checks
    /// still apply at launch. No helper, session or permission store is opened.
    #[cfg(target_os = "windows")]
    pub fn check_windows_compatibility(
        &self,
        request: Option<&LaunchRequest>,
    ) -> Result<(), RunError> {
        let selected = self.selected_windows_backend(request)?;
        let policy = request.map_or(&self.runtime, |req| &req.review.next);
        crate::WindowsBackend::check_compatibility(
            selected,
            policy.0.effective.filesystem().requirements(),
            Some(self.command().stdio()),
        )
        .map_err(|error| crate::RuntimeInputError::Windows(Box::new(error)).into())
    }

    /// Request access for the exact command selected by this plan.
    pub fn request(self) -> RequestBuilder<Self> {
        RequestBuilder::new(self)
    }
}

impl RequestBuilder<&Session> {
    /// Replace both session totals. An absent field requests removal of that
    /// limit. Start from [Session::network_limits] to change just one field.
    /// Only [Session::apply] publishes the change. Usage never resets.
    pub fn network_limits(mut self, limits: crate::NetworkLimits) -> Self {
        self.network_limits = Some(limits);
        self
    }

    /// Validate the requested changes against the session's initial denies
    /// and owner limits before approval. Resolve paths against the session
    /// base. This does not grant access.
    pub fn build(self) -> Result<SessionRequest, RunError> {
        let session = self.target;
        let base = session.policy()?;
        if self.network_limits.is_some()
            && matches!(
                session.initial_route(),
                crate::NetworkRoute::Direct | crate::NetworkRoute::External
            )
        {
            // An earlier Direct command can still be running. No meter can
            // account for its traffic, even after the session went offline.
            return Err(crate::RuntimeInputError::Composition(
                cageforge_policy_compose::CompositionError::NetworkLimitsRequireProxy,
            )
            .into());
        }
        let changes = self.changes(&base)?;
        let owner = Some(Arc::downgrade(&session.scope));
        Ok(SessionRequest(Arc::new(Review::new(
            owner,
            base,
            changes,
            self.reason.as_deref(),
            None,
        )?)))
    }
}

impl RequestBuilder<Command> {
    /// Plan the command under the current policy and validate the requested permissions.
    pub fn build(self) -> Result<LaunchRequest, RunError> {
        RequestBuilder {
            target: self.target.plan()?,
            paths: self.paths,
            domains: self.domains,
            offline: self.offline,
            network_limits: None,
            reason: self.reason,
        }
        .build()
    }
}

impl RequestBuilder<LaunchPlan> {
    /// Validate a preflight request or additional permissions for the saved plan.
    pub fn build(self) -> Result<LaunchRequest, RunError> {
        let changes = self.changes(&self.target.runtime)?;
        LaunchRequest::new(self.target, changes, self.reason.as_deref())
    }
}

impl Review {
    fn allows_changes(mode: PermissionMode) -> bool {
        matches!(
            mode,
            PermissionMode::OnDemand | PermissionMode::PreflightAndOnDemand
        )
    }

    fn new(
        owner: Option<Weak<BackendSession>>,
        base: Sandbox,
        changes: Changes,
        reason: Option<&str>,
        command: Option<&CommandRequest>,
    ) -> Result<Self, RunError> {
        base.verify_objects()?;
        let reason = approval_reason(reason).map_err(PreflightError::from)?;
        let mode = base.0.approval.mode();
        let next = if changes.items.is_empty() {
            if command.is_none() {
                return Err(PreflightError::Permission(PermissionError::EmptyEscalation).into());
            }
            if !matches!(
                mode,
                PermissionMode::Preflight | PermissionMode::PreflightAndOnDemand
            ) {
                return Err(PreflightAccessError::EscalationDisabled.into());
            }
            base.clone()
        } else {
            if !Self::allows_changes(mode) {
                return Err(PreflightAccessError::EscalationDisabled.into());
            }
            base.with_changes(&changes)?
        };
        if let Some(scope) = &owner {
            scope
                .upgrade()
                .ok_or(RunError::SessionClosed)?
                .check_version(&base)?;
        }
        let objects = Fingerprint::read(&next, &changes, command)?;
        Ok(Self {
            owner,
            base,
            next,
            changes,
            reason,
            created: Instant::now(),
            expiry: None,
            objects,
        })
    }

    fn check_current(&self) -> Result<(), RunError> {
        if let Some(owner) = &self.owner {
            owner
                .upgrade()
                .ok_or(RunError::SessionClosed)?
                .check_version(&self.base)?;
        }
        if self.expiry.is_some_and(|time| time <= now()) {
            return Err(PreflightError::GrantExpired.into());
        }
        Ok(())
    }

    fn check(&self, command: Option<&CommandRequest>) -> Result<(), RunError> {
        self.check_current()?;
        // A missing program at this point was present at the initial review.
        match self.objects.matches(&self.next, &self.changes, command) {
            Ok(true) => self.check_current(),
            Ok(false) | Err(RunError::ApprovalProgramNotFound) => Err(RunError::TargetChanged),
            Err(error) => Err(error),
        }
    }

    fn approve(
        &self,
        scope: PermissionScope,
        command: Option<&CommandRequest>,
    ) -> Result<(), RunError> {
        if !self.scopes(command.is_some()).contains(&scope) {
            return Err(RunError::ScopeMismatch);
        }
        self.check(command)?;
        if self.created.elapsed() >= Duration::from_millis(self.base.0.approval.timeout_ms()) {
            return Err(PreflightError::ApprovalTimeout.into());
        }
        Ok(())
    }

    fn scopes(&self, command: bool) -> Vec<PermissionScope> {
        let config = self.base.0.approval;
        [
            PermissionScope::Launch,
            PermissionScope::Session,
            PermissionScope::Persistent,
        ]
        .into_iter()
        .filter(|scope| match scope {
            PermissionScope::Launch => command,
            PermissionScope::Session => {
                self.owner.is_some()
                    && (!command
                        || (self.changes.items.is_empty() && self.objects.resolved_program))
                    && config.persistence() != ApprovalPersistence::Launch
            }
            PermissionScope::Persistent => {
                command
                    && self.objects.resolved_program
                    && config.persistence() == ApprovalPersistence::Persistent
            }
        })
        .collect()
    }
}

impl SessionRequest {
    /// Current aggregate proxy limits after applying every owner ceiling.
    pub fn current_network_limits(&self) -> crate::NetworkLimits {
        self.0.base.network_limits()
    }

    /// Aggregate limits after this change. Launches cannot reset the session budget.
    pub fn proposed_network_limits(&self) -> crate::NetworkLimits {
        self.0.next.network_limits()
    }

    /// Required network transport before this request.
    pub fn current_route(&self) -> crate::NetworkRoute {
        self.0.base.network_route()
    }

    /// Required network transport after approval. A proxy needs a compatible client.
    pub fn proposed_route(&self) -> crate::NetworkRoute {
        self.0.next.network_route()
    }

    /// All access changes, including reductions. An empty list means preflight.
    pub fn changes(&self) -> &[PermissionChange] {
        &self.0.changes.items
    }

    /// Permissions removed by this request.
    pub fn revoked(&self) -> &PermissionSet {
        &self.0.changes.revoked
    }

    /// Legal lifetimes for this target and its verified identity.
    pub fn scopes(&self) -> Vec<PermissionScope> {
        self.0.scopes(false)
    }

    /// Resolved access before the change. No grant is issued.
    pub fn current_permissions(&self) -> Result<PermissionSet, RunError> {
        self.0.base.resolved_permissions()
    }

    /// Resolved access after applying all owner limits.
    pub fn proposed_permissions(&self) -> Result<PermissionSet, RunError> {
        self.0.next.resolved_permissions()
    }

    /// Return the base and proposed permissions for a host review UI.
    /// This view omits arguments and environment values. It cannot authorize a launch.
    pub fn review_json(&self) -> Result<String, RunError> {
        self.0.describe("future-commands")
    }

    /// The base policy used to resolve this request.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.0.base.0.policy
    }

    /// The policy that will apply to all future commands.
    pub fn proposed_policy(&self) -> &SandboxPolicy {
        &self.0.next.0.policy
    }

    /// Added paths and destinations. Inspect [Self::changes] for resource
    /// limits and reductions before approving the request.
    pub fn additional(&self) -> &PermissionSet {
        &self.0.changes.additional
    }

    /// Optional user text. It has no effect on permission checks.
    pub fn reason(&self) -> Option<&str> {
        self.0.reason.as_deref()
    }

    /// Check publication on the owning session. This does not apply the request.
    pub fn check(&self) -> Result<(), RunError> {
        self.0.check(None)?;
        let scope = self
            .0
            .owner
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(RunError::SessionClosed)?;
        scope.check_update(&self.0.base, &self.0.next)
    }

    /// Session changes last until another approved change or shutdown.
    /// A session grant cannot have a timed expiry.
    pub fn with_expiry(self, _expires_at: u64) -> Result<Self, RunError> {
        Err(RunError::ScopeMismatch)
    }

    /// Review fewer additions as a fresh request. A permission set cannot
    /// express resource increases, so narrowing retains only reductions.
    pub fn narrow(&self, subset: PermissionSet) -> Result<Self, RunError> {
        self.0.check(None)?;
        if !subset.is_subset_of(self.additional()) {
            return Err(RunError::AccessConflict);
        }
        let mut review = Review::new(
            self.0.owner.clone(),
            self.0.base.clone(),
            self.0.narrow_changes(&subset)?,
            self.reason(),
            None,
        )?;
        review.created = self.0.created;
        Ok(Self(Arc::new(review)))
    }
}

// The low-level immutable preflight descriptor has no live target. It can
// only produce a low-level permission grant, never a SessionGrant or LaunchGrant.
impl sealed::Sealed for PermissionRequest {}

impl ApprovalRequest for PermissionRequest {
    type Grant = crate::PermissionGrant;

    fn issue(&self, _: sealed::Host, scope: PermissionScope) -> Result<Self::Grant, RunError> {
        Ok(Issuer::new()
            .approve(self, scope)
            .map_err(PreflightError::from)?)
    }
}

impl sealed::Sealed for SessionRequest {}

impl ApprovalRequest for SessionRequest {
    type Grant = SessionGrant;
    fn issue(&self, _: sealed::Host, scope: PermissionScope) -> Result<Self::Grant, RunError> {
        if scope != PermissionScope::Session {
            return Err(RunError::ScopeMismatch);
        }
        self.0.approve(scope, None)?;
        Ok(SessionGrant(self.0.clone()))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}

impl LaunchRequest {
    /// Current aggregate proxy limits after applying every owner ceiling.
    pub fn current_network_limits(&self) -> crate::NetworkLimits {
        self.review.base.network_limits()
    }

    /// Aggregate limits after this change. Launches cannot reset the session budget.
    pub fn proposed_network_limits(&self) -> crate::NetworkLimits {
        self.review.next.network_limits()
    }

    /// Required network transport before this request.
    pub fn current_route(&self) -> crate::NetworkRoute {
        self.review.base.network_route()
    }

    /// Required network transport after approval. A proxy needs a compatible client.
    pub fn proposed_route(&self) -> crate::NetworkRoute {
        self.review.next.network_route()
    }

    /// All access changes, including reductions. An empty list means preflight.
    pub fn changes(&self) -> &[PermissionChange] {
        &self.review.changes.items
    }

    /// Permissions removed by this request.
    pub fn revoked(&self) -> &PermissionSet {
        &self.review.changes.revoked
    }

    /// Legal lifetimes for this target and its verified identity.
    pub fn scopes(&self) -> Vec<PermissionScope> {
        self.review.scopes(true)
    }

    /// Resolved access before the change. No grant is issued.
    pub fn current_permissions(&self) -> Result<PermissionSet, RunError> {
        self.review.base.resolved_permissions()
    }

    /// Resolved access after applying all owner limits.
    pub fn proposed_permissions(&self) -> Result<PermissionSet, RunError> {
        self.review.next.resolved_permissions()
    }

    /// Return the base and proposed permissions for a host review UI.
    /// This view omits arguments and environment values. It cannot authorize a launch.
    pub fn review_json(&self) -> Result<String, RunError> {
        self.review.describe("command")
    }

    fn new(plan: LaunchPlan, changes: Changes, reason: Option<&str>) -> Result<Self, RunError> {
        let review = Review::new(
            plan.session.clone(),
            plan.runtime.clone(),
            changes,
            reason,
            Some(&plan.command),
        )?;
        Self::from_review(plan, review)
    }

    fn from_review(plan: LaunchPlan, review: Review) -> Result<Self, RunError> {
        let program = plan
            .command
            .command()
            .program()
            .to_str()
            .ok_or(crate::PreflightError::PathEncoding)?;
        let capabilities = review.next.resolved_permissions()?.with_child_process(
            crate::ProcessCapability::new(program).map_err(PreflightError::from)?,
        );
        let request = PermissionRequest::new(
            "cageforge",
            env!("CARGO_PKG_VERSION"),
            review.objects.host.clone(),
            review.objects.digest.clone(),
            crate::PlatformId::current().map_err(PreflightError::from)?,
            std::env::consts::ARCH,
            capabilities,
        )
        .map_err(PreflightError::from)?
        .with_private_display(crate::preflight::display_capability(
            review.next.linux_gui(),
        ));
        Ok(Self {
            plan,
            review: Arc::new(review),
            request: Arc::new(request),
        })
    }

    /// A remembered decision requires an executable with a verified identity.
    pub fn can_remember(&self) -> bool {
        self.review.objects.resolved_program
    }

    /// The program and arguments to show to the host.
    pub fn command(&self) -> &CommandRequest {
        self.plan.command()
    }

    /// The base policy used to resolve paths.
    pub fn policy(&self) -> &SandboxPolicy {
        self.plan.policy()
    }

    /// All requested permissions, including the original restrictions.
    pub fn proposed_policy(&self) -> &SandboxPolicy {
        &self.review.next.0.policy
    }

    /// Permissions added by the request. A reduction can have no additions.
    pub fn additional(&self) -> &PermissionSet {
        &self.review.changes.additional
    }

    /// The optional text to show at approval.
    pub fn reason(&self) -> Option<&str> {
        self.review.reason.as_deref()
    }

    pub(crate) fn check_on(&self, packaged: Option<&dyn crate::Backend>) -> Result<(), RunError> {
        self.review.check(Some(self.command()))?;
        self.plan.check_policy(&self.review.next, packaged)?;
        self.review.check_current()
    }

    /// Check the proposed policy without granting access or starting the command.
    pub fn check(&self) -> Result<(), RunError> {
        self.check_on(None)
    }

    /// The exact, stable approval target.
    pub fn permissions(&self) -> &PermissionRequest {
        &self.request
    }

    /// Limit the decision to launches admitted before this Unix timestamp.
    pub fn with_expiry(&self, expires_at: u64) -> Result<Self, RunError> {
        if expires_at <= now() {
            return Err(PreflightError::GrantExpired.into());
        }
        self.review.check(Some(self.command()))?;
        let mut review = (*self.review).clone();
        if review.expiry.is_some_and(|prior| expires_at > prior) {
            return Err(RunError::ScopeMismatch);
        }
        review.expiry = Some(expires_at);
        review.check_current()?;
        Ok(Self {
            plan: self.plan.clone(),
            review: Arc::new(review),
            request: self.request.clone(),
        })
    }

    /// Remove additions, or limit the original capabilities of a preflight.
    /// The host must review the resulting request again.
    pub fn narrow(&self, subset: PermissionSet) -> Result<Self, RunError> {
        self.review.check(Some(self.command()))?;
        let mut narrowed = if self.changes().is_empty() {
            let original = self.request.capabilities();
            if !subset.is_subset_of(original)
                || subset.child_processes() != original.child_processes()
            {
                return Err(RunError::AccessConflict);
            }
            let mut review = (*self.review).clone();
            let current = &self.review.next.0;
            let policy =
                crate::preflight::narrow_policy(&current.policy, &current.context, &subset)?;
            review.next = self.review.next.with_policy(
                policy,
                current.context.clone(),
                &PermissionSet::new(),
            )?;
            review.objects =
                Fingerprint::read(&review.next, &review.changes, Some(self.command()))?;
            let narrowed = Self::from_review(self.plan.clone(), review)?;
            // Denies can never be removed. Reject any retained positive rule
            // that the host did not choose.
            let result = narrowed.request.capabilities();
            if result.filesystem().iter().any(|cap| {
                cap.operation() != FilesystemOperation::Deny && !subset.filesystem().contains(cap)
            }) || result.network().iter().any(|cap| {
                subset
                    .network()
                    .binary_search_by(|entry| entry.endpoint().cmp(cap.endpoint()))
                    .is_err()
            }) {
                return Err(RunError::AccessConflict);
            }
            narrowed
        } else {
            Self::new(
                self.plan.clone(),
                self.review.narrow_changes(&subset)?,
                self.reason(),
            )?
        };
        // Reducing a request cannot restart its approval window. The new
        // review already captured the identity of the narrower proposal.
        let review = Arc::make_mut(&mut narrowed.review);
        review.expiry = self.review.expiry;
        review.created = self.review.created;
        review.check_current()?;
        Ok(narrowed)
    }

    fn owns_grant(&self, grant: &LaunchGrant) -> bool {
        Arc::ptr_eq(&self.review, &grant.review)
            && grant.decision.matches(&self.request)
            && grant.decision.approved() == self.request.capabilities()
    }

    /// Consume this grant and retain the exact plan for a native adapter.
    #[doc(hidden)]
    pub fn authorize(&self, grant: LaunchGrant) -> Result<AuthorizedLaunch, RunError> {
        let launch = self.prepare_grant(grant)?;
        self.review.check(Some(self.command()))?;
        Ok(launch)
    }

    // Immediate callers go straight to launch, which revalidates the
    // executable and decision. Adapters may hold an authorization for later.
    fn prepare_grant(&self, grant: LaunchGrant) -> Result<AuthorizedLaunch, RunError> {
        if !self.owns_grant(&grant) {
            return Err(RunError::ForeignGrant);
        }
        if !grant.decision.is_valid_at(now()) {
            return Err(PreflightError::GrantExpired.into());
        }
        let launch = AuthorizedLaunch {
            approval: Some(grant),
            effective: self.plan.effective_for(&self.review.next)?,
            plan: self.plan.clone(),
        };
        Ok(launch)
    }

    /// Start this command exactly once and return its process handle.
    pub fn spawn(&self, grant: LaunchGrant) -> Result<Child, RunError> {
        self.prepare_grant(grant)?.launch()
    }

    /// Consume the grant and record diagnostics for this command only.
    /// A successful wait drains the journal. Keep it outside writable roots.
    pub fn spawn_with_journal(
        &self,
        grant: LaunchGrant,
        journal: crate::TraceJournal,
    ) -> Result<Child, RunError> {
        self.prepare_grant(grant)?.launch_with_journal(journal)
    }

    /// Run the approved command once and collect its bounded output.
    /// This starts a new process. It cannot retry a file operation inside a
    /// service that the host has already started.
    ///
    /// ```compile_fail,E0308
    /// fn apply(command: &cageforge::LaunchRequest, grant: cageforge::SessionGrant) {
    ///     command.run(grant).unwrap();
    /// }
    /// ```
    pub fn run(&self, grant: LaunchGrant) -> Result<Output, RunError> {
        if self.command().stdio() != crate::StdioSpec::captured() {
            return Err(RunError::IncompatibleStreams);
        }
        Output::capture(self.spawn(grant)?)
    }
}

impl LaunchGrant {
    pub(super) fn expanded_context(&self) -> Option<&crate::PathResolutionContext> {
        (!self.review.base.same_version(&self.review.next)).then(|| self.review.next.context())
    }

    /// Return the earliest deadline of the request and its decision, in Unix seconds.
    /// A shorter request does not change the expiry in the persistent store.
    pub fn expires_at(&self) -> Option<u64> {
        self.decision
            .expires_at()
            .into_iter()
            .chain(self.review.expiry)
            .min()
    }

    /// Return the exact lifetime selected by the trusted host.
    pub fn scope(&self) -> PermissionScope {
        self.decision.scope()
    }

    pub(super) fn validate(&self, command: &CommandRequest) -> Result<(), RunError> {
        if !self.decision.is_valid_at(now()) {
            return Err(PreflightError::GrantExpired.into());
        }
        self.review.check(Some(command))?;
        if !self.decision.is_valid_at(now()) {
            return Err(PreflightError::GrantExpired.into());
        }
        Ok(())
    }
}

impl LaunchPlan {
    pub(super) fn remembered_preflight(&self) -> Result<bool, RunError> {
        let Some(owner) = &self.session else {
            return Ok(false);
        };
        let owner = owner.upgrade().ok_or(RunError::SessionClosed)?;
        let review = LaunchRequest::new(self.clone(), Changes::default(), None)?;
        owner.remembered(&self.runtime, review.request.grant_id(), now())
    }
}

impl sealed::Sealed for LaunchRequest {}

impl ApprovalRequest for LaunchRequest {
    type Grant = LaunchGrant;
    fn issue(&self, _: sealed::Host, scope: PermissionScope) -> Result<Self::Grant, RunError> {
        self.review.approve(scope, Some(self.command()))?;
        if scope != PermissionScope::Launch && !self.review.objects.resolved_program {
            return Err(RunError::ScopeMismatch);
        }
        let selection = if let Some(time) = self.review.expiry {
            self.request
                .with_expiry(time)
                .map_err(PreflightError::from)?
        } else {
            self.request.as_ref().into()
        };
        let decision = Issuer::new()
            .approve(selection, scope)
            .map_err(PreflightError::from)?;
        if scope == PermissionScope::Session {
            self.review
                .owner
                .as_ref()
                .and_then(Weak::upgrade)
                .ok_or(RunError::SessionClosed)?
                .remember(
                    &self.review.base,
                    self.request.grant_id(),
                    self.review.expiry,
                )?;
        }
        Ok(LaunchGrant {
            review: self.review.clone(),
            decision,
        })
    }
}
