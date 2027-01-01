// SPDX-License-Identifier: Apache-2.0

//! Typed preflight requests, opaque approvals, and their host-owned store.
//!
//! A [`PermissionRequest`] is descriptive and has no authority. A
//! [`PermissionGrant`] can only be produced by [`GrantAuthority`] after the
//! trusted host has approved the request or an explicit subset of it. Grants
//! are bound to the request digest, tool identity, platform, and architecture.
//! This crate is deliberately independent of native backends and language
//! bindings.

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod diagnostic;
mod error;
mod owner_directory;
mod store;

pub use error::{OwnerDirectoryError, PermissionError, PlatformError, StoreError};
pub use store::{
    GrantPage, GrantPageCursor, GrantPageRequest, GrantSummary, PermissionStore, RevokeResult,
};

pub use diagnostic::{PermissionDiagnosticCategory, PermissionDiagnosticMetadata};
pub use owner_directory::{
    OwnerDirectoryPolicy, open_owner_directory, verify_owner_directory, verify_owner_file,
};
#[cfg(windows)]
pub use owner_directory::{create_owner_directory, create_owner_file};
#[doc(hidden)]
pub use owner_directory::{open_package_directory, verify_package_file};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// A request to relaunch a tool with explicitly approved additional
/// capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionEscalationRequest {
    base: PermissionRequest,
    request: PermissionRequest,
    additional: PermissionSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// A descriptive, non-authoritative preflight request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    tool_id: String,
    tool_version: String,
    manifest_digest: String,
    config_digest: String,
    platform: PlatformId,
    architecture: String,
    capabilities: PermissionSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_display: Option<DisplayCapability>,
}

/// Private client protocols fixed by the owner for this request.
/// This is part of the request identity. It cannot be added to a
/// [permission set](PermissionSet) during escalation or partial approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisplayCapability {
    /// Only the command's private Wayland compositor.
    Wayland,
    /// Only the command's private X server.
    X11,
    /// The client may use either or both available private protocols.
    WaylandOrX11,
}

/// A decision the host can review before issuing a grant.
/// The request stays immutable, including its stable storage key.
#[derive(Debug, Clone)]
pub struct PermissionReview<'a> {
    request: &'a PermissionRequest,
    selected: PermissionSet,
    expires_at: Option<u64>,
}

/// A trusted host's immutable approval of a request or its subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionGrant {
    request_digest: String,
    approved: PermissionSet,
    scope: PermissionScope,
    expires_at: Option<u64>,
    issued_at: u64,
}

/// The typed capabilities requested by one tool invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet {
    filesystem: Vec<FilesystemCapability>,
    network: NetworkSet,
    child_processes: Vec<ProcessCapability>,
}

// Clones of a reviewed request share the immutable, sorted network set.
// The wire representation stays the same as the original array.
#[derive(Default, Clone, PartialEq, Eq)]
struct NetworkSet(Option<Arc<Vec<NetworkCapability>>>);

impl NetworkSet {
    fn as_slice(&self) -> &[NetworkCapability] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    fn insert(&mut self, capability: NetworkCapability) {
        if let Err(pos) = self.as_slice().binary_search(&capability) {
            Arc::make_mut(self.0.get_or_insert_with(Arc::default)).insert(pos, capability);
        }
    }

    fn extend(&mut self, items: impl IntoIterator<Item = NetworkCapability>) {
        let mut items = items.into_iter().peekable();
        if items.peek().is_none() {
            return;
        }
        let set = Arc::make_mut(self.0.get_or_insert_with(Arc::default));
        set.extend(items);
        set.sort_unstable();
        set.dedup();
    }

    fn difference<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a NetworkCapability> {
        let mut remaining = other.as_slice();
        self.as_slice().iter().filter(move |cap| {
            while remaining.first().is_some_and(|candidate| candidate < *cap) {
                remaining = &remaining[1..];
            }
            remaining.first() != Some(*cap)
        })
    }
}

impl std::fmt::Debug for NetworkSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl Serialize for NetworkSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NetworkSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut items = Vec::<NetworkCapability>::deserialize(deserializer)?;
        items.sort_unstable();
        items.dedup();
        Ok(Self((!items.is_empty()).then(|| Arc::new(items))))
    }
}

/// Validated approval behavior for one resolved profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalConfig {
    mode: PermissionMode,
    timeout_ms: u64,
    on_timeout: ApprovalTimeoutAction,
    persistence: ApprovalPersistence,
}

/// One portable or platform-resolved filesystem capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct FilesystemCapability {
    operation: FilesystemOperation,
    path: String,
}

/// The supported operating-system families for a resolved Cageforge plan.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum PlatformId {
    /// Linux and Linux-compatible native backend.
    Linux,
    /// Apple macOS native backend.
    Macos,
    /// Microsoft Windows native backend.
    Windows,
}

/// Selects which commands and access requests require host approval.
/// Compare [approval modes](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes).
/// Disabling approval leaves the sandbox restrictions in force.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionMode {
    /// Use only the statically resolved policy.
    Disabled,
    /// Require approval for each command unless a matching decision can be reused.
    Preflight,
    /// Run commands within policy. Require approval to change access for a
    /// command or session. Initial denies and owner limits still apply.
    OnDemand,
    /// Require both command approval and approval for permission changes.
    PreflightAndOnDemand,
}

/// Action taken when an approval deadline expires.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalTimeoutAction {
    /// Reject the launch.
    Deny,
}

/// Lifetime used when a host persists an approved decision.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalPersistence {
    /// Keep the decision only for one launch.
    Launch,
    /// Keep the decision in the host session.
    Session,
    /// Allow the host to write the decision to its store.
    Persistent,
}

/// The filesystem operation requested by a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemOperation {
    /// Read a file or directory. Readable binaries can run if the OS allows.
    Read,
    /// Create, modify, or remove entries below a path.
    Write,
    /// Explicitly deny access to a path.
    Deny,
}

/// One network endpoint capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct NetworkCapability {
    endpoint: String,
}

/// One child-process capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ProcessCapability {
    program: String,
}

/// The lifetime requested for an approved grant.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum PermissionScope {
    /// Valid for one launch plan.
    Launch,
    /// Valid while the host session remains active.
    Session,
    /// May be persisted in the host-owned grant store.
    Persistent,
}

/// Stable identity of the persistent grant for one exact permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct GrantId([u8; 32]);

/// The trusted host-side issuer for opaque permission grants.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrantAuthority;

struct DigestWriter(Sha256);

/// Normalize optional host-visible text. Check controls before trimming
/// so line breaks and hidden direction changes cannot reach a prompt.
pub fn approval_reason(text: Option<&str>) -> Result<Option<String>, PermissionError> {
    let Some(text) = text else { return Ok(None) };
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(PermissionError::InvalidEscalationReason);
    }
    let text = text.trim();
    if text.chars().nth(160).is_some() {
        return Err(PermissionError::InvalidEscalationReason);
    }
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

impl PermissionEscalationRequest {
    /// Creates an escalation request from an existing launch request.
    ///
    /// Capabilities already present in `base` are removed from the additional
    /// set. The resulting request must contain at least one new capability.
    pub fn new(
        base: PermissionRequest,
        requested_additional: PermissionSet,
        reason: Option<&str>,
    ) -> Result<Self, PermissionError> {
        let reason = approval_reason(reason)?;
        let additional = requested_additional.additional_to(base.capabilities());
        if additional.is_empty() {
            return Err(PermissionError::EmptyEscalation);
        }
        let mut capabilities = base.capabilities().clone();
        capabilities.extend_from(&additional);
        let request = PermissionRequest::new(
            base.tool_id(),
            base.tool_version(),
            base.manifest_digest(),
            base.config_digest(),
            base.platform(),
            base.architecture(),
            capabilities,
        )?
        .with_private_display(base.private_display());
        Ok(Self {
            base,
            request,
            additional,
            reason,
        })
    }

    /// Returns the request used for the original launch.
    pub fn base_request(&self) -> &PermissionRequest {
        &self.base
    }

    /// Returns the exact expanded request that a trusted grant must authorize.
    pub fn request(&self) -> &PermissionRequest {
        &self.request
    }

    /// Returns only capabilities that were not present in the base request.
    pub fn additional(&self) -> &PermissionSet {
        &self.additional
    }

    /// Select additional rights only. The base permissions remain unchanged.
    pub fn narrow(&self, subset: PermissionSet) -> Result<PermissionReview<'_>, PermissionError> {
        if !subset.is_subset_of(self.additional()) {
            return Err(PermissionError::GrantExceedsRequest);
        }
        let mut approved = self.base_request().capabilities().clone();
        approved.extend_from(&subset);
        self.request.narrow(approved)
    }

    /// Returns the host-visible reason supplied by the requesting tool.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Returns the stable identity of the expanded request.
    pub fn grant_id(&self) -> GrantId {
        self.request.grant_id()
    }
}

impl PermissionRequest {
    /// Creates and validates a preflight request.
    pub fn new(
        tool_id: impl Into<String>,
        tool_version: impl Into<String>,
        manifest_digest: impl Into<String>,
        config_digest: impl Into<String>,
        platform: PlatformId,
        architecture: impl Into<String>,
        capabilities: PermissionSet,
    ) -> Result<Self, PermissionError> {
        Ok(Self {
            tool_id: validate_identity(tool_id.into(), "tool id")?,
            tool_version: validate_identity(tool_version.into(), "tool version")?,
            manifest_digest: validate_digest(manifest_digest.into(), "manifest digest")?,
            config_digest: validate_digest(config_digest.into(), "config digest")?,
            platform,
            architecture: validate_identity(architecture.into(), "architecture")?,
            capabilities,
            private_display: None,
        })
    }

    /// Bind the owner's private display choice to this descriptive request.
    /// Changing it requires a new decision, even with identical command digests.
    pub fn with_private_display(mut self, display: Option<DisplayCapability>) -> Self {
        self.private_display = display;
        self
    }

    /// Allowed private client protocols. No host display details are stored.
    pub const fn private_display(&self) -> Option<DisplayCapability> {
        self.private_display
    }

    /// Select a subset before asking for approval. Retain the original identity.
    pub fn narrow(&self, selected: PermissionSet) -> Result<PermissionReview<'_>, PermissionError> {
        if !selected.is_subset_of(&self.capabilities) {
            return Err(PermissionError::GrantExceedsRequest);
        }
        Ok(PermissionReview {
            request: self,
            selected,
            expires_at: None,
        })
    }

    /// Set an expiration time before requesting a decision.
    pub fn with_expiry(&self, expires_at: u64) -> Result<PermissionReview<'_>, PermissionError> {
        PermissionReview::from(self).with_expiry(expires_at)
    }

    /// Returns the tool identifier.
    pub fn tool_id(&self) -> &str {
        &self.tool_id
    }

    /// Returns the tool version.
    pub fn tool_version(&self) -> &str {
        &self.tool_version
    }

    /// Returns the manifest digest.
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    /// Returns the configuration digest.
    pub fn config_digest(&self) -> &str {
        &self.config_digest
    }

    /// Returns the target platform.
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Returns the target architecture.
    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    /// Returns the requested capabilities.
    pub fn capabilities(&self) -> &PermissionSet {
        &self.capabilities
    }

    /// Computes the canonical request digest used to bind a grant.
    pub fn digest(&self) -> String {
        self.grant_id().to_hex()
    }

    /// Returns the stable identity used by the persistent grant store.
    /// macOS requests use a distinct identity so grants saved before
    /// read access included executable code require fresh approval.
    pub fn grant_id(&self) -> GrantId {
        // Never reuse a macOS decision made before reads included executable
        // mappings, even if the host supplies exactly the same identity.
        match self.platform {
            PlatformId::Macos => GrantId(canonical_digest(&("macos-read-execute", self))),
            PlatformId::Linux | PlatformId::Windows => GrantId(canonical_digest(self)),
        }
    }
}

impl PermissionGrant {
    /// Returns the request digest bound to this grant.
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    /// Returns the approved subset.
    pub fn approved(&self) -> &PermissionSet {
        &self.approved
    }

    /// Returns the lifetime selected by the trusted host.
    pub const fn scope(&self) -> PermissionScope {
        self.scope
    }

    /// Returns the optional Unix expiration timestamp.
    pub const fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns the issuance timestamp in Unix seconds.
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Checks that the grant belongs to exactly this request.
    pub fn matches(&self, request: &PermissionRequest) -> bool {
        self.request_digest == request.digest() && self.approved.is_subset_of(&request.capabilities)
    }

    /// Returns whether the grant is still usable at the supplied Unix time.
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires_at| now < expires_at)
    }
}

impl PermissionSet {
    /// Creates an empty capability set.
    pub const fn new() -> Self {
        Self {
            filesystem: Vec::new(),
            network: NetworkSet(None),
            child_processes: Vec::new(),
        }
    }

    /// Adds a filesystem capability, deduplicating exact declarations.
    pub fn with_filesystem(mut self, capability: FilesystemCapability) -> Self {
        if !self.filesystem.contains(&capability) {
            self.filesystem.push(capability);
            self.filesystem.sort();
        }
        self
    }

    /// Adds a network capability, deduplicating exact declarations.
    pub fn with_network(mut self, capability: NetworkCapability) -> Self {
        self.network.insert(capability);
        self
    }

    /// Adds a group of exact destination capabilities in one sort and deduplication.
    pub fn with_network_batch(
        mut self,
        capabilities: impl IntoIterator<Item = NetworkCapability>,
    ) -> Self {
        self.network.extend(capabilities);
        self
    }

    /// Adds a child-process capability, deduplicating exact declarations.
    pub fn with_child_process(mut self, capability: ProcessCapability) -> Self {
        if !self.child_processes.contains(&capability) {
            self.child_processes.push(capability);
            self.child_processes.sort();
        }
        self
    }

    /// Returns filesystem capabilities.
    pub fn filesystem(&self) -> &[FilesystemCapability] {
        &self.filesystem
    }

    /// Returns network capabilities.
    pub fn network(&self) -> &[NetworkCapability] {
        self.network.as_slice()
    }

    /// Returns child-process capabilities.
    pub fn child_processes(&self) -> &[ProcessCapability] {
        &self.child_processes
    }

    /// Returns whether this set contains no capabilities outside `request`.
    pub fn is_subset_of(&self, request: &Self) -> bool {
        self.filesystem
            .iter()
            .all(|value| request.filesystem.contains(value))
            && self.network.difference(&request.network).next().is_none()
            && self
                .child_processes
                .iter()
                .all(|value| request.child_processes.contains(value))
    }

    /// Returns whether this set contains no capabilities.
    pub fn is_empty(&self) -> bool {
        self.filesystem.is_empty() && self.network().is_empty() && self.child_processes.is_empty()
    }

    fn additional_to(&self, base: &Self) -> Self {
        let mut additional = Self::new();
        for capability in &self.filesystem {
            if !base.filesystem.contains(capability) {
                additional.filesystem.push(capability.clone());
            }
        }
        additional
            .network
            .extend(self.network.difference(&base.network).cloned());
        for capability in &self.child_processes {
            if !base.child_processes.contains(capability) {
                additional.child_processes.push(capability.clone());
            }
        }
        additional
    }

    fn extend_from(&mut self, other: &Self) {
        for capability in &other.filesystem {
            if !self.filesystem.contains(capability) {
                self.filesystem.push(capability.clone());
            }
        }
        self.network.extend(other.network().iter().cloned());
        for capability in &other.child_processes {
            if !self.child_processes.contains(capability) {
                self.child_processes.push(capability.clone());
            }
        }
        self.filesystem.sort();
        self.child_processes.sort();
    }
}

impl ApprovalConfig {
    /// Creates validated approval settings.
    pub fn new(
        mode: PermissionMode,
        timeout_ms: u64,
        on_timeout: ApprovalTimeoutAction,
        persistence: ApprovalPersistence,
    ) -> Result<Self, PermissionError> {
        if timeout_ms == 0 {
            return Err(PermissionError::InvalidTimeout);
        }
        Ok(Self {
            mode,
            timeout_ms,
            on_timeout,
            persistence,
        })
    }

    /// Select a mode without changing the deadline or storage limit.
    pub const fn with_mode(mut self, mode: PermissionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Returns the dynamic approval mode.
    pub const fn mode(self) -> PermissionMode {
        self.mode
    }

    /// Returns the approval timeout in milliseconds.
    pub const fn timeout_ms(self) -> u64 {
        self.timeout_ms
    }

    /// Returns the timeout action.
    pub const fn on_timeout(self) -> ApprovalTimeoutAction {
        self.on_timeout
    }

    /// Returns the persistence requested by the profile.
    pub const fn persistence(self) -> ApprovalPersistence {
        self.persistence
    }
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            mode: PermissionMode::Disabled,
            timeout_ms: 10_000,
            on_timeout: ApprovalTimeoutAction::Deny,
            persistence: ApprovalPersistence::Session,
        }
    }
}

impl FilesystemCapability {
    /// Creates a capability for a non-empty path declaration.
    pub fn new(
        operation: FilesystemOperation,
        path: impl Into<String>,
    ) -> Result<Self, PermissionError> {
        let path = path.into();
        validate_path(&path)?;
        Ok(Self { operation, path })
    }

    /// Returns the requested operation.
    pub const fn operation(&self) -> FilesystemOperation {
        self.operation
    }

    /// Returns the portable or native path declaration.
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl PlatformId {
    /// Returns the platform selected by the compiling target.
    pub const fn current() -> Result<Self, PlatformError> {
        #[cfg(target_os = "linux")]
        {
            return Ok(Self::Linux);
        }
        #[cfg(target_os = "macos")]
        {
            return Ok(Self::Macos);
        }
        #[cfg(target_os = "windows")]
        {
            return Ok(Self::Windows);
        }
        #[allow(unreachable_code)]
        Err(PlatformError::UnsupportedTarget)
    }

    /// Returns the stable serialized platform label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl std::fmt::Display for PlatformId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FilesystemOperation {
    /// Returns the stable host-facing operation label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Deny => "deny",
        }
    }
}

impl NetworkCapability {
    /// Creates a capability for a normalized non-empty endpoint declaration.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, PermissionError> {
        let endpoint = endpoint.into();
        if endpoint.trim().is_empty() || endpoint.contains('\0') {
            return Err(PermissionError::InvalidCapability {
                value: "network endpoint must be non-empty and NUL-free".to_owned(),
            });
        }
        Ok(Self { endpoint })
    }

    /// Returns the endpoint declaration.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl ProcessCapability {
    /// Creates a capability for a non-empty executable declaration.
    pub fn new(program: impl Into<String>) -> Result<Self, PermissionError> {
        let program = program.into();
        if program.trim().is_empty() || program.contains('\0') {
            return Err(PermissionError::InvalidCapability {
                value: "program must be non-empty and NUL-free".to_owned(),
            });
        }
        Ok(Self { program })
    }

    /// Returns the executable declaration.
    pub fn program(&self) -> &str {
        &self.program
    }
}

impl PermissionScope {
    /// Return the stable label that [`Self::parse`] accepts.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launch => "launch",
            Self::Session => "session",
            Self::Persistent => "persistent",
        }
    }

    /// Parses the stable host-facing scope label.
    pub fn parse(value: &str) -> Result<Self, PermissionError> {
        match value {
            "launch" => Ok(Self::Launch),
            "session" => Ok(Self::Session),
            "persistent" => Ok(Self::Persistent),
            _ => Err(PermissionError::InvalidScope {
                value: value.to_owned(),
            }),
        }
    }
}

impl GrantId {
    /// Parses a lowercase or uppercase 64-character hexadecimal grant ID.
    pub fn from_hex(value: &str) -> Result<Self, PermissionError> {
        if value.len() != 64 {
            return Err(PermissionError::InvalidGrantId);
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = hex_nibble(pair[0]).ok_or(PermissionError::InvalidGrantId)?;
            let low = hex_nibble(pair[1]).ok_or(PermissionError::InvalidGrantId)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    /// Returns the canonical lowercase hexadecimal representation.
    pub fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl std::fmt::Display for GrantId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl GrantAuthority {
    /// Creates a host-side issuer.
    pub const fn new() -> Self {
        Self
    }

    /// Approve an exact request or its reviewed subset for the selected lifetime.
    ///
    /// The host checks [which permissions it can approve](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change)
    /// before issuing a grant. This method records the decision without
    /// changing a running session.
    pub fn approve<'a>(
        &self,
        request: impl Into<PermissionReview<'a>>,
        scope: PermissionScope,
    ) -> Result<PermissionGrant, PermissionError> {
        let review = request.into();
        let issued_at = unix_timestamp();
        if review.expires_at.is_some_and(|t| t <= issued_at) {
            return Err(PermissionError::InvalidExpiration);
        }
        Ok(PermissionGrant {
            request_digest: review.request.digest(),
            approved: review.selected,
            scope,
            expires_at: review.expires_at,
            issued_at,
        })
    }
}

impl<'a> From<&'a PermissionRequest> for PermissionReview<'a> {
    fn from(request: &'a PermissionRequest) -> Self {
        Self {
            request,
            selected: request.capabilities.clone(),
            expires_at: None,
        }
    }
}

impl PermissionReview<'_> {
    /// Inspect the exact capabilities selected for this decision.
    pub fn selected(&self) -> &PermissionSet {
        &self.selected
    }

    /// Limit use to the time before this Unix timestamp in seconds.
    pub fn with_expiry(mut self, expires_at: u64) -> Result<Self, PermissionError> {
        if expires_at <= unix_timestamp() || self.expires_at.is_some_and(|t| t < expires_at) {
            return Err(PermissionError::InvalidExpiration);
        }
        self.expires_at = Some(expires_at);
        Ok(self)
    }
}

impl io::Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn validate_path(path: &str) -> Result<(), PermissionError> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err(PermissionError::InvalidCapability {
            value: "filesystem path must be non-empty and NUL-free".to_owned(),
        });
    }
    Ok(())
}

fn validate_identity(value: String, field: &'static str) -> Result<String, PermissionError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(PermissionError::InvalidIdentity { field });
    }
    Ok(value)
}

fn validate_digest(value: String, field: &'static str) -> Result<String, PermissionError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(PermissionError::InvalidDigest { field });
    }
    Ok(value)
}

fn canonical_digest<T: Serialize>(value: &T) -> [u8; 32] {
    let mut writer = DigestWriter(Sha256::new());
    if serde_json::to_writer(&mut writer, value).is_err() {
        // All current permission models are composed of infallibly serializable
        // fields. Keep the public digest API total if a future custom serializer
        // violates that invariant, while ensuring the fallback cannot equal a
        // successfully serialized document.
        writer.0.update(b"\0cageforge-serialization-error");
    }
    writer.0.finalize().into()
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
