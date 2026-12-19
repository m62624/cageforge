// SPDX-License-Identifier: Apache-2.0

//! Typed preflight requests, opaque approvals, and their host-owned store.
//!
//! A [`PermissionRequest`] is descriptive and has no authority. A
//! [`PermissionGrant`] can only be produced by [`GrantAuthority`] after the
//! trusted host has approved the request or an explicit subset of it. Grants
//! are bound to the request digest, tool identity, platform, and architecture.
//! This crate is deliberately independent of native backends and language
//! bindings.

#![deny(missing_docs)]

mod diagnostic;
mod owner_directory;
mod store;

pub use store::{
    GrantPage, GrantPageCursor, GrantPageRequest, GrantSummary, PermissionStore, RevokeResult,
    StoreError,
};

pub use diagnostic::{PermissionDiagnosticCategory, PermissionDiagnosticMetadata};
pub use owner_directory::{
    OwnerDirectoryError, OwnerDirectoryPolicy, open_owner_directory, verify_owner_directory,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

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

/// Controls whether a profile participates in host-mediated approval.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionMode {
    /// Use only the statically resolved policy.
    Disabled,
    /// Ask the trusted host before the first launch.
    Preflight,
    /// Reserve host-mediated requests for a future relaunch operation.
    OnDemand,
    /// Use preflight and future host-mediated relaunch requests.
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

/// Validated approval behavior for one resolved profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalConfig {
    mode: PermissionMode,
    timeout_ms: u64,
    on_timeout: ApprovalTimeoutAction,
    persistence: ApprovalPersistence,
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

impl std::fmt::Display for PlatformId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Errors returned when selecting a host platform.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    /// The target is not one of Cageforge's supported native families.
    #[error("unsupported host platform")]
    UnsupportedTarget,
}

/// The filesystem operation requested by a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemOperation {
    /// Read a file or directory.
    Read,
    /// Create, modify, or remove entries below a path.
    Write,
    /// Explicitly deny access to a path.
    Deny,
    /// Map executable files from a runtime root into process memory.
    #[serde(rename = "map-executable")]
    MapExecutable,
}

impl FilesystemOperation {
    /// Returns the stable host-facing operation label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Deny => "deny",
            Self::MapExecutable => "map-executable",
        }
    }
}

/// One portable or platform-resolved filesystem capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct FilesystemCapability {
    operation: FilesystemOperation,
    path: String,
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

/// One network endpoint capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct NetworkCapability {
    endpoint: String,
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

/// One child-process capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ProcessCapability {
    program: String,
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

impl PermissionScope {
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

/// The typed capabilities requested by one tool invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet {
    filesystem: Vec<FilesystemCapability>,
    network: Vec<NetworkCapability>,
    child_processes: Vec<ProcessCapability>,
}

impl PermissionSet {
    /// Creates an empty capability set.
    pub const fn new() -> Self {
        Self {
            filesystem: Vec::new(),
            network: Vec::new(),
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
        if !self.network.contains(&capability) {
            self.network.push(capability);
            self.network.sort();
        }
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
        &self.network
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
            && self
                .network
                .iter()
                .all(|value| request.network.contains(value))
            && self
                .child_processes
                .iter()
                .all(|value| request.child_processes.contains(value))
    }

    /// Returns whether this set contains no capabilities.
    pub fn is_empty(&self) -> bool {
        self.filesystem.is_empty() && self.network.is_empty() && self.child_processes.is_empty()
    }

    fn additional_to(&self, base: &Self) -> Self {
        let mut additional = Self::new();
        for capability in &self.filesystem {
            if !base.filesystem.contains(capability) {
                additional.filesystem.push(capability.clone());
            }
        }
        for capability in &self.network {
            if !base.network.contains(capability) {
                additional.network.push(capability.clone());
            }
        }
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
        for capability in &other.network {
            if !self.network.contains(capability) {
                self.network.push(capability.clone());
            }
        }
        for capability in &other.child_processes {
            if !self.child_processes.contains(capability) {
                self.child_processes.push(capability.clone());
            }
        }
        self.filesystem.sort();
        self.network.sort();
        self.child_processes.sort();
    }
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
}

/// A request to relaunch a tool with explicitly approved additional
/// capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionEscalationRequest {
    base: PermissionRequest,
    request: PermissionRequest,
    additional: PermissionSet,
    reason: String,
}

/// Stable identity of the persistent grant for one exact permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct GrantId([u8; 32]);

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
        })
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
        digest_hex(canonical_digest(self))
    }

    /// Returns the stable identity used by the persistent grant store.
    pub fn grant_id(&self) -> GrantId {
        GrantId::from_request(self)
    }
}

impl PermissionEscalationRequest {
    /// Creates an escalation request from an existing launch request.
    ///
    /// Capabilities already present in `base` are removed from the additional
    /// set. The resulting request must contain at least one new capability.
    pub fn new(
        base: PermissionRequest,
        requested_additional: PermissionSet,
        reason: impl Into<String>,
    ) -> Result<Self, PermissionError> {
        let reason = reason.into();
        if reason.trim().is_empty() || reason.contains('\0') {
            return Err(PermissionError::InvalidEscalationReason);
        }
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
        )?;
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

    /// Returns the host-visible reason supplied by the requesting tool.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the stable identity of the expanded request.
    pub fn grant_id(&self) -> GrantId {
        self.request.grant_id()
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

    fn from_request(request: &PermissionRequest) -> Self {
        Self(canonical_digest(request))
    }
}

impl std::fmt::Display for GrantId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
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

/// The trusted host-side issuer for opaque permission grants.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrantAuthority;

impl GrantAuthority {
    /// Creates a host-side issuer.
    pub const fn new() -> Self {
        Self
    }

    /// Approves the complete request.
    pub fn approve(&self, request: &PermissionRequest) -> PermissionGrant {
        PermissionGrant {
            request_digest: request.digest(),
            approved: request.capabilities.clone(),
            scope: PermissionScope::Session,
            expires_at: None,
            issued_at: unix_timestamp(),
        }
    }

    /// Approves a request with an explicit scope and optional expiration.
    pub fn approve_with(
        &self,
        request: &PermissionRequest,
        approved: PermissionSet,
        scope: PermissionScope,
        expires_at: Option<u64>,
    ) -> Result<PermissionGrant, PermissionError> {
        if expires_at.is_some_and(|expires_at| expires_at == 0) {
            return Err(PermissionError::InvalidExpiration);
        }
        if !approved.is_subset_of(&request.capabilities) {
            return Err(PermissionError::GrantExceedsRequest);
        }
        Ok(PermissionGrant {
            request_digest: request.digest(),
            approved,
            scope,
            expires_at,
            issued_at: unix_timestamp(),
        })
    }

    /// Approves an explicit subset of the requested capabilities.
    pub fn approve_subset(
        &self,
        request: &PermissionRequest,
        approved: PermissionSet,
    ) -> Result<PermissionGrant, PermissionError> {
        self.approve_with(request, approved, PermissionScope::Session, None)
    }

    /// Approves all or a subset of the additional capabilities in an
    /// escalation while retaining the base launch capabilities.
    pub fn approve_escalation(
        &self,
        escalation: &PermissionEscalationRequest,
        approved_additional: PermissionSet,
        scope: PermissionScope,
        expires_at: Option<u64>,
    ) -> Result<PermissionGrant, PermissionError> {
        if !approved_additional.is_subset_of(escalation.additional()) {
            return Err(PermissionError::GrantExceedsRequest);
        }
        let mut approved = escalation.base_request().capabilities().clone();
        approved.extend_from(&approved_additional);
        self.approve_with(escalation.request(), approved, scope, expires_at)
    }
}

/// Errors returned by request and grant validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PermissionError {
    /// A capability contains an unsafe or malformed value.
    #[error("invalid capability: {value}")]
    InvalidCapability {
        /// Explanation of the invalid value.
        value: String,
    },
    /// An identity field is empty or contains a forbidden character.
    #[error("invalid {field}")]
    InvalidIdentity {
        /// The identity field that failed validation.
        field: &'static str,
    },
    /// A digest is not a lowercase hexadecimal SHA-256 value.
    #[error("invalid {field}")]
    InvalidDigest {
        /// The digest field that failed validation.
        field: &'static str,
    },
    /// A grant identifier was not a 64-character hexadecimal digest.
    #[error("invalid grant id")]
    InvalidGrantId,
    /// A host supplied an unknown grant lifetime label.
    #[error("invalid permission scope: {value:?}")]
    InvalidScope {
        /// The unknown scope label.
        value: String,
    },
    /// An approved capability was not part of the request.
    #[error("permission grant exceeds the request")]
    GrantExceedsRequest,
    /// An expiration value cannot be zero.
    #[error("grant expiration must be a non-zero Unix timestamp")]
    InvalidExpiration,
    /// Approval timeout must be positive.
    #[error("approval timeout must be greater than zero")]
    InvalidTimeout,
    /// An escalation reason is empty or contains a forbidden NUL character.
    #[error("permission escalation reason must be non-empty and NUL-free")]
    InvalidEscalationReason,
    /// An escalation did not add a capability to the base request.
    #[error("permission escalation does not add a new capability")]
    EmptyEscalation,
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

fn digest_hex(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct DigestWriter(Sha256);

impl io::Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
