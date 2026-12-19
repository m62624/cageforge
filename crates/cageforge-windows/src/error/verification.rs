// SPDX-License-Identifier: Apache-2.0

//! Verification of installed resources and sandbox identities.

use super::SetupPinnedFileError;
use std::{io, path::PathBuf};
use thiserror::Error;

/// Failure while proving that a provisioned sandbox account is unprivileged.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WindowsAccountVerificationError {
    /// Windows could not read the local user record.
    #[error("failed to read local sandbox account {account:?}: error {code}")]
    UserRecordRead {
        /// Sandbox account name.
        account: String,
        /// Native NetAPI status.
        code: u32,
    },
    /// The account has a non-user privilege classification.
    #[error("sandbox account {account:?} is not a regular local user (privilege class {actual})")]
    NotRegularUser {
        /// Sandbox account name.
        account: String,
        /// Native `usri1_priv` value.
        actual: u32,
    },
    /// The account is disabled.
    #[error("sandbox account {account:?} is disabled")]
    Disabled {
        /// Sandbox account name.
        account: String,
    },
    /// The account is locked.
    #[error("sandbox account {account:?} is locked")]
    Locked {
        /// Sandbox account name.
        account: String,
    },
    /// Windows could not enumerate local group membership.
    #[error("failed to enumerate local groups for sandbox account {account:?}: error {code}")]
    GroupEnumeration {
        /// Sandbox account name.
        account: String,
        /// Native NetAPI status.
        code: u32,
    },
    /// NetAPI returned a null local-group name.
    #[error("Windows returned an invalid local-group entry for sandbox account {account:?}")]
    InvalidGroupEntry {
        /// Sandbox account name.
        account: String,
    },
    /// A returned local group could not be resolved to a SID.
    #[error("failed to resolve local group {group:?} for sandbox account {account:?}: {source}")]
    GroupSidLookup {
        /// Sandbox account name.
        account: String,
        /// Returned local-group name.
        group: String,
        /// SID lookup failure.
        #[source]
        source: WindowsAccountLookupError,
    },
    /// The account is not in the Cageforge-managed group.
    #[error("sandbox account {account:?} is not a member of managed group {group:?}")]
    MissingManagedGroup {
        /// Sandbox account name.
        account: String,
        /// Required Cageforge group.
        group: String,
    },
    /// The account belongs directly or indirectly to a privileged local group.
    #[error("sandbox account {account:?} is a member of privileged local group {group_sid}")]
    PrivilegedGroupMembership {
        /// Sandbox account name.
        account: String,
        /// Well-known SID of the rejected privileged local group.
        group_sid: String,
    },
    /// The account belongs to a local group outside the sandbox contract.
    #[error("sandbox account {account:?} has unexpected local group {group_sid}")]
    UnexpectedGroupMembership {
        /// Sandbox account name.
        account: String,
        /// Unexpected local-group SID.
        group_sid: String,
    },
}

/// Failure while resolving one Windows account or group SID.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WindowsAccountLookupError {
    /// Windows rejected the initial SID buffer-size query.
    #[error("failed to query SID size for Windows account {account:?}: error {code}")]
    SidSizeQuery {
        /// Account or group name.
        account: String,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows failed to populate the account SID.
    #[error("failed to resolve SID for Windows account {account:?}: error {code}")]
    SidRead {
        /// Account or group name.
        account: String,
        /// Native Windows error code.
        code: u32,
    },
    /// Windows failed to convert a resolved SID to its canonical string.
    #[error("failed to format SID for Windows account {account:?}: error {code}")]
    SidFormat {
        /// Account or group name.
        account: String,
        /// Native Windows error code.
        code: u32,
    },
}

/// Read-back failure for one mandatory elevated setup component.
#[derive(Debug, Error)]
pub enum WindowsSetupVerificationError {
    /// The system volume does not have the installation's exact synchronize ACE.
    #[error(
        "Windows volume synchronization rule is unavailable; run cageforge-cli setup install: {0}"
    )]
    VolumeSync(#[source] io::Error),
    /// The protected capability-SID record could not be read.
    #[error("failed to read protected Windows capability-SID state {path:?}: {source}")]
    CapabilityStateRead {
        /// Capability-SID state path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The protected capability-SID record was malformed or internally inconsistent.
    #[error("invalid protected Windows capability-SID state {path:?}: {source}")]
    CapabilityStateInvalid {
        /// Capability-SID state path.
        path: PathBuf,
        /// Exact state-model or transition failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The marker does not contain exactly one usable ingress port.
    #[error("Windows setup marker has invalid proxy ingress ports: {ports:?}")]
    InvalidProxyPorts {
        /// Rejected marker ports.
        ports: Vec<u16>,
    },
    /// A live account or group SID differs from the committed marker.
    #[error("Windows setup SID mismatch for {component}: expected {expected}, found {actual}")]
    AccountSidMismatch {
        /// Account or group role.
        component: &'static str,
        /// SID committed by setup.
        expected: String,
        /// SID resolved during read-back.
        actual: String,
    },
    /// Required LSA rights could not be enumerated.
    #[error("failed to enumerate Windows account rights for {account:?}: error {code}")]
    AccountRightsRead {
        /// Sandbox account SID.
        account: String,
        /// Native Win32 code mapped from NTSTATUS.
        code: u32,
    },
    /// A sandbox account lacks one mandatory logon right.
    #[error("Windows sandbox account {account:?} is missing required right {right}")]
    MissingAccountRight {
        /// Sandbox account SID.
        account: String,
        /// Required LSA right.
        right: &'static str,
    },
    /// A sandbox account retains an incompatible logon right.
    #[error("Windows sandbox account {account:?} retains incompatible right {right}")]
    UnexpectedAccountRight {
        /// Sandbox account SID.
        account: String,
        /// Incompatible LSA right.
        right: &'static str,
    },
    /// A protected setup path DACL could not be read.
    #[error("failed to read protected Windows setup DACL {path:?}: error {code}")]
    ProtectedAclRead {
        /// State, credential, marker, or helper path.
        path: PathBuf,
        /// Native Win32 code.
        code: u32,
    },
    /// A protected setup path is relative, a reparse point, or resolves to another object.
    #[error("protected Windows setup path is unsafe at {path:?}: {source}")]
    ProtectedPathUnsafe {
        /// Rejected state, credential, marker, or helper path.
        path: PathBuf,
        /// Exact lexical, reparse-point, or final-path failure.
        #[source]
        source: SetupPinnedFileError,
    },
    /// A protected setup path has the wrong object owner or effective DACL.
    #[error("protected Windows setup security descriptor mismatch at {path:?}: {actual}")]
    ProtectedSecurityDescriptorMismatch {
        /// State, credential, marker, or helper path.
        path: PathBuf,
        /// Read-back owner and DACL SDDL.
        actual: String,
    },
    /// The protected credential record could not be read.
    #[error("failed to read protected Windows credentials {path:?}: {source}")]
    CredentialRead {
        /// Credential record path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The protected credential record could not be decoded.
    #[error("failed to decode protected Windows credentials {path:?}: {source}")]
    CredentialDecode {
        /// Credential record path.
        path: PathBuf,
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// A staged resource or credential record digest differs from the marker.
    #[error("Windows setup digest mismatch for {component}: expected {expected}, found {actual}")]
    DigestMismatch {
        /// Credential, setup-helper, or command-runner role.
        component: &'static str,
        /// Digest committed by setup.
        expected: String,
        /// Digest computed during read-back.
        actual: String,
    },
    /// DPAPI could not decrypt a committed sandbox credential.
    #[error("failed to decrypt {component} Windows sandbox credential: error {code}")]
    CredentialDecrypt {
        /// Offline or online credential role.
        component: &'static str,
        /// Native Win32 code.
        code: u32,
    },
    /// A decrypted credential is empty, contains NUL, or is not valid UTF-8.
    #[error("decrypted {component} Windows sandbox credential has invalid encoding")]
    CredentialEncoding {
        /// Offline or online credential role.
        component: &'static str,
    },
    /// A decrypted credential record names a different sandbox account.
    #[error("protected Windows credential identity does not match the setup marker")]
    CredentialIdentityMismatch,
    /// A protected credential component cannot be represented by DPAPI's
    /// length field.
    #[error(
        "protected Windows credential component {component} is too large: {actual} bytes exceeds {maximum}"
    )]
    CredentialPayloadTooLarge {
        /// Offline or online encrypted credential component.
        component: &'static str,
        /// Number of bytes in the stored component.
        actual: usize,
        /// Maximum number of bytes representable by the native API.
        maximum: usize,
    },
    /// A staged helper resource could not be read.
    #[error("failed to read staged Windows setup resource {path:?}: {source}")]
    ResourceRead {
        /// Staged resource path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The protected command-runner manifest could not be read.
    #[error("failed to read protected Windows command-runner manifest {path:?}: {source}")]
    RunnerManifestRead {
        /// Manifest path.
        path: PathBuf,
        /// Filesystem failure.
        #[source]
        source: io::Error,
    },
    /// The protected command-runner manifest could not be decoded.
    #[error("failed to decode protected Windows command-runner manifest {path:?}: {source}")]
    RunnerManifestDecode {
        /// Manifest path.
        path: PathBuf,
        /// JSON failure.
        #[source]
        source: serde_json::Error,
    },
    /// One protected command-runner manifest field differs from setup state.
    #[error(
        "Windows command-runner manifest field {field:?} mismatch: expected {expected:?}, found {actual:?}"
    )]
    RunnerManifestFieldMismatch {
        /// Stable manifest field name.
        field: &'static str,
        /// Value committed by the setup contract.
        expected: String,
        /// Value read from the manifest.
        actual: String,
    },
    /// Windows Firewall COM initialization failed.
    #[error("failed to initialize COM for Windows Firewall read-back: HRESULT {code:#x}")]
    FirewallComInitialization {
        /// Native HRESULT.
        code: i32,
    },
    /// Windows Firewall policy could not be queried.
    #[error("failed to query effective Windows Firewall policy: HRESULT {code:#x}")]
    FirewallPolicyRead {
        /// Native HRESULT or modify-state value.
        code: i32,
    },
    /// Group Policy prevents local firewall rules from being effective.
    #[error("local Windows Firewall policy is ineffective (state {state})")]
    FirewallPolicyIneffective {
        /// `NET_FW_MODIFY_STATE` value.
        state: i32,
    },
    /// Windows returned no known active firewall profiles or unknown profile bits.
    #[error("Windows Firewall returned invalid active-profile mask {mask:#x}")]
    FirewallActiveProfilesInvalid {
        /// Raw `INetFwPolicy2::CurrentProfileTypes` bitmask.
        mask: i32,
    },
    /// Windows Firewall is disabled for one currently active profile.
    #[error("Windows Firewall is disabled for active profile {profile:#x}")]
    FirewallProfileDisabled {
        /// One `NET_FW_PROFILE_TYPE2` bit.
        profile: i32,
    },
    /// Windows Firewall could not look up one mandatory rule.
    #[error("failed to look up mandatory Windows Firewall rule {name:?}: HRESULT {code:#x}")]
    FirewallRuleLookupFailed {
        /// Stable owner-scoped rule name.
        name: String,
        /// HRESULT returned by the firewall rule collection.
        code: i32,
    },
    /// A firewall rule was found, but Windows could not expose the interface
    /// required for complete read-back.
    #[error(
        "Windows Firewall rule {name:?} does not expose the required COM interface: HRESULT {code:#x}"
    )]
    FirewallRuleInterface {
        /// Stable owner-scoped rule name.
        name: String,
        /// HRESULT returned by the COM interface conversion.
        code: i32,
    },
    /// One property of a mandatory firewall rule differs from its expected state.
    #[error(
        "Windows Firewall rule {name:?} property {property:?} mismatch: expected {expected:?}, found {actual:?}"
    )]
    FirewallRulePropertyMismatch {
        /// Stable owner-scoped rule name.
        name: String,
        /// Exact COM property or semantic security scope that differs.
        property: &'static str,
        /// Canonical expected value or security invariant.
        expected: String,
        /// Value returned by Windows Firewall read-back.
        actual: String,
    },
    /// The WFP engine could not be opened for read-back.
    #[error("failed to open WFP for setup read-back: error {code:#x}")]
    WfpEngineOpen {
        /// Native WFP code.
        code: u32,
    },
    /// The persistent Cageforge WFP provider is absent or stale.
    #[error("Cageforge WFP provider failed read-back: error {code:#x}")]
    WfpProvider {
        /// Zero for a field mismatch, otherwise a native WFP code.
        code: u32,
    },
    /// The persistent Cageforge WFP sublayer is absent or stale.
    #[error("Cageforge WFP sublayer failed read-back: error {code:#x}")]
    WfpSublayer {
        /// Zero for a field mismatch, otherwise a native WFP code.
        code: u32,
    },
    /// One owner-scoped WFP filter is absent or stale.
    #[error("Cageforge WFP filter {name:?} failed read-back: error {code:#x}")]
    WfpFilter {
        /// Stable owner-scoped filter name.
        name: String,
        /// Zero for a field mismatch, otherwise a native WFP code.
        code: u32,
    },
}
