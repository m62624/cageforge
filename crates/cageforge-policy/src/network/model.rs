// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use globset::GlobMatcher;

use crate::LocalIpcEndpoint;

/// Network restrictions passed to a platform backend or network proxy.
/// Use [`NetworkPolicy::with_domain`] to select a name, IP or
/// [CIDR prefix](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
/// with an optional destination port or inclusive port range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub(super) limits: NetworkLimits,
    pub(super) mode: NetworkMode,
    pub(super) domain_mode: DomainMode,
    pub(super) unix_socket_mode: UnixSocketMode,
    pub(super) local_network_access: LocalNetworkAccess,
    pub(super) domains: super::index::DomainRules,
    pub(super) unix_sockets: Vec<UnixSocketRule>,
    pub(super) windows_named_pipe_mode: WindowsNamedPipeMode,
    pub(super) local_ipc: Vec<LocalIpcRule>,
}

/// Shared proxy limits for a session, or a single independent command.
/// Each absent value leaves that resource uncapped by this layer. These
/// limits never open a destination or replace the per-gateway limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkLimits {
    /// Combined payload bytes in both directions across requests and tunnels.
    pub bytes: Option<std::num::NonZeroU64>,
    /// Concurrent proxy connections across all commands in the session.
    pub connections: Option<std::num::NonZeroU32>,
}

/// A normalized domain pattern and its access decision.
#[derive(Clone)]
pub struct DomainRule {
    pub(super) pattern: std::sync::Arc<str>,
    pub(super) access: DomainAccess,
    pub(super) matcher: DomainMatcher,
    pub(super) ports: Option<std::ops::RangeInclusive<u16>>,
}

/// A Unix socket path and its access decision.
#[derive(Debug, Clone)]
pub struct UnixSocketRule {
    pub(super) path: PathBuf,
    pub(super) access: DomainAccess,
}

/// A typed local-IPC endpoint and its access decision.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocalIpcRule {
    pub(super) endpoint: LocalIpcEndpoint,
    pub(super) access: DomainAccess,
}

/// The result of checking the exact address a backend is about to connect to.
#[derive(Debug, PartialEq, Eq, Hash)]
pub enum ConnectionAuthorization {
    /// The address passed local policy and belongs to the resolution snapshot.
    Allowed(AuthorizedSocketAddr),
    /// The local policy rejects the connection.
    Denied,
    /// Another trusted boundary owns connection enforcement.
    ExternallyEnforced,
}

/// Local named-pipe boundary requested for Windows native commands.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsNamedPipeMode {
    /// Require isolation from user-created local named pipes for the command and its descendants.
    #[default]
    Strict,
    /// Rely on the sandbox token and existing Windows pipe permissions.
    OsPolicy,
}

/// A socket address that has passed the exact resolved-target check.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct AuthorizedSocketAddr(pub(super) SocketAddr);

#[derive(Debug, Clone)]
pub(super) enum DomainMatcher {
    Any,
    Prefix(IpAddr, u8),
    Literal(IpAddr),
    Host,
    Full(GlobMatcher),
    Suffix {
        labels: Vec<GlobMatcher>,
        include_apex: bool,
    },
}

/// Whether a domain or socket is allowed or denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainAccess {
    /// Permit the destination.
    Allow,
    /// Deny the destination.
    Deny,
}

/// Controls access to loopback, private, link-local, and otherwise
/// non-public IP addresses reached through a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalNetworkAccess {
    /// Reject non-public destinations unless the caller explicitly opts in.
    Deny,
    /// Permit non-public destinations after the ordinary domain policy allows.
    Allow,
}

/// Default behavior for Unix socket rules when no rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnixSocketMode {
    /// Reject every Unix socket path.
    Disabled,
    /// Allow Unix socket paths by default and apply matching rules as restrictions.
    Enabled,
    /// Reject Unix socket paths by default and allow only matching allow rules.
    Restricted,
}

/// Default behavior for domain rules when no rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainMode {
    /// Reject every domain.
    Disabled,
    /// Allow domains by default and apply matching rules as restrictions.
    Enabled,
    /// Reject domains by default and allow only matching allow rules.
    Restricted,
}

/// The enforcement ownership for network access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkMode {
    /// Outbound command networking is disabled unless a rule is explicitly used
    /// by a backend that supports an allowlist.
    Disabled,
    /// Outbound command networking is enabled.
    Enabled,
    /// Another trusted component is responsible for enforcement.
    External,
}

/// A normalized hostname or literal together with the exact addresses a
/// backend resolved for one connection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNetworkTarget {
    pub(super) domain: Box<str>,
    pub(super) addresses: Vec<SocketAddr>,
}

/// The result of evaluating a complete network policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkDecision {
    /// The local policy allows the destination.
    Allow,
    /// The local policy denies the destination.
    Deny,
    /// A trusted external boundary owns enforcement for the destination.
    ExternallyEnforced,
}

impl WindowsNamedPipeMode {
    /// Returns the spelling used by profiles and bindings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::OsPolicy => "os_policy",
        }
    }
}
