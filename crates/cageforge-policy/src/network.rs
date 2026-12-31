// SPDX-License-Identifier: Apache-2.0

//! Domain, resolved-address, and Unix-socket network policy.
//!
//! [`crate::NetworkPolicy`] provides declarative queries and the safe
//! [`crate::NetworkPolicy::authorize_connection`] handoff. The latter consumes
//! a [`crate::ResolvedNetworkTarget`] and returns a non-copyable
//! [`crate::AuthorizedSocketAddr`] so the backend can connect only to the
//! checked address.

mod boundaries;
mod domain;
mod index;
mod model;
mod prefix;

use boundaries::is_non_public_ip;
use domain::{Target, parse_ip_literal, parse_port_range, parse_target, rule_host, split_port};
use index::DomainRules;

use crate::PolicyError;
use crate::{LocalIpcEndpoint, PathSelector};
use cageforge_path::{NativePathKey, paths_equal};
use model::DomainMatcher;
pub use model::{
    AuthorizedSocketAddr, ConnectionAuthorization, DomainAccess, DomainMode, DomainRule,
    LocalIpcRule, LocalNetworkAccess, NetworkDecision, NetworkLimits, NetworkMode, NetworkPolicy,
    ResolvedNetworkTarget, UnixSocketMode, UnixSocketRule, WindowsNamedPipeMode,
};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::path::PathBuf;

impl NetworkDecision {
    pub(crate) const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns whether another trusted component owns enforcement.
    pub const fn is_externally_enforced(self) -> bool {
        matches!(self, Self::ExternallyEnforced)
    }
}

impl AuthorizedSocketAddr {
    /// Consumes the authorization and returns the exact checked address.
    ///
    /// The value is intentionally neither `Copy` nor `Clone`: an adapter
    /// should hand it directly to its connection operation instead of keeping
    /// a reusable authorization token.
    ///
    /// ```compile_fail
    /// use cageforge_policy::AuthorizedSocketAddr;
    ///
    /// fn require_clone<T: Clone>() {}
    /// require_clone::<AuthorizedSocketAddr>();
    /// ```
    pub const fn into_socket_addr(self) -> SocketAddr {
        self.0
    }
}

impl ResolvedNetworkTarget {
    /// Creates a target from a host and the addresses resolved for it.
    ///
    /// An empty address list represents failed or timed-out resolution and is
    /// retained so policy evaluation can fail closed with `Deny`.
    pub fn new(
        domain: impl Into<String>,
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, PolicyError> {
        let (target, port) = parse_target(&domain.into())?;
        let (domain, literal) = match target {
            Target::Address(ip) => (ip.to_string(), Some(ip)),
            Target::Text(host) => {
                let literal = parse_ip_literal(&host);
                (host, literal)
            }
        };
        let mut seen = HashSet::new();
        let mut unique_addresses = Vec::new();
        for address in addresses {
            if port.is_some_and(|port| address.port() != port) {
                return Err(PolicyError::InvalidRule {
                    message: format!(
                        "resolved address {address} has a different port than the requested endpoint"
                    ),
                });
            }
            if literal.is_some_and(|literal| literal != address.ip()) {
                return Err(PolicyError::ResolvedAddressMismatch {
                    literal: domain,
                    address,
                });
            }
            if seen.insert(address) {
                unique_addresses.push(address);
            }
        }
        Ok(Self {
            domain: domain.into_boxed_str(),
            addresses: unique_addresses,
        })
    }

    /// Returns the normalized host used for policy matching.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Returns the exact addresses captured for this resolution attempt.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Returns whether an actual connection address belongs to this snapshot.
    pub fn contains_address(&self, address: SocketAddr) -> bool {
        self.addresses.contains(&address)
    }
}

impl PartialEq for DomainRule {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.access == other.access
    }
}

impl Eq for DomainRule {}

impl Hash for DomainRule {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.pattern.hash(state);
        self.access.hash(state);
    }
}

// The compiled matcher contains mutable search caches. Only its validated
// pattern and decision describe the rule, including any port restriction.
impl std::fmt::Debug for DomainRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainRule")
            .field("pattern", &self.pattern)
            .field("access", &self.access)
            .finish()
    }
}

impl DomainRule {
    /// Creates a rule for a host pattern or aligned CIDR, optionally qualified by a port or
    /// inclusive port range. Use multiple rules for disjoint ports or ranges.
    /// Examples include `192.168.0.0/24:443` and `[fd12:3456::/48]:8000-8099`.
    /// A CIDR allow applies to IP literals. A CIDR deny also checks DNS answers.
    pub fn new(pattern: impl Into<String>, access: DomainAccess) -> Result<Self, PolicyError> {
        let input = pattern.into();
        let (host, qualifier) = split_port(input.trim());
        let (host, matcher) = rule_host(host, qualifier.is_some())?;
        let ports = qualifier
            .map(|value| {
                parse_port_range(value).ok_or_else(|| PolicyError::InvalidDomainPattern {
                    pattern: input.clone(),
                })
            })
            .transpose()?;
        let pattern = match &ports {
            None => host,
            Some(range) => {
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                let (first, last) = (*range.start(), *range.end());
                if first == last {
                    format!("{host}:{first}")
                } else {
                    format!("{host}:{first}-{last}")
                }
            }
        };
        Ok(Self {
            pattern: pattern.into(),
            access,
            matcher,
            ports,
        })
    }

    /// Returns the canonical host pattern including its optional port or range.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Returns the access decision.
    pub const fn access(&self) -> DomainAccess {
        self.access
    }

    fn applies_to_port(&self, port: Option<u16>) -> bool {
        self.ports.as_ref().is_none_or(|range| match port {
            Some(port) => range.contains(&port),
            None => self.access == DomainAccess::Deny,
        })
    }

    /// Returns the host or prefix without an IPv6 wrapper or port qualifier.
    pub fn host(&self) -> &str {
        if self.ports.is_none() {
            return self.pattern();
        }
        let (host, _) = split_port(self.pattern());
        if !host.contains(':') {
            return host;
        }
        host.strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(host)
    }

    /// Returns the numeric address of an exact IP literal, without a scope or port.
    pub fn literal_ip(&self) -> Option<IpAddr> {
        match self.matcher {
            DomainMatcher::Literal(ip) => Some(ip),
            _ => None,
        }
    }

    /// Returns the aligned network and prefix length for a CIDR rule.
    /// An exact text host remains distinct even from a single-address CIDR.
    pub fn ip_prefix(&self) -> Option<(IpAddr, u8)> {
        match self.matcher {
            DomainMatcher::Prefix(base, len) => Some((base, len)),
            _ => None,
        }
    }

    /// Returns the inclusive port qualifier, or None for an unqualified rule.
    pub fn port_range(&self) -> Option<std::ops::RangeInclusive<u16>> {
        self.ports.clone()
    }

    /// Whether this rule can explicitly allow a local literal at a matching port.
    /// DNS answers never inherit this exception.
    pub fn allows_local_ip(&self) -> bool {
        self.access == DomainAccess::Allow
            && match self.matcher {
                DomainMatcher::Literal(_) => true,
                DomainMatcher::Prefix(ip, len) => prefix::local_exception(ip, len),
                _ => false,
            }
    }

    /// Tests the normalized host alone, without considering ports or other rules.
    pub fn matches(&self, domain: &str) -> bool {
        match &self.matcher {
            DomainMatcher::Prefix(base, len) => {
                parse_ip_literal(domain).is_some_and(|ip| prefix::covers(*base, *len, ip))
            }
            DomainMatcher::Host | DomainMatcher::Literal(_) => self.host() == domain,
            DomainMatcher::Any => true,
            DomainMatcher::Full(matcher) => matcher.is_match(domain),
            DomainMatcher::Suffix {
                labels,
                include_apex,
            } => {
                let mut parts = domain.rsplit('.');
                labels
                    .iter()
                    .rev()
                    .all(|matcher| parts.next().is_some_and(|part| matcher.is_match(part)))
                    && (*include_apex || parts.next().is_some())
            }
        }
    }
}

impl PartialEq for UnixSocketRule {
    fn eq(&self, other: &Self) -> bool {
        NativePathKey::new(&self.path) == NativePathKey::new(&other.path)
            && self.access == other.access
    }
}

impl Eq for UnixSocketRule {}

impl Hash for UnixSocketRule {
    fn hash<H: Hasher>(&self, state: &mut H) {
        NativePathKey::new(&self.path).hash(state);
        self.access.hash(state);
    }
}

impl UnixSocketRule {
    /// Creates an absolute Unix socket rule.
    pub fn new(path: impl Into<PathBuf>, access: DomainAccess) -> Result<Self, PolicyError> {
        let path = path.into();
        PathSelector::absolute(path.clone())?;
        Ok(Self { path, access })
    }

    /// Returns the socket path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Returns the access decision.
    pub const fn access(&self) -> DomainAccess {
        self.access
    }
}

impl LocalIpcRule {
    /// Creates a validated local-IPC rule.
    pub fn new(endpoint: LocalIpcEndpoint, access: DomainAccess) -> Result<Self, PolicyError> {
        endpoint.validate()?;
        Ok(Self { endpoint, access })
    }

    /// Returns the typed endpoint.
    pub fn endpoint(&self) -> &LocalIpcEndpoint {
        &self.endpoint
    }

    /// Returns the access decision.
    pub const fn access(&self) -> DomainAccess {
        self.access
    }
}

impl NetworkLimits {
    /// No aggregate limit. Individual gateways still enforce their own settings.
    pub const UNLIMITED: Self = Self {
        bytes: None,
        connections: None,
    };

    /// Keep the tighter maximum for each resource independently.
    pub fn intersect(self, other: Self) -> Self {
        fn tighter<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            }
        }
        Self {
            bytes: tighter(self.bytes, other.bytes),
            connections: tighter(self.connections, other.connections),
        }
    }
}

impl NetworkPolicy {
    /// Set aggregate limits without changing the IP mode or destination rules.
    pub const fn with_network_limits(mut self, limits: NetworkLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Read this layer's aggregate proxy limits.
    pub const fn network_limits(&self) -> NetworkLimits {
        self.limits
    }

    /// Creates a policy with command networking disabled.
    pub const fn disabled() -> Self {
        Self {
            limits: NetworkLimits::UNLIMITED,
            mode: NetworkMode::Disabled,
            domain_mode: DomainMode::Disabled,
            unix_socket_mode: UnixSocketMode::Disabled,
            local_network_access: LocalNetworkAccess::Deny,
            domains: DomainRules::empty(),
            unix_sockets: Vec::new(),
            windows_named_pipe_mode: WindowsNamedPipeMode::Strict,
            local_ipc: Vec::new(),
        }
    }

    /// Creates a policy with IP networking enabled and pathname Unix sockets
    /// disabled.
    ///
    /// Call [`Self::with_unix_socket_mode`] explicitly when pathname Unix
    /// sockets should use an allowlist or be unrestricted.
    pub const fn enabled() -> Self {
        Self {
            limits: NetworkLimits::UNLIMITED,
            mode: NetworkMode::Enabled,
            domain_mode: DomainMode::Enabled,
            unix_socket_mode: UnixSocketMode::Disabled,
            local_network_access: LocalNetworkAccess::Deny,
            domains: DomainRules::empty(),
            unix_sockets: Vec::new(),
            windows_named_pipe_mode: WindowsNamedPipeMode::Strict,
            local_ipc: Vec::new(),
        }
    }

    /// Creates a network policy with no local restrictions.
    pub const fn unrestricted() -> Self {
        Self {
            limits: NetworkLimits::UNLIMITED,
            mode: NetworkMode::Enabled,
            domain_mode: DomainMode::Enabled,
            unix_socket_mode: UnixSocketMode::Enabled,
            local_network_access: LocalNetworkAccess::Allow,
            domains: DomainRules::empty(),
            unix_sockets: Vec::new(),
            windows_named_pipe_mode: WindowsNamedPipeMode::Strict,
            local_ipc: Vec::new(),
        }
    }

    /// Creates a policy whose network boundary is owned externally.
    pub const fn external() -> Self {
        Self {
            limits: NetworkLimits::UNLIMITED,
            mode: NetworkMode::External,
            domain_mode: DomainMode::Disabled,
            unix_socket_mode: UnixSocketMode::Disabled,
            local_network_access: LocalNetworkAccess::Deny,
            domains: DomainRules::empty(),
            unix_sockets: Vec::new(),
            windows_named_pipe_mode: WindowsNamedPipeMode::Strict,
            local_ipc: Vec::new(),
        }
    }

    /// Returns the enforcement mode.
    pub const fn mode(&self) -> NetworkMode {
        self.mode
    }

    /// Returns the default behavior for unmatched domains.
    pub const fn domain_mode(&self) -> DomainMode {
        self.domain_mode
    }

    /// Returns the default behavior for unmatched Unix socket paths.
    pub const fn unix_socket_mode(&self) -> UnixSocketMode {
        self.unix_socket_mode
    }

    /// Returns the policy for non-public IP addresses reached through domains.
    pub const fn local_network_access(&self) -> LocalNetworkAccess {
        self.local_network_access
    }

    /// Checks whether `localhost` on this port passes the name and local
    /// access rules before DNS. The gateway still checks every resolved IP.
    pub fn permits_localhost(&self, port: u16) -> bool {
        let (decision, explicit) = self.match_domain("localhost", Some(port));
        decision == NetworkDecision::Allow
            && (explicit || self.local_network_access == LocalNetworkAccess::Allow)
    }

    /// Sets the default behavior for unmatched domains.
    pub const fn with_domain_mode(mut self, mode: DomainMode) -> Self {
        self.domain_mode = mode;
        self
    }

    /// Sets the default behavior for unmatched Unix socket paths.
    pub const fn with_unix_socket_mode(mut self, mode: UnixSocketMode) -> Self {
        self.unix_socket_mode = mode;
        self
    }

    /// Sets whether resolved non-public IP addresses may be reached.
    pub const fn with_local_network_access(mut self, access: LocalNetworkAccess) -> Self {
        self.local_network_access = access;
        self
    }

    /// Returns domain rules in declaration order.
    pub fn domains(&self) -> &[DomainRule] {
        &self.domains
    }

    /// Returns Unix socket rules in declaration order.
    pub fn unix_sockets(&self) -> &[UnixSocketRule] {
        &self.unix_sockets
    }

    /// Returns typed local-IPC rules in declaration order.
    pub fn local_ipc(&self) -> &[LocalIpcRule] {
        &self.local_ipc
    }

    /// Adds a [`DomainRule`] for a name, IP or subnet such as `192.168.0.0/24:443`.
    pub fn with_domain(
        mut self,
        pattern: impl Into<String>,
        access: DomainAccess,
    ) -> Result<Self, PolicyError> {
        if self.mode == NetworkMode::External {
            return Err(PolicyError::InvalidRule {
                message: "network rules cannot be added to an external policy".to_string(),
            });
        }
        self.domains.push(DomainRule::new(pattern, access)?);
        Ok(self)
    }

    /// Replaces the destination rules as a batch, keeping modes, IPC and limits.
    pub fn with_domain_rules(mut self, rules: Vec<DomainRule>) -> Result<Self, PolicyError> {
        if self.domains() != rules {
            self.domains = self.domains.replace(rules);
        }
        self.validate()?;
        Ok(self)
    }

    /// Visits same-family numeric rules intersecting a prefix and candidate
    /// textual patterns. The caller must check glob matches and port ranges.
    pub fn visit_ip_rules(&self, base: IpAddr, len: u8, visit: impl FnMut(&DomainRule)) {
        self.domains.visit_ip(base, len, visit)
    }

    /// Visits rules matching a normalized DNS name, before considering ports.
    pub fn visit_host_rules(&self, host: &str, visit: impl FnMut(&DomainRule)) {
        self.domains.visit_host(host, visit)
    }

    /// Adds a Unix socket rule.
    ///
    /// Rules are evaluated according to [`Self::unix_socket_mode`]. In
    /// particular, a policy whose socket mode is [`UnixSocketMode::Disabled`]
    /// remains deny-all even when it carries rules.
    pub fn with_unix_socket(
        mut self,
        path: impl Into<PathBuf>,
        access: DomainAccess,
    ) -> Result<Self, PolicyError> {
        if self.mode == NetworkMode::External {
            return Err(PolicyError::InvalidRule {
                message: "network rules cannot be added to an external policy".to_string(),
            });
        }
        self.unix_sockets.push(UnixSocketRule::new(path, access)?);
        Ok(self)
    }

    /// Returns the Windows named-pipe boundary, independently of TCP networking.
    pub const fn windows_named_pipe_mode(&self) -> WindowsNamedPipeMode {
        self.windows_named_pipe_mode
    }

    /// Selects the Windows boundary. OS policy cannot promise exact pipe rules.
    pub fn with_windows_named_pipe_mode(
        mut self,
        mode: WindowsNamedPipeMode,
    ) -> Result<Self, PolicyError> {
        self.windows_named_pipe_mode = mode;
        Ok(self)
    }

    /// Adds a typed local-IPC rule.
    pub fn with_local_ipc(
        mut self,
        endpoint: LocalIpcEndpoint,
        access: DomainAccess,
    ) -> Result<Self, PolicyError> {
        if self.mode == NetworkMode::External {
            return Err(PolicyError::InvalidRule {
                message: "local-IPC rules cannot be added to an external policy".to_owned(),
            });
        }
        if self
            .local_ipc
            .iter()
            .any(|rule| rule.endpoint() == &endpoint)
        {
            let endpoint_value = endpoint
                .unix_path()
                .map(|path| format!("unix:{}", path.display()))
                .unwrap_or_else(|| "local-ipc".to_owned());
            return Err(PolicyError::InvalidLocalIpcEndpoint {
                endpoint: endpoint_value,
                reason: "duplicate local-IPC endpoint",
            });
        }
        let rule = LocalIpcRule::new(endpoint.clone(), access)?;
        if let Some(path) = endpoint.unix_path() {
            if self.unix_socket_mode == UnixSocketMode::Disabled
                || self.mode == NetworkMode::Disabled
            {
                self.unix_socket_mode = UnixSocketMode::Restricted;
            }
            // `LocalIpcEndpoint::UnixSocket` has already validated the path
            // using the POSIX endpoint grammar. Do not run it through the
            // host-native `PathSelector` again: a Windows host must be able
            // to resolve a Linux/macOS platform overlay without interpreting
            // `/run/service.sock` as a Windows path.
            self.unix_sockets.push(UnixSocketRule {
                path: path.to_path_buf(),
                access,
            });
        }
        self.local_ipc.push(rule);
        Ok(self)
    }

    /// Validates that an externally enforced mode has no local rules.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.mode == NetworkMode::External
            && (self.limits != NetworkLimits::UNLIMITED
                || self.domain_mode != DomainMode::Disabled
                || self.unix_socket_mode != UnixSocketMode::Disabled
                || self.local_network_access != LocalNetworkAccess::Deny
                || !self.domains.is_empty()
                || !self.unix_sockets.is_empty()
                || !self.local_ipc.is_empty())
        {
            return Err(PolicyError::InvalidRule {
                message: "external network policies cannot contain local settings".to_string(),
            });
        }
        Ok(())
    }

    /// Returns a policy with semantically duplicate rules collapsed using
    /// deny precedence.
    pub fn normalized(&self) -> Result<Self, PolicyError> {
        self.validate()?;
        let domains = self.domains.normalized();
        let mut unix_sockets: Vec<UnixSocketRule> = Vec::with_capacity(self.unix_sockets.len());
        let mut socket_positions: HashMap<NativePathKey, usize> =
            HashMap::with_capacity(self.unix_sockets.len());
        for rule in &self.unix_sockets {
            let key = NativePathKey::new(rule.path());
            if let Some(&index) = socket_positions.get(&key) {
                if rule.access() == DomainAccess::Deny {
                    unix_sockets[index].access = DomainAccess::Deny;
                }
            } else {
                socket_positions.insert(key, unix_sockets.len());
                unix_sockets.push(rule.clone());
            }
        }

        let mut local_ipc: Vec<LocalIpcRule> = Vec::with_capacity(self.local_ipc.len());
        let mut local_ipc_positions: HashMap<LocalIpcEndpoint, usize> =
            HashMap::with_capacity(self.local_ipc.len());
        for rule in &self.local_ipc {
            if let Some(&index) = local_ipc_positions.get(rule.endpoint()) {
                if rule.access() == DomainAccess::Deny {
                    local_ipc[index].access = DomainAccess::Deny;
                }
            } else {
                local_ipc_positions.insert(rule.endpoint().clone(), local_ipc.len());
                local_ipc.push(rule.clone());
            }
        }

        Ok(Self {
            limits: self.limits,
            mode: self.mode,
            domain_mode: self.domain_mode,
            unix_socket_mode: self.unix_socket_mode,
            local_network_access: self.local_network_access,
            domains,
            unix_sockets,
            windows_named_pipe_mode: self.windows_named_pipe_mode,
            local_ipc,
        })
    }

    /// Evaluates a domain against the complete network policy.
    ///
    /// Returns the policy result for a hostname without authorizing a socket
    /// connection. A query with no port cannot use a port-specific grant and
    /// conservatively applies matching port-specific denials. Use a [`ResolvedNetworkTarget`] and the exact connected
    /// address methods for connection checks.
    pub fn decision_for_domain(&self, domain: &str) -> Result<NetworkDecision, PolicyError> {
        let (host, port) = parse_target(domain)?;
        Ok(match host {
            Target::Address(ip) => self.evaluate(|| self.domains.lookup_ip(ip, port)),
            Target::Text(name) => self.match_domain(&name, port),
        }
        .0)
    }

    fn match_domain(&self, domain: &str, port: Option<u16>) -> (NetworkDecision, bool) {
        self.evaluate(|| self.domains.lookup(domain, port))
    }

    fn evaluate(&self, lookup: impl FnOnce() -> prefix::Match) -> (NetworkDecision, bool) {
        match self.mode {
            NetworkMode::Disabled => (NetworkDecision::Deny, false),
            NetworkMode::External => (NetworkDecision::ExternallyEnforced, false),
            NetworkMode::Enabled if self.domain_mode == DomainMode::Disabled => {
                (NetworkDecision::Deny, false)
            }
            NetworkMode::Enabled => {
                let matched = lookup();
                let decision = match matched.access {
                    Some(DomainAccess::Deny) => NetworkDecision::Deny,
                    Some(DomainAccess::Allow) => NetworkDecision::Allow,
                    None if self.domain_mode == DomainMode::Enabled => NetworkDecision::Allow,
                    None => NetworkDecision::Deny,
                };
                (decision, matched.local)
            }
        }
    }

    /// Evaluates the exact address a backend is about to connect to.
    ///
    /// A locally allowed target is denied when the actual address was not in
    /// the original resolution snapshot. External ownership remains external
    /// because the other enforcement boundary owns the connection check.
    fn decision_for_connected_address(
        &self,
        target: &ResolvedNetworkTarget,
        connected: SocketAddr,
    ) -> Result<NetworkDecision, PolicyError> {
        let resolved_ips = target.addresses().iter().map(SocketAddr::ip);
        let decision =
            self.resolved_decision(target.domain(), Some(connected.port()), resolved_ips)?;
        if !decision.is_allowed() {
            return Ok(decision);
        }
        Ok(if target.contains_address(connected) {
            NetworkDecision::Allow
        } else {
            NetworkDecision::Deny
        })
    }

    /// Authorizes the exact socket address a backend is about to connect to.
    ///
    /// The returned [`ConnectionAuthorization::Allowed`] value contains the
    /// only address that passed the policy check. A backend must connect using
    /// that address and must not resolve the hostname again.
    pub fn authorize_connection(
        &self,
        target: &ResolvedNetworkTarget,
        connected: SocketAddr,
    ) -> Result<ConnectionAuthorization, PolicyError> {
        Ok(
            match self.decision_for_connected_address(target, connected)? {
                NetworkDecision::Allow => {
                    ConnectionAuthorization::Allowed(AuthorizedSocketAddr(connected))
                }
                NetworkDecision::Deny => ConnectionAuthorization::Denied,
                NetworkDecision::ExternallyEnforced => ConnectionAuthorization::ExternallyEnforced,
            },
        )
    }

    /// Checks one immutable DNS answer for a single port. Each step returns
    /// authority for the next exact address in resolver order. A mixed-port
    /// snapshot fails closed, even if the first candidate has the right port.
    pub fn authorize_candidates<'a>(
        &self,
        target: &'a ResolvedNetworkTarget,
        port: u16,
    ) -> Result<impl ExactSizeIterator<Item = ConnectionAuthorization> + use<'a>, PolicyError> {
        let decision = if target.addresses().iter().any(|addr| addr.port() != port) {
            NetworkDecision::Deny
        } else {
            self.resolved_decision(
                target.domain(),
                Some(port),
                target.addresses().iter().map(SocketAddr::ip),
            )?
        };
        Ok(target.addresses().iter().map(move |&addr| match decision {
            NetworkDecision::Allow => ConnectionAuthorization::Allowed(AuthorizedSocketAddr(addr)),
            NetworkDecision::Deny => ConnectionAuthorization::Denied,
            NetworkDecision::ExternallyEnforced => ConnectionAuthorization::ExternallyEnforced,
        }))
    }

    /// Evaluates a domain together with addresses resolved by a future
    /// network backend.
    ///
    /// This method deliberately performs no DNS lookup. For a hostname, the
    /// backend must resolve the name, pass every result here, and pass an
    /// empty slice when resolution fails or times out. Such an empty hostname
    /// result is denied. Hostnames resolving to any non-public address are
    /// denied by default to prevent DNS rebinding from bypassing the domain
    /// policy. An IP literal does not require DNS results: an empty slice is
    /// valid for the literal itself, while non-public literals still require
    /// a matching explicit local exception or [`LocalNetworkAccess::Allow`]. Prefer
    /// [`ResolvedNetworkTarget`] and [`Self::authorize_connection`] in backend
    /// code for actual connections. The target must contain the exact socket
    /// address that will be used, so a target with no addresses cannot be
    /// connected through the authorization API.
    pub fn decision_for_domain_with_resolved_ips(
        &self,
        domain: &str,
        resolved_ips: &[IpAddr],
    ) -> Result<NetworkDecision, PolicyError> {
        let (host, port) = parse_target(domain)?;
        let addresses = resolved_ips.iter().copied();
        match host {
            Target::Text(name) => self.resolved_decision(&name, port, addresses),
            Target::Address(ip) => {
                let matched = self.evaluate(|| self.domains.lookup_ip(ip, port));
                Ok(self.literal_decision(ip, matched, addresses))
            }
        }
    }

    fn literal_decision(
        &self,
        ip: IpAddr,
        (decision, local): (NetworkDecision, bool),
        mut addresses: impl Iterator<Item = IpAddr>,
    ) -> NetworkDecision {
        if !decision.is_allowed() {
            return decision;
        }
        if addresses.any(|resolved| resolved != ip)
            || (!local
                && self.local_network_access == LocalNetworkAccess::Deny
                && is_non_public_ip(ip))
        {
            NetworkDecision::Deny
        } else {
            NetworkDecision::Allow
        }
    }

    fn resolved_decision(
        &self,
        normalized_domain: &str,
        port: Option<u16>,
        resolved_ips: impl ExactSizeIterator<Item = IpAddr>,
    ) -> Result<NetworkDecision, PolicyError> {
        let (decision, local) = self.match_domain(normalized_domain, port);
        if !decision.is_allowed() {
            return Ok(decision);
        }

        if let Some(literal) = parse_ip_literal(normalized_domain) {
            return Ok(self.literal_decision(literal, (decision, local), resolved_ips));
        }

        let explicit_localhost_allow = normalized_domain == "localhost" && local;
        if normalized_domain == "localhost"
            && self.local_network_access == LocalNetworkAccess::Deny
            && !explicit_localhost_allow
        {
            return Ok(NetworkDecision::Deny);
        }
        if resolved_ips.len() == 0 {
            return Ok(NetworkDecision::Deny);
        }
        for ip in resolved_ips {
            if self.domains.denies_address(ip, port)
                || (self.local_network_access == LocalNetworkAccess::Deny
                    && is_non_public_ip(ip)
                    && !(explicit_localhost_allow && ip.is_loopback()))
            {
                return Ok(NetworkDecision::Deny);
            }
        }
        Ok(NetworkDecision::Allow)
    }

    /// Evaluates a Unix socket path against the complete network policy.
    ///
    /// The path is validated even when enforcement is external so malformed
    /// input cannot be mistaken for a successful handoff.
    pub fn decision_for_unix_socket(&self, path: &Path) -> Result<NetworkDecision, PolicyError> {
        PathSelector::absolute(path.to_path_buf())?;
        if self.mode == NetworkMode::External {
            return Ok(NetworkDecision::ExternallyEnforced);
        }
        if self.unix_socket_mode == UnixSocketMode::Disabled
            || (self.mode == NetworkMode::Disabled
                && self.unix_socket_mode != UnixSocketMode::Restricted)
        {
            return Ok(NetworkDecision::Deny);
        }
        let mut result = None;
        for rule in &self.unix_sockets {
            if paths_equal(path, rule.path()) {
                result = Some(match (result, rule.access()) {
                    (Some(DomainAccess::Deny), _) | (_, DomainAccess::Deny) => DomainAccess::Deny,
                    _ => DomainAccess::Allow,
                });
            }
        }
        let decision = match self.unix_socket_mode {
            UnixSocketMode::Disabled => NetworkDecision::Deny,
            UnixSocketMode::Enabled => {
                if matches!(result, Some(DomainAccess::Deny)) {
                    NetworkDecision::Deny
                } else {
                    NetworkDecision::Allow
                }
            }
            UnixSocketMode::Restricted => {
                if matches!(result, Some(DomainAccess::Allow)) {
                    NetworkDecision::Allow
                } else {
                    NetworkDecision::Deny
                }
            }
        };
        Ok(decision)
    }
}
