// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use cageforge_backend_api::{
    BackendCapabilities, BackendCapability, BackendContractError, BackendIdentity, BackendRequest,
    SandboxBackend,
};
use cageforge_command::{CommandRequest, CommandSpec, EnvironmentSpec, StdioMode, StdioSpec};
use cageforge_policy::{
    Access, ConnectionAuthorization, DomainAccess, DomainMode, FilesystemDecision, FilesystemMode,
    FilesystemPolicy, FilesystemRule, NetworkDecision, NetworkMode, NetworkPolicy,
    PathResolutionContext, PathSelector, ResolvedNetworkTarget, UnixSocketMode,
};
use cageforge_policy_compose::{
    CompositionError, CompositionRequest, CoreEnvironment, EnvironmentInput, PolicyCeiling, compose,
};
use pretty_assertions::assert_eq;
use std::sync::{OnceLock, RwLock};

struct TestBackend {
    capabilities: BackendCapabilities,
}

struct InstanceBackend {
    capabilities: BackendCapabilities,
    identity: BackendIdentity,
}

struct MutableBackend {
    capabilities: RwLock<BackendCapabilities>,
    identity: BackendIdentity,
}

impl SandboxBackend for TestBackend {
    fn identity(&self) -> &BackendIdentity {
        static IDENTITY: OnceLock<BackendIdentity> = OnceLock::new();
        IDENTITY.get_or_init(BackendIdentity::new)
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.clone()
    }
}

impl InstanceBackend {
    fn new(capabilities: BackendCapabilities) -> Self {
        Self {
            capabilities,
            identity: BackendIdentity::new(),
        }
    }
}

impl SandboxBackend for InstanceBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.clone()
    }
}

impl MutableBackend {
    fn new(capabilities: BackendCapabilities) -> Self {
        Self {
            capabilities: RwLock::new(capabilities),
            identity: BackendIdentity::new(),
        }
    }
}

impl SandboxBackend for MutableBackend {
    fn identity(&self) -> &BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.read().unwrap().clone()
    }
}

#[cfg(windows)]
fn native_path(path: &str) -> PathBuf {
    let suffix = path.strip_prefix('/').unwrap_or(path).replace('/', "\\");
    PathBuf::from(format!(r"C:\{suffix}"))
}

#[cfg(not(windows))]
fn native_path(path: &str) -> PathBuf {
    PathBuf::from(path)
}

fn native_path_string(path: &str) -> String {
    native_path(path).to_string_lossy().into_owned()
}

fn effective_request() -> (CommandRequest, cageforge_policy_compose::EffectiveSandbox) {
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
            .with_read_only_subpath(PathSelector::workspace("secrets").unwrap())
            .unwrap(),
        FilesystemRule::workspace_glob("**/*.secret", Access::Deny).unwrap(),
    ])
    .with_glob_scan_max_depth(std::num::NonZeroUsize::new(8).unwrap())
    .unwrap();
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_unix_socket_mode(UnixSocketMode::Restricted)
        .with_domain("example.com", DomainAccess::Allow)
        .unwrap()
        .with_unix_socket(native_path("/run/example.sock"), DomainAccess::Allow)
        .unwrap();
    let requested = cageforge_policy::SandboxPolicy::new(filesystem, network);
    let command_environment = EnvironmentSpec::inherit_core()
        .with_exclude_pattern("SECRET_*")
        .unwrap()
        .with_var("MODE", "test")
        .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_working_directory(native_path("/workspace"))
        .unwrap()
        .with_environment(command_environment.clone())
        .with_stdio(StdioSpec::new(
            StdioMode::Inherit,
            StdioMode::Null,
            StdioMode::Pipe,
        ))
        .with_timeout(Duration::from_secs(5));
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        EnvironmentSpec::inherit_all(),
    );
    let effective = compose(
        CompositionRequest::new(&requested, &command_environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    (command, effective)
}

fn all_capabilities() -> BackendCapabilities {
    BackendCapabilities::from_capabilities([
        BackendCapability::CommandExecution,
        BackendCapability::WorkingDirectory,
        BackendCapability::StdioInherit,
        BackendCapability::StdioNull,
        BackendCapability::StdioPipe,
        BackendCapability::TimeoutLimit,
        BackendCapability::FilesystemRestricted,
        BackendCapability::FilesystemUnrestricted,
        BackendCapability::FilesystemScopes,
        BackendCapability::FilesystemAbsoluteScopes,
        BackendCapability::FilesystemWorkspaceScopes,
        BackendCapability::FilesystemRootScopes,
        BackendCapability::FilesystemRuntimeScopes,
        BackendCapability::FilesystemTmpdirScopes,
        BackendCapability::FilesystemConventionalTemporaryScopes,
        BackendCapability::FilesystemGlobs,
        BackendCapability::FilesystemGlobScanDepth,
        BackendCapability::FilesystemReadOnlySubpaths,
        BackendCapability::FilesystemMissingPathBehavior,
        BackendCapability::FilesystemProtectedPaths,
        BackendCapability::NetworkEnabled,
        BackendCapability::NetworkLocalAddressRestrictions,
        BackendCapability::NetworkResolvedTargets,
        BackendCapability::NetworkDomainRules,
        BackendCapability::LinuxPrivateDisplay,
        BackendCapability::NetworkLocalIpcIsolation,
        BackendCapability::NetworkLocalIpcRules,
        BackendCapability::NetworkLocalIpcDenyRules,
        BackendCapability::EnvironmentCore,
        BackendCapability::EnvironmentFilters,
        BackendCapability::EnvironmentOverrides,
    ])
}

fn workspace_context() -> PathResolutionContext {
    PathResolutionContext::new()
        .with_workspace_root(native_path("/workspace"))
        .expect("valid workspace root")
        .with_current_directory(native_path("/workspace"))
        .expect("valid current directory")
}

fn workspace_context_without_current_directory() -> PathResolutionContext {
    PathResolutionContext::new()
        .with_workspace_root(native_path("/workspace"))
        .expect("valid workspace root")
}

#[test]
fn prepares_a_composed_request_without_launching() {
    let (command, sandbox) = effective_request();
    let request = BackendRequest::new(&command, &sandbox);
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let prepared = request.prepare_for(&backend, &workspace_context()).unwrap();

    assert_eq!(prepared.command_spec(&backend).unwrap(), command.command());
    assert_eq!(prepared.sandbox(&backend).unwrap(), &sandbox);
}

#[test]
fn prepared_request_exposes_complete_native_lowering_inputs() {
    let (command, sandbox) = effective_request();
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();

    let filesystem_layers: Vec<_> = prepared
        .filesystem_lowering(&backend)
        .unwrap()
        .layers()
        .collect();
    assert_eq!(filesystem_layers.len(), 2);
    assert!(filesystem_layers.iter().any(|layer| {
        layer
            .entries()
            .iter()
            .any(|rule| rule.access() == Access::ReadWrite)
    }));
    assert!(filesystem_layers.iter().any(|layer| {
        layer
            .protected_relative_paths()
            .iter()
            .any(|path| path == Path::new(".git"))
    }));
    assert_eq!(
        prepared
            .filesystem_lowering(&backend)
            .unwrap()
            .glob_scan_max_depth(),
        std::num::NonZeroUsize::new(8)
    );

    let network_layers: Vec<_> = prepared
        .network_lowering(&backend)
        .unwrap()
        .layers()
        .collect();
    assert_eq!(network_layers.len(), 2);
    assert!(
        network_layers
            .iter()
            .any(|layer| !layer.domains().is_empty())
    );
    assert!(
        network_layers
            .iter()
            .any(|layer| !layer.unix_sockets().is_empty())
    );
}

#[test]
fn prepared_working_directory_is_checked_independently_of_runtime_context_base() {
    let (command, sandbox) = effective_request();
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let base = PathResolutionContext::new()
        .with_workspace_root(native_path("/workspace"))
        .unwrap()
        .with_current_directory(native_path("/outside"))
        .unwrap();
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &base)
        .unwrap();

    assert_eq!(
        prepared.working_directory(&backend).unwrap(),
        native_path("/workspace").as_path()
    );
    assert_eq!(
        prepared.path_context(&backend).unwrap().workspace_roots(),
        &[native_path("/workspace")]
    );
}

#[test]
fn prepared_request_rejects_a_different_backend_instance() {
    let (command, sandbox) = effective_request();
    let backend = InstanceBackend::new(all_capabilities());
    let unrelated_backend = InstanceBackend::new(all_capabilities());
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();

    assert_eq!(
        prepared.command_spec(&unrelated_backend).unwrap_err(),
        BackendContractError::BackendIdentityMismatch
    );
    assert_eq!(
        prepared
            .filesystem_lowering(&unrelated_backend)
            .unwrap_err(),
        BackendContractError::BackendIdentityMismatch
    );
    assert_eq!(
        prepared.network_lowering(&unrelated_backend).unwrap_err(),
        BackendContractError::BackendIdentityMismatch
    );
    assert_eq!(prepared.command_spec(&backend).unwrap(), command.command());
}

#[test]
fn prepared_request_rejects_capability_changes_after_preflight() {
    let (command, sandbox) = effective_request();
    let backend = MutableBackend::new(all_capabilities());
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();

    *backend.capabilities.write().unwrap() = BackendCapabilities::new();

    assert_eq!(
        prepared.command_spec(&backend).unwrap_err(),
        BackendContractError::BackendCapabilitiesMismatch
    );
}

#[test]
fn reports_the_first_missing_capability_deterministically() {
    let (command, sandbox) = effective_request();
    let backend = TestBackend {
        capabilities: BackendCapabilities::from_capabilities([BackendCapability::CommandExecution]),
    };
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap_err();

    assert_eq!(
        error,
        BackendContractError::UnsupportedCapability {
            capability: BackendCapability::WorkingDirectory,
        }
    );
    assert_eq!(
        error.to_string(),
        "backend cannot safely enforce required capability: working-directory resolution"
    );
}

#[test]
fn every_capability_has_a_human_readable_description() {
    let mut labels = std::collections::BTreeSet::new();
    for capability in [
        BackendCapability::CommandExecution,
        BackendCapability::WorkingDirectory,
        BackendCapability::StdioInherit,
        BackendCapability::StdioNull,
        BackendCapability::StdioPipe,
        BackendCapability::TimeoutBackendDefault,
        BackendCapability::TimeoutLimit,
        BackendCapability::TimeoutDisabled,
        BackendCapability::FilesystemRestricted,
        BackendCapability::FilesystemUnrestricted,
        BackendCapability::FilesystemExternal,
        BackendCapability::FilesystemScopes,
        BackendCapability::FilesystemAbsoluteScopes,
        BackendCapability::FilesystemWorkspaceScopes,
        BackendCapability::FilesystemRootScopes,
        BackendCapability::FilesystemRuntimeScopes,
        BackendCapability::FilesystemTmpdirScopes,
        BackendCapability::FilesystemConventionalTemporaryScopes,
        BackendCapability::FilesystemGlobs,
        BackendCapability::FilesystemGlobScanDepth,
        BackendCapability::FilesystemReadOnlySubpaths,
        BackendCapability::FilesystemMissingPathBehavior,
        BackendCapability::FilesystemProtectedPaths,
        BackendCapability::NetworkDisabled,
        BackendCapability::NetworkEnabled,
        BackendCapability::NetworkExternal,
        BackendCapability::NetworkDomainRules,
        BackendCapability::NetworkLocalAddressRestrictions,
        BackendCapability::NetworkResolvedTargets,
        BackendCapability::LinuxPrivateDisplay,
        BackendCapability::NetworkLocalIpcIsolation,
        BackendCapability::NetworkLocalIpcRules,
        BackendCapability::NetworkLocalIpcDenyRules,
        BackendCapability::NetworkWindowsNamedPipeRules,
        BackendCapability::NetworkWindowsNamedPipeOsPolicy,
        BackendCapability::EnvironmentAll,
        BackendCapability::EnvironmentCore,
        BackendCapability::EnvironmentNone,
        BackendCapability::EnvironmentFilters,
        BackendCapability::EnvironmentOverrides,
    ] {
        assert!(!capability.to_string().is_empty());
        assert!(labels.insert(capability.diagnostic_name()));
        use cageforge_backend_api::BackendDiagnostic;
        let error = BackendContractError::UnsupportedCapability { capability };
        let report = error.diagnostic_report();
        assert_eq!(report.code, "backend_unsupported_capability");
        assert_eq!(
            report.resource.unwrap().value.as_deref(),
            Some(capability.diagnostic_name())
        );
    }
}

#[test]
fn required_capabilities_are_stable_and_complete_for_the_fixture() {
    let (command, sandbox) = effective_request();
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert_eq!(
        required.iter().copied().collect::<Vec<_>>(),
        vec![
            BackendCapability::CommandExecution,
            BackendCapability::WorkingDirectory,
            BackendCapability::StdioInherit,
            BackendCapability::StdioNull,
            BackendCapability::StdioPipe,
            BackendCapability::TimeoutLimit,
            BackendCapability::FilesystemRestricted,
            BackendCapability::FilesystemScopes,
            BackendCapability::FilesystemWorkspaceScopes,
            BackendCapability::FilesystemGlobs,
            BackendCapability::FilesystemGlobScanDepth,
            BackendCapability::FilesystemReadOnlySubpaths,
            BackendCapability::FilesystemMissingPathBehavior,
            BackendCapability::FilesystemProtectedPaths,
            BackendCapability::NetworkEnabled,
            BackendCapability::NetworkDomainRules,
            BackendCapability::NetworkLocalAddressRestrictions,
            BackendCapability::NetworkResolvedTargets,
            BackendCapability::NetworkLocalIpcRules,
            BackendCapability::EnvironmentCore,
            BackendCapability::EnvironmentFilters,
            BackendCapability::EnvironmentOverrides,
        ]
    );
}

#[test]
fn required_capabilities_follow_effective_modes_not_broad_inputs() {
    let (command, sandbox) = effective_request();
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(!required.supports(BackendCapability::FilesystemUnrestricted));
    assert!(required.supports(BackendCapability::FilesystemRestricted));

    let backend = TestBackend {
        capabilities: required.clone(),
    };
    BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();
}

#[test]
fn required_capabilities_cover_unrestricted_default_modes() {
    let requested = cageforge_policy::SandboxPolicy::full_access();
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::TimeoutBackendDefault));
    assert!(required.supports(BackendCapability::FilesystemUnrestricted));
    assert!(required.supports(BackendCapability::NetworkEnabled));
    assert!(!required.supports(BackendCapability::NetworkLocalAddressRestrictions));
    assert!(!required.supports(BackendCapability::NetworkResolvedTargets));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcIsolation));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcDenyRules));
    assert!(required.supports(BackendCapability::EnvironmentAll));

    let collected: BackendCapabilities = required.iter().copied().collect();
    assert_eq!(collected, required);
}

#[test]
fn enabled_network_socket_restrictions_require_socket_capability() {
    let requested = cageforge_policy::SandboxPolicy::new(
        FilesystemPolicy::unrestricted(),
        NetworkPolicy::enabled().with_unix_socket_mode(UnixSocketMode::Disabled),
    );
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::NetworkLocalIpcIsolation));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcDenyRules));
}

#[test]
fn empty_unix_socket_allowlist_requires_isolation_not_per_path_rules() {
    let requested = cageforge_policy::SandboxPolicy::new(
        FilesystemPolicy::unrestricted(),
        NetworkPolicy::enabled()
            .with_unix_socket_mode(UnixSocketMode::Restricted)
            .with_unix_socket(native_path("/tmp/denied.sock"), DomainAccess::Deny)
            .unwrap(),
    );
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::NetworkLocalIpcIsolation));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcDenyRules));
}

#[test]
fn enabled_explicit_socket_denials_require_the_deny_capability() {
    let requested = cageforge_policy::SandboxPolicy::new(
        FilesystemPolicy::unrestricted(),
        NetworkPolicy::enabled()
            .with_unix_socket_mode(UnixSocketMode::Enabled)
            .with_unix_socket(native_path("/tmp/denied.sock"), DomainAccess::Deny)
            .unwrap(),
    );
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    assert!(required.supports(BackendCapability::NetworkLocalIpcDenyRules));
}

#[test]
fn enabled_explicit_socket_allows_do_not_change_the_default_capability() {
    let requested = cageforge_policy::SandboxPolicy::new(
        FilesystemPolicy::unrestricted(),
        NetworkPolicy::enabled()
            .with_unix_socket_mode(UnixSocketMode::Enabled)
            .with_unix_socket(native_path("/tmp/allowed.sock"), DomainAccess::Allow)
            .unwrap(),
    );
    let environment = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    assert!(!required.supports(BackendCapability::NetworkLocalIpcDenyRules));
}

#[test]
fn required_capabilities_cover_disabled_and_empty_environment_modes() {
    let requested = cageforge_policy::SandboxPolicy::read_only();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap()).disable_timeout();
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::TimeoutDisabled));
    assert!(required.supports(BackendCapability::NetworkDisabled));
    assert!(required.supports(BackendCapability::EnvironmentNone));
    assert!(!required.supports(BackendCapability::NetworkResolvedTargets));
}

#[test]
fn required_capabilities_cover_external_enforcement_modes() {
    let requested = cageforge_policy::SandboxPolicy::new(
        cageforge_policy::FilesystemPolicy::external(),
        cageforge_policy::NetworkPolicy::external(),
    );
    let environment = EnvironmentSpec::empty();
    let owner = cageforge_policy_compose::ExternalOwner::new();
    let ceiling = PolicyCeiling::new(requested.clone(), environment.clone())
        .with_external_owner(owner.clone());
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_external_owner(owner)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap());
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::FilesystemExternal));
    assert!(required.supports(BackendCapability::FilesystemScopes));
    assert!(required.supports(BackendCapability::NetworkExternal));
    assert!(required.supports(BackendCapability::EnvironmentNone));
    assert!(!required.supports(BackendCapability::FilesystemRestricted));
    assert!(!required.supports(BackendCapability::NetworkResolvedTargets));
}

#[test]
fn workspace_globs_require_workspace_scope_support() {
    let filesystem =
        FilesystemPolicy::restricted([
            FilesystemRule::workspace_glob("secrets/**", Access::Deny).unwrap()
        ]);
    let requested = cageforge_policy::SandboxPolicy::new(
        filesystem,
        cageforge_policy::NetworkPolicy::disabled(),
    );
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    assert!(required.supports(BackendCapability::FilesystemGlobs));
    assert!(required.supports(BackendCapability::FilesystemScopes));
    assert!(required.supports(BackendCapability::FilesystemGlobScanDepth));

    let capabilities = required
        .iter()
        .copied()
        .filter(|capability| *capability != BackendCapability::FilesystemScopes)
        .collect();
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(&TestBackend { capabilities }, &workspace_context())
        .unwrap_err();
    assert_eq!(
        error,
        BackendContractError::UnsupportedCapability {
            capability: BackendCapability::FilesystemScopes,
        }
    );
}

#[test]
fn every_filesystem_scope_kind_requires_its_own_capability() {
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(
            PathSelector::absolute(native_path("/workspace")).unwrap(),
            Access::ReadWrite,
        )
        .with_read_only_subpath(PathSelector::root())
        .unwrap(),
        FilesystemRule::new(PathSelector::workspace_root(), Access::ReadWrite)
            .with_read_only_subpath(PathSelector::runtime())
            .unwrap(),
        FilesystemRule::new(PathSelector::tmpdir(), Access::ReadWrite)
            .with_read_only_subpath(PathSelector::slash_tmp())
            .unwrap(),
        FilesystemRule::absolute_glob(native_path_string("/outside/*.secret"), Access::Deny)
            .unwrap(),
    ]);
    let requested = cageforge_policy::SandboxPolicy::new(
        filesystem,
        cageforge_policy::NetworkPolicy::disabled(),
    );
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    for capability in [
        BackendCapability::FilesystemAbsoluteScopes,
        BackendCapability::FilesystemWorkspaceScopes,
        BackendCapability::FilesystemRootScopes,
        BackendCapability::FilesystemRuntimeScopes,
        BackendCapability::FilesystemTmpdirScopes,
        BackendCapability::FilesystemConventionalTemporaryScopes,
    ] {
        let capabilities = required
            .iter()
            .copied()
            .filter(|required| *required != capability)
            .collect();
        assert_eq!(
            BackendRequest::new(&command, &sandbox)
                .prepare_for(&TestBackend { capabilities }, &workspace_context())
                .unwrap_err(),
            BackendContractError::UnsupportedCapability { capability }
        );
    }
}

#[test]
fn all_filesystem_and_network_ownership_modes_have_exact_capabilities() {
    let environment = EnvironmentSpec::empty();
    let filesystem_modes = [
        (FilesystemMode::Restricted, FilesystemMode::Restricted),
        (FilesystemMode::Restricted, FilesystemMode::Unrestricted),
        (FilesystemMode::Unrestricted, FilesystemMode::Restricted),
        (FilesystemMode::Unrestricted, FilesystemMode::Unrestricted),
        (FilesystemMode::External, FilesystemMode::External),
    ];
    for filesystem_pair in filesystem_modes {
        for network_modes in [
            (NetworkMode::Disabled, NetworkMode::Disabled),
            (NetworkMode::Disabled, NetworkMode::Enabled),
            (NetworkMode::Enabled, NetworkMode::Disabled),
            (NetworkMode::Enabled, NetworkMode::Enabled),
            (NetworkMode::External, NetworkMode::External),
        ] {
            let (requested_filesystem_mode, ceiling_filesystem_mode) = filesystem_pair;
            let (requested_network_mode, ceiling_network_mode) = network_modes;
            let requested = cageforge_policy::SandboxPolicy::new(
                match requested_filesystem_mode {
                    FilesystemMode::Restricted => FilesystemPolicy::restricted([]),
                    FilesystemMode::Unrestricted => FilesystemPolicy::unrestricted(),
                    FilesystemMode::External => FilesystemPolicy::external(),
                },
                match requested_network_mode {
                    NetworkMode::Disabled => NetworkPolicy::disabled(),
                    NetworkMode::Enabled => NetworkPolicy::enabled(),
                    NetworkMode::External => NetworkPolicy::external(),
                },
            );
            let ceiling_policy = cageforge_policy::SandboxPolicy::new(
                match ceiling_filesystem_mode {
                    FilesystemMode::Restricted => FilesystemPolicy::restricted([]),
                    FilesystemMode::Unrestricted => FilesystemPolicy::unrestricted(),
                    FilesystemMode::External => FilesystemPolicy::external(),
                },
                match ceiling_network_mode {
                    NetworkMode::Disabled => NetworkPolicy::disabled(),
                    NetworkMode::Enabled => NetworkPolicy::enabled(),
                    NetworkMode::External => NetworkPolicy::external(),
                },
            );
            let external_owner = (requested_filesystem_mode == FilesystemMode::External
                || requested_network_mode == NetworkMode::External)
                .then(cageforge_policy_compose::ExternalOwner::new);
            let mut ceiling = PolicyCeiling::new(ceiling_policy, environment.clone());
            if let Some(owner) = &external_owner {
                ceiling = ceiling.with_external_owner(owner.clone());
            }
            let mut composition = CompositionRequest::new(&requested, &environment, &ceiling);
            if let Some(owner) = external_owner {
                composition = composition.with_external_owner(owner);
            }
            let sandbox = compose(composition).unwrap();
            let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
                .with_environment(environment.clone());
            let required = BackendRequest::new(&command, &sandbox).required_capabilities();

            let effective_filesystem_mode =
                match (requested_filesystem_mode, ceiling_filesystem_mode) {
                    (FilesystemMode::External, FilesystemMode::External) => {
                        FilesystemMode::External
                    }
                    (FilesystemMode::Restricted, _) | (_, FilesystemMode::Restricted) => {
                        FilesystemMode::Restricted
                    }
                    (FilesystemMode::Unrestricted, FilesystemMode::Unrestricted) => {
                        FilesystemMode::Unrestricted
                    }
                    (FilesystemMode::External, _) | (_, FilesystemMode::External) => {
                        unreachable!("test matrix contains only valid ownership combinations")
                    }
                };
            let effective_network_mode = match (requested_network_mode, ceiling_network_mode) {
                (NetworkMode::External, NetworkMode::External) => NetworkMode::External,
                (NetworkMode::Disabled, _) | (_, NetworkMode::Disabled) => NetworkMode::Disabled,
                (NetworkMode::Enabled, NetworkMode::Enabled) => NetworkMode::Enabled,
                (NetworkMode::External, _) | (_, NetworkMode::External) => {
                    unreachable!("test matrix contains only valid ownership combinations")
                }
            };
            let filesystem_capability = match effective_filesystem_mode {
                FilesystemMode::Restricted => BackendCapability::FilesystemRestricted,
                FilesystemMode::Unrestricted => BackendCapability::FilesystemUnrestricted,
                FilesystemMode::External => BackendCapability::FilesystemExternal,
            };
            let network_capability = match effective_network_mode {
                NetworkMode::Disabled => BackendCapability::NetworkDisabled,
                NetworkMode::Enabled => BackendCapability::NetworkEnabled,
                NetworkMode::External => BackendCapability::NetworkExternal,
            };
            let mut expected = BackendCapabilities::from_capabilities([
                BackendCapability::CommandExecution,
                BackendCapability::WorkingDirectory,
                BackendCapability::StdioNull,
                BackendCapability::StdioPipe,
                BackendCapability::TimeoutBackendDefault,
                filesystem_capability,
                network_capability,
                BackendCapability::EnvironmentNone,
            ]);
            if effective_filesystem_mode == FilesystemMode::Restricted {
                expected = expected.with(BackendCapability::FilesystemProtectedPaths);
            }
            if effective_network_mode == NetworkMode::Enabled {
                expected = expected
                    .with(BackendCapability::NetworkLocalAddressRestrictions)
                    .with(BackendCapability::NetworkResolvedTargets)
                    .with(BackendCapability::NetworkLocalIpcIsolation);
            }

            assert_eq!(
                required, expected,
                "{requested_filesystem_mode:?}/{ceiling_filesystem_mode:?} + \
                 {requested_network_mode:?}/{ceiling_network_mode:?}"
            );
        }
    }
}

#[test]
fn prepared_request_narrows_paths_and_applies_backend_selected_environment() {
    let (command, sandbox) = effective_request();
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let base = PathResolutionContext::new()
        .with_workspace_root(native_path("/workspace"))
        .unwrap()
        .with_workspace_root(native_path("/outside"))
        .unwrap()
        .with_current_directory(native_path("/workspace"))
        .unwrap();
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &base)
        .unwrap();

    assert_eq!(
        prepared.path_context(&backend).unwrap().workspace_roots(),
        &[native_path("/workspace")]
    );
    assert_eq!(
        prepared
            .filesystem_access_for_path(&backend, native_path("/workspace/.git/config").as_path())
            .unwrap(),
        FilesystemDecision::Read
    );
    assert_eq!(
        prepared
            .filesystem_access_for(&backend, &PathSelector::workspace_root())
            .unwrap(),
        FilesystemDecision::Write
    );

    let public_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let target = ResolvedNetworkTarget::new("example.com", [public_address]).unwrap();
    assert_eq!(
        prepared
            .network_decision_for_domain_with_resolved_ips(
                &backend,
                "example.com",
                &[public_address.ip()],
            )
            .unwrap(),
        NetworkDecision::Allow
    );
    assert!(matches!(
        prepared
            .authorize_connection(&backend, &target, public_address)
            .unwrap(),
        ConnectionAuthorization::Allowed(_)
    ));
    assert_eq!(
        prepared
            .authorize_connection(
                &backend,
                &target,
                SocketAddr::new(public_address.ip(), 8443),
            )
            .unwrap(),
        ConnectionAuthorization::Denied
    );
    assert_eq!(
        prepared
            .network_decision_for_unix_socket(&backend, native_path("/run/example.sock").as_path(),)
            .unwrap(),
        NetworkDecision::Allow
    );

    let core = CoreEnvironment::from_selected([
        ("PATH".into(), "/bin".into()),
        ("SECRET_TOKEN".into(), "hidden".into()),
    ])
    .expect("valid core environment");
    let environment = prepared
        .apply_environment(&backend, EnvironmentInput::core(core))
        .unwrap();
    assert_eq!(
        environment,
        std::collections::BTreeMap::from([
            ("MODE".into(), "test".into()),
            ("PATH".into(), "/bin".into()),
        ])
    );
}

#[test]
fn preflight_rejects_a_working_directory_outside_the_effective_filesystem() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_working_directory(native_path("/outside"))
        .unwrap()
        .with_environment(environment)
        .with_timeout(Duration::from_secs(1));
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(
            &TestBackend {
                capabilities: all_capabilities()
                    .with(BackendCapability::NetworkDisabled)
                    .with(BackendCapability::EnvironmentNone),
            },
            &workspace_context(),
        )
        .unwrap_err();

    assert_eq!(
        error,
        BackendContractError::WorkingDirectoryDenied {
            path: native_path("/outside"),
        }
    );
}

#[test]
fn preflight_resolves_and_checks_a_relative_working_directory() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_working_directory("src/./nested")
        .unwrap()
        .with_environment(environment)
        .with_timeout(Duration::from_secs(1));
    let base = workspace_context()
        .with_current_directory(native_path("/workspace"))
        .unwrap();
    let backend = TestBackend {
        capabilities: all_capabilities()
            .with(BackendCapability::NetworkDisabled)
            .with(BackendCapability::EnvironmentNone),
    };
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &base)
        .unwrap();

    assert_eq!(
        prepared.working_directory(&backend).unwrap(),
        native_path("/workspace/src/nested").as_path()
    );
}

#[test]
fn preflight_rejects_relative_working_directory_without_runtime_base() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_working_directory("src")
        .unwrap()
        .with_environment(environment)
        .with_timeout(Duration::from_secs(1));
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(
            &TestBackend {
                capabilities: all_capabilities()
                    .with(BackendCapability::NetworkDisabled)
                    .with(BackendCapability::EnvironmentNone),
            },
            &workspace_context_without_current_directory(),
        )
        .unwrap_err();

    assert_eq!(
        error,
        BackendContractError::WorkingDirectoryResolution {
            path: PathBuf::from("src"),
        }
    );
}

#[test]
fn preflight_rejects_an_implicit_working_directory_without_runtime_base() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_environment(environment)
        .with_timeout(Duration::from_secs(1));
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(
            &TestBackend {
                capabilities: all_capabilities()
                    .with(BackendCapability::NetworkDisabled)
                    .with(BackendCapability::EnvironmentNone),
            },
            &workspace_context_without_current_directory(),
        )
        .unwrap_err();

    assert_eq!(error, BackendContractError::MissingRuntimeCurrentDirectory);
}

#[test]
fn preflight_checks_and_returns_an_implicit_working_directory() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    );
    let sandbox = compose(
        CompositionRequest::new(&requested, &environment, &ceiling)
            .with_workspace_roots([native_path("/workspace")])
            .unwrap(),
    )
    .unwrap();
    let command = CommandRequest::new(CommandSpec::new("tool").unwrap())
        .with_environment(environment)
        .with_timeout(Duration::from_secs(1));
    let backend = TestBackend {
        capabilities: all_capabilities()
            .with(BackendCapability::NetworkDisabled)
            .with(BackendCapability::EnvironmentNone),
    };
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();

    assert_eq!(
        prepared.working_directory(&backend).unwrap(),
        native_path("/workspace").as_path()
    );
}

#[test]
fn symbolic_filesystem_queries_cannot_restore_workspace_roots_outside_the_ceiling() {
    let requested = cageforge_policy::SandboxPolicy::workspace();
    let environment = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(
        cageforge_policy::SandboxPolicy::full_access(),
        environment.clone(),
    )
    .with_workspace_roots([native_path("/allowed")])
    .unwrap();
    let sandbox = compose(CompositionRequest::new(&requested, &environment, &ceiling)).unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(environment);
    let capabilities = BackendRequest::new(&command, &sandbox).required_capabilities();
    let backend = TestBackend {
        capabilities: capabilities.clone(),
    };
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(
            &backend,
            &PathResolutionContext::new()
                .with_root(native_path("/"))
                .unwrap()
                .with_current_directory(native_path("/outside"))
                .unwrap(),
        )
        .unwrap();

    assert!(
        prepared
            .path_context(&backend)
            .unwrap()
            .workspace_roots()
            .is_empty()
    );
    assert_eq!(
        prepared
            .filesystem_access_for(&backend, &PathSelector::workspace_root())
            .unwrap(),
        FilesystemDecision::Deny
    );
}

#[test]
fn prepared_request_rejects_a_broader_environment_base() {
    let (command, sandbox) = effective_request();
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap();

    let error = prepared
        .apply_environment(
            &backend,
            EnvironmentInput::all([("PATH".into(), "/bin".into())])
                .expect("valid environment input"),
        )
        .unwrap_err();
    assert_eq!(
        error,
        BackendContractError::EnvironmentPreparation {
            source: CompositionError::EnvironmentBaseTooPermissive {
                required: cageforge_command::EnvironmentBase::Core,
                supplied: cageforge_command::EnvironmentBase::All,
            },
        }
    );
}

#[test]
fn prepared_request_reports_typed_policy_evaluation_errors() {
    let (command, sandbox) = effective_request();
    let prepared = BackendRequest::new(&command, &sandbox)
        .prepare_for(
            &TestBackend {
                capabilities: all_capabilities(),
            },
            &workspace_context(),
        )
        .unwrap();

    let error = prepared
        .filesystem_access_for_path(
            &TestBackend {
                capabilities: all_capabilities(),
            },
            std::path::Path::new("relative"),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        BackendContractError::FilesystemEvaluation {
            source: CompositionError::PolicyEvaluation { .. }
        }
    ));
}

#[test]
fn local_address_and_missing_path_capabilities_are_required() {
    let (command, sandbox) = effective_request();
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    for missing in [
        BackendCapability::FilesystemMissingPathBehavior,
        BackendCapability::NetworkLocalAddressRestrictions,
    ] {
        let capabilities = required
            .iter()
            .copied()
            .filter(|capability| *capability != missing)
            .collect();
        let backend = TestBackend { capabilities };
        let error = BackendRequest::new(&command, &sandbox)
            .prepare_for(&backend, &workspace_context())
            .unwrap_err();
        assert_eq!(
            error,
            BackendContractError::UnsupportedCapability {
                capability: missing
            }
        );
    }
}

#[test]
fn every_derived_capability_is_a_hard_preflight_requirement() {
    let (command, sandbox) = effective_request();
    let required = BackendRequest::new(&command, &sandbox).required_capabilities();

    for missing in required.iter().copied() {
        let capabilities = required
            .iter()
            .copied()
            .filter(|capability| *capability != missing)
            .collect();
        let backend = TestBackend { capabilities };
        let error = BackendRequest::new(&command, &sandbox)
            .prepare_for(&backend, &workspace_context())
            .unwrap_err();
        assert_eq!(
            error,
            BackendContractError::UnsupportedCapability {
                capability: missing
            }
        );
    }
}

#[test]
fn rejects_a_command_with_a_different_environment_specification() {
    let (command, sandbox) = effective_request();
    let command = command.with_environment(EnvironmentSpec::empty());
    let backend = TestBackend {
        capabilities: all_capabilities(),
    };
    let error = BackendRequest::new(&command, &sandbox)
        .prepare_for(&backend, &workspace_context())
        .unwrap_err();

    assert_eq!(error, BackendContractError::CommandEnvironmentMismatch);
}

#[test]
fn capability_sets_are_deterministic_and_composable() {
    let capabilities = BackendCapabilities::new()
        .with(BackendCapability::StdioPipe)
        .with(BackendCapability::CommandExecution)
        .with(BackendCapability::StdioPipe);

    assert!(capabilities.supports(BackendCapability::CommandExecution));
    assert!(capabilities.supports(BackendCapability::StdioPipe));
    assert_eq!(
        capabilities.iter().copied().collect::<Vec<_>>(),
        vec![
            BackendCapability::CommandExecution,
            BackendCapability::StdioPipe
        ]
    );
}

#[test]
fn portable_diagnostic_escapes_terminal_controls_and_omits_unknown_context() {
    use cageforge_backend_api::{DiagnosticCategory, DiagnosticReport, DiagnosticStage};
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::Configuration,
        "invalid_input",
        DiagnosticStage::ConfigLoad,
        "The supplied input is invalid.",
    );
    report.config_path = Some("path\nwith\u{1b}control".to_owned());
    let rendered = report.render_human();
    assert!(rendered.contains(r"path\nwith\u{1b}control"));
    assert!(!rendered.contains('\u{1b}'));
    let json: serde_json::Value = serde_json::from_str(&report.to_json().unwrap()).unwrap();
    assert_eq!(json["config_path"], "path\nwith\u{1b}control");
    assert!(json.get("location").is_none());
}

#[test]
fn native_fact_namespaces_and_unsigned_statuses_are_distinct() {
    use cageforge_backend_api::{
        DiagnosticCategory, DiagnosticDecisionSource, DiagnosticReport, DiagnosticStage,
        NativeDiagnosticFact,
    };
    let mut report = DiagnosticReport::new(
        DiagnosticCategory::Launch,
        "launch_failed",
        DiagnosticStage::Spawn,
        "An operating-system operation failed; the authorization cause is unknown.",
    );
    report.decision_source = Some(DiagnosticDecisionSource::Os);
    report.operation = Some("create_process".to_owned());
    report.native = vec![
        NativeDiagnosticFact::Errno { code: 5, api: None },
        NativeDiagnosticFact::Win32 { code: 5, api: None },
        NativeDiagnosticFact::NtStatus {
            code: 0xC000_0001,
            api: None,
        },
        NativeDiagnosticFact::Hresult {
            code: 0x8000_4005,
            api: None,
        },
        NativeDiagnosticFact::Signal { code: 5 },
        NativeDiagnosticFact::NetApi { code: 5 },
        NativeDiagnosticFact::Unclassified { code: 5 },
        NativeDiagnosticFact::ProcessExit { code: 0xC000_0005 },
    ];
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["native"][0]["domain"], "errno");
    assert_eq!(json["native"][1]["domain"], "win32");
    assert_eq!(json["native"][2]["domain"], "ntstatus");
    assert_eq!(json["native"][2]["code"], 0xC000_0001u32);
    assert_eq!(json["native"][3]["domain"], "hresult");
    assert_eq!(json["native"][3]["code"], 0x8000_4005u32);
    assert_eq!(json["native"][4]["domain"], "signal");
    assert_eq!(json["native"][5]["domain"], "net_api");
    assert_eq!(json["native"][6]["domain"], "unclassified");
    assert_eq!(json["native"][7]["domain"], "process_exit");
    assert_eq!(json["native"][7]["code"], 0xC000_0005u32);
    assert!(json["native"][0].get("api").is_none());
    let human = report.render_human();
    assert!(human.contains("native: errno 5"));
    assert!(human.contains("native: Win32 5"));
    assert!(human.contains("native: NTSTATUS 0xC0000001"));
    assert!(human.contains("native: HRESULT 0x80004005"));
    assert!(human.contains("native: signal 5"));
    assert!(human.contains("native: NetAPI 5"));
    assert!(human.contains("native: status (unknown namespace) 0x00000005"));
    assert!(human.contains("native: process exit code 0xC0000005"));
}

#[test]
fn private_temp_requires_a_bound_writable_selector_and_overrides_host_values() {
    use cageforge_policy::{SandboxPolicy, Temp};
    let directory = native_path("/scratch/one");
    let backend = TestBackend {
        capabilities: all_capabilities()
            .with(BackendCapability::NetworkDisabled)
            .with(BackendCapability::TimeoutBackendDefault),
    };
    let context = PathResolutionContext::new()
        .with_temp(Temp::Private)
        .with_current_directory(native_path("/work"))
        .unwrap();
    let env = EnvironmentSpec::inherit_core()
        .with_var("TEMP", "host-value")
        .unwrap();
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(env.clone());
    for access in [Access::ReadWrite, Access::Read, Access::Deny] {
        let policy = SandboxPolicy::new(
            FilesystemPolicy::restricted([
                FilesystemRule::new(
                    PathSelector::absolute(native_path("/work")).unwrap(),
                    Access::Read,
                ),
                FilesystemRule::new(PathSelector::tmpdir(), access),
            ]),
            NetworkPolicy::disabled(),
        );
        let ceiling = PolicyCeiling::new(policy.clone(), env.clone());
        let effective = compose(CompositionRequest::new(&policy, &env, &ceiling)).unwrap();
        let request = BackendRequest::new(&command, &effective);
        for capability in request.required_capabilities().iter() {
            assert!(backend.capabilities.supports(*capability), "{capability:?}");
        }
        assert!(matches!(
            request.prepare_for(&backend, &context),
            Err(BackendContractError::InvalidRuntimeContext { .. })
        ));
        let bound = context.clone().with_tmpdir(directory.clone()).unwrap();
        let result = request.prepare_for(&backend, &bound);
        if access != Access::ReadWrite {
            assert!(matches!(
                result,
                Err(BackendContractError::InvalidRuntimeContext { .. })
            ));
            continue;
        }
        let prepared = result.unwrap();
        let input = CoreEnvironment::from_selected([("TMP".into(), "host-value".into())]).unwrap();
        let vars = prepared
            .apply_environment(&backend, EnvironmentInput::core(input))
            .unwrap();
        for name in ["TEMP", "TMP", "TMPDIR"] {
            assert_eq!(
                vars[std::ffi::OsStr::new(name)].as_os_str(),
                directory.as_os_str()
            );
        }
        for other in [native_path("/scratch"), native_path("/scratch/two")] {
            assert_eq!(
                prepared
                    .filesystem_access_for_path(&backend, &other)
                    .unwrap(),
                FilesystemDecision::Deny
            );
        }
    }
}

#[test]
fn a_private_display_requires_explicit_backend_support_even_under_a_full_ceiling() {
    use cageforge_policy::{LinuxGuiMode, SandboxPolicy};
    let env = EnvironmentSpec::inherit_all();
    let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), env.clone());
    let command =
        CommandRequest::new(CommandSpec::new("tool").unwrap()).with_environment(env.clone());
    for mode in [
        LinuxGuiMode::Disabled,
        LinuxGuiMode::Auto,
        LinuxGuiMode::X11,
        LinuxGuiMode::Wayland,
    ] {
        let policy = SandboxPolicy::read_only().with_linux_gui(mode);
        let effective = compose(CompositionRequest::new(&policy, &env, &ceiling)).unwrap();
        assert_eq!(effective.linux_gui(), mode);
        assert_eq!(
            effective
                .with_environment(&EnvironmentSpec::inherit_core())
                .linux_gui(),
            mode
        );
        let request = BackendRequest::new(&command, &effective);
        let required = request.required_capabilities();
        assert_eq!(
            required.supports(BackendCapability::LinuxPrivateDisplay),
            mode != LinuxGuiMode::Disabled
        );
        assert!(required.supports(BackendCapability::NetworkDisabled));
        assert!(!required.supports(BackendCapability::NetworkLocalIpcRules));
    }
}
