// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use crate::BackendCapability;

impl BackendCapability {
    /// Stable wire name used in portable diagnostics. Each newly added
    /// capability must receive an explicit label before the crate compiles.
    pub const fn diagnostic_name(self) -> &'static str {
        match self {
            Self::CommandExecution => "command_execution",
            Self::WorkingDirectory => "working_directory",
            Self::StdioInherit => "stdio_inherit",
            Self::StdioNull => "stdio_null",
            Self::StdioPipe => "stdio_pipe",
            Self::TimeoutBackendDefault => "timeout_backend_default",
            Self::TimeoutLimit => "timeout_limit",
            Self::TimeoutDisabled => "timeout_disabled",
            Self::FilesystemRestricted => "filesystem_restricted",
            Self::FilesystemUnrestricted => "filesystem_unrestricted",
            Self::FilesystemExternal => "filesystem_external",
            Self::FilesystemScopes => "filesystem_scopes",
            Self::FilesystemExecutableMapping => "filesystem_executable_mapping",
            Self::FilesystemAbsoluteScopes => "filesystem_absolute_scopes",
            Self::FilesystemWorkspaceScopes => "filesystem_workspace_scopes",
            Self::FilesystemRootScopes => "filesystem_root_scopes",
            Self::FilesystemMinimalScopes => "filesystem_minimal_scopes",
            Self::FilesystemTmpdirScopes => "filesystem_tmpdir_scopes",
            Self::FilesystemConventionalTemporaryScopes => {
                "filesystem_conventional_temporary_scopes"
            }
            Self::FilesystemGlobs => "filesystem_globs",
            Self::FilesystemGlobScanDepth => "filesystem_glob_scan_depth",
            Self::FilesystemReadOnlySubpaths => "filesystem_read_only_subpaths",
            Self::FilesystemMissingPathBehavior => "filesystem_missing_path_behavior",
            Self::FilesystemProtectedPaths => "filesystem_protected_paths",
            Self::NetworkDisabled => "network_disabled",
            Self::NetworkEnabled => "network_enabled",
            Self::NetworkExternal => "network_external",
            Self::NetworkDomainRules => "network_domain_rules",
            Self::NetworkLocalAddressRestrictions => "network_local_address_restrictions",
            Self::NetworkResolvedTargets => "network_resolved_targets",
            Self::NetworkLocalIpcIsolation => "network_local_ipc_isolation",
            Self::NetworkLocalIpcRules => "network_local_ipc_rules",
            Self::NetworkLocalIpcDenyRules => "network_local_ipc_deny_rules",
            Self::NetworkWindowsNamedPipeRules => "network_windows_named_pipe_rules",
            Self::NetworkWindowsNamedPipeOsPolicy => "network_windows_named_pipe_os_policy",
            Self::EnvironmentAll => "environment_all",
            Self::EnvironmentCore => "environment_core",
            Self::EnvironmentNone => "environment_none",
            Self::EnvironmentFilters => "environment_filters",
            Self::EnvironmentOverrides => "environment_overrides",
        }
    }
}

impl fmt::Display for BackendCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let description = match self {
            Self::CommandExecution => "command execution",
            Self::WorkingDirectory => "working-directory resolution",
            Self::StdioInherit => "inherited standard streams",
            Self::StdioNull => "null standard streams",
            Self::StdioPipe => "piped standard streams",
            Self::TimeoutBackendDefault => "backend-default timeout",
            Self::TimeoutLimit => "explicit timeout limits",
            Self::TimeoutDisabled => "disabled automatic timeouts",
            Self::FilesystemRestricted => "restricted filesystem enforcement",
            Self::FilesystemUnrestricted => "unrestricted filesystem execution",
            Self::FilesystemExternal => "external filesystem enforcement",
            Self::FilesystemScopes => "filesystem scope resolution, including workspace roots",
            Self::FilesystemExecutableMapping => "validated executable runtime-root mapping",
            Self::FilesystemAbsoluteScopes => "absolute filesystem scope resolution",
            Self::FilesystemWorkspaceScopes => "workspace-root filesystem scope resolution",
            Self::FilesystemRootScopes => "system-root filesystem scope resolution",
            Self::FilesystemMinimalScopes => "platform-minimal filesystem scope resolution",
            Self::FilesystemTmpdirScopes => "temporary-directory filesystem scope resolution",
            Self::FilesystemConventionalTemporaryScopes => {
                "conventional temporary filesystem scope resolution"
            }
            Self::FilesystemGlobs => "filesystem deny-glob matching",
            Self::FilesystemGlobScanDepth => {
                "filesystem glob scan-depth semantics, including unbounded scans"
            }
            Self::FilesystemReadOnlySubpaths => "filesystem read-only subpaths",
            Self::FilesystemMissingPathBehavior => {
                "filesystem missing-path behavior (error or skip)"
            }
            Self::FilesystemProtectedPaths => "filesystem protected paths such as .git",
            Self::NetworkDisabled => "disabled network enforcement",
            Self::NetworkEnabled => "local network enforcement",
            Self::NetworkExternal => "external network enforcement",
            Self::NetworkDomainRules => "network domain rules",
            Self::NetworkLocalAddressRestrictions => {
                "network non-public and special-purpose address restrictions"
            }
            Self::NetworkResolvedTargets => "exact resolved network targets",
            Self::NetworkLocalIpcIsolation => "pathname local-IPC isolation",
            Self::NetworkLocalIpcRules => "per-path local-IPC allow rules",
            Self::NetworkLocalIpcDenyRules => "explicit local-IPC deny rules",
            Self::NetworkWindowsNamedPipeOsPolicy => "Windows OS-managed named pipes",
            Self::NetworkWindowsNamedPipeRules => "Windows named-pipe local-IPC rules",
            Self::EnvironmentAll => "all inherited environment variables",
            Self::EnvironmentCore => "backend-selected core environment variables",
            Self::EnvironmentNone => "an empty inherited environment",
            Self::EnvironmentFilters => "environment include and exclude filters",
            Self::EnvironmentOverrides => "environment set and remove overrides",
        };
        formatter.write_str(description)
    }
}
