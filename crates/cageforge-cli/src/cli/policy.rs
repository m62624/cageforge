// SPDX-License-Identifier: Apache-2.0

//! The options in this group describe a single base policy. Keep requests,
//! backend selection, helpers and host diagnostics outside it.
//! Each group gets its own clap parser. One large generated function
//! overflows the default Windows main stack in a debug build.

use std::path::PathBuf;

/// Inline policy for `run`, `check` and `explain`. Conflicts with a selected
/// profile even when a supplied value matches the profile's default.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(skip)]
pub struct PolicyArgs {
    /// File and directory rules.
    #[command(flatten)]
    pub files: FileArgs,
    /// IP access and launch budgets.
    #[command(flatten)]
    pub network: NetworkArgs,
    /// Proxy transport settings.
    #[command(flatten)]
    pub gateway: GatewayArgs,
    /// Environment, streams and command timeout.
    #[command(flatten)]
    pub command: CommandArgs,
    /// Approval policy.
    #[command(flatten)]
    pub approval: ApprovalArgs,
    /// Local IPC policy.
    #[command(flatten)]
    pub ipc: IpcArgs,
    /// Private display for this command and its children.
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    pub display: DisplayArgs,
    /// File and directory limits set by the owner.
    #[command(flatten)]
    pub owner_files: OwnerFileArgs,
    /// Network limits set by the owner.
    #[command(flatten)]
    pub owner_network: OwnerNetworkArgs,
    /// Environment limits set by the owner.
    #[command(flatten)]
    pub owner_env: OwnerEnvironmentArgs,
    /// Local IPC limits set by the owner.
    #[command(flatten)]
    pub owner_ipc: OwnerIpcArgs,
}

/// Linux private display options.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_display", multiple = true, conflicts_with = "config")]
pub struct DisplayArgs {
    /// Offer a private display offline (default disabled). Auto lets the client choose.
    #[arg(long, help_heading = "Private display", hide_short_help = true, value_name = "MODE", value_parser = ["disabled", "auto", "x11", "wayland"])]
    pub gui: Option<String>,
}

/// File and directory rules.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_files", multiple = true, conflicts_with = "config")]
pub struct FileArgs {
    /// Select file access (default restricted).
    #[arg(long, help_heading = "Filesystem", hide_short_help = true, value_name = "MODE", value_parser = ["restricted","unrestricted"])]
    pub filesystem_mode: Option<String>,
    /// Select system files (default standard).
    #[arg(long, help_heading = "Filesystem", hide_short_help = true, value_name = "MODE", value_parser = ["standard","minimal","none"], conflicts_with = "system_path")]
    pub system: Option<String>,
    /// Replace system files with absolute read-only paths. Repeat for more paths.
    #[arg(
        long,
        help_heading = "Filesystem",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub system_path: Vec<PathBuf>,
    /// Choose temporary storage (default disabled).
    #[arg(long, help_heading = "Filesystem", value_name = "MODE", value_parser = ["disabled","private"])]
    pub temp: Option<String>,
    /// Read one file or directory. Repeat for more paths.
    #[arg(long, help_heading = "Filesystem", value_name = "PATH")]
    pub read: Vec<PathBuf>,
    /// Read and change one file or directory.
    #[arg(long, help_heading = "Filesystem", value_name = "PATH")]
    pub read_write: Vec<PathBuf>,
    /// Block a path and its descendants.
    #[arg(long, help_heading = "Filesystem", value_name = "PATH")]
    pub deny: Vec<PathBuf>,
    /// Block files matching a quoted glob pattern.
    #[arg(
        long,
        help_heading = "Filesystem",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub deny_glob: Vec<String>,
    /// Handle a missing declared path with error (default) or skip.
    #[arg(long, help_heading = "Filesystem", hide_short_help = true, num_args = 2, value_names = ["PATH","MODE"])]
    pub missing_path: Vec<PathBuf>,
    /// Keep a descendant of a writable directory read-only.
    #[arg(long, help_heading = "Filesystem", hide_short_help = true, num_args = 2, value_names = ["ROOT","SUBPATH"])]
    pub read_only_subpath: Vec<PathBuf>,
    /// Limit the glob scan depth (at least 1).
    #[arg(
        long,
        help_heading = "Filesystem",
        hide_short_help = true,
        value_name = "N"
    )]
    pub glob_scan_max_depth: Option<usize>,
    /// Protect a relative path under every writable root.
    #[arg(
        long,
        help_heading = "Filesystem",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub protect: Vec<PathBuf>,
    /// Allow changes to .git under writable roots. Use only in trusted directories.
    #[arg(long, help_heading = "Filesystem", hide_short_help = true)]
    pub dangerously_allow_git_write: bool,
}

/// IP access and launch budgets.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_network", multiple = true, conflicts_with = "config")]
pub struct NetworkArgs {
    /// Select IP access (default disabled). Enabling alone allows public domains, denies local IPs and keeps Unix sockets off.
    #[arg(long, help_heading = "Network", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","enabled"])]
    pub network_mode: Option<String>,
    /// Choose how to apply domain rules. Use restricted for an allowlist.
    #[arg(long, help_heading = "Network", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","restricted","enabled"])]
    pub domain_mode: Option<String>,
    /// Allow a host, IP or CIDR through the proxy. Repeat for more destinations.
    #[arg(long, help_heading = "Network", value_name = "DEST[:PORT]")]
    pub net: Vec<String>,
    /// Block a host, IP or CIDR. Deny alone keeps IP access off.
    #[arg(long, help_heading = "Network", value_name = "DEST[:PORT]")]
    pub deny_net: Vec<String>,
    /// Control access to local network addresses (default deny).
    #[arg(long, help_heading = "Network", hide_short_help = true, value_name = "MODE", value_parser = ["deny","allow"])]
    pub local_network_access: Option<String>,
    /// Limit total proxy payload bytes for the command tree (at least 1).
    #[arg(
        long,
        help_heading = "Network limits",
        hide_short_help = true,
        value_name = "N"
    )]
    pub network_bytes: Option<u64>,
    /// Limit simultaneous proxy connections for the command tree (at least 1).
    #[arg(
        long,
        help_heading = "Network limits",
        hide_short_help = true,
        value_name = "N"
    )]
    pub network_connections: Option<u32>,
}

/// Proxy transport settings.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_gateway", multiple = true, conflicts_with = "config")]
pub struct GatewayArgs {
    /// Protocol handshake timeout in ms (10000).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub gateway_handshake_timeout_ms: Option<u64>,
    /// DNS lookup timeout in ms (10000).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub gateway_dns_timeout_ms: Option<u64>,
    /// Connection timeout in ms (10000).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub gateway_connect_timeout_ms: Option<u64>,
    /// Response header timeout in ms (30000).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub gateway_response_header_timeout_ms: Option<u64>,
    /// Relay idle timeout in ms (300000).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub gateway_relay_idle_timeout_ms: Option<u64>,
    /// Maximum simultaneous connections to the proxy (128).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "N"
    )]
    pub gateway_max_concurrent_connections: Option<u64>,
    /// Maximum requests on one connection (64).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "N"
    )]
    pub gateway_max_requests_per_connection: Option<u64>,
    /// Maximum addresses per DNS answer (64).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "N"
    )]
    pub gateway_max_resolved_addresses: Option<u64>,
    /// HTTP header limit in bytes (32768, minimum 8192).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "N"
    )]
    pub gateway_http_header_bytes: Option<u64>,
    /// Payload bytes per exchange or tunnel (1073741824 or unlimited).
    #[arg(
        long,
        help_heading = "Proxy gateway",
        hide_short_help = true,
        value_name = "N|unlimited"
    )]
    pub gateway_relay_byte_limit: Option<String>,
}

/// Environment, streams and command timeout.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_command", multiple = true, conflicts_with = "config")]
pub struct CommandArgs {
    /// Choose the inherited environment (default core).
    #[arg(long, help_heading = "Environment", hide_short_help = true, value_name = "MODE", value_parser = ["core","all","none"])]
    pub env_inherit: Option<String>,
    /// Keep only inherited entries matching a pattern.
    #[arg(
        long,
        help_heading = "Environment",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub env_include: Vec<String>,
    /// Exclude inherited entries matching a pattern.
    #[arg(
        long,
        help_heading = "Environment",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub env_exclude: Vec<String>,
    /// Unset one variable by name.
    #[arg(
        long,
        help_heading = "Environment",
        hide_short_help = true,
        value_name = "NAME"
    )]
    pub env_remove: Vec<String>,
    /// Set one variable for the command. Repeat for more variables.
    #[arg(long, help_heading = "Environment", value_name = "NAME=VALUE")]
    pub env: Vec<String>,
    /// Set the working directory without granting access.
    #[arg(long, help_heading = "Command", value_name = "PATH")]
    pub cwd: Option<PathBuf>,
    /// Choose the command timeout policy (default backend-default).
    #[arg(long, help_heading = "Command", hide_short_help = true, value_name = "MODE", value_parser = ["backend-default","limit","disabled"])]
    pub timeout_mode: Option<String>,
    /// Limit execution time in milliseconds (at least 1).
    #[arg(long, help_heading = "Command", value_name = "MS")]
    pub timeout_ms: Option<u64>,
    /// Route standard input (default inherit).
    #[arg(long, help_heading = "Standard streams", hide_short_help = true, value_name = "MODE", value_parser = ["inherit","null","pipe"])]
    pub stdin: Option<String>,
    /// Route standard output (default inherit).
    #[arg(long, help_heading = "Standard streams", hide_short_help = true, value_name = "MODE", value_parser = ["inherit","null","pipe"])]
    pub stdout: Option<String>,
    /// Route standard error output (default inherit).
    #[arg(long, help_heading = "Standard streams", hide_short_help = true, value_name = "MODE", value_parser = ["inherit","null","pipe"])]
    pub stderr: Option<String>,
}

/// Approval policy.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_approval", multiple = true, conflicts_with = "config")]
pub struct ApprovalArgs {
    /// Require approval for the command, extra permissions or both (default disabled).
    #[arg(long, help_heading = "Approval", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","preflight","on-demand","preflight-and-on-demand"])]
    pub approval_mode: Option<String>,
    /// Time to answer in ms (default 10000). A timeout denies the request.
    #[arg(
        long,
        help_heading = "Approval",
        hide_short_help = true,
        value_name = "MS"
    )]
    pub approval_timeout_ms: Option<u64>,
    /// Limit how long a decision can be reused (default session).
    #[arg(long, help_heading = "Approval", hide_short_help = true, value_name = "MODE", value_parser = ["launch","session","persistent"])]
    pub approval_persistence: Option<String>,
}

/// Local IPC policy.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_ipc", multiple = true, conflicts_with = "config")]
pub struct IpcArgs {
    /// Select pathname socket access (default disabled).
    #[arg(long, help_heading = "Local IPC", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","restricted","enabled"])]
    pub unix_socket_mode: Option<String>,
    /// Allow one socket in the network policy.
    #[arg(
        long,
        help_heading = "Local IPC",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub allow_unix_socket: Vec<PathBuf>,
    /// Block one socket in the network policy.
    #[arg(
        long,
        help_heading = "Local IPC",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub deny_unix_socket: Vec<PathBuf>,
    /// Allow one exact local IPC socket.
    #[arg(
        long,
        help_heading = "Local IPC",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ipc_unix_socket: Vec<PathBuf>,
    /// Delegate pathname sockets to Windows without changing IP access.
    #[cfg(target_os = "windows")]
    #[arg(
        long,
        help_heading = "Local IPC",
        hide_short_help = true,
        conflicts_with = "unix_socket_mode"
    )]
    pub windows_os_sockets: bool,
    /// Delegate named pipes to the Windows token and pipe ACLs.
    #[cfg(target_os = "windows")]
    #[arg(long, help_heading = "Local IPC")]
    pub windows_os_pipes: bool,
}

/// File and directory limits set by the owner.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_owner_files", multiple = true, conflicts_with = "config")]
pub struct OwnerFileArgs {
    /// Limit the command to the listed paths. An empty list grants no project paths.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["restricted"])]
    pub ceiling_filesystem_mode: Option<String>,
    /// Limit system paths to the selected set.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["standard","minimal","none"], conflicts_with = "ceiling_system_path")]
    pub ceiling_system: Option<String>,
    /// Owner rule. Replace system files with absolute read-only paths. Repeat for more paths.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_system_path: Vec<PathBuf>,
    /// Limit temporary storage.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","private"])]
    pub ceiling_temp: Option<String>,
    /// Limit a file or directory to read access.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_read: Vec<PathBuf>,
    /// Permit up to read and write access to this path.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_read_write: Vec<PathBuf>,
    /// Forbid this path and its descendants even after approval.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_deny: Vec<PathBuf>,
    /// Owner rule. Block files matching a quoted glob pattern.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub ceiling_deny_glob: Vec<String>,
    /// Owner rule. Handle a missing declared path with error (default) or skip.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, num_args = 2, value_names = ["PATH","MODE"])]
    pub ceiling_missing_path: Vec<PathBuf>,
    /// Owner rule. Keep a descendant of a writable directory read-only.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, num_args = 2, value_names = ["ROOT","SUBPATH"])]
    pub ceiling_read_only_subpath: Vec<PathBuf>,
    /// Owner rule. Limit the glob scan depth (at least 1).
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "N"
    )]
    pub ceiling_glob_scan_max_depth: Option<usize>,
    /// Owner rule. Protect a relative path under every writable root.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_protect: Vec<PathBuf>,
    /// Allow the profile to opt into .git writes under writable roots.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "BOOL", action = clap::ArgAction::Set)]
    pub ceiling_dangerously_allow_git_write: Option<bool>,
}

/// Network limits set by the owner.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(
    id = "inline_owner_network",
    multiple = true,
    conflicts_with = "config"
)]
pub struct OwnerNetworkArgs {
    /// Require offline execution with disabled, or limit IP access with enabled.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","enabled"])]
    pub ceiling_network_mode: Option<String>,
    /// Limit domain access.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","restricted","enabled"])]
    pub ceiling_domain_mode: Option<String>,
    /// Limit access to a host, IP or CIDR and an optional port or port range.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "DEST[:PORT]"
    )]
    pub ceiling_net: Vec<String>,
    /// Forbid a host, IP or CIDR even after approval.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "DEST[:PORT]"
    )]
    pub ceiling_deny_net: Vec<String>,
    /// Limit access to local addresses.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["deny","allow"])]
    pub ceiling_local_network_access: Option<String>,
    /// Set the maximum total proxy payload in bytes.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "N"
    )]
    pub ceiling_network_bytes: Option<u64>,
    /// Set the maximum number of simultaneous proxy connections.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "N"
    )]
    pub ceiling_network_connections: Option<u32>,
}

/// Environment limits set by the owner.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_owner_env", multiple = true, conflicts_with = "config")]
pub struct OwnerEnvironmentArgs {
    /// Set the maximum inherited environment.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["core","all","none"])]
    pub ceiling_env_inherit: Option<String>,
    /// Owner rule. Keep only inherited entries matching a pattern.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub ceiling_env_include: Vec<String>,
    /// Owner rule. Exclude inherited entries matching a pattern.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATTERN"
    )]
    pub ceiling_env_exclude: Vec<String>,
    /// Owner rule. Unset one variable by name.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "NAME"
    )]
    pub ceiling_env_remove: Vec<String>,
}

/// Local IPC limits set by the owner.
#[derive(Debug, Default, PartialEq, Eq, clap::Args)]
#[group(id = "inline_owner_ipc", multiple = true, conflicts_with = "config")]
pub struct OwnerIpcArgs {
    /// Limit pathname socket access.
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["disabled","restricted","enabled"])]
    pub ceiling_unix_socket_mode: Option<String>,
    /// Owner rule. Allow one socket in the network policy.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_allow_unix_socket: Vec<PathBuf>,
    /// Owner rule. Block one socket in the network policy.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_deny_unix_socket: Vec<PathBuf>,
    /// Owner rule. Allow one exact local IPC socket.
    #[arg(
        long,
        help_heading = "Owner limits",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub ceiling_ipc_unix_socket: Vec<PathBuf>,
    /// Limit Windows named pipe access.
    #[cfg(target_os = "windows")]
    #[arg(long, help_heading = "Owner limits", hide_short_help = true, value_name = "MODE", value_parser = ["strict","os-policy"])]
    pub ceiling_windows_pipe_mode: Option<String>,
}
