// SPDX-License-Identifier: Apache-2.0

//! Clap representation of the small public CLI surface.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Cageforge command-line sandbox launcher.
#[derive(Debug, Parser)]
#[command(
    name = "cageforge-cli",
    version,
    about = "Run an explicit command inside a Cageforge OS sandbox",
    after_help = after_help(),
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Report as human or json.
    #[arg(long, global = true, value_enum, hide_possible_values = true, value_name = "FORMAT", default_value_t = DiagnosticFormat::Human)]
    pub diagnostic_format: DiagnosticFormat,
    /// Trace failures (compact) or all events (full).
    #[arg(long, global = true, value_enum, num_args = 0..=1, require_equals = true, default_missing_value = "compact", value_name = "MODE", hide_possible_values = true)]
    pub diagnostic_trace: Option<TraceDetail>,
    /// Write reports to a new file instead of stderr.
    #[arg(long, global = true, value_name = "PATH")]
    pub diagnostic_file: Option<PathBuf>,
    /// Append live events as JSON Lines.
    #[arg(long, global = true, value_name = "PATH")]
    pub diagnostic_log: Option<PathBuf>,
    /// Color (auto, always or never).
    #[arg(long, global = true, value_enum, hide_possible_values = true, default_value_t = ColorMode::Auto)]
    pub color: ColorMode,
    #[command(subcommand)]
    /// The operation to perform.
    pub command: Command,
}

/// Supported CLI operations.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a program with a built-in or trusted TOML profile.
    Run(RunArgs),
    /// Validate a profile and native preparation without running the program.
    Check(RunArgs),
    /// Show the selected command and resolved permissions without launching.
    Explain(RunArgs),
    /// Check the native backend and host prerequisites.
    Doctor,
    /// List, inspect or export built-in profiles.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Print the JSON schema for Cageforge TOML profiles.
    Schema,
    /// Read the offline manual for this operating system.
    Manual {
        /// Select text for a terminal or man for a section 1 manual page.
        #[arg(long, value_enum, default_value_t = ManualFormat::Text)]
        format: ManualFormat,
    },
    /// Inspect and revoke host-owned persistent permission grants.
    #[command(subcommand)]
    Permissions(PermissionsCommand),
    /// Provision, inspect, or remove the Windows-native Cageforge setup.
    #[cfg(target_os = "windows")]
    #[command(subcommand)]
    Setup(SetupCommand),
}

/// Built-in profile operations. These never load a project configuration.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List available profiles.
    List,
    /// Describe a built-in profile and its rules.
    Show {
        /// Built-in name.
        name: String,
    },
    /// Write a standalone TOML document to stdout.
    Export {
        /// Built-in name.
        name: String,
    },
}

/// Persistent permission-store management operations.
#[derive(Debug, Subcommand)]
pub enum PermissionsCommand {
    /// List one page of safe grant summaries.
    List(PermissionsListArgs),
    /// Revoke one grant for future launches.
    Revoke(PermissionsRevokeArgs),
    /// Revoke every grant while retaining the store file.
    RevokeAll(PermissionsRevokeAllArgs),
}

/// Output format for the offline command reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ManualFormat {
    /// Plain text for terminals and pagers.
    Text,
    /// Roff source for the man formatter.
    Man,
}

/// Detail level for human-readable CLI traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TraceDetail {
    /// Show a short stage chain when Cageforge reports a failure.
    Compact,
    /// Show the complete recorded lifecycle for every outcome.
    Full,
}

/// Presentation of Cageforge-owned failures on standard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DiagnosticFormat {
    /// Concise diagnostic with source context.
    Human,
    /// One machine-readable JSON object.
    Json,
}

/// Color policy for Cageforge-owned terminal messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorMode {
    /// Color supported terminals, respecting NO_COLOR.
    Auto,
    /// Force colors in human-readable terminal messages.
    Always,
    /// Do not emit colors.
    Never,
}

/// Arguments for one persistent-grant page.
#[derive(Debug, clap::Args)]
pub struct PermissionsListArgs {
    /// Use an absolute path to override the per-user grant store.
    #[arg(long, value_name = "PATH")]
    pub permission_store: Option<PathBuf>,
    /// Number of summaries to return, from 1 through 1000.
    #[arg(long, default_value_t = 50, value_name = "COUNT")]
    pub page_size: usize,
    /// Opaque cursor printed by the preceding page.
    #[arg(long, value_name = "TOKEN")]
    pub cursor: Option<String>,
}

/// Arguments for one persistent-grant revoke operation.
#[derive(Debug, clap::Args)]
pub struct PermissionsRevokeArgs {
    /// Use an absolute path to override the per-user grant store.
    #[arg(long, value_name = "PATH")]
    pub permission_store: Option<PathBuf>,
    /// Stable 64-character hexadecimal grant ID.
    #[arg(long, value_name = "GRANT_ID")]
    pub id: String,
}

/// Arguments for the explicit all-grants revoke operation.
#[derive(Debug, clap::Args)]
pub struct PermissionsRevokeAllArgs {
    /// Use an absolute path to override the per-user grant store.
    #[arg(long, value_name = "PATH")]
    pub permission_store: Option<PathBuf>,
    /// Required confirmation for removing every saved approval.
    #[arg(long)]
    pub yes: bool,
}

/// Windows-native setup operations.
#[cfg(target_os = "windows")]
#[derive(Debug, Eq, PartialEq, Subcommand)]
pub enum SetupCommand {
    /// Create or reconcile the persistent elevated Windows setup.
    Install,
    /// Report whether the persistent Windows setup is ready.
    Status,
    /// Remove Cageforge-owned Windows setup objects after all children stop.
    Uninstall,
}

/// Arguments for one sandbox instance.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// TOML file that defines the sandbox policy.
    #[arg(
        long,
        env = "CAGEFORGE_CONFIG",
        hide_env_values = true,
        value_name = "PATH",
        required_unless_present_any = ["command", "preset"]
    )]
    pub config: Option<PathBuf>,

    /// Select a named profile from the file.
    #[arg(long, requires = "config", value_name = "NAME")]
    pub profile: Option<String>,

    /// Use a built-in policy (default read-only).
    #[arg(long, conflicts_with = "config", value_name = "NAME")]
    pub preset: Option<String>,

    /// Grant read access to a path under a built-in policy.
    #[arg(long, conflicts_with = "config", value_name = "PATH")]
    pub read: Vec<PathBuf>,

    /// Grant write access to a path under a built-in policy.
    #[arg(long, conflicts_with = "config", value_name = "PATH")]
    pub write: Vec<PathBuf>,

    /// Allow an outbound domain pattern through the gateway.
    #[arg(long, conflicts_with = "config", value_name = "HOST[:PORT]")]
    pub net: Vec<String>,

    /// Set one variable in a built-in profile.
    #[arg(long, conflicts_with = "config", value_name = "NAME=VALUE")]
    pub env: Vec<String>,

    /// Delegate named pipes to the Windows token and pipe ACLs.
    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with = "config")]
    pub windows_os_pipes: bool,

    /// Delegate pathname sockets to Windows for networked commands.
    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with = "config", requires = "net")]
    pub windows_os_sockets: bool,

    /// Approve without prompting. Use only from a trusted host.
    #[arg(long)]
    pub approve: bool,

    /// Grant store (defaults to the current user's state directory).
    #[arg(long, value_name = "PATH")]
    pub permission_store: Option<PathBuf>,

    /// Program and native argv values after `--`. Shell syntax is not
    /// interpreted; use an explicit shell executable when one is intended.
    #[arg(
        last = true,
        value_name = "PROGRAM [ARGS...]",
        help = "Pass argv after -- without shell parsing"
    )]
    pub command: Vec<OsString>,
}

fn after_help() -> String {
    #[cfg(target_os = "windows")]
    let (setup_example, setup_note) = (
        "  cageforge-cli setup status\n",
        "On Windows, run `cageforge-cli setup install` once before the first `run`. It may request UAC and keeps the setup for later launches.\n\n",
    );
    #[cfg(not(target_os = "windows"))]
    let (setup_example, setup_note) = ("", "");

    let coverage = cageforge::TraceBackend::current()
        .map(cageforge::TraceBackend::coverage_hint)
        .unwrap_or_default();

    format!(
        r#"Examples:
  cageforge-cli run --config sandbox.toml -- cargo test
  cageforge-cli profile list
{setup_example}  cageforge-cli permissions list

{setup_note}With approval.mode = "preflight", review the request before launch.
Use `permissions revoke-all --yes` to remove all persistent approvals.

{coverage}"#
    )
}
