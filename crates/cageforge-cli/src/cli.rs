// SPDX-License-Identifier: Apache-2.0

//! Clap representation of the small public CLI surface.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};

/// Cageforge command-line sandbox launcher.
#[derive(Debug, Parser)]
#[command(
    name = "cageforge-cli",
    version,
    about = "Run a program in a sandbox with read-only workspace access and no network by default",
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
    /// Run a program under the selected policy.
    #[command(group(launch_input()), after_help = launch_help("run"),
        override_usage = "cageforge-cli run [OPTIONS] -- PROGRAM [ARGS...]\n       cageforge-cli run --config PATH [--profile NAME] [-- PROGRAM [ARGS...]]")]
    Run(RunArgs),
    /// Check sandbox support for a policy without launching.
    #[command(group(launch_input()), after_help = launch_help("check"),
        override_usage = "cageforge-cli check [OPTIONS] -- PROGRAM [ARGS...]\n       cageforge-cli check (--config PATH | --preset NAME) [-- PROGRAM [ARGS...]]",
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Check(RunArgs),
    /// Show where the rules come from and what they allow.
    #[command(after_help = launch_help("explain"),
        override_usage = "cageforge-cli explain [OPTIONS] [-- PROGRAM [ARGS...]]",
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Explain(RunArgs),
    /// Check the native backend and host prerequisites.
    #[command(
        after_help = "Try: cageforge-cli doctor\nOptional features matter only when a profile requests them."
    )]
    Doctor,
    /// List, inspect or export built-in profiles.
    #[command(
        subcommand,
        after_help = "Try: cageforge-cli profile list\nFor a file profile, use cageforge-cli explain --config sandbox.toml --profile NAME."
    )]
    Profile(ProfileCommand),
    /// Print the JSON schema for Cageforge TOML profiles.
    #[command(
        after_help = "Try: cageforge-cli schema\nUse the schema to check TOML field names and types."
    )]
    Schema,
    /// Read the offline manual for this operating system.
    #[command(
        after_help = "Try: cageforge-cli manual\nUse --format man for a section 1 manual page."
    )]
    Manual {
        /// Select text for a terminal or man for a section 1 manual page.
        #[arg(long, value_enum, default_value_t = ManualFormat::Text)]
        format: ManualFormat,
    },
    /// Inspect and revoke host-owned persistent permission grants.
    #[command(
        subcommand,
        after_help = "Try: cageforge-cli permissions list\nUse `permissions revoke-all --yes` to remove all persistent approvals."
    )]
    Permissions(PermissionsCommand),
    /// Provision, inspect, or remove the Windows-native Cageforge setup.
    #[cfg(target_os = "windows")]
    #[command(
        subcommand,
        after_help = "Try: cageforge-cli setup status\nRun setup install before your first launch."
    )]
    Setup(SetupCommand),
}

/// Built-in profile operations. These never load a project configuration.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List available profiles.
    #[command(after_help = "Try: cageforge-cli profile list")]
    List,
    /// Describe a built-in profile and its rules.
    #[command(
        after_help = "Try: cageforge-cli profile show read-only\nUse profile list to see the built-in names."
    )]
    Show {
        /// Built-in name.
        name: String,
    },
    /// Write a standalone TOML document to stdout.
    #[command(
        after_help = "Try: cageforge-cli profile export read-only\nSave the output to a new TOML file to customize it."
    )]
    Export {
        /// Built-in name.
        name: String,
    },
}

/// Persistent permission-store management operations.
#[derive(Debug, Subcommand)]
pub enum PermissionsCommand {
    /// List one page of safe grant summaries.
    #[command(after_help = "Try: cageforge-cli permissions list --page-size 10")]
    List(PermissionsListArgs),
    /// Revoke one grant for future launches.
    #[command(
        after_help = "Use permissions list to find the grant ID.\nThen use cageforge-cli permissions revoke --id GRANT_ID."
    )]
    Revoke(PermissionsRevokeArgs),
    /// Revoke every grant while retaining the store file.
    #[command(
        after_help = "Review permissions list first. Removing every approval requires --yes."
    )]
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
    #[command(after_help = "Usage: cageforge-cli setup install")]
    Install,
    /// Report whether the persistent Windows setup is ready.
    #[command(after_help = "Usage: cageforge-cli setup status")]
    Status,
    /// Remove Cageforge-owned Windows setup objects after all children stop.
    #[command(after_help = "Usage: cageforge-cli setup uninstall")]
    Uninstall,
}

/// Arguments for one sandbox instance.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Load a trusted TOML file. All permissions come from this file.
    #[arg(
        long,
        env = "CAGEFORGE_CONFIG",
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub config: Option<PathBuf>,

    /// Select a named profile from the file.
    #[arg(long, requires = "config", value_name = "NAME")]
    pub profile: Option<String>,

    /// Choose a built-in policy (default read-only).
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
        help = "Put -- before the program and its arguments. No shell is started"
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

    format!(
        include_str!("../assets/after-help.txt"),
        setup_example = setup_example,
        setup_note = setup_note,
        example = example_command(),
    )
}

fn launch_input() -> clap::ArgGroup {
    clap::ArgGroup::new("input")
        .args(["config", "preset", "command"])
        .multiple(true)
        .required(true)
}

pub(crate) fn example_command() -> &'static str {
    #[cfg(target_os = "windows")]
    return r"cageforge-cli run --windows-os-pipes -- C:\Windows\System32\cmd.exe /d /c echo hello";
    #[cfg(not(target_os = "windows"))]
    "cageforge-cli run -- echo hello"
}

fn launch_help(action: &str) -> String {
    let example = match action {
        "run" => example_command(),
        "check" => "cageforge-cli check --preset read-only",
        _ => "cageforge-cli explain --config sandbox.toml",
    };
    let note = if action == "run" {
        "With approval.mode = \"preflight\", review the request before launch."
    } else {
        "This command never runs the program or grants approval."
    };
    format!(
        include_str!("../assets/launch-help.txt"),
        action = action,
        example = example,
        note = note
    )
}

/// Use only recognized command names and static examples from the help tree.
/// Partial matches are for guidance only. Never execute them or print their values.
pub(crate) fn usage_text(report: &cageforge::DiagnosticReport, arguments: &[OsString]) -> String {
    format!(
        "[{}] {}\n\n{}",
        report.code,
        report.message,
        usage_guide(arguments)
    )
}

fn usage_guide(arguments: &[OsString]) -> String {
    let mut root = Cli::command().ignore_errors(true);
    let partial = root.try_get_matches_from_mut(arguments);
    let mut command = &root;
    let mut path = String::from("cageforge-cli");
    if let Ok(matches) = partial {
        let mut current = &matches;
        while let Some((name, next)) = current.subcommand() {
            let Some(child) = command.find_subcommand(name) else {
                break;
            };
            command = child;
            path.push(' ');
            path.push_str(child.get_name());
            current = next;
        }
    }
    if path == "cageforge-cli" {
        return "Try: cageforge-cli profile list\nSee cageforge-cli --help for all commands."
            .into();
    }
    let mut guide = match command.get_name() {
        "run" | "check" | "explain" => format!(
            "Use --config for a file, or -- before a program.\n  {path} --config sandbox.toml\n  {path} -- PROGRAM [ARGS...]\nFor built-in policies, see cageforge-cli profile list."
        ),
        _ => command
            .get_after_help()
            .map(ToString::to_string)
            .unwrap_or_default(),
    };
    if !guide.is_empty() {
        guide.push('\n');
    }
    guide.push_str(&format!("See {path} --help for options."));
    guide
}
