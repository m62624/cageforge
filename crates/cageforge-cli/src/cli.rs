// SPDX-License-Identifier: Apache-2.0

//! Clap representation of the small public CLI surface.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};

use crate::CLI_NAME;

/// Cageforge command-line sandbox launcher.
#[derive(Debug, Parser)]
#[command(
    name = CLI_NAME,
    bin_name = CLI_NAME,
    version,
    about = "Run a program with system files only and no network by default",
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
    /// Legacy Windows ACL warning (auto, always or never).
    #[cfg(target_os = "windows")]
    #[arg(long, global = true, value_enum, value_name = "MODE", hide_possible_values = true,
          env = "CAGEFORGE_ACL_WARNING", hide_env = true, default_value_t = AclWarning::Auto)]
    pub acl_warning: AclWarning,
    #[command(subcommand)]
    /// The operation to perform.
    pub command: Command,
}

/// Read-only inspection. No native setup is required to select a profile.
#[derive(Debug, clap::Args)]
pub struct DoctorArgs {
    /// Inspect a TOML configuration without preparing or launching a command.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Select a named profile inside the configuration.
    #[arg(long, requires = "config")]
    pub profile: Option<String>,
    /// Select the Windows engine to inspect.
    #[cfg(target_os = "windows")]
    #[arg(long,value_parser=["auto","mxc","acl"])]
    pub windows_backend: Option<String>,
}

/// Supported CLI operations.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a program in a separate OneShot sandbox.
    #[command(group(launch_input()), after_help = launch_help("run"),
        override_usage = format!("{CLI_NAME} run [OPTIONS] -- PROGRAM [ARGS...]\n       {CLI_NAME} run (--config PATH | --saved NAME) [--profile NAME] [-- PROGRAM [ARGS...]]"))]
    Run(RunArgs),
    /// Check sandbox support for a policy without launching.
    #[command(group(launch_input()), after_help = launch_help("check"),
        override_usage = format!("{CLI_NAME} check [OPTIONS] -- PROGRAM [ARGS...]\n       {CLI_NAME} check (--config PATH | --saved NAME) [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Check(RunArgs),
    /// Show the selected policy. Omit --profile to also list profiles in the file.
    #[command(after_help = launch_help("explain"),
        override_usage = format!("{CLI_NAME} explain [OPTIONS] [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Explain(RunArgs),
    /// Check the native backend and host prerequisites.
    #[command(
        after_help = format!("Try: {CLI_NAME} doctor\nOptional features matter only when a profile requests them.")
    )]
    Doctor(DoctorArgs),
    /// Show the profile directory, manage saved files or inspect templates.
    #[command(
        after_help = format!("Run {CLI_NAME} profile to locate saved files.\nUse profile list for templates or profile list --saved for saved names.")
    )]
    Profile {
        /// Omit the subcommand to print the directory and common actions.
        #[command(subcommand)]
        command: Option<ProfileCommand>,
    },
    /// Print the JSON schema for Cageforge TOML profiles.
    #[command(
        after_help = format!("Try: {CLI_NAME} schema\nUse the schema to check TOML field names and types.")
    )]
    Schema,
    /// Read the offline manual for this operating system.
    #[command(
        after_help = format!("Try: {CLI_NAME} manual\nUse --format man for a section 1 manual page.")
    )]
    Manual {
        /// Select text for a terminal or man for a section 1 manual page.
        #[arg(long, value_enum, default_value_t = ManualFormat::Text)]
        format: ManualFormat,
    },
    /// Inspect and revoke host-owned persistent permission grants.
    #[command(
        subcommand,
        after_help = format!("Try: {CLI_NAME} permissions list\nUse `permissions revoke-all --yes` to remove all persistent approvals.")
    )]
    Permissions(PermissionsCommand),
    /// Inspect, verify or prepare native sandbox helpers.
    #[command(after_help=format!("Try: {CLI_NAME} helpers status"))]
    Helpers {
        /// Use this absolute directory for this invocation only.
        #[arg(long, global = true, value_name = "PATH")]
        directory: Option<PathBuf>,
        /// Independent SHA-256 pins for a host-built set. Keep outside the cache.
        #[arg(long, global = true, value_name = "PATH")]
        trusted_manifest: Option<PathBuf>,
        /// Defaults to status.
        #[command(subcommand)]
        command: Option<crate::HelpersCommand>,
    },
    /// Manage the protected Windows sandbox installation.
    #[cfg(target_os = "windows")]
    #[command(
        subcommand,
        after_help = format!("Try: {CLI_NAME} setup status\nRun setup install once before your first launch. Repeating it repairs the same installation.")
    )]
    Setup(SetupCommand),
}

/// Built-in policies and explicitly saved user configurations.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List templates or one page of saved names.
    #[command(after_help = format!("Try: {CLI_NAME} profile list --saved --limit 25\nContinue with --after NAME using the last name on the page."))]
    List {
        /// List saved TOML files instead of templates.
        #[arg(long)]
        saved: bool,
        /// Number of saved names to print (1 to 100).
        #[arg(long, requires = "saved", default_value_t = 25, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
        /// Start after this saved name in alphabetical order.
        #[arg(long, requires = "saved", value_name = "NAME")]
        after: Option<String>,
    },
    /// Copy a trusted TOML file into the user profile directory.
    #[command(after_help = format!("Try: {CLI_NAME} profile save sandbox.toml --name work\nChoose another --name to keep both files. Use --replace only to overwrite the saved copy."))]
    Save {
        /// Source file. Its contents are copied, leaving the original in place.
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Saved name without .toml (default: the source file stem).
        #[arg(long)]
        name: Option<String>,
        /// Replace the saved copy after validating the new document.
        #[arg(long)]
        replace: bool,
    },
    /// Describe a configuration template and its rules.
    #[command(
        after_help = format!("Try: {CLI_NAME} profile show read-only\nUse profile list to see the template names.")
    )]
    Show {
        /// Template name.
        name: String,
    },
    /// Write a standalone TOML document to stdout.
    #[command(
        after_help = format!("Try: {CLI_NAME} profile export read-only\nSave the output to a new TOML file to customize it.")
    )]
    Export {
        /// Template name.
        name: String,
    },
}

/// Persistent permission-store management operations.
#[derive(Debug, Subcommand)]
pub enum PermissionsCommand {
    /// List one page of safe grant summaries.
    #[command(after_help = format!("Try: {CLI_NAME} permissions list --page-size 10"))]
    List(PermissionsListArgs),
    /// Revoke one grant for future launches.
    #[command(
        after_help = format!("Use permissions list to find the grant ID.\nThen use {CLI_NAME} permissions revoke --id GRANT_ID.")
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

/// Controls the performance advisory for the legacy Windows backend.
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AclWarning {
    /// Report once per session in a terminal or a structured diagnostic stream.
    Auto,
    /// Show the advisory for each legacy launch.
    Always,
    /// Suppress this performance advisory only.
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
    /// Create or repair this user’s sandbox resources. May request UAC.
    #[command(after_help = format!("Check with {CLI_NAME} setup status. Stop sandboxes before upgrading. No prior uninstall is needed."))]
    Install {
        /// Read a verified pair from this absolute path for this operation only.
        #[arg(long, value_name = "PATH")]
        helpers_dir: Option<PathBuf>,
    },
    /// Check setup without elevation or recovery. Read the state even on success.
    #[command(after_help = format!("Usage: {CLI_NAME} setup status"))]
    Status,
    /// List project IDs and show the size of the permissions database.
    Stats,
    /// Restore project permissions. Keep the Windows installation.
    Prune {
        /// Use a project ID from setup stats.
        #[arg(
            long,
            value_name = "ID",
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        project: Option<String>,
        /// Restore all projects, including imported state.
        #[arg(long)]
        all: bool,
        /// Show the number of planned changes without changing permissions.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove protected resources after stopping sandboxes. Keeps the CLI and cache.
    #[command(after_help = format!("Run before removing the CLI. To clear the cache separately, use {CLI_NAME} helpers remove --yes."))]
    Uninstall {
        /// Read a verified pair from this absolute path for this operation only.
        #[arg(long, value_name = "PATH")]
        helpers_dir: Option<PathBuf>,
    },
}

/// Arguments for one sandbox instance.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Load a trusted TOML file. All permissions come from this file.
    #[arg(
        long,
        env = "CAGEFORGE_CONFIG",
        group = "file",
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub config: Option<PathBuf>,

    /// Load a saved TOML file by name. See profile list --saved.
    #[arg(long, group = "file", conflicts_with = "config", value_name = "NAME")]
    pub saved: Option<String>,

    /// Select a named profile. This overrides default_profile in the TOML file.
    #[arg(long, requires = "file", value_name = "NAME")]
    pub profile: Option<String>,

    /// Select read-only system files. The default is standard.
    #[arg(long, conflicts_with_all = ["file", "system_path"], value_parser=["standard","minimal"])]
    pub system: Option<String>,

    /// Replace the system set with absolute read-only paths. Repeat for more paths.
    #[arg(long, conflicts_with = "file", value_name = "PATH")]
    pub system_path: Vec<PathBuf>,

    /// Use a private temporary directory for this command.
    #[arg(long, conflicts_with = "file", value_parser=["disabled","private"])]
    pub temp: Option<String>,

    /// Choose a Windows engine before checking the policy (auto by default).
    #[cfg(target_os = "windows")]
    #[arg(long,value_parser=["auto","mxc","acl"])]
    pub windows_backend: Option<String>,

    /// Read one file or directory. Repeat for more paths.
    #[arg(long, conflicts_with = "file", value_name = "PATH")]
    pub read: Vec<PathBuf>,

    /// Read and change one file or directory.
    #[arg(long, conflicts_with = "file", value_name = "PATH")]
    pub read_write: Vec<PathBuf>,

    /// Block a file or directory, including its descendants.
    #[arg(long, conflicts_with = "file", value_name = "PATH")]
    pub deny: Vec<PathBuf>,

    /// Allow an outbound domain pattern through the gateway.
    #[arg(long, conflicts_with = "file", value_name = "HOST[:PORT]")]
    pub net: Vec<String>,

    /// Set one variable for the command.
    #[arg(long, conflicts_with = "file", value_name = "NAME=VALUE")]
    pub env: Vec<String>,

    /// Delegate named pipes to the Windows token and pipe ACLs.
    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with = "file")]
    pub windows_os_pipes: bool,

    /// Delegate pathname sockets to Windows, independent of IP access.
    #[cfg(target_os = "windows")]
    #[arg(long, conflicts_with = "file")]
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
        format!("  {CLI_NAME} setup status\n"),
        format!(
            "Run `{CLI_NAME} doctor` to check the Windows backend. ACL and the MXC proxy require `{CLI_NAME} setup install`.\n\n"
        ),
    );
    #[cfg(not(target_os = "windows"))]
    let (setup_example, setup_note) = ("", "");

    format!(
        include_str!("../assets/after-help.txt"),
        cli = CLI_NAME,
        setup_example = setup_example,
        setup_note = setup_note,
        example = example_command(),
    )
}

fn launch_input() -> clap::ArgGroup {
    clap::ArgGroup::new("input")
        .args(["config", "saved", "command"])
        .multiple(true)
        .required(true)
}

pub(crate) fn example_command() -> String {
    #[cfg(target_os = "windows")]
    return format!(
        r"{CLI_NAME} run --windows-os-pipes -- C:\Windows\System32\cmd.exe /d /c echo hello"
    );
    #[cfg(not(target_os = "windows"))]
    format!("{CLI_NAME} run -- echo hello")
}

fn launch_help(action: &str) -> String {
    let example = match action {
        "run" => example_command(),
        "check" => format!("{CLI_NAME} check --config sandbox.toml"),
        _ => format!("{CLI_NAME} explain --config sandbox.toml"),
    };
    let note = if action == "run" {
        "With approval.mode = \"preflight\", review the request before launch."
    } else {
        "This command never runs the program or grants approval."
    };
    format!(
        include_str!("../assets/launch-help.txt"),
        cli = CLI_NAME,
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
    let mut path = root.get_name().to_owned();
    let Some(mut current) = partial.as_ref().ok().and_then(|m| m.subcommand()) else {
        return format!("Try: {path} profile list\nSee {path} --help for all commands.");
    };
    let mut command = &root;
    while let Some(child) = command.find_subcommand(current.0) {
        command = child;
        path.push(' ');
        path.push_str(child.get_name());
        let Some(next) = current.1.subcommand() else {
            break;
        };
        current = next;
    }
    let mut guide = match command.get_name() {
        "run" | "check" | "explain" => format!(
            "Use --config for a file, or -- before a program.\n  {path} --config sandbox.toml\n  {path} -- PROGRAM [ARGS...]\nUse --saved NAME for a saved file. It conflicts with --config and CAGEFORGE_CONFIG.\nUse --read . or --read-write . to share the launch directory."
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
