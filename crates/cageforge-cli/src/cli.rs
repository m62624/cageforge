// SPDX-License-Identifier: Apache-2.0

//! Clap definitions for the CLI and its grouped launch options.

mod policy;
#[cfg(target_os = "windows")]
mod windows;

pub use policy::*;
#[cfg(target_os = "windows")]
pub use windows::{AclWarning, MaintenanceArgs, SetupCommand};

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
    defer(|root| root.mut_subcommands(|sub| sub.defer(local_help))),
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Report as human or json.
    #[arg(long, global = true, help_heading = "Diagnostics", hide_short_help = true, value_enum, hide_possible_values = true, value_name = "FORMAT", default_value_t = DiagnosticFormat::Human)]
    pub diagnostic_format: DiagnosticFormat,
    /// Trace failures (compact) or all events (full).
    #[arg(long, global = true, help_heading = "Diagnostics", hide_short_help = true, value_enum, num_args = 0..=1, require_equals = true, default_missing_value = "compact", value_name = "MODE", hide_possible_values = true)]
    pub diagnostic_trace: Option<TraceDetail>,
    /// Write reports to a new file instead of stderr.
    #[arg(
        long,
        global = true,
        help_heading = "Diagnostics",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub diagnostic_file: Option<PathBuf>,
    /// Append live events as JSON Lines.
    #[arg(
        long,
        global = true,
        help_heading = "Diagnostics",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub diagnostic_log: Option<PathBuf>,
    /// Color (auto, always or never).
    #[arg(long, global = true, help_heading = "Diagnostics", hide_short_help = true, value_enum, hide_possible_values = true, default_value_t = ColorMode::Auto)]
    pub color: ColorMode,
    /// Legacy Windows ACL warning (auto, always or never).
    #[cfg(target_os = "windows")]
    #[arg(long, global = true, help_heading = "Diagnostics", hide_short_help = true, value_enum, value_name = "MODE", hide_possible_values = true,
          env = "CAGEFORGE_ACL_WARNING", hide_env = true, default_value_t = AclWarning::Auto)]
    pub acl_warning: AclWarning,
    #[command(subcommand)]
    /// The operation to perform.
    pub command: Command,
}

/// Supported CLI operations.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a program in a sandbox.
    #[command(group(launch_input()), after_help = short_launch_help("run"), after_long_help = launch_help("run"),
        override_usage = format!("{CLI_NAME} run [OPTIONS] -- PROGRAM [ARGS...]\n       {CLI_NAME} run --config PATH [--profile NAME] [-- PROGRAM [ARGS...]]"))]
    Run(RunArgs),
    /// Check sandbox support for a policy without launching.
    #[command(after_help = short_launch_help("check"), after_long_help = launch_help("check"),
        override_usage = format!("{CLI_NAME} check [OPTIONS] [-- PROGRAM [ARGS...]]\n       {CLI_NAME} check --config PATH [--profile NAME] [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Check(RunArgs),
    /// Show effective permissions and limits. Omit --profile to list file profiles.
    #[command(after_help = short_launch_help("explain"), after_long_help = launch_help("explain"),
        override_usage = format!("{CLI_NAME} explain [OPTIONS] [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)),
        mut_arg("helpers_dir", |a| a.hide(true)), mut_arg("trusted_manifest", |a| a.hide(true)))]
    Explain(RunArgs),
    /// Check the native backend and host prerequisites.
    #[command(
        after_help = format!("Check which CLI is running and look for other installations on PATH.\nIf an older copy starts, run the new executable by its full path with doctor.\nOptional features matter only when a profile requests them.")
    )]
    Doctor(DoctorArgs),
    /// Print the JSON Schema for Cageforge TOML files.
    #[command(
        after_help = format!("Save the schema for an editor that supports TOML validation.\n  {CLI_NAME} schema > cageforge.schema.json\n\nUse {CLI_NAME} manual examples to get a sample TOML file.")
    )]
    Schema,
    /// Read the offline guide or print a TOML example.
    #[command(
        after_help = format!("Run {CLI_NAME} manual for the full offline guide.\nUse --format man for a section 1 manual page.\n\nList ready-to-use TOML files\n  {CLI_NAME} manual examples\nSave one in a new file\n  {}", crate::manual::SAVE_EXAMPLE)
    )]
    Manual {
        /// Show one topic, or omit it for the full guide.
        #[command(subcommand)]
        topic: Option<ManualTopic>,
        /// Format the guide, a topic or the catalog. Individual examples use plain TOML.
        #[arg(long, global = true, value_enum, default_value_t = ManualFormat::Text)]
        format: ManualFormat,
    },
    /// Inspect and revoke host-owned persistent permission grants.
    #[command(
        subcommand,
        after_help = format!("Use `{CLI_NAME} permissions list` to review persistent approvals.\nUse `{CLI_NAME} permissions revoke-all --yes` to remove them all.")
    )]
    Permissions(PermissionsCommand),
    /// Inspect, verify or prepare native sandbox helpers.
    #[command(after_help = "Omit the command to check helper status.")]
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
        after_help = format!("Check the installation with {CLI_NAME} setup status.\nUse setup install for ACL or MXC Proxy. Offline and Direct on MXC need no setup.")
    )]
    Setup(SetupCommand),
}

/// Persistent permission-store management operations.
#[derive(Debug, Subcommand)]
pub enum PermissionsCommand {
    /// List one page of safe grant summaries.
    #[command(after_help = format!("Example\n  {CLI_NAME} permissions list --page-size 10"))]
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

/// Select native helpers for one operation independently of the sandbox policy.
#[derive(Debug, Default, Eq, PartialEq, clap::Args)]
pub struct HelperArgs {
    /// Use verified native helpers from this absolute directory for this invocation.
    #[arg(
        long,
        help_heading = "Native helpers",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub helpers_dir: Option<PathBuf>,

    /// Use independent SHA-256 pins from an absolute path outside the helper directory.
    #[arg(
        long,
        help_heading = "Native helpers",
        hide_short_help = true,
        value_name = "PATH"
    )]
    pub trusted_manifest: Option<PathBuf>,
}

/// Read-only inspection. No native setup is required to select a profile.
#[derive(Debug, clap::Args)]
pub struct DoctorArgs {
    /// Select host-owned native files.
    #[command(flatten)]
    pub helpers: HelperArgs,
    /// Inspect a TOML configuration without preparing or launching a command.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Select a profile from --config PATH or CAGEFORGE_CONFIG.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,
    /// Select the Windows engine to inspect.
    #[cfg(target_os = "windows")]
    #[arg(long,value_parser=["auto","mxc","acl"])]
    pub windows_backend: Option<String>,
    /// Use the absolute parent of the owner's setup directory.
    #[cfg(target_os = "windows")]
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
}

/// Output format for the offline command reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ManualFormat {
    /// Plain text for terminals and pagers.
    Text,
    /// Roff source for the man formatter.
    Man,
}

/// Standalone sections of the offline reference.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ManualTopic {
    /// List the TOML examples or print one complete document.
    #[command(after_help = format!("Save an example in a new file\n  {}", crate::manual::SAVE_EXAMPLE))]
    Examples {
        /// Omit the name to list the examples.
        #[arg(value_parser = crate::manual::example_parser())]
        name: Option<String>,
    },
    /// Choose the destinations a program can reach.
    Network,
    /// Select paths and temporary storage.
    Filesystem,
    /// Review a command or an access request.
    Approval,
    /// Limit the permissions that can be granted.
    Ceiling,
    /// Set proxy deadlines and traffic limits.
    Gateway,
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
    /// One JSON object per diagnostic, one per line.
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

/// Arguments for one sandbox instance.
#[derive(Debug, Default, clap::Args)]
pub struct RunArgs {
    /// Load trusted TOML. Relative rules start in the file's directory.
    #[arg(
        long,
        help_heading = "Profiles",
        env = "CAGEFORGE_CONFIG",
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub config: Option<PathBuf>,

    /// Select a profile from the chosen TOML file. Defaults to its default_profile.
    #[arg(long, help_heading = "Profiles", value_name = "NAME")]
    pub profile: Option<String>,

    /// Choose the Windows engine for this invocation (default auto).
    #[cfg(target_os = "windows")]
    #[arg(long, help_heading = "Profiles", value_parser=["auto","mxc","acl"])]
    pub windows_backend: Option<String>,

    /// Base rules for a single invocation without a file.
    #[command(flatten)]
    pub policy: Box<PolicyArgs>,

    /// Select host-owned native files.
    #[command(flatten)]
    pub helpers: HelperArgs,

    /// Ask to read one additional path for this command. Repeat for more paths.
    #[arg(
        long,
        hide_short_help = true,
        help_heading = "Permission requests",
        value_name = "PATH"
    )]
    pub request_read: Vec<PathBuf>,

    /// Ask to read and write one additional path for this command.
    #[arg(
        long,
        hide_short_help = true,
        help_heading = "Permission requests",
        value_name = "PATH"
    )]
    pub request_read_write: Vec<PathBuf>,

    /// Ask for a host, IP or CIDR with an optional port or range for this command.
    #[arg(
        long,
        hide_short_help = true,
        help_heading = "Permission requests",
        value_name = "DEST[:PORT]"
    )]
    pub request_net: Vec<String>,

    /// Explain a request in one line of up to 160 characters.
    #[arg(
        long,
        hide_short_help = true,
        help_heading = "Permission requests",
        value_name = "TEXT"
    )]
    pub reason: Option<String>,

    /// Approve the base preflight only. Additional access needs a separate decision.
    #[arg(long, help_heading = "Approval", hide_short_help = true)]
    pub approve: bool,

    /// Grant store (defaults to the current user's state directory).
    #[arg(
        long,
        help_heading = "Approval",
        hide_short_help = true,
        value_name = "PATH"
    )]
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

// Clap passes global arguments to a subcommand before building it. Hide the
// inherited diagnostics here so descendants still parse them. Helpers and
// manual have their own global options that belong in their local help.
fn local_help(command: clap::Command) -> clap::Command {
    command.mut_args(|arg| {
        if arg.is_global_set() && arg.get_help_heading() == Some("Diagnostics") {
            arg.hide(true)
        } else {
            arg
        }
    })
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
        .args(["config", "profile", "command"])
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

fn short_launch_help(action: &str) -> String {
    format!(
        "Use --profile NAME with --config PATH or CAGEFORGE_CONFIG.\nWithout a file, use flags such as --read . to grant access. IP access is off by default.\nUse {CLI_NAME} {action} --help for all launch options or {CLI_NAME} manual for the full guide."
    )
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
pub(crate) fn policy_conflict_hint(arguments: &[OsString]) -> Option<&'static str> {
    // Ask clap which values came from the caller. Never inspect arguments
    // after -- or include a raw command, path or variable in this diagnostic.
    use clap::parser::ValueSource;
    let mut root = Cli::command().ignore_errors(true);
    let partial = root.try_get_matches_from_mut(arguments).ok()?;
    let (name, args) = partial.subcommand()?;
    let command = root.find_subcommand(name)?;
    let inline = command
        .get_groups()
        .filter(|g| g.get_id().as_str().starts_with("inline_"))
        .flat_map(|g| g.get_args())
        .any(|id| args.value_source(id.as_str()) == Some(ValueSource::CommandLine));
    if !inline {
        return None;
    }
    #[cfg(target_os = "linux")]
    if args.try_get_one::<String>("gui").ok().flatten().is_some() {
        return match args.value_source("config") {
            Some(ValueSource::EnvVariable) => Some(
                "CAGEFORGE_CONFIG selects a file. Unset it for one command with 'env -u CAGEFORGE_CONFIG cageforge-cli ...' or set platforms.linux.gui.mode in the profile.",
            ),
            Some(ValueSource::CommandLine) => Some(
                "Use --gui without a file or set platforms.linux.gui.mode in the selected profile.",
            ),
            _ => None,
        };
    }
    match args.value_source("config") {
        Some(ValueSource::EnvVariable) => Some(
            "CAGEFORGE_CONFIG selects a file. Unset it to use inline rules or remove the inline rules to keep the file.",
        ),
        Some(ValueSource::CommandLine) => Some(
            "Choose --config or inline rules. To request additional access, use an on-demand profile and --request-read, --request-read-write or --request-net.",
        ),
        _ => None,
    }
}

pub(crate) fn usage_text(report: &cageforge::DiagnosticReport, arguments: &[OsString]) -> String {
    let guide = report
        .hint
        .clone()
        .unwrap_or_else(|| usage_guide(arguments));
    format!("[{}] {}\n\n{guide}", report.code, report.message)
}

pub(crate) fn is_root_error(arguments: &[OsString]) -> bool {
    Cli::command()
        .ignore_errors(true)
        .try_get_matches_from(arguments)
        .is_ok_and(|matches| matches.subcommand().is_none())
}

pub(crate) fn missing_argument_hint(arguments: &[OsString]) -> Option<&'static str> {
    let partial = Cli::command()
        .ignore_errors(true)
        .try_get_matches_from(arguments)
        .ok()?;
    match partial.subcommand()? {
        ("run", _) => Some(
            "Use -- before a program and its arguments. See 'cageforge-cli run --help' for launch options.",
        ),
        ("permissions", args) if args.subcommand_name() == Some("revoke") => {
            Some("Pass --id GRANT_ID. Find the ID with 'cageforge-cli permissions list'.")
        }
        _ => None,
    }
}

fn usage_guide(arguments: &[OsString]) -> String {
    let mut root = Cli::command().ignore_errors(true);
    let partial = root.try_get_matches_from_mut(arguments);
    let mut path = root.get_name().to_owned();
    let mut current = partial
        .as_ref()
        .ok()
        .and_then(|matches| matches.subcommand());
    let mut command = &root;
    while let Some((name, args)) = current {
        let Some(child) = command.find_subcommand(name) else {
            break;
        };
        command = child;
        path.push(' ');
        path.push_str(child.get_name());
        current = args.subcommand();
    }
    match command.get_name() {
        "manual" => format!("See '{path} --help' for available topics."),
        "examples" => format!("Use '{path}' to list available examples."),
        "run" | "check" | "explain" => format!("See '{path} --help' for launch options."),
        _ if command.has_subcommands() => format!("See '{path} --help' for available commands."),
        _ => format!("See '{path} --help' for options."),
    }
}
