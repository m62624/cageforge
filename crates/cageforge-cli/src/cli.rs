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

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};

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
    #[command(group(launch_input()), after_help = short_launch_help(), after_long_help = launch_help("run"),
        override_usage = format!("{CLI_NAME} run [OPTIONS] -- PROGRAM [ARGS...]\n       {CLI_NAME} run --config PATH [--profile NAME] [-- PROGRAM [ARGS...]]"))]
    Run(RunArgs),
    /// Check sandbox support for a policy without launching.
    #[command(after_help = short_launch_help(), after_long_help = launch_help("check"),
        override_usage = format!("{CLI_NAME} check [OPTIONS] [-- PROGRAM [ARGS...]]\n       {CLI_NAME} check --config PATH [--profile NAME] [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)))]
    Check(RunArgs),
    /// Show permissions and limits. Omit --profile to list profiles too.
    #[command(after_help = short_launch_help(), after_long_help = launch_help("explain"),
        override_usage = format!("{CLI_NAME} explain [OPTIONS] [-- PROGRAM [ARGS...]]"),
        mut_arg("approve", |a| a.hide(true)), mut_arg("permission_store", |a| a.hide(true)),
        mut_arg("helpers_dir", |a| a.hide(true)), mut_arg("trusted_manifest", |a| a.hide(true)))]
    Explain(RunArgs),
    /// Check the native backend and host prerequisites.
    #[command(
        after_help = format!("Check which CLI is running and look for other installations on PATH.\nIf an older copy starts, run the new executable by its full path with doctor.\nOptional features matter only when a profile requests them.")
    )]
    Doctor(DoctorArgs),
    /// List, inspect or export TOML templates.
    Profile {
        /// Omit the subcommand to list templates.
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
        after_help = format!("Try: {CLI_NAME} manual network\nUse --format man for a section 1 manual page.")
    )]
    Manual {
        /// Show one topic. Omit it for the full manual.
        #[arg(value_enum)]
        topic: Option<ManualTopic>,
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
        after_help = format!("Try: {CLI_NAME} setup status\nUse setup install for ACL or MXC Proxy. Offline and Direct on MXC need no setup.")
    )]
    Setup(SetupCommand),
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
    /// Select a file profile, or a built-in template without a file.
    #[arg(long)]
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

/// Exportable TOML templates.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List template names and descriptions.
    List,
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

/// Output format for the offline command reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ManualFormat {
    /// Plain text for terminals and pagers.
    Text,
    /// Roff source for the man formatter.
    Man,
}

/// Standalone sections of the offline reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ManualTopic {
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

    /// Select a profile in the file, or a built-in template without a file.
    #[arg(long, help_heading = "Profiles", value_name = "NAME")]
    pub profile: Option<String>,

    /// Choose the Windows engine for this invocation (default auto).
    #[cfg(target_os = "windows")]
    #[arg(long, help_heading = "Profiles", value_parser=["auto","mxc","acl"])]
    pub windows_backend: Option<String>,

    /// Base rules for a single invocation without a file or template.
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

    /// Ask for one additional domain. Repeat for more domains.
    #[arg(
        long,
        hide_short_help = true,
        help_heading = "Permission requests",
        value_name = "HOST[:PORT]"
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

fn short_launch_help() -> String {
    format!(
        "IP access is off by default.\nUse --help for all options or {CLI_NAME} manual -h for help by topic."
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
    match args.value_source("config") {
        Some(ValueSource::EnvVariable) => Some(
            "CAGEFORGE_CONFIG selects a file. Unset it to use inline rules or remove the inline rules to keep the file.",
        ),
        Some(ValueSource::CommandLine) => Some(
            "Choose --config or inline rules. Use --request-read, --request-read-write or --request-net for an on-demand profile.",
        ),
        _ if args.contains_id("profile") => Some(
            "Choose --profile or inline rules. To change a built-in profile, use profile export and edit the saved file.",
        ),
        _ => None,
    }
}

pub(crate) fn usage_text(report: &cageforge::DiagnosticReport, arguments: &[OsString]) -> String {
    format!(
        "[{}] {}\n\n{}",
        report.code,
        report.message,
        report
            .hint
            .clone()
            .unwrap_or_else(|| usage_guide(arguments))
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
        "manual" => {
            let topics = ManualTopic::value_variants()
                .iter()
                .filter_map(ManualTopic::to_possible_value)
                .map(|topic| topic.get_name().to_owned())
                .collect::<Vec<_>>();
            format!(
                "Choose a topic from {} or omit it for the full manual.",
                topics.join(", ")
            )
        }
        "run" | "check" | "explain" => format!(
            "Use --config or CAGEFORGE_CONFIG for a file. Without a file, choose --profile or inline rules.\nPut -- before a program.\n  {path} --config sandbox.toml\n  {path} -- PROGRAM [ARGS...]\nUse --read . or --read-write . to share the launch directory."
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
