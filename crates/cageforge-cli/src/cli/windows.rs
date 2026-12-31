// SPDX-License-Identifier: Apache-2.0

//! Windows setup, IPC options and the ACL launch advisory.

use super::{CLI_NAME, HelperArgs, PathBuf, Subcommand};

/// Controls the performance advisory for the legacy Windows backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AclWarning {
    /// Report once per session in a terminal or a structured diagnostic stream.
    Auto,
    /// Show the advisory for each legacy launch.
    Always,
    /// Suppress this performance advisory only.
    Never,
}

/// Windows-native setup operations.
#[derive(Debug, Eq, PartialEq, Subcommand)]
pub enum SetupCommand {
    /// Install MXC if available, or ACL otherwise. May request UAC.
    #[command(after_help = format!("Check with {CLI_NAME} setup status. Stop sandboxes before upgrading. No prior uninstall is needed."))]
    Install {
        /// Add a backend or both. ACL creates two users and can start more slowly than MXC.
        #[arg(long, value_name = "BACKEND", value_parser = ["mxc", "acl", "both"])]
        windows_backend: Option<String>,
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
    },
    /// Check setup without elevation or recovery. Read the state even on success.
    #[command(after_help = format!("For ACL settings, use {CLI_NAME} setup maintenance."))]
    Status {
        /// Use the absolute parent of the owner's setup directory.
        #[arg(long, value_name = "PATH")]
        state_dir: Option<PathBuf>,
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
    },
    /// Show project IDs, database size and automatic ACL cleanup status.
    Stats {
        /// Use the absolute parent of the owner's setup directory.
        #[arg(long, value_name = "PATH")]
        state_dir: Option<PathBuf>,
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
    },
    /// Show or change automatic ACL cleanup for all projects in this installation.
    #[command(after_help = format!("Omit the settings to read the current values.\nExample: {CLI_NAME} setup maintenance --unused-days 14"))]
    Maintenance {
        /// Use the absolute parent of the owner's setup directory.
        #[arg(long, value_name = "PATH")]
        state_dir: Option<PathBuf>,
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
        /// Change only the settings supplied by the user.
        #[command(flatten)]
        edits: MaintenanceArgs,
    },
    /// Clean up project permissions or saved recovery records. Keep the current setup.
    #[command(group(clap::ArgGroup::new("selection")
        .args(["project", "all", "recovery", "discard_recovery"]).required(true)),
        after_help = "Stop all sandboxes first. Recovery works even after setup removal.")]
    Prune {
        /// Use a project ID from setup stats.
        #[arg(long, value_name = "ID")]
        project: Option<String>,
        /// Restore all projects, including imported state.
        #[arg(long)]
        all: bool,
        /// Retry pending cleanup from earlier installations.
        #[arg(long, conflicts_with_all = ["helpers_dir", "trusted_manifest"])]
        recovery: bool,
        /// Permanently delete recovery records without restoring permissions.
        #[arg(long, conflicts_with_all = ["helpers_dir", "trusted_manifest"])]
        discard_recovery: bool,
        /// Count the selected records without making changes.
        #[arg(long)]
        dry_run: bool,
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
    },
    /// Remove protected resources after stopping sandboxes. Keeps the CLI and cache.
    #[command(after_help = format!("Run before removing the CLI. Retry pending cleanup with {CLI_NAME} setup prune --recovery.\nRun {CLI_NAME} doctor to check which copy you are using. To clear this version's cache separately, use {CLI_NAME} helpers remove --yes."))]
    Uninstall {
        /// Select host-owned native files.
        #[command(flatten)]
        helpers: HelperArgs,
    },
}

#[cfg(feature = "config")]
impl super::IpcArgs {
    pub(crate) fn socket_mode(&self) -> Result<Option<&str>, crate::CliError> {
        match (self.windows_os_sockets, self.unix_socket_mode.as_deref()) {
            (true, Some(_)) => Err(crate::CliError::InvalidOptions),
            (true, None) => Ok(Some("enabled")),
            (false, mode) => Ok(mode),
        }
    }
}

#[cfg(feature = "config")]
impl super::OwnerIpcArgs {
    pub(crate) fn pipe_mode(&self) -> Result<Option<&'static str>, crate::CliError> {
        match self.ceiling_windows_pipe_mode.as_deref() {
            Some("os-policy") => Ok(Some("os_policy")),
            Some("strict") => Ok(Some("strict")),
            None => Ok(None),
            _ => Err(crate::CliError::InvalidOptions),
        }
    }
}

impl SetupCommand {
    pub(crate) fn helpers(&self) -> &HelperArgs {
        match self {
            Self::Install { helpers, .. }
            | Self::Status { helpers, .. }
            | Self::Stats { helpers, .. }
            | Self::Maintenance { helpers, .. }
            | Self::Prune { helpers, .. }
            | Self::Uninstall { helpers } => helpers,
        }
    }
}

/// Changes to the current user's Windows ACL maintenance settings.
///
/// With no changes, read the settings without writing the file.
#[derive(Debug, Default, Eq, PartialEq, clap::Args)]
pub struct MaintenanceArgs {
    /// Turn automatic cleanup on or off. Manual pruning stays available.
    #[arg(long, action = clap::ArgAction::Set, value_name = "BOOL")]
    pub enabled: Option<bool>,
    /// Hours between checks for unused permissions.
    #[arg(long, value_name = "HOURS")]
    pub check_interval_hours: Option<u32>,
    /// Days to keep unused permissions.
    #[arg(long, value_name = "DAYS")]
    pub unused_days: Option<u32>,
    /// Start size-based cleanup above this soft limit.
    #[arg(long, value_name = "MIB")]
    pub max_database_mib: Option<u32>,
    /// Aim for this size below the database limit.
    #[arg(long, value_name = "MIB")]
    pub target_database_mib: Option<u32>,
    /// Prefer cleanup after this many idle seconds.
    #[arg(long, value_name = "SECONDS")]
    pub idle_seconds: Option<u32>,
}
