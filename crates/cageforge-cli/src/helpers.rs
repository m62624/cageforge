// SPDX-License-Identifier: Apache-2.0

//! Native resource management. The library owns validation and mutation.

use cageforge::{Cageforge, HelperStatus};
use clap::Subcommand;
use std::{io::Write, path::PathBuf};

use crate::{
    CliError,
    presentation::{MessageStyle, Presentation},
};

/// Explicit operations on one native helper installation.
#[derive(Debug, Default, Subcommand)]
pub enum HelpersCommand {
    /// Show the selected directory and installed components.
    #[default]
    Status,
    /// Recheck the complete installation.
    Verify,
    /// Extract the components shipped in this executable.
    Embedded {
        /// Repair a managed installation.
        #[arg(long)]
        replace: bool,
    },
    /// Download and verify the matching GitHub release archive.
    Download {
        /// Repair a managed installation.
        #[arg(long)]
        replace: bool,
    },
    /// Compile helpers with Cargo.
    Build {
        /// Absolute root of a trusted Cageforge checkout. Defaults to crates.io.
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        /// Replace the installed components.
        #[arg(long)]
        replace: bool,
    },
    /// Remove verified cached components without uninstalling the sandbox.
    Remove {
        /// Confirm removal.
        #[arg(long)]
        yes: bool,
    },
}

pub(crate) fn execute(
    command: HelpersCommand,
    directory: Option<PathBuf>,
    trusted_manifest: Option<PathBuf>,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let mut manager = Cageforge::helpers();
    if let Some(dir) = directory {
        manager = manager.directory(dir)
    }
    if let Some(path) = trusted_manifest {
        manager = manager.trusted_manifest_file(path)?;
    }
    if matches!(
        &command,
        HelpersCommand::Embedded { replace: true }
            | HelpersCommand::Build { replace: true, .. }
            | HelpersCommand::Download { replace: true }
    ) {
        manager = manager.replace()
    }
    let mut out = presentation.terminal_stdout().lock();
    let set = match command {
        HelpersCommand::Status => match manager.status()? {
            HelperStatus::Missing(dir) => {
                if presentation.is_human() {
                    writeln!(
                        out,
                        "Directory  {}\nNo helpers installed. Run `{} helpers embedded`.",
                        dir.display(),
                        crate::CLI_NAME
                    )?;
                } else {
                    writeln!(
                        out,
                        "{}",
                        serde_json::json!({"directory":dir,"installed":false})
                    )?;
                }
                return Ok(0);
            }
            HelperStatus::Verified(set) => set,
        },
        HelpersCommand::Verify => manager.resolve()?,
        HelpersCommand::Embedded { .. } => manager.embedded()?,
        HelpersCommand::Download { .. } => manager.download()?,
        HelpersCommand::Build { source, .. } => {
            if let Some(path) = source {
                manager = manager.source(path)
            }
            manager.build_from_source()?
        }
        HelpersCommand::Remove { yes: false } => return Err(CliError::ConfirmHelpers),
        HelpersCommand::Remove { yes: true } => {
            manager.remove()?;
            writeln!(
                out,
                "{}",
                if presentation.is_human() {
                    "Native helper cache cleared."
                } else {
                    r#"{"installed":false}"#
                }
            )?;
            return Ok(0);
        }
    };
    if !presentation.is_human() {
        writeln!(
            out,
            "{}",
            serde_json::json!({"directory":set.directory(),"version":set.version(),"target":set.target(),"source":set.source(),"files":set.files(),"verified":true})
        )?;
        return Ok(0);
    }
    writeln!(
        out,
        "Cageforge helpers {}\n\nTarget     {}\nSource     {:?}\nDirectory  {}\n\nComponents",
        set.version(),
        set.target(),
        set.source(),
        set.directory().display()
    )?;
    for file in set.files() {
        writeln!(
            out,
            "  {} {}",
            MessageStyle::Success.paint("OK"),
            file.name()
        )?;
    }
    writeln!(
        out,
        "\nIntegrity  {}",
        MessageStyle::Success.paint("Verified")
    )?;
    Ok(0)
}
