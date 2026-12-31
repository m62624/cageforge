// SPDX-License-Identifier: Apache-2.0

//! Native resource management. The library owns validation and mutation.

use cageforge::{Cageforge, HelperStatus};
use clap::Subcommand;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    CliError,
    presentation::{MessageStyle, Presentation},
};

/// Explicit operations on one native helper installation.
#[derive(Debug, Default, Subcommand)]
pub enum HelpersCommand {
    /// Show the directory and state. A missing cache is a valid result.
    #[default]
    Status,
    /// Fail if the selected files are missing, unsafe or changed.
    Verify,
    /// Prepare the shipped files offline or reuse a matching set.
    Embedded {
        /// Replace a recognized set even when its files match.
        #[arg(long)]
        replace: bool,
    },
    /// Reuse verified files or fetch the exact release over HTTPS.
    Download {
        /// Replace a recognized set even when its files match.
        #[arg(long)]
        replace: bool,
    },
    /// Build as a regular user. Keep the resulting manifest separately.
    Build {
        /// Absolute root of a trusted Cageforge checkout. Defaults to crates.io.
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        /// Rebuild a recognized set after changing source or compiler.
        #[arg(long)]
        replace: bool,
    },
    /// Clear this managed set. Later launches can restore embedded files.
    #[command(
        after_help = "This removes only the selected version and target from the helper cache. The CLI and any Windows sandbox setup stay installed."
    )]
    Remove {
        /// Confirm removal.
        #[arg(long)]
        yes: bool,
    },
}

fn manager(
    directory: Option<&Path>,
    trusted_manifest: Option<&Path>,
) -> Result<cageforge::HelperManager, CliError> {
    let mut manager = Cageforge::helpers();
    if let Some(dir) = directory {
        manager = manager.directory(dir);
    }
    if let Some(path) = trusted_manifest {
        manager = manager.trusted_manifest_file(path)?;
    }
    Ok(manager)
}

impl crate::HelperArgs {
    pub(crate) fn explicit(&self) -> bool {
        self.helpers_dir.is_some() || self.trusted_manifest.is_some()
    }

    #[cfg(any(feature = "config", target_os = "windows"))]
    pub(crate) fn selected(&self) -> Result<Option<cageforge::NativeHelpers>, CliError> {
        if !self.explicit() {
            return Ok(None);
        }
        // Explicit resources are read-only selections. Never prepare a replacement
        // or fall back to a different default set if verification fails.
        let manager = manager(
            self.helpers_dir.as_deref(),
            self.trusted_manifest.as_deref(),
        )?;
        Ok(Some(manager.resolve()?))
    }
}

pub(crate) fn execute(
    command: HelpersCommand,
    directory: Option<PathBuf>,
    trusted_manifest: Option<PathBuf>,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let explicit = directory.is_some() || trusted_manifest.is_some();
    let mut manager = manager(directory.as_deref(), trusted_manifest.as_deref())?;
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
                    writeln!(out, "Directory  {}\nNo helpers installed.", dir.display())?;
                    writeln!(
                        out,
                        "{}",
                        crate::helper_advice::missing_hint(
                            explicit,
                            crate::helper_advice::preparation_command().as_deref()
                        )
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
    show_verified(&mut out, &set)?;
    Ok(0)
}

pub(crate) fn show_verified(
    out: &mut impl Write,
    set: &cageforge::NativeHelpers,
) -> std::io::Result<()> {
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
    )
}
