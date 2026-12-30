// SPDX-License-Identifier: Apache-2.0

//! Inspect the configured Seatbelt and process identity checks.

use super::{CliError, MessageStyle};
use cageforge::MacosBackend;
use std::io::Write;

pub(super) fn diagnose(
    out: &mut impl Write,
    helpers: Option<cageforge::NativeHelpers>,
) -> Result<(), CliError> {
    MacosBackend::new(super::inspect_config(out, helpers)?)?;
    writeln!(
        out,
        "Seatbelt and process identity: {}",
        MessageStyle::Success.paint("OK")
    )?;
    Ok(())
}
