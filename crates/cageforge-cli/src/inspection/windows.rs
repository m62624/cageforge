// SPDX-License-Identifier: Apache-2.0

//! Report the selected Windows engine, policy compatibility and installation state.

use super::{CliError, MessageStyle};
use cageforge::{
    Cageforge, HelperStatus, LaunchPlan, LaunchRequest, ProfileInputs, ResolvedProfile, RunError,
    RuntimeInputError, WindowsBackend, WindowsBackendError, WindowsBackendMode, WindowsSetup,
    WindowsSetupDetails, WindowsSetupError,
};
use std::io::Write;
use std::path::Path;

pub(crate) fn with_backend(
    profile: ResolvedProfile,
    override_mode: Option<&str>,
) -> Result<ResolvedProfile, CliError> {
    match override_mode {
        Some(value) => Ok(profile.with_windows_backend(
            WindowsBackendMode::named(value).ok_or(CliError::InvalidOptions)?,
        )),
        None => Ok(profile),
    }
}

pub(crate) fn check_compatibility(
    plan: &LaunchPlan,
    request: Option<&LaunchRequest>,
) -> Result<(), CliError> {
    // Only the static compatibility check assigns MxcPolicy exclusively to
    // streams. Keep all other native policy failures in their own categories.
    plan.check_windows_compatibility(request)
        .map_err(|error| match &error {
            RunError::Inputs(RuntimeInputError::Windows(reason))
                if matches!(**reason, WindowsBackendError::MxcPolicy(_)) =>
            {
                CliError::MxcStreams(plan.command().stdio())
            }
            _ => error.into(),
        })
}

pub(super) fn diagnose(
    out: &mut impl Write,
    human: bool,
    profile: &ResolvedProfile,
    base: Option<&Path>,
    state_dir: Option<&Path>,
    helpers: Option<cageforge::NativeHelpers>,
) -> Result<(), CliError> {
    let mode = profile.windows_backend();
    writeln!(out, "Requested backend: {mode:?}")?;
    let support = WindowsBackend::probe_mxc_support();
    match &support {
        Ok(status) => writeln!(
            out,
            "MXC: {}",
            status.legacy_reason().unwrap_or("available")
        )?,
        Err(_) => writeln!(out, "MXC: capability check failed")?,
    }
    let selected = WindowsBackend::select_from_probe(mode, support);
    if let Ok(selected) = &selected {
        writeln!(out, "Selected backend: {selected:?}")?;
    }
    let compatibility = match (&selected, base) {
        (Ok(engine), Some(base)) => ProfileInputs::inspect_windows(profile, base, *engine),
        _ => Ok(()),
    };
    // An installed pair can work without a local cache. Inspect both,
    // without opening a launch backend or running journal recovery.
    let installation = WindowsSetup::new(crate::maintenance::setup_config(
        state_dir,
        helpers.as_ref(),
    )?);
    let setup = installation
        .status()
        .and_then(WindowsSetupDetails::try_from);
    let offer_mxc = matches!(selected, Ok(WindowsBackendMode::Mxc)) && compatibility.is_ok();
    if let Err(WindowsSetupError::LegacyAcl) = &setup {
        writeln!(out, "Windows setup: legacy ACL installation")?;
        // ACL returns LegacyAcl below. Its error report owns the advice.
        if human && offer_mxc && state_dir.is_none() && helpers.is_none() {
            writeln!(out, "{}", crate::helper_advice::legacy_setup_hint(true))?;
        }
    }
    let cache = match helpers {
        Some(set) => Ok(HelperStatus::Verified(set)),
        None => Cageforge::helpers().status(),
    };
    match &cache {
        Ok(HelperStatus::Verified(set)) => crate::helpers::show_verified(out, set)?,
        Ok(HelperStatus::Missing(_)) => {
            writeln!(out, "Optional helper cache: missing")?;
        }
        Err(_) => writeln!(out, "Helper cache: verification failed")?,
    }
    match &setup {
        Ok(details) => {
            crate::maintenance::installed(out, &installation, details.backends())?;
            writeln!(
                out,
                "Windows setup and pinned runner resources: {}",
                MessageStyle::Success.paint("OK")
            )?;
        }
        Err(WindowsSetupError::LegacyAcl) => {} // Already explained above.
        Err(WindowsSetupError::Missing { .. }) => writeln!(out, "Windows setup: missing")?,
        Err(_) => writeln!(out, "Windows setup: verification failed")?,
    }
    match WindowsBackend::probe_proxy_support() {
        Ok(()) => writeln!(
            out,
            "PSEC proxy support (optional): {}",
            MessageStyle::Success.paint("available")
        )?,
        Err(e) => writeln!(
            out,
            "PSEC proxy support (optional): {}\n  {e}",
            MessageStyle::Attention.paint("unavailable")
        )?,
    }
    // Finish the host report before returning a policy, setup or cache error.
    out.flush()?;
    cache?;
    if selected? == WindowsBackendMode::Acl {
        if !setup?.backends().includes_acl() {
            return Err(WindowsSetupError::BackendMissing { backend: "acl" }.into());
        }
    } else if let Err(error) = setup
        && !matches!(
            error,
            WindowsSetupError::Missing { .. } | WindowsSetupError::LegacyAcl
        )
    {
        return Err(error.into());
    }
    Ok(compatibility?)
}
