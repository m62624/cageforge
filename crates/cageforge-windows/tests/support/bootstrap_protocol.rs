// SPDX-License-Identifier: Apache-2.0

//! Bounded, versioned observations from the trusted bootstrap test image.

use serde::{Deserialize, Serialize};

pub(crate) const VERSION: u32 = 1;
pub(crate) const MAX_REPORT_BYTES: usize = 32 * 1024;
pub(crate) const REPORT_ENV: &str = "CAGEFORGE_BOOTSTRAP_REPORT";
pub(crate) const SID_ENV: &str = "CAGEFORGE_BOOTSTRAP_RESTRICTING_SID";
pub(crate) const AC_ENV: &str = "CAGEFORGE_BOOTSTRAP_PIPE_AC";
pub(crate) const AR_ENV: &str = "CAGEFORGE_BOOTSTRAP_PIPE_AR";
pub(crate) const COMBINED_ENV: &str = "CAGEFORGE_BOOTSTRAP_PIPE_COMBINED";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootstrapReport {
    pub version: u32,
    pub startup: Startup,
    pub process_id: u32,
    pub phase: Phase,
    pub before: Option<String>,
    pub after: Option<String>,
    pub bootstrap_pipe_closed: bool,
    pub thread_token_absent: bool,
    pub restricting_sid_matches: bool,
    pub checks: Vec<PipeCheck>,
    pub descendant: Option<Box<BootstrapReport>>,
    pub descendant_exit: Option<u32>,
    pub failure: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub(crate) enum Phase {
    Entered,
    Initialized,
    Sealed,
    Complete,
    Failed,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub(crate) enum PipeCheck {
    BootstrapAccessible,
    ApprovedAccessible,
    OrdinaryDenied,
    AllApplicationsDenied,
    RestrictedApplicationsDenied,
    CombinedDenied,
    DescendantComplete,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) enum Startup {
    TemporaryToken,
    PrimaryOnly,
    TemporaryTokenThenChild,
}
