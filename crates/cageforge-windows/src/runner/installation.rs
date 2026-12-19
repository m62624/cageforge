// SPDX-License-Identifier: Apache-2.0

//! Versioned records shared by setup, backend verification and the installed runner.
//! The manifest identifies the runner. Only the separate DPAPI record holds ciphertext.

use serde::{Deserialize, Serialize};

pub(crate) const RUNNER_MANIFEST_VERSION: u32 = 1;
pub(crate) const RUNNER_MANIFEST_NAME: &str = "runner-manifest.json";
pub(crate) const COMMAND_RUNNER_NAME: &str = "cageforge-windows-command-runner.exe";
pub(crate) const CREDENTIALS_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RunnerManifest {
    pub(crate) version: u32,
    pub(crate) owner_sid: String,
    pub(crate) group_name: String,
    pub(crate) group_sid: String,
    pub(crate) offline_name: String,
    pub(crate) offline_sid: String,
    pub(crate) online_name: String,
    pub(crate) online_sid: String,
    pub(crate) command_runner_sha256: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ProtectedCredentials {
    pub(crate) version: u32,
    pub(crate) offline_name: String,
    pub(crate) offline_password: Vec<u8>,
    pub(crate) online_name: String,
    pub(crate) online_password: Vec<u8>,
}
