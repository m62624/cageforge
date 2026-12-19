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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_one_records_keep_credentials_out_of_the_runner_manifest() {
        let manifest = serde_json::json!({
            "version": 1, "owner_sid": "owner", "group_name": "group", "group_sid": "g",
            "offline_name": "offline", "offline_sid": "a", "online_name": "online",
            "online_sid": "b", "command_runner_sha256": "0".repeat(64)
        });
        let credentials = serde_json::json!({
            "version": 1, "offline_name": "offline", "offline_password": [0, 255],
            "online_name": "online", "online_password": [255, 0]
        });
        let runner: RunnerManifest = serde_json::from_value(manifest.clone()).unwrap();
        let protected: ProtectedCredentials = serde_json::from_value(credentials.clone()).unwrap();
        assert_eq!(runner.version, RUNNER_MANIFEST_VERSION);
        assert_eq!(protected.version, CREDENTIALS_VERSION);
        assert_eq!(serde_json::to_value(runner).unwrap(), manifest);
        assert_eq!(serde_json::to_value(protected).unwrap(), credentials);
        assert!(serde_json::from_value::<RunnerManifest>(credentials).is_err());
        assert!(serde_json::from_value::<ProtectedCredentials>(manifest).is_err());
    }
}
