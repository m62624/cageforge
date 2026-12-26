// SPDX-License-Identifier: Apache-2.0

//! Persistent state committed only after complete native setup verification.

use serde::{Deserialize, Serialize};

pub(crate) const SETUP_STATE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SetupMarker {
    pub(crate) version: u32,
    pub(crate) owner_sid: String,
    // Only an absent field identifies a pre-selection marker. Reject explicit null.
    #[serde(default, deserialize_with = "installed_target")]
    pub(crate) backends: Option<WindowsSetupTarget>,
    pub(crate) accounts: Option<SetupMarkerAccounts>,
    pub(crate) proxy_ports: Vec<u16>,
    pub(crate) firewall_policy_id: String,
    pub(crate) wfp_provider_id: String,
    pub(crate) setup_helper_sha256: String,
    pub(crate) command_runner_sha256: String,
    #[serde(default)]
    pub(crate) runner_manifest_sha256: String,
    pub(crate) credential_sha256: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SetupMarkerAccounts {
    pub(crate) offline_name: String,
    pub(crate) offline_sid: String,
    pub(crate) online_name: String,
    pub(crate) online_sid: String,
    pub(crate) group_name: String,
    pub(crate) group_sid: String,
}

/// Components to install. A launch still uses a single backend.
/// See [Windows setup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowsSetupTarget {
    /// Prepare [MXC Proxy](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection) without creating local users. Offline and Direct need no setup.
    Mxc,
    /// Prepare ACL with two local users. [Large projects can start more slowly than with MXC](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings).
    Acl,
    /// Prepare [both receivers](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection). Only ACL needs the two local users.
    Both,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MxcManifest {
    pub(crate) version: u32,
    pub(crate) owner_sid: String,
    pub(crate) receiver_sid: String,
    pub(crate) command_runner_sha256: String,
}

impl WindowsSetupTarget {
    /// True when the installation includes ACL.
    pub const fn includes_acl(self) -> bool {
        !matches!(self, Self::Mxc)
    }

    /// True when the installation includes the MXC proxy.
    pub const fn includes_mxc(self) -> bool {
        !matches!(self, Self::Acl)
    }
}

fn installed_target<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<WindowsSetupTarget>, D::Error> {
    WindowsSetupTarget::deserialize(deserializer).map(Some)
}
