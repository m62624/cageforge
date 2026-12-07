// SPDX-License-Identifier: Apache-2.0

//! Setup and read-back of the loopback rule for the installed proxy receiver.

use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwRule, INetFwRule3, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::core::{BSTR, Interface};

use crate::account_identity::proxy_peer_profile;
use crate::firewall_contract::{
    address_sets_match, firewall_policy_id, local_user_scope_matches, port_sets_match,
};

pub(crate) struct PeerRule<'a> {
    pub(crate) name: String,
    program: PathBuf,
    port: String,
    offline_sid: &'a str,
    package_sid: String,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PeerRuleError {
    #[error("Windows Firewall API: {0}")]
    Api(#[from] windows::core::Error),
    #[error("cannot derive proxy peer package SID: {0:#x}")]
    Package(u32),
    #[error("expected one nonzero proxy port")]
    Port,
    #[error("unexpected proxy receiver firewall property: {0}")]
    Property(&'static str),
}

impl<'a> PeerRule<'a> {
    pub(crate) fn new(
        owner_sid: &str,
        offline_sid: &'a str,
        ports: &[u16],
        program: PathBuf,
    ) -> Result<Self, PeerRuleError> {
        let &[port] = ports else {
            return Err(PeerRuleError::Port);
        };
        if port == 0 {
            return Err(PeerRuleError::Port);
        }
        let package_sid = package_sid(&proxy_peer_profile(offline_sid, port))?;
        Ok(Self {
            name: format!("{}.proxy-peer", firewall_policy_id(owner_sid)),
            offline_sid,
            program,
            port: port.to_string(),
            package_sid,
        })
    }

    // Configure the complete rule before publishing it to the collection.
    #[allow(unsafe_code, dead_code)] // Only the elevated setup binary installs rules.
    pub(crate) fn install(&self, rules: &INetFwRules) -> Result<(), PeerRuleError> {
        unsafe {
            let rule: INetFwRule3 = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(self.name.as_str()))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetAction(NET_FW_ACTION_ALLOW)?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)?;
            rule.SetLocalAddresses(&BSTR::from("127.0.0.1"))?;
            rule.SetRemoteAddresses(&BSTR::from("127.0.0.1"))?;
            rule.SetLocalPorts(&BSTR::from(self.port.as_str()))?;
            rule.SetRemotePorts(&BSTR::from("*"))?;
            rule.SetApplicationName(&BSTR::from_wide(
                &self.program.as_os_str().encode_wide().collect::<Vec<_>>(),
            ))?;
            rule.SetLocalAppPackageId(&BSTR::from(self.package_sid.as_str()))?;
            rule.SetLocalUserAuthorizedList(&BSTR::from(format!(
                "O:LSD:(A;;CC;;;{})",
                self.offline_sid
            )))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetEdgeTraversal(VARIANT_FALSE)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            rules.Add(&rule.cast::<INetFwRule>()?)?;
        }
        self.verify(rules)
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify(&self, rules: &INetFwRules) -> Result<(), PeerRuleError> {
        unsafe {
            let rule: INetFwRule3 = rules.Item(&BSTR::from(self.name.as_str()))?.cast()?;
            let program = std::ffi::OsString::from_wide(&rule.ApplicationName()?);
            let checks = [
                ("name", rule.Name()? == self.name.as_str()),
                ("enabled", rule.Enabled()? == VARIANT_TRUE),
                ("direction", rule.Direction()? == NET_FW_RULE_DIR_IN),
                ("action", rule.Action()? == NET_FW_ACTION_ALLOW),
                ("protocol", rule.Protocol()? == NET_FW_IP_PROTOCOL_TCP.0),
                (
                    "local addresses",
                    address_sets_match(&rule.LocalAddresses()?.to_string(), "127.0.0.1"),
                ),
                (
                    "remote addresses",
                    address_sets_match(&rule.RemoteAddresses()?.to_string(), "127.0.0.1"),
                ),
                (
                    "local port",
                    port_sets_match(&rule.LocalPorts()?.to_string(), &self.port),
                ),
                (
                    "remote ports",
                    port_sets_match(&rule.RemotePorts()?.to_string(), "*"),
                ),
                (
                    "application",
                    cageforge_path::paths_equal(Path::new(&program), &self.program),
                ),
                (
                    "package",
                    rule.LocalAppPackageId()?
                        .to_string()
                        .eq_ignore_ascii_case(&self.package_sid),
                ),
                (
                    "account",
                    local_user_scope_matches(
                        &rule.LocalUserAuthorizedList()?.to_string(),
                        self.offline_sid,
                    ),
                ),
                ("profiles", rule.Profiles()? == NET_FW_PROFILE2_ALL.0),
                ("edge traversal", rule.EdgeTraversal()? == VARIANT_FALSE),
            ];
            for (name, matches) in checks {
                if !matches {
                    return Err(PeerRuleError::Property(name));
                }
            }
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
fn package_sid(name: &str) -> Result<String, PeerRuleError> {
    use windows_sys::Win32::{
        Foundation::GetLastError,
        Security::{
            Authorization::ConvertSidToStringSidW, FreeSid,
            Isolation::DeriveAppContainerSidFromAppContainerName,
        },
    };
    let mut sid = std::ptr::null_mut();
    let status = unsafe {
        DeriveAppContainerSidFromAppContainerName(
            crate::native_strings::wide(name).as_ptr(),
            &mut sid,
        )
    };
    if status < 0 {
        return Err(PeerRuleError::Package(status as u32));
    }
    let mut value = std::ptr::null_mut();
    let text = if unsafe { ConvertSidToStringSidW(sid, &mut value) } == 0 {
        Err(PeerRuleError::Package(unsafe { GetLastError() }))
    } else {
        crate::native_strings::local_sid_string(value).ok_or(PeerRuleError::Package(
            windows_sys::Win32::Foundation::ERROR_INVALID_SID,
        ))
    };
    unsafe { FreeSid(sid) };
    text
}
