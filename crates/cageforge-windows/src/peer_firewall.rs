// SPDX-License-Identifier: Apache-2.0

//! Setup and read-back of the loopback rule for the installed proxy receiver.

use std::fs::File;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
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

const LOOPBACK_ADDRESS: &str = "127.0.0.1";

pub(crate) struct PeerRule<'a> {
    pub(crate) name: String,
    program: PathBuf,
    _pinned_program: File,
    port: String,
    account_sid: &'a str,
    package_sid: String,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PeerRuleError {
    #[error("proxy receiver firewall rule: {operation} failed: {source}")]
    Api {
        operation: &'static str,
        source: windows::core::Error,
    },
    #[error("cannot resolve the installed proxy receiver for Windows Firewall: {0}")]
    Program(#[from] crate::setup_pinned_file::SetupPinnedFileError),
    #[error("cannot derive proxy peer package SID: {0:#x}")]
    Package(u32),
    #[error("expected one nonzero proxy port")]
    Port,
    #[error("unexpected proxy receiver firewall property: {0}")]
    Property(&'static str),
}

impl<'a> PeerRule<'a> {
    /// The two receivers have different package identities and logon users.
    /// The offline user retains the WFP block on the owner's odd port.
    pub(crate) fn selected(
        owner_sid: &'a str,
        offline_sid: Option<&'a str>,
        include_mxc: bool,
        ports: &[u16],
        program: PathBuf,
    ) -> Result<Vec<Self>, PeerRuleError> {
        let mut peers = Vec::with_capacity(2);
        if let Some(sid) = offline_sid {
            peers.push(Self::new(owner_sid, sid, ports, program.clone())?);
        }
        if include_mxc {
            peers.push(Self::new(
                owner_sid,
                owner_sid,
                &[mxc_port(ports).ok_or(PeerRuleError::Port)?],
                program,
            )?);
        }
        if peers.is_empty() {
            return Err(PeerRuleError::Port);
        }
        Ok(peers)
    }

    fn new(
        owner_sid: &str,
        account_sid: &'a str,
        ports: &[u16],
        program: PathBuf,
    ) -> Result<Self, PeerRuleError> {
        let &[port] = ports else {
            return Err(PeerRuleError::Port);
        };
        if port == 0 {
            return Err(PeerRuleError::Port);
        }
        let package_sid = package_sid(&proxy_peer_profile(account_sid, port))?;
        let pinned = crate::setup_pinned_file::open_for_readback(&program, true)?;
        let handle = pinned.as_raw_handle() as _;
        let final_path = crate::setup_pinned_file::final_path_for_open_handle(&program, handle)?;
        // Firewall requires a long DOS path. Verify its ordinary spelling against
        // the same handle before using it for either installation or read-back.
        let program = cageforge_path::normalize_lexical_path(&final_path).into_owned();
        crate::setup_pinned_file::verify_open_path(&program, handle, false)?;
        Ok(Self {
            name: format!(
                "{}.{}",
                firewall_policy_id(owner_sid),
                if account_sid == owner_sid {
                    "mxc-peer"
                } else {
                    "proxy-peer"
                }
            ),
            account_sid,
            program,
            _pinned_program: pinned,
            port: port.to_string(),
            package_sid,
        })
    }

    // Configure the complete rule before publishing it to the collection.
    #[allow(unsafe_code, dead_code)] // Only the elevated setup binary installs rules.
    pub(crate) fn install(&self, rules: &INetFwRules) -> Result<(), PeerRuleError> {
        unsafe {
            let rule: INetFwRule3 = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(api_error("CoCreateInstance(NetFwRule)"))?;
            rule.SetName(&BSTR::from(self.name.as_str()))
                .map_err(api_error("SetName"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)
                .map_err(api_error("SetDirection"))?;
            rule.SetAction(NET_FW_ACTION_ALLOW)
                .map_err(api_error("SetAction"))?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)
                .map_err(api_error("SetProtocol"))?;
            rule.SetLocalAddresses(&BSTR::from(LOOPBACK_ADDRESS))
                .map_err(api_error("SetLocalAddresses"))?;
            rule.SetRemoteAddresses(&BSTR::from(LOOPBACK_ADDRESS))
                .map_err(api_error("SetRemoteAddresses"))?;
            rule.SetLocalPorts(&BSTR::from(self.port.as_str()))
                .map_err(api_error("SetLocalPorts"))?;
            rule.SetRemotePorts(&BSTR::from("*"))
                .map_err(api_error("SetRemotePorts"))?;
            rule.SetApplicationName(&BSTR::from_wide(
                &self.program.as_os_str().encode_wide().collect::<Vec<_>>(),
            ))
            .map_err(api_error("SetApplicationName"))?;
            rule.SetLocalAppPackageId(&BSTR::from(self.package_sid.as_str()))
                .map_err(api_error("SetLocalAppPackageId"))?;
            rule.SetLocalUserAuthorizedList(&BSTR::from(format!(
                "O:LSD:(A;;CC;;;{})",
                self.account_sid
            )))
            .map_err(api_error("SetLocalUserAuthorizedList"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(api_error("SetProfiles"))?;
            rule.SetEdgeTraversal(VARIANT_FALSE)
                .map_err(api_error("SetEdgeTraversal"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(api_error("SetEnabled"))?;
            let base_rule = rule
                .cast::<INetFwRule>()
                .map_err(api_error("QueryInterface(INetFwRule)"))?;
            rules
                .Add(&base_rule)
                .map_err(api_error("INetFwRules::Add"))?;
        }
        self.verify(rules)
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify(&self, rules: &INetFwRules) -> Result<(), PeerRuleError> {
        unsafe {
            let rule: INetFwRule3 = rules
                .Item(&BSTR::from(self.name.as_str()))
                .map_err(api_error("INetFwRules::Item"))?
                .cast()
                .map_err(api_error("QueryInterface(INetFwRule3)"))?;
            let program = std::ffi::OsString::from_wide(
                &rule
                    .ApplicationName()
                    .map_err(api_error("get_ApplicationName"))?,
            );
            let checks = [
                (
                    "name",
                    rule.Name().map_err(api_error("get_Name"))? == self.name.as_str(),
                ),
                (
                    "enabled",
                    rule.Enabled().map_err(api_error("get_Enabled"))? == VARIANT_TRUE,
                ),
                (
                    "direction",
                    rule.Direction().map_err(api_error("get_Direction"))? == NET_FW_RULE_DIR_IN,
                ),
                (
                    "action",
                    rule.Action().map_err(api_error("get_Action"))? == NET_FW_ACTION_ALLOW,
                ),
                (
                    "protocol",
                    rule.Protocol().map_err(api_error("get_Protocol"))? == NET_FW_IP_PROTOCOL_TCP.0,
                ),
                (
                    "local addresses",
                    address_sets_match(
                        &rule
                            .LocalAddresses()
                            .map_err(api_error("get_LocalAddresses"))?
                            .to_string(),
                        LOOPBACK_ADDRESS,
                    ),
                ),
                (
                    "remote addresses",
                    address_sets_match(
                        &rule
                            .RemoteAddresses()
                            .map_err(api_error("get_RemoteAddresses"))?
                            .to_string(),
                        LOOPBACK_ADDRESS,
                    ),
                ),
                (
                    "local port",
                    port_sets_match(
                        &rule
                            .LocalPorts()
                            .map_err(api_error("get_LocalPorts"))?
                            .to_string(),
                        &self.port,
                    ),
                ),
                (
                    "remote ports",
                    port_sets_match(
                        &rule
                            .RemotePorts()
                            .map_err(api_error("get_RemotePorts"))?
                            .to_string(),
                        "*",
                    ),
                ),
                (
                    "application",
                    cageforge_path::paths_equal(Path::new(&program), &self.program),
                ),
                (
                    "package",
                    rule.LocalAppPackageId()
                        .map_err(api_error("get_LocalAppPackageId"))?
                        .to_string()
                        .eq_ignore_ascii_case(&self.package_sid),
                ),
                (
                    "account",
                    local_user_scope_matches(
                        &rule
                            .LocalUserAuthorizedList()
                            .map_err(api_error("get_LocalUserAuthorizedList"))?
                            .to_string(),
                        self.account_sid,
                    ),
                ),
                (
                    "profiles",
                    rule.Profiles().map_err(api_error("get_Profiles"))? == NET_FW_PROFILE2_ALL.0,
                ),
                (
                    "edge traversal",
                    rule.EdgeTraversal()
                        .map_err(api_error("get_EdgeTraversal"))?
                        == VARIANT_FALSE,
                ),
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

pub(crate) fn mxc_receiver_sid(owner: &str, ports: &[u16]) -> Result<String, PeerRuleError> {
    let port = mxc_port(ports).ok_or(PeerRuleError::Port)?;
    package_sid(&proxy_peer_profile(owner, port))
}

pub(crate) fn mxc_port(ports: &[u16]) -> Option<u16> {
    match ports {
        [port @ 40000..=49150] if port.is_multiple_of(2) => port.checked_add(1),
        _ => None,
    }
}

fn api_error(operation: &'static str) -> impl FnOnce(windows::core::Error) -> PeerRuleError {
    move |source| PeerRuleError::Api { operation, source }
}

#[allow(unsafe_code)]
pub(crate) fn package_sid(name: &str) -> Result<String, PeerRuleError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_mxc_port_never_wraps_or_reuses_the_acl_port() {
        assert_eq!(mxc_port(&[40000]), Some(40001));
        assert_eq!(mxc_port(&[49150]), Some(49151));
        for invalid in [
            &[][..],
            &[40001],
            &[39998],
            &[49152],
            &[65535],
            &[40000, 40001],
        ] {
            assert_eq!(mxc_port(invalid), None);
        }
    }

    #[test]
    fn firewall_uses_the_same_long_program_name_for_both_path_spellings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("proxy receiver regression.exe");
        std::fs::write(&path, b"fixture").unwrap();
        let final_path = std::fs::canonicalize(&path).unwrap();
        let expected = cageforge_path::normalize_lexical_path(&final_path);
        assert_ne!(expected.as_os_str(), final_path.as_os_str());
        for supplied in [path, final_path.clone()] {
            let rule = PeerRule::new("S-1-5-18", "S-1-5-19", &[49001], supplied).unwrap();
            assert_eq!(rule.program.as_os_str(), expected.as_os_str());
        }
    }
}
