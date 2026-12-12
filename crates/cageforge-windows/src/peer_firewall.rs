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
    #[error("proxy receiver firewall rule: {operation} failed: {source}")]
    Api {
        operation: &'static str,
        source: windows::core::Error,
    },
    #[error("cannot derive proxy peer package SID: {0:#x}")]
    Package(u32),
    #[error("expected one nonzero proxy port")]
    Port,
    #[error("unexpected proxy receiver firewall property: {0}")]
    Property(&'static str),
}

fn api_error(operation: &'static str) -> impl FnOnce(windows::core::Error) -> PeerRuleError {
    move |source| PeerRuleError::Api { operation, source }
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
            rule.SetLocalAddresses(&BSTR::from("127.0.0.1"))
                .map_err(api_error("SetLocalAddresses"))?;
            rule.SetRemoteAddresses(&BSTR::from("127.0.0.1"))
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
                self.offline_sid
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
                        "127.0.0.1",
                    ),
                ),
                (
                    "remote addresses",
                    address_sets_match(
                        &rule
                            .RemoteAddresses()
                            .map_err(api_error("get_RemoteAddresses"))?
                            .to_string(),
                        "127.0.0.1",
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
                        self.offline_sid,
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};

    #[test]
    #[ignore = "requires an elevated disposable Windows runner"]
    #[allow(unsafe_code)]
    fn compare_disabled_receiver_rules() {
        let directory = tempfile::tempdir().unwrap();
        let program = directory
            .path()
            .join("cageforge-windows-command-runner.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let canonical = std::fs::canonicalize(&program).unwrap();
        let long_program = canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
        let account = std::env::var("CAGEFORGE_TEST_ACCOUNT_SID").unwrap();
        let package = package_sid(&proxy_peer_profile(&account, 49001)).unwrap();
        let user = BSTR::from(format!("O:LSD:(A;;CC;;;{account})"));
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
            let policy: INetFwPolicy2 =
                CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).unwrap();
            let rules = policy.Rules().unwrap();
            for (path_label, path) in [
                ("temp", program.as_path()),
                ("long", Path::new(long_program)),
            ] {
                for (label, app, pkg, principal) in [
                    ("network", false, false, false),
                    ("exe", true, false, false),
                    ("package", false, true, false),
                    ("user", false, false, true),
                    ("exe-package", true, true, false),
                    ("exe-user", true, false, true),
                    ("package-user", false, true, true),
                    ("all", true, true, true),
                ] {
                    let name = BSTR::from(format!(
                        "Cageforge.Diagnostic.{}.{}.{}",
                        std::process::id(),
                        path_label,
                        label
                    ));
                    let rule: INetFwRule3 =
                        CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).unwrap();
                    rule.SetName(&name).unwrap();
                    rule.SetDirection(NET_FW_RULE_DIR_IN).unwrap();
                    rule.SetAction(NET_FW_ACTION_ALLOW).unwrap();
                    rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0).unwrap();
                    rule.SetLocalAddresses(&BSTR::from("127.0.0.1")).unwrap();
                    rule.SetRemoteAddresses(&BSTR::from("127.0.0.1")).unwrap();
                    rule.SetLocalPorts(&BSTR::from("49001")).unwrap();
                    rule.SetRemotePorts(&BSTR::from("*")).unwrap();
                    if app {
                        rule.SetApplicationName(&BSTR::from_wide(
                            &path.as_os_str().encode_wide().collect::<Vec<_>>(),
                        ))
                        .unwrap();
                    }
                    if pkg {
                        rule.SetLocalAppPackageId(&BSTR::from(package.as_str()))
                            .unwrap();
                    }
                    if principal {
                        rule.SetLocalUserAuthorizedList(&user).unwrap();
                    }
                    rule.SetProfiles(NET_FW_PROFILE2_ALL.0).unwrap();
                    rule.SetEdgeTraversal(VARIANT_FALSE).unwrap();
                    rule.SetEnabled(VARIANT_FALSE).unwrap();
                    match rules.Add(&rule.cast::<INetFwRule>().unwrap()) {
                        Ok(()) => {
                            let enabled =
                                rules.Item(&name).and_then(|installed| installed.Enabled());
                            rules.Remove(&name).unwrap();
                            assert_eq!(enabled.unwrap(), VARIANT_FALSE);
                            println!("FIREWALL-PROBE {path_label}/{label}: accepted");
                        }
                        Err(error) => println!("FIREWALL-PROBE {path_label}/{label}: {error}"),
                    }
                }
            }
            drop(rules);
            drop(policy);
            CoUninitialize();
        }
    }
}
