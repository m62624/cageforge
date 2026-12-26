// SPDX-License-Identifier: Apache-2.0

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, INetFwRules, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_ANY, NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_MODIFY_STATE_OK,
    NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::core::{BSTR, Interface};

use crate::firewall_contract::{
    FIREWALL_LOOPBACK_ADDRESSES as LOOPBACK_ADDRESSES,
    FIREWALL_NON_LOOPBACK_ADDRESSES as NON_LOOPBACK_ADDRESSES, active_firewall_profiles,
    address_sets_match, blocked_port_complement, firewall_policy_id, local_user_scope_matches,
    port_sets_match,
};
use crate::setup_protocol::{SetupFailureCode, SetupRequest, SetupStage};

use super::{NativeSetupFailure, NativeSetupResult};

struct RuleSpec {
    name: String,
    description: String,
    protocol: i32,
    remote_addresses: &'static str,
    remote_ports: Option<String>,
    local_user_sddl: String,
    offline_sid: String,
}

struct ComApartment;

#[allow(unsafe_code)]
impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

#[allow(unsafe_code)]
pub(super) fn install_and_verify(
    request: &SetupRequest,
    offline_sid: Option<&str>,
    include_mxc: bool,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<String> {
    progress(SetupStage::Firewall, "initializing firewall COM apartment");
    let _apartment = initialize_com()?;
    progress(SetupStage::Firewall, "opening firewall policy");
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| {
                firewall_error(
                    SetupFailureCode::FirewallPolicyAccess,
                    error.code().0 as u32,
                    format!("failed to open Windows Firewall policy: {error}"),
                )
            },
        )?;
    progress(
        SetupStage::Firewall,
        "reading effective firewall policy state",
    );
    let modify_state = unsafe { policy.LocalPolicyModifyState() }.map_err(|error| {
        firewall_error(
            SetupFailureCode::FirewallPolicyAccess,
            error.code().0 as u32,
            format!("failed to query effective local firewall policy: {error}"),
        )
    })?;
    if modify_state != NET_FW_MODIFY_STATE_OK {
        return Err(firewall_error(
            SetupFailureCode::FirewallPolicyIneffective,
            modify_state.0 as u32,
            "local firewall rules are overridden or ineffective for an active profile",
        ));
    }
    verify_active_profiles_enabled(&policy)?;
    progress(SetupStage::Firewall, "opening firewall rule collection");
    let rules = unsafe { policy.Rules() }.map_err(|error| {
        firewall_error(
            SetupFailureCode::FirewallPolicyAccess,
            error.code().0 as u32,
            format!("failed to enumerate Windows Firewall rules: {error}"),
        )
    })?;

    let policy_id = firewall_policy_id(&request.owner_sid);
    if let Some(offline_sid) = offline_sid {
        let local_user_sddl = format!("O:LSD:(A;;CC;;;{offline_sid})");
        let blocked_ports = blocked_port_complement(&request.proxy_ports);
        let specs = [
            RuleSpec {
                name: format!("{policy_id}.non-loopback"),
                description: "Cageforge offline sandbox - block non-loopback outbound".to_string(),
                protocol: NET_FW_IP_PROTOCOL_ANY.0,
                remote_addresses: NON_LOOPBACK_ADDRESSES,
                remote_ports: None,
                local_user_sddl: local_user_sddl.clone(),
                offline_sid: offline_sid.to_string(),
            },
            RuleSpec {
                name: format!("{policy_id}.loopback-udp"),
                description: "Cageforge offline sandbox - block loopback UDP".to_string(),
                protocol: NET_FW_IP_PROTOCOL_UDP.0,
                remote_addresses: LOOPBACK_ADDRESSES,
                remote_ports: None,
                local_user_sddl: local_user_sddl.clone(),
                offline_sid: offline_sid.to_string(),
            },
            RuleSpec {
                name: format!("{policy_id}.loopback-tcp"),
                description: "Cageforge offline sandbox - block loopback TCP except ingress"
                    .to_string(),
                protocol: NET_FW_IP_PROTOCOL_TCP.0,
                remote_addresses: LOOPBACK_ADDRESSES,
                remote_ports: Some(blocked_ports),
                local_user_sddl,
                offline_sid: offline_sid.to_string(),
            },
        ];
        for spec in &specs {
            ensure_rule(&rules, spec, progress)?;
        }
    }
    // Add allows multiple rules with the same name. Replace the receiver
    // rules while the installation lock excludes every running client.
    for suffix in ["proxy-peer", "mxc-peer"] {
        remove_named_rules(&rules, &format!("{policy_id}.{suffix}"))?;
    }
    let program = request
        .state_directory
        .join("bin")
        .join(crate::runner_installation::COMMAND_RUNNER_NAME);
    crate::peer_firewall::PeerRule::selected(
        &request.owner_sid,
        offline_sid,
        include_mxc,
        &request.proxy_ports,
        program,
    )
    .and_then(|peers| peers.iter().try_for_each(|peer| peer.install(&rules)))
    .map_err(|source| {
        let code = match &source {
            crate::peer_firewall::PeerRuleError::Api { source, .. } => Some(source.code().0 as u32),
            crate::peer_firewall::PeerRuleError::Package(code) => Some(*code),
            _ => None,
        };
        NativeSetupFailure::new(
            SetupStage::Firewall,
            SetupFailureCode::FirewallRuleReadBack,
            code,
            source.to_string(),
        )
    })?;
    progress(
        SetupStage::Firewall,
        "completed firewall policy verification",
    );
    Ok(policy_id)
}

#[allow(unsafe_code)]
fn verify_active_profiles_enabled(policy: &INetFwPolicy2) -> NativeSetupResult<()> {
    let mask = unsafe { policy.CurrentProfileTypes() }.map_err(|error| {
        firewall_error(
            SetupFailureCode::FirewallPolicyAccess,
            error.code().0 as u32,
            format!("failed to query active Windows Firewall profiles: {error}"),
        )
    })?;
    let profiles = active_firewall_profiles(mask).ok_or_else(|| {
        firewall_error(
            SetupFailureCode::FirewallActiveProfilesInvalid,
            mask as u32,
            format!("Windows Firewall returned invalid active-profile mask {mask:#x}"),
        )
    })?;
    for profile in profiles {
        let enabled = unsafe { policy.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(profile)) }
            .map_err(|error| {
                firewall_error(
                    SetupFailureCode::FirewallPolicyAccess,
                    error.code().0 as u32,
                    format!(
                        "failed to query Windows Firewall enabled state for active profile {profile:#x}: {error}"
                    ),
                )
            })?;
        if enabled != VARIANT_TRUE {
            return Err(firewall_error(
                SetupFailureCode::FirewallProfileDisabled,
                profile as u32,
                format!("Windows Firewall is disabled for active profile {profile:#x}"),
            ));
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(super) fn remove(owner_sid: &str) -> NativeSetupResult<()> {
    let _apartment = initialize_com()?;
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| {
                firewall_error(
                    SetupFailureCode::Cleanup,
                    error.code().0 as u32,
                    format!("failed to open Windows Firewall for cleanup: {error}"),
                )
            },
        )?;
    let rules = unsafe { policy.Rules() }.map_err(|error| {
        firewall_error(
            SetupFailureCode::Cleanup,
            error.code().0 as u32,
            format!("failed to enumerate Windows Firewall rules for cleanup: {error}"),
        )
    })?;
    let policy_id = firewall_policy_id(owner_sid);
    for suffix in [
        "non-loopback",
        "loopback-udp",
        "loopback-tcp",
        "proxy-peer",
        "mxc-peer",
    ] {
        remove_named_rules(&rules, &format!("{policy_id}.{suffix}"))?;
    }
    Ok(())
}

// Older repeated installs could leave several copies. Remove only the exact
// owner-scoped name. Bound the loop if an external policy keeps restoring it.
#[allow(unsafe_code)]
fn remove_named_rules(rules: &INetFwRules, name: &str) -> NativeSetupResult<()> {
    let failed = |error: windows::core::Error| {
        firewall_error(
            SetupFailureCode::Cleanup,
            error.code().0 as u32,
            format!("failed to reconcile Windows Firewall rule {name:?}: {error}"),
        )
    };
    let key = BSTR::from(name);
    let count = unsafe { rules.Count() }.map_err(failed)?;
    for remaining in (0..=count).rev() {
        match unsafe { rules.Item(&key) } {
            Err(error) if error.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(()),
            Err(error) => return Err(failed(error)),
            Ok(_) if remaining == 0 => break,
            Ok(_) => unsafe { rules.Remove(&key) }.map_err(failed)?,
        }
    }
    Err(firewall_error(
        SetupFailureCode::Cleanup,
        0,
        format!("Windows Firewall rule {name:?} is still present"),
    ))
}

#[allow(unsafe_code)]
fn initialize_com() -> NativeSetupResult<ComApartment> {
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
        .ok()
        .map_err(|error| {
            firewall_error(
                SetupFailureCode::FirewallComInitialization,
                error.code().0 as u32,
                format!("failed to initialize COM for Windows Firewall: {error}"),
            )
        })?;
    Ok(ComApartment)
}

#[allow(unsafe_code)]
fn ensure_rule(
    rules: &INetFwRules,
    spec: &RuleSpec,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<()> {
    report_rule(progress, spec, "looking up");
    let name = BSTR::from(spec.name.as_str());
    let rule = match unsafe { rules.Item(&name) } {
        Ok(rule) => rule.cast::<INetFwRule3>().map_err(|error| {
            firewall_error(
                SetupFailureCode::FirewallRuleCreate,
                error.code().0 as u32,
                format!(
                    "existing firewall rule {:?} does not support user scoping: {error}",
                    spec.name
                ),
            )
        })?,
        Err(_) => {
            let rule: INetFwRule3 =
                unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }.map_err(
                    |error| {
                        firewall_error(
                            SetupFailureCode::FirewallRuleCreate,
                            error.code().0 as u32,
                            format!("failed to create firewall rule {:?}: {error}", spec.name),
                        )
                    },
                )?;
            configure_rule(&rule, spec, progress)?;
            let base: INetFwRule = rule.cast().map_err(|error| {
                firewall_error(
                    SetupFailureCode::FirewallRuleCreate,
                    error.code().0 as u32,
                    format!("failed to convert firewall rule {:?}: {error}", spec.name),
                )
            })?;
            report_rule(progress, spec, "adding");
            unsafe { rules.Add(&base) }.map_err(|error| {
                firewall_error(
                    SetupFailureCode::FirewallRuleCreate,
                    error.code().0 as u32,
                    format!("failed to install firewall rule {:?}: {error}", spec.name),
                )
            })?;
            rule
        }
    };
    configure_rule(&rule, spec, progress)?;
    verify_rule(&rule, spec, progress)
}

#[allow(unsafe_code)]
fn configure_rule(
    rule: &INetFwRule3,
    spec: &RuleSpec,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<()> {
    report_rule(progress, spec, "setting name");
    unsafe { rule.SetName(&BSTR::from(spec.name.as_str())) }
        .map_err(|error| configure_failure(spec, "name", error))?;
    report_rule(progress, spec, "setting description");
    unsafe { rule.SetDescription(&BSTR::from(spec.description.as_str())) }
        .map_err(|error| configure_failure(spec, "description", error))?;
    report_rule(progress, spec, "setting direction");
    unsafe { rule.SetDirection(NET_FW_RULE_DIR_OUT) }
        .map_err(|error| configure_failure(spec, "direction", error))?;
    report_rule(progress, spec, "setting action");
    unsafe { rule.SetAction(NET_FW_ACTION_BLOCK) }
        .map_err(|error| configure_failure(spec, "action", error))?;
    report_rule(progress, spec, "setting enabled state");
    unsafe { rule.SetEnabled(VARIANT_TRUE) }
        .map_err(|error| configure_failure(spec, "enabled state", error))?;
    report_rule(progress, spec, "setting profiles");
    unsafe { rule.SetProfiles(NET_FW_PROFILE2_ALL.0) }
        .map_err(|error| configure_failure(spec, "profiles", error))?;
    report_rule(progress, spec, "setting protocol");
    unsafe { rule.SetProtocol(spec.protocol) }
        .map_err(|error| configure_failure(spec, "protocol", error))?;
    report_rule(progress, spec, "setting remote addresses");
    unsafe { rule.SetRemoteAddresses(&BSTR::from(spec.remote_addresses)) }
        .map_err(|error| configure_failure(spec, "remote addresses", error))?;
    if spec.protocol == NET_FW_IP_PROTOCOL_TCP.0 || spec.protocol == NET_FW_IP_PROTOCOL_UDP.0 {
        report_rule(progress, spec, "setting remote ports");
        unsafe { rule.SetRemotePorts(&BSTR::from(spec.remote_ports.as_deref().unwrap_or("*"))) }
            .map_err(|error| configure_failure(spec, "remote ports", error))?;
    }
    report_rule(progress, spec, "setting local user authorization");
    unsafe { rule.SetLocalUserAuthorizedList(&BSTR::from(spec.local_user_sddl.as_str())) }
        .map_err(|error| configure_failure(spec, "local user authorization", error))
}

#[allow(unsafe_code)]
fn verify_rule(
    rule: &INetFwRule3,
    spec: &RuleSpec,
    progress: &mut dyn FnMut(SetupStage, &str),
) -> NativeSetupResult<()> {
    report_rule(progress, spec, "reading name");
    let actual_name = unsafe { rule.Name() }
        .map(|value| value.to_string())
        .map_err(|error| read_back_failure(spec, "name", error))?;
    require_property(
        spec,
        "name",
        &spec.name,
        &actual_name,
        actual_name == spec.name,
    )?;

    report_rule(progress, spec, "reading description");
    let actual_description = unsafe { rule.Description() }
        .map(|value| value.to_string())
        .map_err(|error| read_back_failure(spec, "description", error))?;
    require_property(
        spec,
        "description",
        &spec.description,
        &actual_description,
        actual_description == spec.description,
    )?;

    report_rule(progress, spec, "reading direction");
    let actual_direction =
        unsafe { rule.Direction() }.map_err(|error| read_back_failure(spec, "direction", error))?;
    require_property(
        spec,
        "direction",
        &NET_FW_RULE_DIR_OUT.0.to_string(),
        &actual_direction.0.to_string(),
        actual_direction == NET_FW_RULE_DIR_OUT,
    )?;

    report_rule(progress, spec, "reading action");
    let actual_action =
        unsafe { rule.Action() }.map_err(|error| read_back_failure(spec, "action", error))?;
    require_property(
        spec,
        "action",
        &NET_FW_ACTION_BLOCK.0.to_string(),
        &actual_action.0.to_string(),
        actual_action == NET_FW_ACTION_BLOCK,
    )?;

    report_rule(progress, spec, "reading enabled state");
    let actual_enabled =
        unsafe { rule.Enabled() }.map_err(|error| read_back_failure(spec, "enabled", error))?;
    require_property(
        spec,
        "enabled",
        &VARIANT_TRUE.0.to_string(),
        &actual_enabled.0.to_string(),
        actual_enabled == VARIANT_TRUE,
    )?;

    report_rule(progress, spec, "reading profiles");
    let actual_profiles =
        unsafe { rule.Profiles() }.map_err(|error| read_back_failure(spec, "profiles", error))?;
    require_property(
        spec,
        "profiles",
        &NET_FW_PROFILE2_ALL.0.to_string(),
        &actual_profiles.to_string(),
        actual_profiles == NET_FW_PROFILE2_ALL.0,
    )?;

    report_rule(progress, spec, "reading protocol");
    let actual_protocol =
        unsafe { rule.Protocol() }.map_err(|error| read_back_failure(spec, "protocol", error))?;
    require_property(
        spec,
        "protocol",
        &spec.protocol.to_string(),
        &actual_protocol.to_string(),
        actual_protocol == spec.protocol,
    )?;

    report_rule(progress, spec, "reading remote addresses");
    let actual_addresses = unsafe { rule.RemoteAddresses() }
        .map(|value| value.to_string())
        .map_err(|error| read_back_failure(spec, "remote addresses", error))?;
    require_property(
        spec,
        "remote addresses",
        spec.remote_addresses,
        &actual_addresses,
        address_sets_match(&actual_addresses, spec.remote_addresses),
    )?;

    if spec.protocol == NET_FW_IP_PROTOCOL_TCP.0 || spec.protocol == NET_FW_IP_PROTOCOL_UDP.0 {
        let expected_ports = spec.remote_ports.as_deref().unwrap_or("*");
        report_rule(progress, spec, "reading remote ports");
        let actual_ports = unsafe { rule.RemotePorts() }
            .map(|value| value.to_string())
            .map_err(|error| read_back_failure(spec, "remote ports", error))?;
        require_property(
            spec,
            "remote ports",
            expected_ports,
            &actual_ports,
            port_sets_match(&actual_ports, expected_ports),
        )?;
    }

    report_rule(progress, spec, "reading local user authorization");
    let actual_user = unsafe { rule.LocalUserAuthorizedList() }
        .map(|value| value.to_string())
        .map_err(|error| read_back_failure(spec, "local user authorization", error))?;
    require_property(
        spec,
        "local user authorization",
        &format!("one COM_RIGHTS_EXECUTE ACE for {}", spec.offline_sid),
        &actual_user,
        local_user_scope_matches(&actual_user, &spec.offline_sid),
    )?;
    report_rule(progress, spec, "verified");
    Ok(())
}

fn report_rule(progress: &mut dyn FnMut(SetupStage, &str), spec: &RuleSpec, operation: &str) {
    progress(
        SetupStage::Firewall,
        &format!("{operation} firewall rule {}", spec.name),
    );
}

fn configure_failure(
    spec: &RuleSpec,
    property: &'static str,
    error: windows::core::Error,
) -> NativeSetupFailure {
    firewall_error(
        SetupFailureCode::FirewallRuleConfigure,
        error.code().0 as u32,
        format!(
            "failed to configure firewall rule {:?} property {property:?}: {error}",
            spec.name
        ),
    )
}

fn read_back_failure(
    spec: &RuleSpec,
    property: &'static str,
    error: windows::core::Error,
) -> NativeSetupFailure {
    firewall_error(
        SetupFailureCode::FirewallRuleReadBack,
        error.code().0 as u32,
        format!(
            "failed to read firewall rule {:?} property {property:?}: {error}",
            spec.name
        ),
    )
}

fn require_property(
    spec: &RuleSpec,
    property: &'static str,
    expected: &str,
    actual: &str,
    matches: bool,
) -> NativeSetupResult<()> {
    if matches {
        Ok(())
    } else {
        Err(firewall_error(
            SetupFailureCode::FirewallRuleReadBack,
            0,
            format!(
                "firewall rule {:?} property {property:?} mismatch: expected {expected:?}, found {actual:?}",
                spec.name
            ),
        ))
    }
}

fn firewall_error(
    code: SetupFailureCode,
    native_code: u32,
    detail: impl Into<String>,
) -> NativeSetupFailure {
    NativeSetupFailure::new(SetupStage::Firewall, code, Some(native_code), detail)
}
