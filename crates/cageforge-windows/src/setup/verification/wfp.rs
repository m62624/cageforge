// SPDX-License-Identifier: Apache-2.0

use std::ffi::c_void;
use std::mem::zeroed;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_UINT8, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterGetByKey0, FwpmFreeMemory0, FwpmProviderGetByKey0, FwpmSubLayerGetByKey0,
};
use windows_sys::Win32::Networking::WinSock::IPPROTO_TCP;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
use windows_sys::core::GUID;

use crate::error::WindowsSetupVerificationError;
use crate::firewall_contract::{
    WFP_BASE_FILTERS, WFP_IPV4_LOOPBACK_HOST_ORDER as IPV4_LOOPBACK_HOST_ORDER,
    WFP_PROVIDER_KEY as PROVIDER_KEY, WFP_SUBLAYER_KEY as SUBLAYER_KEY,
    WFP_TRANSACTION_WAIT_TIMEOUT_MS, WfpBaseCondition, wfp_filter_guid as derived_guid,
    wfp_guid_equal as guid_eq, wfp_guid_string as guid_string, wfp_owner_key as owner_key,
    wfp_wide as wide,
};
use crate::setup::WindowsSetupDetails;
use crate::wfp_condition::{ConditionSpec, condition_matches};

struct FilterExpectation {
    key: GUID,
    name: String,
    layer_key: GUID,
    action: u32,
    weight: u8,
    conditions: Vec<ConditionSpec>,
}

struct Engine(HANDLE);

struct WfpAllocation<T>(*mut T);

impl Engine {
    #[allow(unsafe_code)]
    fn open() -> Result<Self, WindowsSetupVerificationError> {
        let name = wide("Cageforge Windows sandbox WFP verification");
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.displayData.name = name.as_ptr().cast_mut();
        session.txnWaitTimeoutInMSec = WFP_TRANSACTION_WAIT_TIMEOUT_MS;
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                std::ptr::null(),
                &session,
                &mut handle,
            )
        };
        if status != 0 {
            return Err(WindowsSetupVerificationError::WfpEngineOpen { code: status });
        }
        Ok(Self(handle))
    }
}

#[allow(unsafe_code)]
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

#[allow(unsafe_code)]
impl<T> Drop for WfpAllocation<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmFreeMemory0((&raw mut self.0).cast::<*mut c_void>());
            }
        }
    }
}

pub(super) fn verify(details: &WindowsSetupDetails) -> Result<(), WindowsSetupVerificationError> {
    if !details
        .wfp_provider_id()
        .eq_ignore_ascii_case(&guid_string(PROVIDER_KEY))
    {
        return Err(WindowsSetupVerificationError::WfpProvider { code: 0 });
    }
    let engine = Engine::open()?;
    verify_provider(&engine)?;
    verify_sublayer(&engine)?;
    let port_pair =
        crate::firewall_contract::proxy_port_pair_for_state_directory(details.state_directory());
    for filter in filter_expectations(details.owner_sid(), port_pair) {
        verify_filter(&engine, &filter, details.acl_accounts()?.offline_sid())?;
    }
    Ok(())
}

#[allow(unsafe_code)]
fn verify_provider(engine: &Engine) -> Result<(), WindowsSetupVerificationError> {
    let mut value = std::ptr::null_mut();
    let status = unsafe { FwpmProviderGetByKey0(engine.0, &PROVIDER_KEY, &mut value) };
    if status != 0 {
        return Err(WindowsSetupVerificationError::WfpProvider { code: status });
    }
    let value = WfpAllocation(value);
    let provider = unsafe { value.0.as_ref() }
        .ok_or(WindowsSetupVerificationError::WfpProvider { code: 0 })?;
    if guid_eq(provider.providerKey, PROVIDER_KEY)
        && provider.flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0
    {
        Ok(())
    } else {
        Err(WindowsSetupVerificationError::WfpProvider { code: 0 })
    }
}

#[allow(unsafe_code)]
fn verify_sublayer(engine: &Engine) -> Result<(), WindowsSetupVerificationError> {
    let mut value = std::ptr::null_mut();
    let status = unsafe { FwpmSubLayerGetByKey0(engine.0, &SUBLAYER_KEY, &mut value) };
    if status != 0 {
        return Err(WindowsSetupVerificationError::WfpSublayer { code: status });
    }
    let value = WfpAllocation(value);
    let sublayer = unsafe { value.0.as_ref() }
        .ok_or(WindowsSetupVerificationError::WfpSublayer { code: 0 })?;
    if guid_eq(sublayer.subLayerKey, SUBLAYER_KEY)
        && sublayer.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0
        && !sublayer.providerKey.is_null()
        && guid_eq(unsafe { *sublayer.providerKey }, PROVIDER_KEY)
    {
        Ok(())
    } else {
        Err(WindowsSetupVerificationError::WfpSublayer { code: 0 })
    }
}

#[allow(unsafe_code)]
fn verify_filter(
    engine: &Engine,
    expected: &FilterExpectation,
    offline_sid: &str,
) -> Result<(), WindowsSetupVerificationError> {
    let mut value = std::ptr::null_mut();
    let status = unsafe { FwpmFilterGetByKey0(engine.0, &expected.key, &mut value) };
    if status != 0 {
        return Err(WindowsSetupVerificationError::WfpFilter {
            name: expected.name.clone(),
            code: status,
        });
    }
    let value: WfpAllocation<FWPM_FILTER0> = WfpAllocation(value);
    let filter =
        unsafe { value.0.as_ref() }.ok_or_else(|| WindowsSetupVerificationError::WfpFilter {
            name: expected.name.clone(),
            code: 0,
        })?;
    let header_matches = guid_eq(filter.filterKey, expected.key)
        && filter.flags & FWPM_FILTER_FLAG_PERSISTENT != 0
        && guid_eq(filter.layerKey, expected.layer_key)
        && guid_eq(filter.subLayerKey, SUBLAYER_KEY)
        && !filter.providerKey.is_null()
        && guid_eq(unsafe { *filter.providerKey }, PROVIDER_KEY)
        && filter.action.r#type == expected.action
        && filter.weight.r#type == FWP_UINT8
        && unsafe { filter.weight.Anonymous.uint8 } == expected.weight
        && filter.numFilterConditions == expected.conditions.len() as u32
        && !filter.filterCondition.is_null();
    if !header_matches {
        return Err(WindowsSetupVerificationError::WfpFilter {
            name: expected.name.clone(),
            code: 0,
        });
    }
    let conditions = unsafe {
        std::slice::from_raw_parts(filter.filterCondition, filter.numFilterConditions as usize)
    };
    if conditions
        .iter()
        .zip(&expected.conditions)
        // The filter allocation owns the condition data for this iteration.
        .all(|(actual, expected)| unsafe { condition_matches(actual, expected, offline_sid) })
    {
        Ok(())
    } else {
        Err(WindowsSetupVerificationError::WfpFilter {
            name: expected.name.clone(),
            code: 0,
        })
    }
}

fn filter_expectations(owner_sid: &str, [ingress, retired]: [u16; 2]) -> Vec<FilterExpectation> {
    let mut filters = WFP_BASE_FILTERS
        .iter()
        .map(|spec| FilterExpectation {
            key: derived_guid(owner_sid, spec.label),
            name: format!("cageforge_{}_{}", spec.label, owner_key(owner_sid)),
            layer_key: spec.layer.key(),
            action: FWP_ACTION_BLOCK,
            weight: 1,
            conditions: vec![
                ConditionSpec::User,
                match spec.condition {
                    WfpBaseCondition::Protocol(protocol) => ConditionSpec::Protocol(protocol),
                    WfpBaseCondition::RemotePort(port) => ConditionSpec::RemotePort(port),
                },
            ],
        })
        .collect::<Vec<_>>();
    for (port, action, weight) in [
        (ingress, FWP_ACTION_PERMIT, 2),
        (retired, FWP_ACTION_BLOCK, 1),
    ] {
        let label = format!("proxy-v4-{port}");
        filters.push(FilterExpectation {
            key: derived_guid(owner_sid, &label),
            name: format!("cageforge_{label}_{}", owner_key(owner_sid)),
            layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action,
            weight,
            conditions: vec![
                ConditionSpec::User,
                ConditionSpec::Protocol(IPPROTO_TCP as u8),
                ConditionSpec::RemoteAddressV4(IPV4_LOOPBACK_HOST_ORDER),
                ConditionSpec::RemotePort(port),
            ],
        });
    }
    for (family, layer_key) in [
        ("v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        ("v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
    ] {
        let label = format!("default-deny-{family}");
        filters.push(FilterExpectation {
            key: derived_guid(owner_sid, &label),
            name: format!("cageforge_{label}_{}", owner_key(owner_sid)),
            layer_key,
            action: FWP_ACTION_BLOCK,
            weight: 1,
            conditions: vec![ConditionSpec::User],
        });
    }
    filters
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    };
    use windows_sys::Win32::Networking::WinSock::IPPROTO_TCP;

    use super::{ConditionSpec, IPV4_LOOPBACK_HOST_ORDER, filter_expectations};

    #[test]
    fn malformed_wfp_user_ace_sid_is_rejected_before_native_validation() {
        let mut ace = [0u8; 20];
        ace[9] = 3;
        assert!(!crate::acl_contract::sid_fits_ace(
            ace.as_mut_ptr().cast(),
            ace.len(),
            std::mem::offset_of!(windows_sys::Win32::Security::ACCESS_ALLOWED_ACE, SidStart),
        ));
    }

    #[test]
    fn expectations_cover_the_complete_offline_wfp_boundary() {
        let owner = "S-1-5-21-1-2-3-1001";
        let specs = filter_expectations(owner, [40_000, 40_001]);
        let retired_key = super::derived_guid(owner, "proxy-v4-40001");
        let retired = specs
            .iter()
            .find(|spec| super::guid_eq(spec.key, retired_key))
            .expect("retired port filter");
        assert_eq!(retired.action, FWP_ACTION_BLOCK);
        assert!(matches!(
            retired.conditions.last(),
            Some(ConditionSpec::RemotePort(40_001))
        ));

        assert_eq!(specs.len(), 16);
        assert_eq!(
            specs
                .iter()
                .filter(|spec| spec.action == FWP_ACTION_BLOCK)
                .count(),
            15
        );
        assert_eq!(
            specs
                .iter()
                .filter(|spec| spec.action == FWP_ACTION_PERMIT)
                .count(),
            1
        );
        assert!(
            specs
                .iter()
                .filter(|spec| spec.action == FWP_ACTION_BLOCK)
                .all(|spec| spec.weight == 1)
        );
        assert!(
            specs
                .iter()
                .filter(|spec| spec.action == FWP_ACTION_PERMIT)
                .all(|spec| {
                    spec.weight == 2
                        && matches!(
                            spec.conditions.as_slice(),
                            [
                                ConditionSpec::User,
                                ConditionSpec::Protocol(protocol),
                                ConditionSpec::RemoteAddressV4(address),
                                ConditionSpec::RemotePort(40_000),
                            ] if *protocol == IPPROTO_TCP as u8
                                && *address == IPV4_LOOPBACK_HOST_ORDER
                        )
                })
        );
        assert!(
            specs
                .iter()
                .any(|spec| spec.name.contains("default-deny-v4"))
        );
        assert!(
            specs
                .iter()
                .any(|spec| spec.name.contains("default-deny-v6"))
        );
    }
}
