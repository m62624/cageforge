// SPDX-License-Identifier: Apache-2.0

//! Grant read-back on the exact objects checked by this owner's backend.
#![allow(unsafe_code)]

use std::ptr;

use windows_sys::Win32::Foundation::{
    FWP_E_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_ACTRL_READ, FwpmFilterGetSecurityInfoByKey0, FwpmFilterSetSecurityInfoByKey0,
    FwpmProviderGetSecurityInfoByKey0, FwpmProviderSetSecurityInfoByKey0,
    FwpmSubLayerGetSecurityInfoByKey0, FwpmSubLayerSetSecurityInfoByKey0,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID,
};
use windows_sys::core::GUID;

use super::super::{
    NativeSetupResult,
    read_access::{self, Dacl},
    registry::OwnerSetupLease,
};
use super::{Engine, PROVIDER_KEY, SUBLAYER_KEY, WfpAllocation, wfp_status};
use crate::setup_protocol::{SetupFailureCode, SetupStage};
use crate::wfp_condition::LocalSid;

struct Object {
    key: GUID,
    get: Get,
    set: Set,
    // Filter objects are deleted in their entirety by uninstall. Only a grant
    // inserted by this installation on a shared object needs a journal entry.
    record: Option<&'static str>,
}

type Get = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    u32,
    *mut PSID,
    *mut PSID,
    *mut *mut ACL,
    *mut *mut ACL,
    *mut PSECURITY_DESCRIPTOR,
) -> u32;

type Set = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    u32,
    *const SID,
    *const SID,
    *const ACL,
    *const ACL,
) -> u32;

impl Object {
    fn dacl(&self, engine: &Engine, removing: bool) -> NativeSetupResult<Option<Dacl>> {
        let mut acl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let st = unsafe {
            (self.get)(
                engine.handle,
                &self.key,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if removing
            && [
                FWP_E_PROVIDER_NOT_FOUND,
                FWP_E_SUBLAYER_NOT_FOUND,
                FWP_E_NOT_FOUND,
            ]
            .contains(&(st as i32))
        {
            return Ok(None);
        }
        wfp_status(
            st,
            SetupFailureCode::WfpReadBack,
            "read WFP object security",
        )?;
        let _sd = WfpAllocation(sd);
        unsafe { Dacl::copy(acl) }
            .map(Some)
            .map_err(|e| read_access::failure(SetupStage::Wfp, e))
    }

    fn update(
        &self,
        engine: &Engine,
        lease: &OwnerSetupLease,
        owner: &str,
        ace: &[u8],
        present: bool,
    ) -> NativeSetupResult<()> {
        if !present
            && let Some(record) = self.record
            && lease.read_grant(record)?.is_none()
        {
            return Ok(());
        }
        if let Some(mut dacl) = self.dacl(engine, !present)?
            && dacl
                .reconcile(ace, present)
                .map_err(|e| read_access::failure(SetupStage::Wfp, e))?
        {
            if present && let Some(record) = self.record {
                lease.record_grant(record, owner)?;
            }
            let storage = dacl
                .encoded()
                .map_err(|e| read_access::failure(SetupStage::Wfp, e))?;
            let st = unsafe {
                (self.set)(
                    engine.handle,
                    &self.key,
                    DACL_SECURITY_INFORMATION,
                    ptr::null(),
                    ptr::null(),
                    storage.as_ptr().cast(),
                    ptr::null(),
                )
            };
            wfp_status(
                st,
                SetupFailureCode::WfpReadBack,
                "update WFP object read access",
            )?;
            let actual = self
                .dacl(engine, false)?
                .ok_or_else(|| super::wfp_null("object DACL"))?;
            read_access::read_back(&dacl, &actual, SetupStage::Wfp)?;
        }
        if !present && let Some(record) = self.record {
            lease.forget_grant(record)?;
        }
        Ok(())
    }
}

pub(super) fn reconcile(
    engine: &Engine,
    lease: &OwnerSetupLease,
    owner: &str,
    filters: &[super::FilterSpec],
    present: bool,
) -> NativeSetupResult<()> {
    let _guard = super::super::registry::volume_lease()?;
    let sid = LocalSid::parse(owner).ok_or_else(|| super::wfp_mismatch("owner SID"))?;
    let ace = unsafe { read_access::owner_ace(sid.as_ptr(), FWPM_ACTRL_READ) };
    for object in [
        Object {
            key: PROVIDER_KEY,
            get: FwpmProviderGetSecurityInfoByKey0,
            set: FwpmProviderSetSecurityInfoByKey0,
            record: Some("ProviderReadGrant"),
        },
        Object {
            key: SUBLAYER_KEY,
            get: FwpmSubLayerGetSecurityInfoByKey0,
            set: FwpmSubLayerSetSecurityInfoByKey0,
            record: Some("SublayerReadGrant"),
        },
    ] {
        object.update(engine, lease, owner, &ace, present)?;
    }
    for filter in filters {
        Object {
            key: filter.key,
            get: FwpmFilterGetSecurityInfoByKey0,
            set: FwpmFilterSetSecurityInfoByKey0,
            record: None,
        }
        .update(engine, lease, owner, &ace, present)?;
    }
    Ok(())
}
