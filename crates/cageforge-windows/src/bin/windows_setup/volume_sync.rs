// SPDX-License-Identifier: Apache-2.0

//! Reconcile only the installation's non-inheriting SYNCHRONIZE ACE.
//! Kernel-object security avoids the subtree propagation of SetSecurityInfo.
#![allow(unsafe_code)]

use super::{NativeSetupFailure, NativeSetupResult, registry};
use crate::setup_protocol::{SetupFailureCode, SetupStage};
use crate::volume_acl::{RootRule, SystemVolume};
use std::io;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Security::{
    AddAce, DACL_SECURITY_INFORMATION, INHERITED_ACE, InitializeAcl, InitializeSecurityDescriptor,
    SECURITY_DESCRIPTOR, SetKernelObjectSecurity, SetSecurityDescriptorDacl,
};

pub(super) struct Change<'a> {
    _lease: registry::VolumeLease,
    root: SystemVolume,
    owner: &'a str,
    inserted: bool,
}

impl<'a> Change<'a> {
    pub(super) fn begin(owner: &'a str, present: bool) -> NativeSetupResult<Self> {
        let lease = registry::volume_lease()?;
        let root = SystemVolume::open(true).map_err(failure)?;
        let mut change = Self {
            _lease: lease,
            root,
            owner,
            inserted: false,
        };
        change.inserted = change.set(present).map_err(failure)? && present;
        Ok(change)
    }

    pub(super) fn rollback(&self) -> NativeSetupResult<()> {
        if self.inserted {
            self.set(false).map_err(failure)?;
        }
        Ok(())
    }

    fn set(&self, present: bool) -> io::Result<bool> {
        let mut rule = self.root.inspect(self.owner)?;
        if rule.present() == present {
            return Ok(false);
        }
        if present {
            let i = rule
                .aces
                .iter()
                .position(|ace| ace[1] & INHERITED_ACE as u8 != 0)
                .unwrap_or(rule.aces.len());
            rule.aces.insert(i, rule.exact.clone());
        } else {
            rule.aces.retain(|ace| ace != &rule.exact);
        }
        write(&self.root, &rule)?;
        if self.root.inspect(self.owner)? != rule {
            return Err(io::Error::other("system volume DACL read-back mismatch"));
        }
        Ok(true)
    }
}

fn failure(error: io::Error) -> NativeSetupFailure {
    NativeSetupFailure::new(
        SetupStage::CapabilityState,
        SetupFailureCode::DirectoryAcl,
        error.raw_os_error().map(|n| n as u32),
        format!("system volume synchronize rule: {error}"),
    )
}

fn write(root: &SystemVolume, rule: &RootRule) -> io::Result<()> {
    let size = size_of::<windows_sys::Win32::Security::ACL>()
        + rule.aces.iter().map(Vec::len).sum::<usize>();
    let size = u16::try_from(size).map_err(|_| io::Error::other("system volume ACL too large"))?;
    let mut storage = vec![0u32; usize::from(size).div_ceil(4)];
    let acl = storage.as_mut_ptr().cast();
    let revision = u32::from(rule.revision);
    if unsafe { InitializeAcl(acl, u32::from(size), revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    for ace in &rule.aces {
        if unsafe {
            AddAce(
                acl,
                revision,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let mut sd = SECURITY_DESCRIPTOR::default();
    let sd = (&raw mut sd).cast();
    if unsafe { InitializeSecurityDescriptor(sd, 1) } == 0
        || unsafe { SetSecurityDescriptorDacl(sd, 1, acl, 0) } == 0
        || unsafe { SetKernelObjectSecurity(root.0.as_raw_handle(), DACL_SECURITY_INFORMATION, sd) }
            == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
