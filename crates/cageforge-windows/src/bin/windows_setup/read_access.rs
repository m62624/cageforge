// SPDX-License-Identifier: Apache-2.0

//! Non-inheriting owner read grants on setup-managed LSA and WFP objects.
//! Preserve unrelated ACEs byte-for-byte, including their relative order.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::ptr;

use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, AddAce, GetAce, GetLengthSid, INHERITED_ACE, InitializeAcl, IsValidAcl, PSID,
};

use super::{NativeSetupFailure, NativeSetupResult};
use crate::setup_protocol::{SetupFailureCode, SetupStage};

#[derive(PartialEq)]
pub(super) struct Dacl {
    revision: u8,
    entries: Vec<Vec<u8>>,
}

impl Dacl {
    // The caller retains the security descriptor returned by LSA or WFP until
    // all ACEs have been copied. A NULL DACL cannot be safely narrowed here.
    pub(super) unsafe fn copy(acl: *const ACL) -> io::Result<Self> {
        if acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
            return Err(io::Error::other("absent or malformed object DACL"));
        }
        let mut entries = Vec::new();
        for i in 0..unsafe { (*acl).AceCount } {
            let mut ace: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, i.into(), &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let size = usize::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceSize });
            entries.push(unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size) }.to_vec());
        }
        Ok(Self {
            revision: unsafe { (*acl).AclRevision },
            entries,
        })
    }

    pub(super) fn encoded(&self) -> io::Result<Vec<u32>> {
        let bytes = size_of::<ACL>() + self.entries.iter().map(Vec::len).sum::<usize>();
        let size = u16::try_from(bytes)
            .map_err(|_| io::Error::other("object ACL exceeds Windows limit"))?;
        let mut storage = vec![0u32; bytes.div_ceil(4)];
        let acl = storage.as_mut_ptr().cast();
        if unsafe { InitializeAcl(acl, size.into(), self.revision.into()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        for entry in &self.entries {
            if unsafe {
                AddAce(
                    acl,
                    self.revision.into(),
                    u32::MAX,
                    entry.as_ptr().cast(),
                    entry.len() as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(storage)
    }

    pub(super) fn reconcile(&mut self, ace: &[u8], present: bool) -> io::Result<bool> {
        let mut indices = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, v)| (v == ace).then_some(i));
        let existing = indices.next();
        if indices.next().is_some() {
            return Err(io::Error::other("ambiguous duplicate owner read ACE"));
        }
        match (existing, present) {
            (None, true) => {
                let index = self
                    .entries
                    .iter()
                    .position(|e| e[1] & INHERITED_ACE as u8 != 0)
                    .unwrap_or(self.entries.len());
                self.entries.insert(index, ace.to_vec());
            }
            (Some(index), false) => {
                self.entries.remove(index);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

pub(super) unsafe fn owner_ace(sid: PSID, mask: u32) -> Vec<u8> {
    let sid = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) };
    let mut ace = vec![0, 0];
    ace.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
    ace.extend_from_slice(&mask.to_le_bytes());
    ace.extend_from_slice(sid);
    ace
}

pub(super) fn failure(stage: SetupStage, err: io::Error) -> NativeSetupFailure {
    let code = match stage {
        SetupStage::Wfp => SetupFailureCode::WfpReadBack,
        _ => SetupFailureCode::BatchLogonRight,
    };
    NativeSetupFailure::new(
        stage,
        code,
        err.raw_os_error().map(|n| n as u32),
        format!("setup verification access: {err}"),
    )
}

pub(super) fn read_back(
    expected: &Dacl,
    actual: &Dacl,
    stage: SetupStage,
) -> NativeSetupResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(failure(
            stage,
            io::Error::other("object DACL read-back mismatch"),
        ))
    }
}
