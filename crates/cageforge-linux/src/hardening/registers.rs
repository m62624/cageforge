// SPDX-License-Identifier: Apache-2.0

//! Ptrace register access for a stopped thread. Both supported architectures
//! implement GETREGSET. AArch64 keeps its active syscall number separately.

#![allow(unsafe_code)]

use super::{LinuxHardeningError, LinuxHardeningOperation, TracedSyscall};
use std::io;

fn failure(source: io::Error) -> LinuxHardeningError {
    LinuxHardeningError::Operation {
        operation: LinuxHardeningOperation::TraceRegisters,
        source,
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn registers<T>(
    pid: libc::pid_t,
    write: bool,
    note: usize,
    data: &mut T,
) -> Result<(), LinuxHardeningError> {
    let request = if write {
        libc::PTRACE_SETREGSET
    } else {
        libc::PTRACE_GETREGSET
    };
    let mut buffer = libc::iovec {
        iov_base: std::ptr::from_mut(data).cast(),
        iov_len: size_of::<T>(),
    };
    // SAFETY: the only buffers are native user_regs_struct and i32 for
    // NT_ARM_SYSTEM_CALL. Both are valid throughout this synchronous call.
    let result = unsafe { libc::ptrace(request, pid, note, &raw mut buffer) };
    if result != 0 {
        return Err(failure(io::Error::last_os_error()));
    }
    if buffer.iov_len != size_of::<T>() {
        return Err(failure(io::ErrorKind::InvalidData.into()));
    }
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const NT_PRSTATUS: usize = 1;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn read(pid: libc::pid_t) -> Result<libc::user_regs_struct, LinuxHardeningError> {
    // SAFETY: integer-only register layout. Validate the kernel's exact size.
    let mut data = unsafe { std::mem::zeroed() };
    registers(pid, false, NT_PRSTATUS, &mut data)?;
    Ok(data)
}

pub(super) fn read_traced_syscall(pid: libc::pid_t) -> Result<TracedSyscall, LinuxHardeningError> {
    #[cfg(target_arch = "x86_64")]
    {
        let data = read(pid)?;
        Ok(TracedSyscall {
            number: i64::from(data.orig_rax as u32) & !super::seccomp::X32_BIT,
            fd: data.rdi as i32,
            address: data.rsi as usize,
            address_length: data.rdx as usize,
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        let data = read(pid)?;
        Ok(TracedSyscall {
            number: data.regs[8] as libc::c_long,
            fd: data.regs[0] as i32,
            address: data.regs[1] as usize,
            address_length: data.regs[2] as usize,
        })
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    Err(failure(io::ErrorKind::Unsupported.into()))
}

pub(super) fn suppress_syscall(pid: libc::pid_t, result: i32) -> Result<(), LinuxHardeningError> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let mut data = read(pid)?;
    #[cfg(target_arch = "x86_64")]
    {
        data.orig_rax = u64::MAX;
        data.rax = result as u64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        const NT_ARM_SYSTEM_CALL: usize = 0x404;
        registers(pid, true, NT_ARM_SYSTEM_CALL, &mut -1i32)?;
        data.regs[0] = result as u64;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    return registers(pid, true, NT_PRSTATUS, &mut data);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    Err(failure(io::ErrorKind::Unsupported.into()))
}
