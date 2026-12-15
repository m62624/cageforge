// SPDX-License-Identifier: Apache-2.0

//! Samples syscall arguments in the workload namespace. Memory at entry is
//! diagnostic evidence, never an input to an authorization decision.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

use crate::access_transport::{AccessReport, MAX_EVENT_BYTES, MAX_EVENTS};
use cageforge_backend_api::{
    LinuxAccess, LinuxFileOpen, LinuxNetworkAccess, LinuxNetworkSyscall, LinuxOpenSyscall,
};

#[derive(Default)]
pub(super) struct Observation {
    pub(super) report: AccessReport,
    pending: HashMap<libc::pid_t, LinuxAccess>,
    bytes: usize,
}

impl Observation {
    pub(super) fn exited(&mut self, tid: libc::pid_t) {
        self.pending.remove(&tid);
    }

    #[allow(unsafe_code)]
    pub(super) fn stopped(
        &mut self,
        tid: libc::pid_t,
        live: Option<&std::os::unix::net::UnixDatagram>,
    ) {
        let mut info: libc::ptrace_syscall_info = unsafe { std::mem::zeroed() };
        let size = unsafe {
            libc::ptrace(
                libc::PTRACE_GET_SYSCALL_INFO,
                tid,
                size_of_val(&info),
                &raw mut info,
            )
        };
        if size < 0 {
            self.pending.remove(&tid);
            return;
        }
        // Linux audit architecture identifiers for the two native decoders.
        #[cfg(target_arch = "x86_64")]
        let arch = 0xc000003e;
        #[cfg(target_arch = "aarch64")]
        let arch = 0xc00000b7;
        if info.arch != arch {
            self.pending.remove(&tid);
            return;
        }
        self.report.available = true;
        match info.op {
            libc::PTRACE_SYSCALL_INFO_ENTRY => {
                self.pending.remove(&tid);
                let entry = unsafe { info.u.entry };
                let nr = entry.nr as libc::c_long;
                if !matches!(
                    nr,
                    libc::SYS_openat | libc::SYS_openat2 | libc::SYS_connect | libc::SYS_socket
                ) && !(nr == libc::SYS_sendto && entry.args[4] != 0)
                {
                    return;
                }
                if self.pending.len() >= MAX_EVENTS
                    || (live.is_none()
                        && nr != libc::SYS_socket
                        && (self.report.events.len() >= MAX_EVENTS
                            || self.bytes >= MAX_EVENT_BYTES))
                {
                    self.report.dropped = self.report.dropped.saturating_add(1);
                    if live.is_some() {
                        self.report.live_dropped = self.report.live_dropped.saturating_add(1);
                    }
                    return;
                }
                let args = entry.args;
                let access = if matches!(nr, libc::SYS_openat | libc::SYS_openat2) {
                    let (syscall, flags) = if nr == libc::SYS_openat {
                        (LinuxOpenSyscall::Openat, Some(args[2]))
                    } else {
                        let flags = if args[3] >= 8 {
                            memory(tid, args[2], 8)
                                .and_then(|v| v.try_into().ok())
                                .map(u64::from_ne_bytes)
                        } else {
                            None
                        };
                        (LinuxOpenSyscall::Openat2, flags)
                    };
                    LinuxAccess::File(LinuxFileOpen {
                        tid,
                        syscall,
                        flags,
                        dirfd: args[0] as i32,
                        target: pathname(tid, args[1] as usize),
                        result: 0,
                    })
                } else {
                    let (syscall, target) = match nr {
                        libc::SYS_connect => (
                            LinuxNetworkSyscall::Connect,
                            endpoint(tid, args[1], args[2]),
                        ),
                        libc::SYS_sendto => {
                            (LinuxNetworkSyscall::Sendto, endpoint(tid, args[4], args[5]))
                        }
                        libc::SYS_socket => (
                            LinuxNetworkSyscall::Socket,
                            Some(family_label(args[0] as i32)),
                        ),
                        _ => return,
                    };
                    LinuxAccess::Network(LinuxNetworkAccess {
                        tid,
                        syscall,
                        target,
                        result: 0,
                    })
                };
                self.pending.insert(tid, access);
            }
            libc::PTRACE_SYSCALL_INFO_EXIT => {
                let Some(mut access) = self.pending.remove(&tid) else {
                    return;
                };
                let result = unsafe { info.u.exit.sval };
                match &mut access {
                    LinuxAccess::File(file) => file.result = result,
                    LinuxAccess::Network(network) => {
                        if network.syscall == LinuxNetworkSyscall::Socket && result >= 0 {
                            return;
                        }
                        network.result = result;
                    }
                }
                let payload = serde_json::to_vec(&access);
                if let Some(socket) = live
                    && !payload.as_ref().is_ok_and(|buf| socket.send(buf).is_ok())
                {
                    self.report.live_dropped = self.report.live_dropped.saturating_add(1);
                }
                let size = payload.map_or(MAX_EVENT_BYTES + 1, |v| v.len() + 1);
                if size + self.bytes > MAX_EVENT_BYTES || self.report.events.len() >= MAX_EVENTS {
                    self.report.dropped = self.report.dropped.saturating_add(1);
                } else {
                    self.bytes += size;
                    self.report.events.push(access);
                }
            }
            _ => {}
        }
    }
}

fn memory(tid: i32, address: u64, length: usize) -> Option<Vec<u8>> {
    let address = usize::try_from(address).ok()?;
    address.checked_add(length)?;
    // A PEEKDATA word can legitimately be all ones. Only errno distinguishes
    // that case from a failed read. Align reads so the final word stays on-page.
    let width = size_of::<libc::c_long>();
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        let current = address + bytes.len();
        let offset = current % width;
        #[allow(unsafe_code)]
        let value = unsafe {
            *libc::__errno_location() = 0;
            libc::ptrace(
                libc::PTRACE_PEEKDATA,
                tid,
                (current - offset) as *mut libc::c_void,
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if value == -1 && io::Error::last_os_error().raw_os_error() != Some(0) {
            return None;
        }
        let n = (width - offset).min(length - bytes.len());
        bytes.extend_from_slice(&value.to_ne_bytes()[offset..offset + n]);
    }
    Some(bytes)
}

fn pathname(tid: i32, address: usize) -> Option<String> {
    let width = size_of::<libc::c_long>();
    let mut bytes = Vec::new();
    while bytes.len() < 4096 {
        let current = address.checked_add(bytes.len())?;
        let offset = current % width;
        let word = memory(tid, (current - offset) as u64, width)?;
        for &byte in &word[offset..] {
            if byte == 0 {
                return String::from_utf8(bytes).ok();
            }
            if bytes.len() == 4096 {
                return None;
            }
            bytes.push(byte);
        }
    }
    None
}

fn endpoint(tid: i32, address: u64, length: u64) -> Option<String> {
    let data = memory(
        tid,
        address,
        usize::try_from(length)
            .ok()?
            .min(size_of::<libc::sockaddr_storage>()),
    )?;
    let family = u16::from_ne_bytes(data.get(..2)?.try_into().ok()?);
    match i32::from(family) {
        libc::AF_INET => {
            let port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(4..8)?).ok()?);
            Some(format!("{ip}:{port}"))
        }
        libc::AF_INET6 => {
            let port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?);
            let scope = u32::from_ne_bytes(data.get(24..28)?.try_into().ok()?);
            Some(SocketAddrV6::new(ip, port, 0, scope).to_string())
        }
        libc::AF_UNIX => {
            let name = data.get(2..)?;
            if let Some(name) = name.strip_prefix(&[0]) {
                Some(format!("unix:@{}", std::str::from_utf8(name).ok()?))
            } else {
                let name = name.split(|b| *b == 0).next()?;
                Some(format!("unix:{}", std::str::from_utf8(name).ok()?))
            }
        }
        _ => Some(family_label(i32::from(family))),
    }
}

fn family_label(family: i32) -> String {
    match family {
        libc::AF_INET => "AF_INET".to_owned(),
        libc::AF_INET6 => "AF_INET6".to_owned(),
        libc::AF_UNIX => "AF_UNIX".to_owned(),
        _ => format!("address family {family}"),
    }
}
