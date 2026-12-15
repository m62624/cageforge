// SPDX-License-Identifier: Apache-2.0

//! Local diagnostic experiment. Only instrument helpers explicitly built for the VM probe.
//! Stderr is a fixture sink, not an authenticated report format.
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

pub(super) const ENABLED: bool = option_env!("CAGEFORGE_FILE_OBSERVATION_PROBE").is_some();

#[derive(Default)]
pub(super) struct Observation {
    pending: HashMap<libc::pid_t, Attempt>,
}

struct Attempt {
    syscall: &'static str,
    dirfd: i32,
    path: Option<Vec<u8>>,
    flags: Option<u64>,
}

impl Observation {
    pub(super) fn exited(&mut self, tid: libc::pid_t) {
        self.pending.remove(&tid);
    }

    #[allow(unsafe_code)]
    pub(super) fn stopped(&mut self, tid: libc::pid_t) {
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
            eprintln!(
                "FILE_PROBE unavailable tid={tid}: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        match info.op {
            libc::PTRACE_SYSCALL_INFO_ENTRY => {
                self.pending.remove(&tid);
                let entry = unsafe { info.u.entry };
                let nr = entry.nr as libc::c_long;
                if nr != libc::SYS_openat && nr != libc::SYS_openat2 {
                    return;
                }
                let dirfd = entry.args[0] as i32;
                let path = pathname(tid, entry.args[1] as usize);
                let (syscall, flags) = if nr == libc::SYS_openat {
                    ("openat", Some(entry.args[2]))
                } else {
                    let flags = (entry.args[3] >= 8)
                        .then(|| super::read_tracee_memory(tid, entry.args[2] as usize, 8).ok())
                        .flatten()
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(u64::from_ne_bytes);
                    ("openat2", flags)
                };
                self.pending.insert(
                    tid,
                    Attempt {
                        syscall,
                        dirfd,
                        path,
                        flags,
                    },
                );
            }
            libc::PTRACE_SYSCALL_INFO_EXIT => {
                if let Some(attempt) = self.pending.remove(&tid) {
                    let result = unsafe { info.u.exit.sval };
                    let path = attempt.path.as_deref().map(OsStr::from_bytes);
                    eprintln!(
                        "FILE_PROBE tid={tid} syscall={} dirfd={} flags={:?} result={result} path={path:?}",
                        attempt.syscall, attempt.dirfd, attempt.flags
                    );
                }
            }
            _ => {}
        }
    }
}

fn pathname(tid: libc::pid_t, address: usize) -> Option<Vec<u8>> {
    // Read machine words without crossing a page past the terminating NUL.
    let width = size_of::<libc::c_long>();
    let mut bytes = Vec::new();
    while bytes.len() < 4096 {
        let current = address.checked_add(bytes.len())?;
        let offset = current % width;
        let word = super::read_tracee_memory(tid, current - offset, width).ok()?;
        for &byte in &word[offset..] {
            if byte == 0 {
                return Some(bytes);
            }
            if bytes.len() == 4096 {
                return None;
            }
            bytes.push(byte);
        }
    }
    None
}
