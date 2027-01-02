// SPDX-License-Identifier: Apache-2.0

//! Build the command filters for the target architecture. Installation stays in the child.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use super::NetworkHardeningMode;
use crate::error::SeccompBuildError;
use crate::helper_protocol::LOCAL_IPC_TRACE_MARKER;

const LINUX_SOCKET_TYPE_MASK: u64 = 0x0f;

#[cfg(target_arch = "x86_64")]
pub(super) const X32_BIT: i64 = 1 << 30;

pub(super) fn build_filter(
    mode: NetworkHardeningMode,
    permit_trace_me: bool,
) -> Result<BpfProgram, SeccompBuildError> {
    fn deny_syscall(rules: &mut BTreeMap<i64, Vec<SeccompRule>>, syscall: i64) {
        rules.insert(syscall, Vec::new());
    }

    let mut rules = BTreeMap::new();
    if permit_trace_me {
        let non_trace_me = SeccompRule::new(vec![
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                libc::PTRACE_TRACEME as u64,
            )
            .map_err(|source| SeccompBuildError::Condition { source })?,
        ])
        .map_err(|source| SeccompBuildError::Rule { source })?;
        rules.insert(libc::SYS_ptrace, vec![non_trace_me]);
    } else {
        deny_syscall(&mut rules, libc::SYS_ptrace);
    }
    let clone_untraced = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::CLONE_UNTRACED as u64),
            libc::CLONE_UNTRACED as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    rules.insert(libc::SYS_clone, vec![clone_untraced]);
    for syscall in [
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        deny_syscall(&mut rules, syscall);
    }
    match mode {
        NetworkHardeningMode::None => {}
        NetworkHardeningMode::DisplayServer { x11 } => {
            // The server gets a separate mount and network namespace. Its
            // private X11 listener is its only reason to open local sockets.
            add_disabled_network_rules(&mut rules)?;
            for syscall in [
                libc::SYS_getpeername,
                libc::SYS_getsockname,
                libc::SYS_shutdown,
                libc::SYS_getsockopt,
                libc::SYS_setsockopt,
                libc::SYS_sendto,
            ] {
                rules.remove(&syscall);
            }
            if x11 {
                for syscall in [
                    libc::SYS_connect,
                    libc::SYS_accept,
                    libc::SYS_accept4,
                    libc::SYS_bind,
                    libc::SYS_listen,
                ] {
                    rules.remove(&syscall);
                }
            } else {
                deny_syscall(&mut rules, libc::SYS_socket);
                deny_syscall(&mut rules, libc::SYS_execve);
                deny_syscall(&mut rules, libc::SYS_execveat);
            }
            for syscall in [
                libc::SYS_request_key,
                libc::SYS_add_key,
                libc::SYS_keyctl,
                libc::SYS_pidfd_getfd,
                libc::SYS_setns,
                libc::SYS_unshare,
                libc::SYS_mount,
                libc::SYS_open_by_handle_at,
            ] {
                deny_syscall(&mut rules, syscall);
            }
        }
        NetworkHardeningMode::DirectWithoutUnixSockets => {
            add_unix_socket_isolation_rules(&mut rules)?;
        }
        NetworkHardeningMode::DirectWithUnixSockets => {
            add_pathname_unix_socket_rules(&mut rules)?;
        }
        NetworkHardeningMode::Disabled => add_disabled_network_rules(&mut rules)?,
        NetworkHardeningMode::PrivateDisplay { x11, proxy } => {
            add_disabled_network_rules(&mut rules)?;
            // A mandatory second filter stops every connect. The helper
            // substitutes a private connected stream, never a pathname.
            rules.remove(&libc::SYS_connect);
            if proxy {
                add_display_proxy_rules(&mut rules)?;
            }
            if x11 {
                // XCB asks for the local address during Xauthority selection.
                rules.remove(&libc::SYS_getsockname);
            }
            deny_syscall(&mut rules, libc::SYS_pidfd_getfd);
        }
        NetworkHardeningMode::DisabledWithUnixSockets => {
            add_disabled_network_rules(&mut rules)?;
            rules.remove(&libc::SYS_connect); // Landlock checks the resolved socket inode.
            // send() on a connected Unix stream uses sendto with a null destination.
            let addressed = SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Ne, 0)
                .map_err(|source| SeccompBuildError::Condition { source })?;
            rules.insert(
                libc::SYS_sendto,
                vec![
                    SeccompRule::new(vec![addressed])
                        .map_err(|source| SeccompBuildError::Rule { source })?,
                ],
            );
            for syscall in [libc::SYS_recvmsg, libc::SYS_sendmsg, libc::SYS_pidfd_getfd] {
                deny_syscall(&mut rules, syscall);
            }
        }
        NetworkHardeningMode::ProxyRouted => add_proxy_network_rules(&mut rules)?,
        NetworkHardeningMode::ProxyRoutedWithUnixSockets => {
            add_proxy_network_rules_with_unix(&mut rules)?;
        }
    }

    if matches!(
        mode,
        NetworkHardeningMode::Disabled
            | NetworkHardeningMode::PrivateDisplay { .. }
            | NetworkHardeningMode::DisabledWithUnixSockets
            | NetworkHardeningMode::ProxyRouted
            | NetworkHardeningMode::ProxyRoutedWithUnixSockets
    ) {
        // A private keyring does not disable kernel-initiated host key lookups.
        deny_syscall(&mut rules, libc::SYS_request_key);
    }
    compile(rules, SeccompAction::Errno(libc::EPERM as u32))
}

/// After the initial exec stop the display broker no longer needs to open
/// files, mount resources, execute code, or create threads. This filter
/// applies to the supervisor alone and has no trace/notification actions.
pub(super) fn build_display_supervisor_filter() -> Result<BpfProgram, SeccompBuildError> {
    let mut allowed = BTreeMap::new();
    for syscall in [
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_brk,
        libc::SYS_clock_gettime,
        libc::SYS_close,
        libc::SYS_connect,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_fcntl,
        libc::SYS_futex,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getrandom,
        libc::SYS_getsockopt,
        libc::SYS_kill,
        libc::SYS_listen,
        libc::SYS_madvise,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_pidfd_getfd,
        libc::SYS_pidfd_open,
        libc::SYS_process_vm_readv,
        libc::SYS_ptrace,
        libc::SYS_read,
        libc::SYS_recvfrom,
        libc::SYS_restart_syscall,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sched_yield,
        libc::SYS_sendmsg,
        libc::SYS_sendto,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_wait4,
        libc::SYS_write,
        libc::SYS_writev,
    ] {
        allowed.insert(syscall, Vec::new());
    }
    let local = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_UNIX as u64,
    )
    .map_err(|source| SeccompBuildError::Condition { source })?;
    let stream = SeccompCondition::new(
        1,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(LINUX_SOCKET_TYPE_MASK),
        libc::SOCK_STREAM as u64,
    )
    .map_err(|source| SeccompBuildError::Condition { source })?;
    allowed.insert(
        libc::SYS_socket,
        vec![
            SeccompRule::new(vec![local, stream])
                .map_err(|source| SeccompBuildError::Rule { source })?,
        ],
    );
    SeccompFilter::new(
        allowed,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        target_architecture()?,
    )
    .map_err(|source| SeccompBuildError::Filter { source })?
    .try_into()
    .map_err(|source| SeccompBuildError::BpfConversion { source })
}

pub(super) fn build_local_ipc_trace_filter() -> Result<BpfProgram, SeccompBuildError> {
    compile(
        BTreeMap::from([
            (libc::SYS_bind, Vec::new()),
            (libc::SYS_connect, Vec::new()),
        ]),
        SeccompAction::Trace(LOCAL_IPC_TRACE_MARKER),
    )
}

pub(super) fn build_clone3_compatibility_filter() -> Result<BpfProgram, SeccompBuildError> {
    compile(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Errno(libc::ENOSYS as u32),
    )
}

fn compile(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    action: SeccompAction,
) -> Result<BpfProgram, SeccompBuildError> {
    // Expand the final policy so later exceptions (e.g. offline Unix connect)
    // cannot leave stale rules behind for another ABI.
    #[cfg(target_arch = "x86_64")]
    let rules = with_x32_rules(rules);
    SeccompFilter::new(rules, SeccompAction::Allow, action, target_architecture()?)
        .map_err(|source| SeccompBuildError::Filter { source })?
        .try_into()
        .map_err(|source| SeccompBuildError::BpfConversion { source })
}

#[cfg(target_arch = "x86_64")]
fn with_x32_rules(mut rules: BTreeMap<i64, Vec<SeccompRule>>) -> BTreeMap<i64, Vec<SeccompRule>> {
    // Linux x86 syscall_64.tbl assigns separate slots to calls with different
    // argument layouts. Older kernels also recognize those slots untagged.
    for (native, compat) in [
        (libc::SYS_sendmsg, 518),
        (libc::SYS_recvmsg, 519),
        (libc::SYS_ptrace, 521),
        (libc::SYS_recvmmsg, 537),
        (libc::SYS_sendmmsg, 538),
        (libc::SYS_process_vm_readv, 539),
        (libc::SYS_process_vm_writev, 540),
        (libc::SYS_setsockopt, 541),
        (libc::SYS_getsockopt, 542),
    ] {
        if let Some(conditions) = rules.get(&native) {
            rules.insert(compat, conditions.clone());
        }
    }
    let tagged: Vec<_> = rules
        .iter()
        .map(|(&nr, conditions)| (nr | X32_BIT, conditions.clone()))
        .collect();
    rules.extend(tagged);
    rules
}

fn add_unix_socket_isolation_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    let unix_socket = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_UNIX as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    rules.insert(libc::SYS_socket, vec![unix_socket]);

    rules.insert(libc::SYS_socketpair, isolated_unix_socketpair_rules()?);
    Ok(())
}

fn add_disabled_network_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    for syscall in [
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_getpeername,
        libc::SYS_getsockname,
        libc::SYS_shutdown,
        libc::SYS_sendto,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
    ] {
        rules.insert(syscall, Vec::new());
    }
    let non_unix = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    rules.insert(
        libc::SYS_socket,
        vec![
            non_unix,
            unix_socket_type_rule(libc::SOCK_DGRAM)?,
            unix_socket_type_rule(libc::SOCK_SEQPACKET)?,
        ],
    );
    rules.insert(libc::SYS_socketpair, isolated_unix_socketpair_rules()?);
    Ok(())
}

// Start from the private display filter. The TCP bridge is IPv4-only,
// even for IPv6 targets. Only the gateway resolves and dials destinations.
fn add_display_proxy_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    use SeccompCmpOp::{Eq, MaskedEq, Ne};
    let arg = |index, op, value: i32| {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value as u32 as u64)
            .map_err(|source| SeccompBuildError::Condition { source })
    };
    let deny = |conditions| {
        SeccompRule::new(conditions).map_err(|source| SeccompBuildError::Rule { source })
    };
    let stream = libc::SOCK_STREAM;
    let nonblocking = stream | libc::SOCK_NONBLOCK;
    rules.insert(
        libc::SYS_socket,
        vec![
            deny(vec![arg(0, Ne, libc::AF_UNIX)?, arg(0, Ne, libc::AF_INET)?])?,
            deny(vec![
                arg(1, Ne, stream)?,
                arg(1, Ne, nonblocking)?,
                arg(1, Ne, stream | libc::SOCK_CLOEXEC)?,
                arg(1, Ne, nonblocking | libc::SOCK_CLOEXEC)?,
            ])?,
            deny(vec![
                arg(0, Eq, libc::AF_INET)?,
                arg(2, Ne, 0)?,
                arg(2, Ne, libc::IPPROTO_TCP)?,
            ])?,
        ],
    );
    // Keep bind/listen and batched sends denied. Ordinary send() passes a
    // null destination. Fast Open must never initiate a second route.
    let fast_open = |index| {
        arg(
            index,
            MaskedEq(libc::MSG_FASTOPEN as u64),
            libc::MSG_FASTOPEN,
        )
    };
    let addressed = SeccompCondition::new(4, SeccompCmpArgLen::Qword, Ne, 0)
        .map_err(|source| SeccompBuildError::Condition { source })?;
    rules.insert(
        libc::SYS_sendto,
        vec![deny(vec![addressed])?, deny(vec![fast_open(3)?])?],
    );
    rules.insert(libc::SYS_sendmsg, vec![deny(vec![fast_open(2)?])?]);
    for syscall in [
        libc::SYS_getsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_shutdown,
    ] {
        rules.remove(&syscall);
    }
    rules.insert(
        libc::SYS_setsockopt,
        vec![
            deny(vec![
                arg(1, Ne, libc::IPPROTO_TCP)?,
                arg(1, Ne, libc::SOL_SOCKET)?,
            ])?,
            deny(vec![
                arg(1, Eq, libc::SOL_SOCKET)?,
                arg(2, Ne, libc::SO_KEEPALIVE)?,
                // Qt configures in-band delivery of TCP urgent data.
                arg(2, Ne, libc::SO_OOBINLINE)?,
            ])?,
            deny(vec![
                arg(1, Eq, libc::IPPROTO_TCP)?,
                arg(2, Ne, libc::TCP_NODELAY)?,
                arg(2, Ne, libc::TCP_KEEPIDLE)?,
                arg(2, Ne, libc::TCP_KEEPINTVL)?,
                arg(2, Ne, libc::TCP_KEEPCNT)?,
            ])?,
        ],
    );
    Ok(())
}

fn add_proxy_network_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    let ip_only = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET6 as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    rules.insert(libc::SYS_socket, vec![ip_only]);
    rules.insert(libc::SYS_socketpair, isolated_unix_socketpair_rules()?);
    Ok(())
}

fn add_proxy_network_rules_with_unix(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    let non_ip_or_unix = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_INET6 as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    rules.insert(
        libc::SYS_socket,
        vec![
            non_ip_or_unix,
            unix_socket_type_rule(libc::SOCK_DGRAM)?,
            unix_socket_type_rule(libc::SOCK_SEQPACKET)?,
        ],
    );
    rules.insert(libc::SYS_socketpair, isolated_unix_socketpair_rules()?);
    Ok(())
}

fn add_pathname_unix_socket_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
) -> Result<(), SeccompBuildError> {
    rules.insert(
        libc::SYS_socket,
        vec![
            unix_socket_type_rule(libc::SOCK_DGRAM)?,
            unix_socket_type_rule(libc::SOCK_SEQPACKET)?,
        ],
    );
    rules.insert(libc::SYS_socketpair, isolated_unix_socketpair_rules()?);
    Ok(())
}

fn isolated_unix_socketpair_rules() -> Result<Vec<SeccompRule>, SeccompBuildError> {
    let non_unix = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })?;
    let unix_datagram = unix_socket_type_rule(libc::SOCK_DGRAM)?;
    // Socketpair endpoints are created already connected and have no pathname
    // address; SOCK_SEQPACKET is also used by Rust's fork-and-exec error pipe.
    Ok(vec![non_unix, unix_datagram])
}

fn unix_socket_type_rule(socket_type: libc::c_int) -> Result<SeccompRule, SeccompBuildError> {
    SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_UNIX as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
        SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(LINUX_SOCKET_TYPE_MASK),
            socket_type as u64,
        )
        .map_err(|source| SeccompBuildError::Condition { source })?,
    ])
    .map_err(|source| SeccompBuildError::Rule { source })
}

fn target_architecture() -> Result<seccompiler::TargetArch, SeccompBuildError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(seccompiler::TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(seccompiler::TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(SeccompBuildError::UnsupportedArchitecture {
            architecture: std::env::consts::ARCH.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{NetworkHardeningMode as Mode, build_filter, target_architecture};
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, apply_filter};
    use std::collections::BTreeMap;

    // A sentinel below the real filter makes both acceptance and refusal
    // observable even when the runner lacks x32 or restricts key requests.
    fn intercept(numbers: &[i64]) {
        let rules: BTreeMap<_, _> = numbers.iter().map(|nr| (*nr, Vec::new())).collect();
        let guard: BpfProgram = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EOPNOTSUPP as u32),
            target_architecture().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        apply_filter(&guard).unwrap();
        for nr in numbers {
            check(*nr, -1, libc::EOPNOTSUPP);
        }
    }

    #[allow(unsafe_code)]
    fn check(nr: i64, first: i64, expected: i32) {
        // The sentinel intercepts every probe. No real key lookup or I/O occurs.
        let result = unsafe { libc::syscall(nr, first, 0_i64, 0_i64, 0_i64, 0_i64, 0_i64) };
        let errno = std::io::Error::last_os_error().raw_os_error();
        assert_eq!((result, errno), (-1, Some(expected)), "syscall {nr:#x}");
    }

    #[test]
    fn key_requests_follow_the_network_route_independently_of_unix_grants() {
        for (mode, expected) in [
            (Mode::None, libc::EOPNOTSUPP),
            (Mode::DirectWithoutUnixSockets, libc::EOPNOTSUPP),
            (Mode::DirectWithUnixSockets, libc::EOPNOTSUPP),
            (Mode::Disabled, libc::EPERM),
            (Mode::DisabledWithUnixSockets, libc::EPERM),
            (Mode::ProxyRouted, libc::EPERM),
            (Mode::ProxyRoutedWithUnixSockets, libc::EPERM),
        ] {
            std::thread::spawn(move || {
                #[cfg(target_arch = "x86_64")]
                let requests = [
                    libc::SYS_request_key,
                    libc::SYS_request_key | super::X32_BIT,
                ];
                #[cfg(not(target_arch = "x86_64"))]
                let requests = [libc::SYS_request_key];
                intercept(&requests);
                apply_filter(&build_filter(mode, true).unwrap()).unwrap();
                for nr in requests {
                    check(nr, 0, expected);
                }
            })
            .join()
            .unwrap();
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_enforces_the_final_conditions_and_offline_exceptions() {
        use super::X32_BIT;
        for mode in [
            Mode::DisabledWithUnixSockets,
            Mode::ProxyRouted,
            Mode::DirectWithoutUnixSockets,
        ] {
            std::thread::spawn(move || {
                let calls = [
                    libc::SYS_connect,
                    libc::SYS_socket,
                    libc::SYS_clone3,
                    libc::SYS_io_uring_setup,
                    libc::SYS_process_vm_readv,
                    539,
                    libc::SYS_sendmsg,
                    518,
                ];
                let numbers: Vec<_> = calls
                    .into_iter()
                    .flat_map(|nr| [nr, nr | X32_BIT])
                    .collect();
                intercept(&numbers);
                apply_filter(&super::build_clone3_compatibility_filter().unwrap()).unwrap();
                apply_filter(&build_filter(mode, true).unwrap()).unwrap();
                for bit in [0, X32_BIT] {
                    check(libc::SYS_clone3 | bit, 0, libc::ENOSYS);
                    check(libc::SYS_connect | bit, -1, libc::EOPNOTSUPP);
                    for nr in [libc::SYS_io_uring_setup, libc::SYS_process_vm_readv, 539] {
                        check(nr | bit, -1, libc::EPERM);
                    }
                    let offline = mode == Mode::DisabledWithUnixSockets;
                    for nr in [libc::SYS_sendmsg, 518] {
                        check(
                            nr | bit,
                            -1,
                            if offline {
                                libc::EPERM
                            } else {
                                libc::EOPNOTSUPP
                            },
                        );
                    }
                    check(
                        libc::SYS_socket | bit,
                        i64::from(libc::AF_INET),
                        if offline {
                            libc::EPERM
                        } else {
                            libc::EOPNOTSUPP
                        },
                    );
                    check(
                        libc::SYS_socket | bit,
                        i64::from(libc::AF_UNIX),
                        if offline {
                            libc::EOPNOTSUPP
                        } else {
                            libc::EPERM
                        },
                    );
                }
            })
            .join()
            .unwrap();
        }
    }
}
