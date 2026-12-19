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
        NetworkHardeningMode::DirectWithoutUnixSockets => {
            add_unix_socket_isolation_rules(&mut rules)?;
        }
        NetworkHardeningMode::DirectWithUnixSockets => {
            add_pathname_unix_socket_rules(&mut rules)?;
        }
        NetworkHardeningMode::Disabled => add_disabled_network_rules(&mut rules)?,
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

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_architecture()?,
    )
    .map_err(|source| SeccompBuildError::Filter { source })?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|source: seccompiler::BackendError| SeccompBuildError::BpfConversion { source })?;
    Ok(program)
}

pub(super) fn build_local_ipc_trace_filter() -> Result<BpfProgram, SeccompBuildError> {
    let rules = BTreeMap::from([
        (libc::SYS_bind, Vec::new()),
        (libc::SYS_connect, Vec::new()),
    ]);
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Trace(LOCAL_IPC_TRACE_MARKER),
        target_architecture()?,
    )
    .map_err(|source| SeccompBuildError::Filter { source })?
    .try_into()
    .map_err(|source: seccompiler::BackendError| SeccompBuildError::BpfConversion { source })
}

pub(super) fn build_clone3_compatibility_filter() -> Result<BpfProgram, SeccompBuildError> {
    let filter = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        target_architecture()?,
    )
    .map_err(|source| SeccompBuildError::Filter { source })?;
    filter
        .try_into()
        .map_err(|source: seccompiler::BackendError| SeccompBuildError::BpfConversion { source })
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
