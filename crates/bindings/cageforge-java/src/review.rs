// SPDX-License-Identifier: Apache-2.0

//! Lossless native review values for the typed Java and Kotlin snapshots.
//! Keep argv separate from the JSON review and from diagnostics.

use std::ffi::OsStr;

use cageforge::{
    Access, DomainAccess, EnvironmentOverride, EnvironmentSpec, NetworkLimits, PermissionChange,
    PermissionSet, RunError, SandboxPolicy, TimeoutPolicy,
};
use cageforge_bindings_core::Request;

use super::{
    access::runtime_error,
    error::{BindingError, BindingErrorKind},
    policy::limit_fields,
};

pub(super) fn native_text(value: &OsStr, name: &str) -> Result<String, BindingError> {
    value.to_str().map(str::to_owned).ok_or_else(|| {
        BindingError::new(
            BindingErrorKind::Encoding,
            format!("Cannot represent {name} as a JVM string"),
        )
    })
}

pub(super) fn permissions(set: &PermissionSet) -> Vec<String> {
    set.filesystem()
        .iter()
        .flat_map(|file| [file.operation().as_str().to_owned(), file.path().to_owned()])
        .chain(
            set.network()
                .iter()
                .flat_map(|rule| ["network".to_owned(), rule.endpoint().to_owned()]),
        )
        .chain(
            set.child_processes()
                .iter()
                .flat_map(|process| ["program".to_owned(), process.program().to_owned()]),
        )
        .collect()
}

pub(super) fn filters(env: &EnvironmentSpec) -> Vec<String> {
    env.filters()
        .iter()
        .flat_map(|(pattern, action)| [pattern.as_str().to_owned(), format!("{action:?}")])
        .collect()
}

pub(super) fn overrides(env: &EnvironmentSpec) -> Result<Vec<String>, BindingError> {
    let mut values = Vec::with_capacity(env.overrides().len() * 3);
    for (name, value) in env.overrides() {
        values.push(native_text(name, "variable name")?);
        match value {
            EnvironmentOverride::Set(text) => {
                values.extend(["set".into(), native_text(text, "variable value")?])
            }
            EnvironmentOverride::Remove => values.extend(["remove".into(), String::new()]),
        }
    }
    Ok(values)
}

fn policy_fields(
    policy: &SandboxPolicy,
    route: &str,
    limits: NetworkLimits,
) -> Result<Vec<String>, BindingError> {
    let net = policy.network();
    let mut result = vec![
        format!("{:?}", net.mode()),
        format!("{:?}", net.domain_mode()),
        route.to_owned(),
        format!("{:?}", net.local_network_access()),
    ];
    result.extend(limit_fields(limits)?);
    result.push(policy.linux_gui().as_str().to_owned());
    result.extend(
        net.domains()
            .iter()
            .flat_map(|rule| [rule.pattern().to_owned(), domain_access(rule.access())]),
    );
    Ok(result)
}

pub(super) fn domain_access(value: DomainAccess) -> String {
    match value {
        DomainAccess::Allow => "allow",
        DomainAccess::Deny => "deny",
    }
    .into()
}

pub(super) fn path_access(value: Access) -> String {
    match value {
        Access::Read => "read",
        Access::ReadWrite => "read-write",
        Access::Deny => "deny",
    }
    .into()
}

fn changes(request: &Request) -> Result<Vec<String>, BindingError> {
    let mut values = Vec::new();
    for change in request.changes() {
        match change {
            PermissionChange::Path {
                path,
                before,
                after,
            } => values.extend([
                "path".to_owned(),
                native_text(path.as_os_str(), "permission path")?,
                path_access(*before),
                path_access(*after),
            ]),
            PermissionChange::Domain {
                domain,
                before,
                after,
            } => values.extend([
                "domain".to_owned(),
                domain.clone(),
                domain_access(*before),
                domain_access(*after),
            ]),
            PermissionChange::Offline => values.push("offline".to_owned()),
            PermissionChange::NetworkLimits { before, after } => {
                values.push("network-limits".to_owned());
                values.extend(limit_fields(*before)?);
                values.extend(limit_fields(*after)?);
            }
        }
    }
    Ok(values)
}

pub(super) fn fields(request: &Request, index: i32) -> Result<Vec<String>, BindingError> {
    Ok(match index {
        5 => request
            .scopes()
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect(),
        6 => vec![
            if request.is_session() {
                "future-commands"
            } else {
                "command"
            }
            .into(),
        ],
        7 => permissions(request.additional()),
        8 => permissions(request.revoked()),
        9 => permissions(&request.current_permissions().map_err(runtime_error)?),
        10 => policy_fields(
            request.current(),
            request.current_route().as_str(),
            request.current_network_limits(),
        )?,
        11 => permissions(&request.proposed_permissions().map_err(runtime_error)?),
        12 => policy_fields(
            request.proposed(),
            request.proposed_route().as_str(),
            request.proposed_network_limits(),
        )?,
        13 => changes(request)?,
        14 => request
            .command()
            .map_err(runtime_error)?
            .command()
            .working_directory()
            .map(|path| native_text(path.as_os_str(), "working directory"))
            .transpose()?
            .into_iter()
            .collect(),
        15 => {
            let command = request.command().map_err(runtime_error)?.command();
            let io = command.stdio();
            let mut result = vec![
                format!("{:?}", io.stdin()),
                format!("{:?}", io.stdout()),
                format!("{:?}", io.stderr()),
            ];
            match command.timeout_policy() {
                TimeoutPolicy::BackendDefault => result.push("backend-default".into()),
                TimeoutPolicy::Disabled => result.push("disabled".into()),
                TimeoutPolicy::Limit(duration) => {
                    let ms = i64::try_from(duration.as_millis())
                        .map_err(|_| runtime_error(RunError::InvalidTimeout))?;
                    result.extend(["limit".into(), ms.to_string()]);
                }
            }
            result
        }
        16 => vec![
            request
                .command()
                .map_err(runtime_error)?
                .permissions()
                .grant_id()
                .to_hex(),
        ],
        17..=19 => {
            let env = request
                .command()
                .map_err(runtime_error)?
                .command()
                .environment();
            match index {
                17 => vec![format!("{:?}", env.base())],
                18 => filters(env),
                _ => overrides(env)?,
            }
        }
        _ => return Err(runtime_error(RunError::ScopeMismatch)),
    })
}
