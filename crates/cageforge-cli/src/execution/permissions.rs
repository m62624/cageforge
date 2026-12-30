// SPDX-License-Identifier: Apache-2.0

//! Manage saved approvals and resolve the per-user permission store.

use crate::cli::{
    PermissionsCommand, PermissionsListArgs, PermissionsRevokeAllArgs, PermissionsRevokeArgs,
};
use crate::error::CliError;
use crate::presentation::{MessageStyle, Presentation};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos"))]
const ENV_HOME: &str = "HOME";
#[cfg(target_os = "windows")]
const ENV_LOCAL_APP_DATA: &str = "LOCALAPPDATA";
#[cfg(target_os = "linux")]
const ENV_XDG_STATE_HOME: &str = "XDG_STATE_HOME";
const CAGEFORGE_STATE_DIRECTORY: &str = "cageforge";
const PERMISSION_STORE_FILE: &str = "permissions.json";
#[cfg(target_os = "linux")]
const UNIX_LOCAL_DIRECTORY: &str = ".local";
#[cfg(target_os = "linux")]
const UNIX_STATE_DIRECTORY: &str = "state";
#[cfg(target_os = "macos")]
const MACOS_LIBRARY_DIRECTORY: &str = "Library";
#[cfg(target_os = "macos")]
const MACOS_APPLICATION_SUPPORT_DIRECTORY: &str = "Application Support";

pub(super) fn execute(
    command: PermissionsCommand,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    match command {
        PermissionsCommand::List(args) => execute_permissions_list(args, presentation),
        PermissionsCommand::Revoke(args) => execute_permissions_revoke(args, presentation),
        PermissionsCommand::RevokeAll(args) => execute_permissions_revoke_all(args, presentation),
    }
}

fn open_permission_store(path: Option<&Path>) -> Result<cageforge::PermissionStore, CliError> {
    Ok(cageforge::PermissionStore::open(permission_store_path(
        path,
    )?)?)
}

fn execute_permissions_list(
    args: PermissionsListArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let cursor = args
        .cursor
        .as_deref()
        .map(cageforge::GrantPageCursor::from_token)
        .transpose()?;
    let request = cageforge::GrantPageRequest::new(args.page_size, cursor)?;
    let store = open_permission_store(args.permission_store.as_deref())?;
    let page = store.list_page(request)?;
    // Keep the tab-separated stream empty when there are no rows.
    if page.entries().is_empty() && io::stdout().is_terminal() && presentation.is_human() {
        let message = if args.cursor.is_none() {
            "No saved approvals."
        } else {
            "No more approvals."
        };
        writeln!(
            presentation.terminal_stdout(),
            "{}",
            MessageStyle::Info.paint(message)
        )?;
        return Ok(0);
    }
    let mut out = io::stdout().lock();
    for entry in page.entries() {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            entry.id,
            entry.tool_id,
            entry.tool_version,
            entry.platform,
            entry.architecture,
            format!("{:?}", entry.scope).to_lowercase(),
            entry
                .expires_at
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        )?;
    }
    if let Some(cursor) = page.next_cursor() {
        writeln!(out, "next-cursor\t{}", cursor.to_token())?;
    }
    Ok(0)
}

fn execute_permissions_revoke(
    args: PermissionsRevokeArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    let id = cageforge::GrantId::from_hex(&args.id)
        .map_err(|_| cageforge::StoreError::InvalidGrantId)?;
    let store = open_permission_store(args.permission_store.as_deref())?;
    match store.revoke(id)? {
        cageforge::RevokeResult::Revoked => {
            writeln!(
                presentation.terminal_stdout(),
                "{}\t{id}",
                MessageStyle::Success.paint("revoked")
            )?;
            Ok(0)
        }
        cageforge::RevokeResult::NotFound => Err(cageforge::StoreError::GrantNotFound.into()),
    }
}

fn execute_permissions_revoke_all(
    args: PermissionsRevokeAllArgs,
    presentation: &Presentation,
) -> Result<i32, CliError> {
    if !args.yes {
        return Err(CliError::PermissionStoreConfirmationRequired);
    }
    let store = open_permission_store(args.permission_store.as_deref())?;
    store.revoke_all()?;
    writeln!(
        presentation.terminal_stdout(),
        "{}",
        MessageStyle::Success.paint("revoked-all")
    )?;
    Ok(0)
}

pub(super) fn permission_store_path(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }

    #[cfg(target_os = "linux")]
    {
        let state_directory = match std::env::var_os(ENV_XDG_STATE_HOME) {
            Some(value) if !value.is_empty() => absolute_environment_path(value)?,
            _ => home_directory()?
                .join(UNIX_LOCAL_DIRECTORY)
                .join(UNIX_STATE_DIRECTORY),
        };
        Ok(store_path_in(state_directory))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(store_path_in(
            home_directory()?
                .join(MACOS_LIBRARY_DIRECTORY)
                .join(MACOS_APPLICATION_SUPPORT_DIRECTORY),
        ))
    }

    #[cfg(target_os = "windows")]
    {
        let local_app_data = std::env::var_os(ENV_LOCAL_APP_DATA).ok_or(
            CliError::PermissionStorePathUnavailable {
                variable: ENV_LOCAL_APP_DATA,
            },
        )?;
        Ok(store_path_in(absolute_environment_path(local_app_data)?))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(CliError::PermissionStorePathUnavailable {
            variable: "a supported platform user-data directory",
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_directory() -> Result<PathBuf, CliError> {
    let value = std::env::var_os(ENV_HOME)
        .ok_or(CliError::PermissionStorePathUnavailable { variable: ENV_HOME })?;
    absolute_environment_path(value)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn absolute_environment_path(value: std::ffi::OsString) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(CliError::PermissionStorePathNotAbsolute { path })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn store_path_in(state_directory: PathBuf) -> PathBuf {
    state_directory
        .join(CAGEFORGE_STATE_DIRECTORY)
        .join(PERMISSION_STORE_FILE)
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tests {
    use super::*;

    #[test]
    fn explicit_store_path_has_priority() {
        let explicit = Path::new("/tmp/cageforge-test/permissions.json");
        assert_eq!(permission_store_path(Some(explicit)).unwrap(), explicit);
    }

    #[test]
    fn default_store_path_uses_the_native_cageforge_suffix() {
        let path = permission_store_path(None).unwrap();
        assert!(path.ends_with(Path::new("cageforge/permissions.json")));
    }

    #[test]
    fn environment_store_roots_must_be_absolute() {
        let error = absolute_environment_path(std::ffi::OsString::from("relative/state"))
            .expect_err("relative environment path must be rejected");
        assert!(matches!(
            error,
            CliError::PermissionStorePathNotAbsolute { .. }
        ));
    }
}
