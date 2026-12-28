// SPDX-License-Identifier: Apache-2.0

//! Protected settings files shared with the elevated installer. Callers pin
//! the owner directory and hold either the exclusive setup lease or byte five.

use std::fs::File;
use std::io::{self, Write};

use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

use super::{DatabaseError, storage};
use crate::SetupPinnedFileError;

pub(super) const NAME: &str = "maintenance.toml";
pub(super) const TEMPLATE: &[u8] = include_bytes!("../../../examples/maintenance.toml");

pub(super) fn open(
    files: &storage::Files<'_>,
    extra_access: u32,
) -> Result<Option<File>, DatabaseError> {
    match files.open_file(files.path, extra_access) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_) => Err(io::Error::other("expected a regular maintenance.toml file").into()),
        Err(DatabaseError::Pin(SetupPinnedFileError::Open {
            code: ERROR_FILE_NOT_FOUND,
            ..
        })) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The reserved sibling is never a source of settings. Discard a torn
/// write only with exclusive access, after verifying its own protected handle.
pub(super) fn discard_pending(files: &storage::Files<'_>) -> Result<(), DatabaseError> {
    files.remove_if_present(&files.path.with_extension("toml.next"))
}

/// Create a protected sibling with its final descriptor. Keep the verified
/// old file pinned until the rename, and never replace an unexpected first file.
pub(super) fn publish(
    files: &storage::Files<'_>,
    bytes: &[u8],
    previous: Option<File>,
) -> Result<File, DatabaseError> {
    let path = files.path.with_extension("toml.next");
    let mut staged = files.create(&path)?;
    let write = || -> Result<(), DatabaseError> {
        staged.write_all(bytes)?;
        staged.sync_all()?;
        files.recheck(&path, &staged)?;
        if let Some(current) = &previous {
            files.recheck(files.path, current)?;
        }
        let replace = previous.is_some();
        // Classic Windows replacement requires a closed destination. Byte
        // five still excludes all API readers and writers during publication.
        drop(previous);
        storage::rename(&staged, files.path, replace)?;
        Ok(())
    };
    if let Err(error) = write() {
        storage::delete(&staged)?;
        return Err(error);
    }
    files.recheck(files.path, &staged)?;
    Ok(staged)
}
