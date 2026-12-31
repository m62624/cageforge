// SPDX-License-Identifier: Apache-2.0

//! Stage on the destination filesystem. No existing file is replaced unless
//! both the opened parent and the old file still match the reviewed snapshot.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use same_file::Handle;
use tempfile::NamedTempFile;

use super::{digest, display, records, regular};

pub(super) struct Batch {
    entries: Vec<Change>,
    _lock: Lock,
}

struct Lock(PathBuf, Handle);

struct Change {
    directory: Handle,
    dest: PathBuf,
    previous: Option<(Handle, String)>,
    staged: Option<NamedTempFile>,
    staged_id: Handle,
    hash: String,
    backup: Option<PathBuf>,
}

impl Batch {
    pub fn begin(dir: &Path) -> io::Result<Self> {
        ensure_dir(dir)?;
        let lock = dir.join(".cageforge-cli-install.lock");
        let file = File::create_new(&lock).map_err(|e| {
            io::Error::other(format!(
                "Cannot lock {}. Check for another installation. {e}",
                display(&lock)
            ))
        })?;
        Ok(Self {
            entries: Vec::new(),
            _lock: Lock(lock, Handle::from_file(file)?),
        })
    }

    pub fn stage(
        &mut self,
        path: &Path,
        expected: Option<&str>,
        data: &[u8],
        executable: bool,
    ) -> io::Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::other("Missing parent directory."))?;
        ensure_dir(dir)?;
        let directory = Handle::from_path(dir)?;
        let previous = expected
            .map(|h| -> io::Result<_> { Ok((Handle::from_path(path)?, h.to_owned())) })
            .transpose()?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut file = NamedTempFile::new_in(dir)?;
        // Use a normal NTFS file from the start. The replacement path below
        // uses std::fs::rename and must not retain FILE_ATTRIBUTE_TEMPORARY.
        #[cfg(target_os = "windows")]
        let mut file = tempfile::Builder::new().make_in(dir, |p| File::create_new(p))?;
        file.write_all(data)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o755))?;
        } else if previous.is_some() {
            file.as_file()
                .set_permissions(fs::metadata(path)?.permissions())?;
        }
        #[cfg(target_os = "windows")]
        let _ = executable;
        file.as_file().sync_all()?;
        let hash = super::checksum(data);
        let change = Change {
            directory,
            dest: path.into(),
            previous,
            staged_id: Handle::from_file(file.as_file().try_clone()?)?,
            staged: Some(file),
            hash,
            backup: None,
        };
        change.validate()?;
        self.entries.push(change);
        Ok(())
    }

    pub fn commit(mut self, finish: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let result = self
            .entries
            .iter_mut()
            .try_for_each(Change::publish)
            .and_then(|()| self.entries.iter().try_for_each(Change::verify))
            .and_then(|()| finish());
        if let Err(error) = result {
            let mut missed = Vec::new();
            for item in self
                .entries
                .iter_mut()
                .rev()
                .filter(|item| item.staged.is_none())
            {
                if item.restore().is_err() {
                    let mut note = display(&item.dest);
                    if item.backup.is_some() {
                        if let Ok(original) = item.checked_backup() {
                            note.push_str(&format!(" (original kept at {})", display(original)));
                        } else {
                            note.push_str(" (backup could not be verified)");
                        }
                        item.backup = None;
                    }
                    missed.push(note);
                }
            }
            if !missed.is_empty() {
                return Err(io::Error::other(format!(
                    "{error}. Could not safely restore {}. Check these paths before retrying.",
                    missed.join(", ")
                )));
            }
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        if regular(&self.0) && Handle::from_path(&self.0).is_ok_and(|id| id == self.1) {
            let _ = fs::remove_file(&self.0);
        }
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        // NamedTempFile normally unlinks by name. A concurrent installer
        // might have replaced either the directory or the file by now.
        let parent_ok = self.parent().is_ok();
        if let Some(file) = &mut self.staged
            && !(parent_ok
                && regular(file.path())
                && Handle::from_path(file.path()).is_ok_and(|h| h == self.staged_id))
        {
            file.disable_cleanup(true);
        }
        if parent_ok
            && let (Some(path), Some((id, _))) = (&self.backup, &self.previous)
            && regular(path)
            && Handle::from_path(path).is_ok_and(|h| h == *id)
        {
            let _ = fs::remove_file(path);
        }
    }
}

impl Change {
    fn parent(&self) -> io::Result<&Path> {
        let parent = self.dest.parent().unwrap();
        if !records::bin_is_safe(parent) || Handle::from_path(parent)? != self.directory {
            return Err(self.changed());
        }
        Ok(parent)
    }

    fn changed(&self) -> io::Error {
        io::Error::other(format!(
            "{} changed during installation. Check the file before retrying.",
            display(&self.dest)
        ))
    }

    fn validate(&self) -> io::Result<()> {
        self.parent()?;
        if let Some(file) = &self.staged
            && (!regular(file.path())
                || Handle::from_path(file.path())? != self.staged_id
                || digest(file.path())? != self.hash)
        {
            return Err(self.changed());
        }
        match &self.previous {
            None if fs::symlink_metadata(&self.dest)
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(())
            }
            Some((id, h))
                if regular(&self.dest)
                    && Handle::from_path(&self.dest)? == *id
                    && digest(&self.dest)? == *h =>
            {
                Ok(())
            }
            _ => Err(self.changed()),
        }
    }

    fn verify(&self) -> io::Result<()> {
        self.parent()?;
        if !regular(&self.dest)
            || Handle::from_path(&self.dest)? != self.staged_id
            || digest(&self.dest)? != self.hash
        {
            return Err(self.changed());
        }
        Ok(())
    }

    fn publish(&mut self) -> io::Result<()> {
        self.validate()?;
        if self.previous.is_some() {
            // A sibling hard link is created exclusively. Never recursively
            // remove a temporary directory that a second writer might populate.
            let mut name = self
                .staged
                .as_ref()
                .expect("staging file")
                .path()
                .as_os_str()
                .to_owned();
            name.push(".previous");
            let backup = PathBuf::from(name);
            fs::hard_link(&self.dest, &backup)?;
            self.backup = Some(backup);
        }
        self.validate()?;
        let staged = self.staged.take().expect("one publication");
        let result = if self.previous.is_some() {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                staged.persist(&self.dest)
            }
            #[cfg(target_os = "windows")]
            {
                super::windows_path::replace(staged, &self.dest)
            }
        } else {
            staged.persist_noclobber(&self.dest)
        };
        if let Err(e) = result {
            self.staged = Some(e.file);
            return Err(io::Error::other(format!(
                "Could not write {}. Close programs using it and retry. {}",
                display(&self.dest),
                e.error
            )));
        }
        self.verify()
    }

    fn checked_backup(&self) -> io::Result<&Path> {
        self.parent()?;
        let old = self.backup.as_deref().ok_or_else(|| self.changed())?;
        let (id, h) = self.previous.as_ref().ok_or_else(|| self.changed())?;
        if !regular(old) || Handle::from_path(old)? != *id || digest(old)? != *h {
            return Err(self.changed());
        }
        Ok(old)
    }

    fn restore(&self) -> io::Result<()> {
        self.verify()?;
        if self.backup.is_some() {
            fs::rename(self.checked_backup()?, &self.dest)
        } else {
            fs::remove_file(&self.dest)
        }
    }
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    if records::bin_is_safe(path) {
        let mut builder = fs::DirBuilder::new();
        // A group-writable parent invalidates the per-user helper cache.
        // Limit new directories only, even when the user's umask is 0002.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o755);
        }
        builder.recursive(true).create(path)?;
        if records::bin_is_safe(path) {
            return Ok(());
        }
    }
    Err(io::Error::other(format!(
        "Check the destination folder and its links: {}",
        display(path)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_write_conflict_restores_only_our_first_write() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let a = root.join("a");
        let b = root.join("b");
        fs::write(&a, "original").unwrap();
        let mut tx = Batch::begin(&root).unwrap();
        assert!(Batch::begin(&root).is_err());
        tx.stage(&a, Some(&digest(&a).unwrap()), b"candidate", false)
            .unwrap();
        tx.stage(&b, None, b"second", false).unwrap();
        fs::write(&b, "another program").unwrap();
        assert!(tx.commit(|| Ok(())).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"original");
        assert_eq!(fs::read(&b).unwrap(), b"another program");
        assert!(Batch::begin(&root).is_ok());
    }

    #[test]
    fn changed_receipt_rolls_back_every_binary_and_a_fresh_decision_can_retry() {
        for replace_with_same_bytes in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let bin = root.join("bin");
            fs::create_dir(&bin).unwrap();
            let receipt = root.join("receipt.json");
            fs::write(&receipt, b"old record").unwrap();
            let approved = digest(&receipt).unwrap();
            let exe = bin.join("cli");
            let helper = bin.join("helper");
            fs::write(&exe, b"old program").unwrap();
            let old = Handle::from_path(&exe).unwrap();
            let prepare = |expected: &str| {
                let mut tx = Batch::begin(&bin).unwrap();
                tx.stage(
                    &exe,
                    Some(&super::super::checksum(b"old program")),
                    b"new program",
                    true,
                )
                .unwrap();
                tx.stage(&helper, None, b"new helper", true).unwrap();
                tx.stage(&receipt, Some(expected), b"new record", false)
                    .unwrap();
                tx
            };
            let tx = prepare(&approved);
            let external = if replace_with_same_bytes {
                fs::rename(&receipt, root.join("previous-record")).unwrap();
                b"old record".as_slice()
            } else {
                b"record updated elsewhere"
            };
            fs::write(&receipt, external).unwrap();
            let current = Handle::from_path(&receipt).unwrap();
            let error = tx.commit(|| panic!("must not update PATH")).unwrap_err();
            assert!(error.to_string().contains(&display(&receipt)), "{error}");
            assert_eq!(fs::read(&receipt).unwrap(), external);
            assert_eq!(Handle::from_path(&receipt).unwrap(), current);
            assert_eq!(Handle::from_path(&exe).unwrap(), old);
            assert_eq!(fs::read(&exe).unwrap(), b"old program");
            assert!(!helper.try_exists().unwrap());
            if !replace_with_same_bytes {
                // A stale decision must fail even before publication.
                let mut retry = Batch::begin(&bin).unwrap();
                assert!(
                    retry
                        .stage(&receipt, Some(&approved), b"stale", false)
                        .is_err()
                );
            }
            prepare(&digest(&receipt).unwrap())
                .commit(|| Ok(()))
                .unwrap();
            assert_eq!(fs::read(exe).unwrap(), b"new program");
            assert_eq!(fs::read(helper).unwrap(), b"new helper");
            assert_eq!(fs::read(receipt).unwrap(), b"new record");
        }
    }

    #[test]
    fn a_path_update_failure_restores_the_old_receipt_and_program() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let exe = root.join("cli");
        let receipt = root.join("receipt.json");
        fs::write(&exe, b"old program").unwrap();
        fs::write(&receipt, b"old record").unwrap();
        let mut tx = Batch::begin(&root).unwrap();
        tx.stage(&exe, Some(&digest(&exe).unwrap()), b"new program", true)
            .unwrap();
        tx.stage(
            &receipt,
            Some(&digest(&receipt).unwrap()),
            b"new record",
            false,
        )
        .unwrap();
        let error = tx
            .commit(|| {
                assert_eq!(fs::read(&exe).unwrap(), b"new program");
                assert_eq!(fs::read(&receipt).unwrap(), b"new record");
                Err(io::ErrorKind::PermissionDenied.into())
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(exe).unwrap(), b"old program");
        assert_eq!(fs::read(receipt).unwrap(), b"old record");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    }

    #[test]
    fn failed_rollback_keeps_an_external_edit_and_names_the_recoverable_original() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let exe = root.join("cli");
        let receipt = root.join("receipt.json");
        fs::write(&exe, b"original").unwrap();
        let mut tx = Batch::begin(&root).unwrap();
        tx.stage(&exe, Some(&digest(&exe).unwrap()), b"candidate", true)
            .unwrap();
        tx.stage(&receipt, None, b"record", false).unwrap();
        let error = tx
            .commit(|| {
                fs::write(&exe, b"external edit").unwrap();
                Err(io::Error::other("PATH unavailable"))
            })
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("PATH unavailable") && error.contains(&display(&exe)),
            "{error}"
        );
        assert_eq!(fs::read(&exe).unwrap(), b"external edit");
        assert!(!receipt.try_exists().unwrap());
        let backup = backup_in(&root);
        assert!(error.contains(&display(&backup)), "{error}");
        assert_eq!(fs::read(backup).unwrap(), b"original");
    }

    #[test]
    fn abort_does_not_remove_a_replacement_at_the_staging_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let exe = root.join("cli");
        let mut tx = Batch::begin(&root).unwrap();
        tx.stage(&exe, None, b"candidate", true).unwrap();
        let staged = tx.entries[0].staged.as_ref().unwrap().path().to_owned();
        fs::rename(&staged, root.join("moved")).unwrap();
        fs::write(&staged, b"another program").unwrap();
        assert!(tx.commit(|| panic!("must not update PATH")).is_err());
        assert!(!exe.try_exists().unwrap());
        assert_eq!(fs::read(staged).unwrap(), b"another program");
    }

    fn backup_in(root: &Path) -> PathBuf {
        fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|ext| ext == "previous"))
            .unwrap()
    }

    #[test]
    fn never_restore_or_recommend_an_unverified_backup() {
        for replace in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let exe = root.join("cli");
            fs::write(&exe, b"old").unwrap();
            let mut tx = Batch::begin(&root).unwrap();
            tx.stage(&exe, Some(&digest(&exe).unwrap()), b"candidate", true)
                .unwrap();
            let error = tx
                .commit(|| {
                    let backup = backup_in(&root);
                    if replace {
                        fs::rename(&backup, root.join("other")).unwrap();
                        fs::write(&backup, b"old").unwrap();
                    } else {
                        fs::write(&backup, b"another program").unwrap();
                    }
                    Err(io::Error::other("path update failed"))
                })
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("path update failed") && error.contains(&display(&exe)),
                "{error}"
            );
            assert!(!error.contains("original kept at"), "{error}");
            assert_eq!(fs::read(&exe).unwrap(), b"candidate");
            if replace {
                assert_eq!(fs::read(backup_in(&root)).unwrap(), b"old");
                assert_eq!(fs::read(root.join("other")).unwrap(), b"old");
            }
        }
    }

    #[test]
    fn changed_second_staged_file_blocks_the_whole_installation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let first = root.join("cli");
        let second = root.join("helper");
        fs::write(&second, b"existing helper").unwrap();
        let mut tx = Batch::begin(&root).unwrap();
        tx.stage(&first, None, b"program", true).unwrap();
        tx.stage(&second, Some(&digest(&second).unwrap()), b"helper", true)
            .unwrap();
        let stage = tx.entries[1].staged.as_ref().unwrap().path();
        fs::write(stage, b"tampered").unwrap();
        let error = tx.commit(|| panic!("must not update PATH")).unwrap_err();
        assert!(error.to_string().contains(&display(&second)), "{error}");
        assert!(!first.try_exists().unwrap());
        assert_eq!(fs::read(&second).unwrap(), b"existing helper");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn a_busy_second_executable_rolls_back_and_can_be_retried_after_close() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let cli = root.join("cli.exe");
        let helper = root.join("helper.exe");
        fs::write(&cli, b"old cli").unwrap();
        fs::write(&helper, b"old helper").unwrap();
        let prepare = || {
            let mut tx = Batch::begin(&root).unwrap();
            tx.stage(&cli, Some(&digest(&cli).unwrap()), b"updated cli", true)
                .unwrap();
            tx.stage(
                &helper,
                Some(&digest(&helper).unwrap()),
                b"updated helper",
                true,
            )
            .unwrap();
            tx
        };
        let tx = prepare();
        let busy = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&helper)
            .unwrap();
        tx.commit(|| panic!("must not update PATH")).unwrap_err();
        assert_eq!(fs::read(&cli).unwrap(), b"old cli");
        assert_eq!(fs::read(&helper).unwrap(), b"old helper");
        drop(busy);
        prepare().commit(|| Ok(())).unwrap();
        assert_eq!(fs::read(&cli).unwrap(), b"updated cli");
        assert_eq!(fs::read(&helper).unwrap(), b"updated helper");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    }
}
