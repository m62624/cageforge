// SPDX-License-Identifier: Apache-2.0

//! Own the scratch directory outside the child boundary. Only the data
//! subdirectory is writable by the child. The parent holds a lease file.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use tempfile::TempDir;

use crate::{
    BackendRequest, FilesystemDecision, OwnerDirectoryPolicy, PathResolutionContext,
    SandboxExecutionError, Temp, open_owner_directory,
};

const LEASE: &str = "lease";

const MARKER: &[u8] = b"Cageforge private temp v1\n";

const PREFIX: &str = "run-";

/// An admission holds a reference until the backend has finished launching.
/// A session keeps its own reference through the last child termination.
#[derive(Default)]
pub(crate) struct TempStorage(Mutex<Option<Arc<PrivateTemp>>>);

pub(crate) struct BoundTemp<'a> {
    pub(crate) context: Cow<'a, PathResolutionContext>,
    pub(crate) lease: Option<Arc<PrivateTemp>>,
    #[cfg(windows)]
    entry: Option<crate::CommandRequest>,
}

pub(crate) struct PrivateTemp {
    #[cfg(windows)]
    _entry: File,
    _lock: File,
    directory: TempDir,
}

impl TempStorage {
    pub(crate) fn bind<'a>(
        &self,
        request: BackendRequest<'_>,
        context: &'a PathResolutionContext,
    ) -> Result<BoundTemp<'a>, SandboxExecutionError> {
        if context.temp() == Temp::Disabled {
            return Ok(BoundTemp {
                context: Cow::Borrowed(context),
                lease: None,
                #[cfg(windows)]
                entry: None,
            });
        }
        let root = storage_root().map_err(prepare)?;
        let effective = request.sandbox().path_context(context).map_err(prepare)?;
        // Never let a project rule expose the lease, the parent, or sibling sessions.
        if request
            .sandbox()
            .filesystem()
            .access_for_path(&root, &effective)
            .map_err(prepare)?
            != FilesystemDecision::Deny
        {
            return Err(prepare(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Private temporary storage conflicts with an explicit path. Remove the overlapping rule or disable private storage.",
            )));
        }
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(Arc::new(PrivateTemp::create(&root).map_err(prepare)?));
        }
        let lease = slot.as_ref().expect("initialized lease").clone();
        drop(slot);
        let data = lease.directory.path().join("data");
        if data.parent().and_then(Path::parent) != Some(&root)
            || !ordinary_directory(&data).map_err(prepare)?
        {
            return Err(prepare(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Private temporary storage is unavailable.",
            )));
        }
        #[cfg(windows)]
        let entry = {
            let original = request.command().command();
            // Reserve a mode slot before the user argv. Only the selected native
            // backend can replace it, after validating the final streams.
            let arguments = std::iter::once(data.join(ENTRY).into_os_string())
                .chain(std::iter::once("0".into()))
                .chain(std::iter::once(original.program().to_owned()))
                .chain(original.args().iter().cloned());
            request.command().with_argv(arguments).map_err(prepare)?
        };
        let context = context.clone().with_tmpdir(data).map_err(prepare)?;
        Ok(BoundTemp {
            context: Cow::Owned(context),
            lease: Some(lease),
            #[cfg(windows)]
            entry: Some(entry),
        })
    }

    pub(crate) fn clear(&self) {
        let retired = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(retired);
    }
}

impl BoundTemp<'_> {
    /// Keep the original request for authorization. Change only the native
    /// argv after binding the scratch directory to this particular launch.
    pub(crate) fn request<'a>(&'a self, request: BackendRequest<'a>) -> BackendRequest<'a> {
        #[cfg(windows)]
        if let Some(entry) = &self.entry {
            return cageforge_backend_api::windows_temp::bind(request, entry);
        }
        request
    }
}

impl PrivateTemp {
    fn create(root: &Path) -> io::Result<Self> {
        ensure_root(root)?;
        static STARTUP: Once = Once::new();
        STARTUP.call_once(|| cleanup_stale(root));
        let mut builder = tempfile::Builder::new();
        builder.prefix(PREFIX).rand_bytes(24);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir_in(root)?;
        let mut lock = File::create_new(directory.path().join(LEASE))?;
        lock.try_lock().map_err(io::Error::other)?;
        lock.write_all(MARKER)?;
        fs::create_dir(directory.path().join("data"))?;
        Ok(Self {
            #[cfg(windows)]
            _entry: pin_entry(&directory.path().join("data"))?,
            _lock: lock,
            directory,
        })
    }
}

#[cfg(windows)]
const ENTRY: &str = "cageforge-temp.exe";

// Only the creator can access this directory until the policy is applied.
// Pin the exact bytes before admitting the first process. Keep the file
// closed to other writers and deleters for the full lifetime of the lease.
#[cfg(all(windows, windows_temp_entry))]
fn pin_entry(data: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    const IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cageforge-temp.exe"));
    const FILE_SHARE_READ: u32 = 1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let path = data.join(ENTRY);
    File::create_new(&path)?.write_all(IMAGE)?;
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut bytes = Vec::with_capacity(IMAGE.len());
    (&file)
        .take(IMAGE.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    if !file.metadata()?.is_file() || bytes != IMAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

#[cfg(all(windows, not(windows_temp_entry)))]
fn pin_entry(_: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Build private temp support with a Windows target linker.",
    ))
}

fn prepare(source: impl std::error::Error + Send + Sync + 'static) -> SandboxExecutionError {
    SandboxExecutionError::Prepare {
        source: Box::new(source),
    }
}

fn storage_root() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    if !base.is_absolute() || crate::contains_parent_traversal(&base) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        // A sticky system directory can contain entries from many users.
        // SAFETY: geteuid has no arguments or preconditions.
        #[allow(unsafe_code)]
        let uid = unsafe { libc::geteuid() };
        Ok(base.canonicalize()?.join(format!("cageforge-temp-{uid}")))
    }
    #[cfg(not(unix))]
    Ok(base.join("Cageforge-Temp"))
}

fn ensure_root(root: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let created = crate::create_owner_directory(root);
    #[cfg(not(windows))]
    let created = {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(root)
    };
    if let Err(error) = created
        && error.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(error);
    }
    open_owner_directory(root, OwnerDirectoryPolicy::ExclusiveAccess).map_err(io::Error::other)?;
    Ok(())
}

fn ordinary_directory(path: &Path) -> io::Result<bool> {
    let metadata = path.symlink_metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Ok(false);
        }
    }
    Ok(metadata.is_dir())
}

// Inspect only a bounded set of our own lease directories. Never follow
// links or infer abandonment from a process ID or timestamp.
fn cleanup_stale(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.take(32).flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|v| v.strip_prefix(PREFIX)) else {
            continue;
        };
        if id.len() != 24 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        let path = entry.path();
        if !ordinary_directory(&path).unwrap_or(false) {
            continue;
        }
        let lease = path.join(LEASE);
        let Ok(metadata) = lease.symlink_metadata() else {
            continue;
        };
        if !metadata.is_file() || metadata.len() != MARKER.len() as u64 {
            continue;
        }
        let Ok(mut lock) = File::options().read(true).write(true).open(&lease) else {
            continue;
        };
        if lock.try_lock().is_err() {
            continue;
        }
        let mut marker = [0; MARKER.len()];
        if lock.read_exact(&mut marker).is_err() || marker != MARKER {
            continue;
        }
        let data = path.join("data");
        if ordinary_directory(&data).unwrap_or(false) && fs::remove_dir_all(data).is_ok() {
            let _ = fs::remove_file(lease);
            let _ = fs::remove_dir(path);
        }
    }
}

// The lease is deliberately outside the public process API. Simulate loss of
// the owner without aborting a test runner or touching system temp contents.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Access, Sandbox};

    #[test]
    fn cleanup_only_reclaims_abandoned_leases() {
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().join("scratch");
        let live = PrivateTemp::create(&parent).unwrap();
        let abandoned = PrivateTemp::create(&parent).unwrap();
        let abandoned_path = abandoned.directory.keep();
        drop(abandoned._lock);
        #[cfg(windows)]
        drop(abandoned._entry);
        let unrelated = parent.join(format!("{PREFIX}{}", "x".repeat(24)));
        fs::create_dir_all(unrelated.join("data")).unwrap();
        fs::write(unrelated.join(LEASE), vec![0; MARKER.len()]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&unrelated, abandoned_path.join("data/link")).unwrap();
        cleanup_stale(&parent);
        assert!(!abandoned_path.exists());
        assert!(live.directory.path().join("data").exists());
        assert!(unrelated.join("data").exists());
    }

    #[test]
    fn sessions_share_only_their_own_temp_and_reject_overlaps() {
        let storage = TempStorage::default();
        let other = TempStorage::default();
        let runtime = Sandbox::builder().temp(Temp::Private).build().unwrap();
        let plan = runtime
            .command("tool")
            .plan()
            .unwrap()
            .into_authorized()
            .unwrap();
        let path = |storage: &TempStorage| {
            storage
                .bind(plan.request(), plan.context())
                .unwrap()
                .context
                .tmpdir()
                .unwrap()
                .to_owned()
        };
        let a = path(&storage);
        let b = path(&other);
        assert_ne!(a, b);
        fs::write(a.join("marker"), "test").unwrap();
        assert_eq!(path(&storage), a);
        assert!(a.join("marker").exists());
        assert!(!b.join("marker").exists());
        storage.clear();
        assert!(!a.exists());
        assert!(b.exists());
        drop(other);
        assert!(!b.exists());

        let shared = storage_root().unwrap().parent().unwrap().to_owned();
        let plan = Sandbox::builder()
            .temp(Temp::Private)
            .path(shared, Access::Read)
            .build()
            .unwrap()
            .command("tool")
            .plan()
            .unwrap()
            .into_authorized()
            .unwrap();
        assert!(storage.bind(plan.request(), plan.context()).is_err());
    }
}
