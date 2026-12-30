// SPDX-License-Identifier: Apache-2.0

//! Cargo is invoked only by the explicit host build operation.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
};

use sha2::{Digest, Sha256};

use super::{
    HelperError, HelperFile, HelperManager, HelperSource, Kind, Layout, MAX_FILE, Manifest,
    NativeHelpers, Payload, digest, storage,
};

type BuildPins = HashMap<PathBuf, Manifest>;

static BUILDS: OnceLock<Mutex<BuildPins>> = OnceLock::new();

pub(super) fn pin(dir: &Path) -> Option<Manifest> {
    BUILDS.get()?.lock().ok()?.get(dir).cloned()
}

pub(super) fn forget(dir: &Path) {
    if let Some(pins) = BUILDS.get()
        && let Ok(mut pins) = pins.lock()
    {
        pins.remove(dir);
    }
}

fn fingerprint_dir(dir: &Path, hash: &mut Sha256) -> Result<(), HelperError> {
    let mut files = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    files.sort_by_key(|e| e.file_name());
    for entry in files {
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == "native-assets" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_symlink() {
            // Vendored license aliases must resolve to a file in the same directory.
            let target = path.canonicalize()?;
            if target.parent() != Some(dir) || !target.is_file() {
                return Err(HelperError::Unsafe(path));
            }
            hash.update(name.as_encoded_bytes());
            hash.update(target.as_os_str().as_encoded_bytes());
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.uid() != storage::uid() && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
                return Err(HelperError::Unsafe(path));
            }
        }
        hash.update(name.as_encoded_bytes());
        hash.update([0]);
        if meta.is_dir() {
            fingerprint_dir(&path, hash)?;
            hash.update([0])
        } else if meta.is_file() {
            hash.update(meta.len().to_le_bytes());
            let mut file = fs::File::open(&path)?;
            let mut buf = [0; 16384];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n])
            }
        } else {
            return Err(HelperError::Unsafe(path));
        }
    }
    Ok(())
}

fn identity(manager: &HelperManager) -> Result<String, HelperError> {
    let mut hash = Sha256::new();
    for value in [
        manager.version,
        manager.target,
        "--locked --release --no-default-features",
    ] {
        hash.update(value);
        hash.update([0]);
    }
    for key in [
        "RUSTFLAGS",
        "RUSTC",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTUP_TOOLCHAIN",
    ] {
        hash.update(std::env::var_os(key).unwrap_or_default().as_encoded_bytes());
        hash.update([0]);
    }
    let version = Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(HelperError::Cargo)?;
    if !version.status.success() {
        return Err(HelperError::Build(version.status));
    }
    hash.update(version.stdout);
    if let Some(path) = &manager.source {
        if !storage::directory(path, false)? || !path.join("Cargo.lock").is_file() {
            return Err(HelperError::Unsafe(path.clone()));
        }
        fingerprint_dir(path, &mut hash)?;
    }
    Ok(digest(&hash.finalize()))
}

pub(super) fn build(m: &HelperManager) -> Result<NativeHelpers, HelperError> {
    #[cfg(unix)]
    if storage::uid() == 0 {
        return Err(HelperError::Elevated);
    }
    #[cfg(windows)]
    if super::windows::elevated()? {
        return Err(HelperError::Elevated);
    }
    let dir = m.location()?;
    if m.source
        .as_ref()
        .is_some_and(|src| dir.starts_with(src) && !dir.starts_with(src.join("target")))
    {
        return Err(HelperError::Unsafe(dir));
    }
    let fingerprint = identity(m)?;
    storage::directory(&dir, true)?;
    let _lock = storage::lock(&dir)?;
    if m.present(&dir)? && !m.replace {
        let set = m.resolve_at(&dir)?;
        if set.manifest.fingerprint.as_ref() == Some(&fingerprint) {
            return Ok(set);
        }
        return Err(HelperError::Conflict(dir));
    }
    let mut staging = tempfile::Builder::new();
    staging.prefix("cageforge-build-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staging.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = staging.tempdir()?;
    let package = format!("cageforge-{}", std::env::consts::OS);
    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(stage.path())
        .args([
            "install",
            "--locked",
            "--no-default-features",
            "--target",
            m.target,
            "--root",
        ])
        .arg(stage.path());
    if let Some(src) = &m.source {
        let crate_dir = src.join("crates").join(&package);
        let metadata = Command::new("cargo")
            .current_dir(src)
            .args(["metadata", "--format-version", "1", "--locked", "--no-deps"])
            .output()
            .map_err(HelperError::Cargo)?;
        if !metadata.status.success() {
            return Err(HelperError::Build(metadata.status));
        }
        let doc: serde_json::Value = serde_json::from_slice(&metadata.stdout)?;
        if !doc["packages"].as_array().is_some_and(|list| {
            list.iter()
                .any(|p| p["name"] == package && p["version"] == m.version)
        }) {
            return Err(HelperError::Version(m.version.into()));
        }
        cargo.arg("--path").arg(crate_dir);
    } else {
        cargo
            .arg(&package)
            .arg("--version")
            .arg(format!("={}", m.version));
    }
    for name in m.binaries() {
        cargo.arg("--bin").arg(name.trim_end_matches(".exe"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: only the child changes its mask. umask is async-signal-safe
        // and keeps Cargo outputs private even with a group-writable host umask.
        #[allow(unsafe_code)]
        unsafe {
            cargo.pre_exec(|| {
                libc::umask(0o077);
                Ok(())
            });
        }
    }
    let status = cargo
        .stdin(Stdio::null())
        .status()
        .map_err(HelperError::Cargo)?;
    if !status.success() {
        return Err(HelperError::Build(status));
    }
    let mut content = Vec::new();
    for resource in &m.resources {
        if resource.kind == Kind::CargoBinary {
            let path = stage.path().join("bin").join(resource.name);
            content.push(Payload {
                name: resource.name.into(),
                bytes: storage::read(&path, MAX_FILE)?,
            });
        } else if resource.embedded.is_some() {
            content.push(resource.payload()?);
        }
    }
    let files = content
        .iter()
        .map(|payload| HelperFile {
            name: payload.name.clone(),
            sha256: digest(&payload.bytes),
        })
        .collect();
    let manifest = Manifest {
        files,
        schema: 1,
        version: m.version.into(),
        target: m.target.into(),
        source: HelperSource::Built,
        fingerprint: Some(fingerprint),
        archive_sha256: None,
    };
    let set = m.selection(dir.clone(), manifest.clone(), Layout::Managed)?;
    storage::publish(&set, content, m.replace)?;
    BUILDS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| HelperError::Untrusted)?
        .insert(dir, manifest);
    Ok(set)
}
