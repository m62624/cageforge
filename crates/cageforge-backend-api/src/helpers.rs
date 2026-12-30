// SPDX-License-Identifier: Apache-2.0

//! This module keeps selection, provenance and resource identity together.
//! Backends use the same validation for explicit and automatic extraction.
//! Only the compiled or caller-supplied manifest can authorize an existing file. Cache metadata records provenance.

mod build;
#[cfg(feature = "download-helpers")]
mod download;
mod resource;
mod storage;
#[cfg(windows)]
mod windows;

pub use resource::HelperResource;
use resource::{Kind, Payload, Roles};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::HelperError;

const NEXT: &str = ".cageforge-pending.json";
const RECORD: &str = "manifest.json";
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_RECORD: u64 = 16 * 1024;

/// Result of read-only inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperStatus {
    /// No resources have been prepared here.
    Missing(PathBuf),
    /// All required components match the trusted manifest.
    Verified(NativeHelpers),
}

/// Content identity of an existing set. Backends check the selected bytes again at use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHelpers {
    directory: PathBuf,
    manifest: Manifest,
    roles: Roles,
    layout: Layout,
}

// Never infer ownership rules from an exported manifest or a cache record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Managed,
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    version: String,
    target: String,
    source: HelperSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_sha256: Option<String>,
    files: Vec<HelperFile>,
}

/// One verified native resource.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HelperFile {
    name: String,
    sha256: String,
}

/// How the selected components were obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperSource {
    /// Extracted from the host application.
    Embedded,
    /// Verified against the release archive digest.
    Downloaded,
    /// Produced by a host-requested Cargo build.
    Built,
    /// Supplied by the host with a separate manifest.
    Custom,
}

/// Host options for obtaining a single native toolset.
#[derive(Clone)]
pub struct HelperManager {
    version: &'static str,
    repository: &'static str,
    target: &'static str,
    resources: Vec<HelperResource>,
    official: Option<&'static [u8]>,
    trusted: Option<Vec<u8>>,
    directory: Option<PathBuf>,
    source: Option<PathBuf>,
    replace: bool,
}

impl NativeHelpers {
    /// Absolute resource directory.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Exact crate version.
    pub fn version(&self) -> &str {
        &self.manifest.version
    }

    /// Rust target triple.
    pub fn target(&self) -> &str {
        &self.manifest.target
    }

    /// Reported origin. Only the pinned digests authorize execution.
    pub fn source(&self) -> HelperSource {
        self.manifest.source
    }

    /// Files in platform installation order.
    pub fn files(&self) -> &[HelperFile] {
        &self.manifest.files
    }

    /// Export pins for inclusion in a trusted application build.
    pub fn manifest(&self) -> Result<Vec<u8>, HelperError> {
        Ok(serde_json::to_vec_pretty(&self.manifest)?)
    }

    /// Recheck the selected directory and every component.
    pub fn verify(&self) -> Result<(), HelperError> {
        self.verify_directory()?;
        for file in self.files() {
            self.read_component(file)?;
        }
        Ok(())
    }

    /// Read the verified bytes for a native API that requires a private copy.
    pub fn verified_bytes(&self, name: &str) -> Result<Vec<u8>, HelperError> {
        let file = self
            .files()
            .iter()
            .find(|f| f.name == name)
            .ok_or(HelperError::InvalidManifest)?;
        self.verify_directory()?;
        self.read_component(file)
    }

    fn verify_directory(&self) -> Result<(), HelperError> {
        if !storage::inspect(&self.directory, storage::Access::Read(self.layout))? {
            return Err(HelperError::Unsafe(self.directory.clone()));
        }
        if self.layout == Layout::Package
            && (storage::exists(&self.directory.join(NEXT))?
                || storage::exists(&self.directory.join(RECORD))?)
        {
            return Err(HelperError::Conflict(self.directory.clone()));
        }
        Ok(())
    }

    fn read_component(&self, file: &HelperFile) -> Result<Vec<u8>, HelperError> {
        let path = self.directory.join(&file.name);
        let kind = self.role(file)?;
        let data = storage::read_component(&path, MAX_FILE, self.layout, kind.executable())?;
        file.check(&data, kind)?;
        Ok(data)
    }

    fn role(&self, file: &HelperFile) -> Result<Kind, HelperError> {
        self.roles
            .get(file.name.as_str())
            .copied()
            .ok_or(HelperError::InvalidManifest)
    }

    /// Verify the digest of an already pinned executable at the native handoff.
    pub fn check_digest(&self, name: &str, digest: &str) -> Result<(), HelperError> {
        if self
            .files()
            .iter()
            .any(|f| f.name == name && f.sha256 == digest)
        {
            Ok(())
        } else {
            Err(HelperError::Checksum(name.into()))
        }
    }
}

impl HelperFile {
    /// Platform-specific basename.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Expected SHA-256 in lowercase hex.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    fn check(&self, bytes: &[u8], kind: Kind) -> Result<(), HelperError> {
        if digest(bytes) != self.sha256 {
            return Err(HelperError::Checksum(self.name.clone()));
        }
        if kind.executable() && !storage::native_binary(bytes) {
            return Err(HelperError::Target(self.name.clone()));
        }
        Ok(())
    }
}

impl HelperManager {
    /// Compatibility constructor for adapters that provide only Cargo binaries.
    #[doc(hidden)]
    pub fn new(
        version: &'static str,
        repository: &'static str,
        target: &'static str,
        binaries: &'static [&'static str],
        resources: Vec<&'static [u8]>,
        official: Option<&'static [u8]>,
    ) -> Self {
        // The legacy signature has no roles for external files. Reject an
        // ambiguous pairing instead of ignoring unmatched names or payloads.
        let resources = if resources.is_empty() || resources.len() == binaries.len() {
            binaries
                .iter()
                .enumerate()
                .map(|(i, name)| HelperResource::cargo_binary(name, resources.get(i).copied()))
                .collect()
        } else {
            Vec::new()
        };
        Self::for_platform(version, repository, target, resources, official)
    }

    /// Describe a native backend's required files in release order.
    ///
    /// Use only trusted build-time declarations. Applications should obtain
    /// their manager from the native crate or facade. A backend validates each
    /// incoming selection against its own declaration before using any file.
    pub fn for_platform(
        version: &'static str,
        repository: &'static str,
        target: &'static str,
        resources: Vec<HelperResource>,
        official: Option<&'static [u8]>,
    ) -> Self {
        Self {
            version,
            repository,
            target,
            resources,
            official,
            trusted: None,
            directory: None,
            source: None,
            replace: false,
        }
    }

    /// Select an absolute directory, without appending a version or target.
    ///
    /// Keep it private and outside the workload. This changes only this manager.
    /// Pass the resolved set to the host to use it for a launch. Other managers
    /// still use their default locations.
    pub fn directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.directory = Some(path.into());
        self
    }

    /// Select a trusted workspace root containing `Cargo.toml` and `Cargo.lock`.
    ///
    /// Only [`Self::build_from_source`] invokes Cargo. The checkout must match
    /// the native crate version. Its build scripts can run as the caller.
    pub fn source(mut self, path: impl Into<PathBuf>) -> Self {
        self.source = Some(path.into());
        self
    }

    /// Pin expected digests from a separately trusted application resource.
    pub fn trusted_manifest(mut self, bytes: &[u8]) -> Self {
        self.trusted = Some(bytes.to_vec());
        self
    }

    /// Read a host-owned pin file separate from the managed directory.
    pub fn trusted_manifest_file(self, path: impl AsRef<Path>) -> Result<Self, HelperError> {
        let path = path.as_ref();
        storage::absolute(path)?;
        let parent = path.parent().ok_or(HelperError::Directory)?;
        let dir = self.location()?;
        if !storage::directory(parent, false)?
            || path.starts_with(&dir)
            || (dir.try_exists()? && path.canonicalize()?.starts_with(dir.canonicalize()?))
        {
            return Err(HelperError::Unsafe(path.to_owned()));
        }
        let manifest = storage::read(path, MAX_RECORD)?;
        self.parse(&manifest)?;
        Ok(self.trusted_manifest(&manifest))
    }

    /// Explicitly replace a recognized installation on the next preparation.
    ///
    /// This opts out of cache reuse, so downloading can contact the release
    /// server again and building can run Cargo again. Unsafe links and unknown
    /// layouts still fail. Calling this method alone writes nothing.
    pub fn replace(mut self) -> Self {
        self.replace = true;
        self
    }

    /// Exact archive for the platform and version of this backend.
    pub fn release_url(&self) -> String {
        let ext = if cfg!(windows) { "zip" } else { "tar.xz" };
        format!(
            "{}/releases/download/v{}/cageforge-helpers-{}.{ext}",
            self.repository, self.version, self.target
        )
    }

    /// Determine whether a default launch has a managed resource source.
    pub fn automatic(&self) -> Result<Option<NativeHelpers>, HelperError> {
        if self.has_embedded() {
            return self.embedded().map(Some);
        }
        if self.official.is_none() {
            return Ok(None);
        }
        match self.status()? {
            HelperStatus::Missing(_) => Ok(None),
            HelperStatus::Verified(set) => Ok(Some(set)),
        }
    }

    /// Validate a selection before applying it to this target.
    pub fn validate(&self, helpers: &NativeHelpers) -> Result<(), HelperError> {
        if helpers.layout == Layout::Package && self.release()?.files != helpers.manifest.files {
            return Err(HelperError::Untrusted);
        }
        if self.roles(&helpers.manifest)? != helpers.roles {
            return Err(HelperError::InvalidManifest);
        }
        helpers.verify()
    }

    /// Inspect the resources shipped beside a binding without opening a managed cache.
    /// Only the compiled release hashes can authorize this read-only selection.
    #[doc(hidden)]
    pub fn resolve_packaged(self, directory: &Path) -> Result<NativeHelpers, HelperError> {
        if self.directory.is_some()
            || self.source.is_some()
            || self.trusted.is_some()
            || self.replace
        {
            return Err(HelperError::Untrusted);
        }
        let mut manifest = self.release()?;
        manifest.source = HelperSource::Custom;
        let manager = self.directory(directory);
        let set = manager.selection(manager.location()?, manifest, Layout::Package)?;
        set.verify()?;
        Ok(set)
    }

    /// Check a pinned package file without extracting a cache.
    pub fn verify_release_file(&self, name: &str, sha256: &str) -> Result<(), HelperError> {
        if self
            .release()?
            .files
            .iter()
            .any(|f| f.name == name && f.sha256 == sha256)
        {
            Ok(())
        } else {
            Err(HelperError::Checksum(name.into()))
        }
    }

    /// Whether this build contains a native payload.
    pub fn has_embedded(&self) -> bool {
        self.resources.iter().any(|r| r.embedded.is_some())
    }

    /// The compile-time release pins, if available, even for a thin build.
    pub fn release_manifest(&self) -> Option<&'static [u8]> {
        self.official
    }

    /// Inspect the selected directory without creating it or acquiring a write lock.
    ///
    /// An absent set returns [`HelperStatus::Missing`]. An incomplete or
    /// untrusted installation returns an error. Use [`Self::verify`] when
    /// absence must also fail.
    pub fn status(&self) -> Result<HelperStatus, HelperError> {
        let dir = self.location()?;
        if !storage::directory(&dir, false)? || !self.present(&dir)? {
            return Ok(HelperStatus::Missing(dir));
        }
        self.resolve_at(&dir).map(HelperStatus::Verified)
    }

    /// Verify existing files without creating, downloading or repairing them.
    ///
    /// An unpacked official archive can resolve without a cache record. For
    /// a custom build in another process, supply [`Self::trusted_manifest`]
    /// from an independent source. A failed selection never falls back.
    pub fn resolve(&self) -> Result<NativeHelpers, HelperError> {
        match self.status()? {
            HelperStatus::Verified(set) => Ok(set),
            HelperStatus::Missing(dir) => Err(HelperError::Missing(dir, self.release_url())),
        }
    }

    /// Check the complete existing installation against independent pins.
    pub fn verify(&self) -> Result<(), HelperError> {
        self.resolve().map(|_| ())
    }

    /// Select resources for an implicit launch without invoking Cargo or the network.
    pub fn prepare(&self) -> Result<NativeHelpers, HelperError> {
        if self.has_embedded() {
            self.embedded()
        } else {
            self.resolve()
        }
    }

    /// Prepare the embedded set offline. Repeated calls reuse matching files.
    ///
    /// A missing payload returns [`HelperError::Unavailable`]. An invalid
    /// existing set requires explicit repair or another directory.
    pub fn embedded(&self) -> Result<NativeHelpers, HelperError> {
        if !self.has_embedded() {
            return Err(HelperError::Unavailable(self.release_url()));
        }
        let mut expected = self.release()?;
        expected.source = HelperSource::Embedded;
        self.install(expected, |_| {
            self.resources.iter().map(HelperResource::payload).collect()
        })
    }

    /// Reuse a matching verified set or fetch the exact target archive over HTTPS.
    ///
    /// Requires `download-helpers` and release pins compiled into the native
    /// crate. The archive and each file must match. This never selects a newer
    /// release. Call [`Self::replace`] first to force a fresh request.
    pub fn download(&self) -> Result<NativeHelpers, HelperError> {
        #[cfg(feature = "download-helpers")]
        {
            download::install(self, download::fetch)
        }
        #[cfg(not(feature = "download-helpers"))]
        Err(HelperError::DownloadDisabled)
    }

    /// Build the native executables from crates.io or a trusted [`Self::source`].
    ///
    /// Run as a regular user. Cargo can fetch dependencies. Local output
    /// hashes may differ from the release. This process remembers the new
    /// hashes. Save [`NativeHelpers::manifest`] outside the cache for use in
    /// another process. A repeat checks the build inputs and compiler before
    /// reuse. Choose a fresh directory or [`Self::replace`] if they changed.
    pub fn build_from_source(&self) -> Result<NativeHelpers, HelperError> {
        build::build(self)
    }

    /// Remove the verified managed set. An absent set succeeds.
    ///
    /// Unmanaged files, other versions and the coordination lock remain.
    /// A launch can restore missing embedded files. On Windows this leaves
    /// protected setup intact and requires an embedded recovery pair.
    pub fn remove(&self) -> Result<(), HelperError> {
        let dir = self.location()?;
        if !storage::directory(&dir, false)? {
            return Ok(());
        }
        let _lock = storage::lock(&dir)?;
        if !self.present(&dir)? {
            return Ok(());
        }
        let set = self.resolve_at(&dir)?;
        if !dir.join(RECORD).try_exists()? {
            return Err(HelperError::Conflict(dir));
        }
        #[cfg(windows)]
        if !self.has_embedded() {
            return Err(HelperError::InUse);
        }
        storage::remove(&set)?;
        build::forget(&dir);
        Ok(())
    }

    fn location(&self) -> Result<PathBuf, HelperError> {
        if !self
            .target
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            || !self
                .version
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c))
            || self.version.starts_with('.')
            || self.target.is_empty()
            || self.version.is_empty()
        {
            return Err(HelperError::InvalidManifest);
        }
        self.check_resources()?;
        let dir = match &self.directory {
            Some(dir) => dir.clone(),
            None => storage::root()?.join(self.version).join(self.target),
        };
        storage::absolute(&dir)?;
        Ok(dir)
    }

    fn parse(&self, data: &[u8]) -> Result<Manifest, HelperError> {
        if data.len() as u64 > MAX_RECORD {
            return Err(HelperError::InvalidManifest);
        }
        let m: Manifest = serde_json::from_slice(data)?;
        self.roles(&m)?;
        Ok(m)
    }

    fn release(&self) -> Result<Manifest, HelperError> {
        let m = self.parse(
            self.official
                .ok_or_else(|| HelperError::Unavailable(self.release_url()))?,
        )?;
        if m.files.len() != self.resources.len() {
            return Err(HelperError::InvalidManifest);
        }
        Ok(m)
    }

    fn present(&self, dir: &Path) -> Result<bool, HelperError> {
        for name in self.resources.iter().map(|r| r.name).chain([RECORD, NEXT]) {
            if storage::exists(&dir.join(name))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn selection(
        &self,
        directory: PathBuf,
        manifest: Manifest,
        layout: Layout,
    ) -> Result<NativeHelpers, HelperError> {
        Ok(NativeHelpers {
            directory,
            roles: self.roles(&manifest)?,
            manifest,
            layout,
        })
    }

    fn resolve_at(&self, dir: &Path) -> Result<NativeHelpers, HelperError> {
        if storage::exists(&dir.join(NEXT))? {
            return Err(HelperError::Conflict(dir.into()));
        }
        let expected = match &self.trusted {
            Some(bytes) => self.parse(bytes)?,
            None => match build::pin(dir) {
                Some(pin) => pin,
                None => self.release()?,
            },
        };
        let mut set = self.selection(dir.into(), expected, Layout::Managed)?;
        if storage::exists(&dir.join(RECORD))? {
            let recorded = self.parse(&storage::read(&dir.join(RECORD), MAX_RECORD)?)?;
            if set.manifest.files != recorded.files
                || set.manifest.fingerprint != recorded.fingerprint
                || set.manifest.archive_sha256 != recorded.archive_sha256
            {
                return Err(HelperError::Untrusted);
            }
            set.manifest = recorded;
        } else {
            set.manifest.source = HelperSource::Custom
        }
        set.verify()?;
        Ok(set)
    }

    fn install(
        &self,
        expected: Manifest,
        produce: impl FnOnce(&NativeHelpers) -> Result<Vec<Payload>, HelperError>,
    ) -> Result<NativeHelpers, HelperError> {
        let dir = self.location()?;
        storage::directory(&dir, true)?;
        let _lock = storage::lock(&dir)?;
        if self.present(&dir)? && !self.replace {
            let set = self.resolve_at(&dir)?;
            if set.manifest.files != expected.files {
                return Err(HelperError::Untrusted);
            }
            return Ok(set);
        }
        let set = self.selection(dir, expected, Layout::Managed)?;
        let content = produce(&set)?;
        storage::publish(&set, content, self.replace)?;
        build::forget(set.directory());
        Ok(set)
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests;
