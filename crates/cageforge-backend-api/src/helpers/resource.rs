// SPDX-License-Identifier: Apache-2.0

//! Native crates declare the complete release layout. A manifest can pin
//! different bytes, but never determine how to build, install or verify them.

use std::collections::BTreeMap;

use super::{HelperError, HelperManager, MAX_FILE, Manifest, RECORD, digest};

/// A required release file declared by a native backend.
///
/// Supply embedded bytes for every resource or for none of them. Only Cargo
/// binaries are required in a separately pinned source build.
#[derive(Clone, Copy)]
pub struct HelperResource {
    pub(super) name: &'static str,
    pub(super) kind: Kind,
    pub(super) embedded: Option<&'static [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    CargoBinary,
    Executable,
    Sha256(&'static str),
}

pub(super) type Roles = BTreeMap<&'static str, Kind>;

pub(super) struct Payload {
    pub(super) name: String,
    pub(super) bytes: Vec<u8>,
}

impl HelperResource {
    /// A native executable built by an explicit Cargo helper build.
    pub fn cargo_binary(name: &'static str, embedded: Option<&'static [u8]>) -> Self {
        Self {
            name,
            kind: Kind::CargoBinary,
            embedded,
        }
    }

    /// A supplied native executable, never compiled by the helper manager.
    pub fn executable(name: &'static str, embedded: Option<&'static [u8]>) -> Self {
        Self {
            name,
            kind: Kind::Executable,
            embedded,
        }
    }

    /// A data file containing the named executable's exact lowercase SHA-256.
    pub fn sha256(
        name: &'static str,
        executable: &'static str,
        embedded: Option<&'static [u8]>,
    ) -> Self {
        Self {
            name,
            kind: Kind::Sha256(executable),
            embedded,
        }
    }

    pub(super) fn payload(&self) -> Result<Payload, HelperError> {
        Ok(Payload {
            name: self.name.into(),
            bytes: self.embedded.ok_or(HelperError::InvalidManifest)?.to_vec(),
        })
    }
}

impl Kind {
    pub(super) fn executable(self) -> bool {
        matches!(self, Self::CargoBinary | Self::Executable)
    }
}

impl HelperManager {
    pub(super) fn binaries(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.resources
            .iter()
            .filter(|r| r.kind == Kind::CargoBinary)
            .map(|r| r.name)
    }

    pub(super) fn check_resources(&self) -> Result<(), HelperError> {
        let embedded = self.has_embedded();
        if self.binaries().next().is_none() {
            return Err(HelperError::InvalidManifest);
        }
        for (index, resource) in self.resources.iter().enumerate() {
            let name = resource.name;
            if !safe_name(name)
                || (resource.kind == Kind::CargoBinary && !name.starts_with("cageforge-"))
                || self.resources[..index]
                    .iter()
                    .any(|r| same_name(r.name, name))
                || resource.embedded.is_some() != embedded
                || resource
                    .embedded
                    .is_some_and(|bytes| bytes.len() as u64 > MAX_FILE)
            {
                return Err(HelperError::InvalidManifest);
            }
            if let Kind::Sha256(program) = resource.kind
                && !self
                    .resources
                    .iter()
                    .any(|r| r.name == program && r.kind.executable())
            {
                return Err(HelperError::InvalidManifest);
            }
        }
        Ok(())
    }

    pub(super) fn roles(&self, manifest: &Manifest) -> Result<Roles, HelperError> {
        self.check_resources()?;
        if manifest.version != self.version {
            return Err(HelperError::Version(manifest.version.clone()));
        }
        if manifest.target != self.target {
            return Err(HelperError::Target(manifest.target.clone()));
        }
        let names = manifest.files.iter().map(|f| f.name.as_str());
        let full = names.clone().eq(self.resources.iter().map(|r| r.name));
        if manifest.schema != 1
            || (!full && names.ne(self.binaries()))
            || manifest.files.iter().any(|f| !valid_digest(&f.sha256))
            || manifest
                .archive_sha256
                .as_deref()
                .is_some_and(|hash| !valid_digest(hash))
        {
            return Err(HelperError::InvalidManifest);
        }
        let mut roles = Roles::new();
        for resource in &self.resources {
            if !full && resource.kind != Kind::CargoBinary {
                continue;
            }
            if let Kind::Sha256(program) = resource.kind {
                let pin = |name| {
                    manifest
                        .files
                        .iter()
                        .find(|f| f.name == name)
                        .map(|f| &f.sha256)
                        .ok_or(HelperError::InvalidManifest)
                };
                // The data file's own pin is the hash of the program's 64 ASCII
                // digest bytes, including neither whitespace nor a line ending.
                if digest(pin(program)?.as_bytes()) != *pin(resource.name)? {
                    return Err(HelperError::Checksum(resource.name.into()));
                }
            }
            roles.insert(resource.name, resource.kind);
        }
        Ok(roles)
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn same_name(a: &str, b: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn safe_name(name: &str) -> bool {
    #[cfg(windows)]
    {
        let stem = name
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || matches!(
                stem.as_bytes(),
                [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
            )
        {
            return false;
        }
    }
    !name.is_empty()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !same_name(name, RECORD)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-.".contains(&c))
}
