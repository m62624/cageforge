// SPDX-License-Identifier: Apache-2.0

//! Authenticate a bounded archive before parsing. Entries are consumed as bytes,
//! never unpacked using attacker-selected filesystem paths.

use super::{HelperError, HelperManager, HelperSource, MAX_FILE, Manifest, NativeHelpers, digest};
use std::{
    io::{Cursor, Read},
    time::Duration,
};

pub(super) fn install(
    manager: &HelperManager,
    fetch: impl FnOnce(&str) -> Result<Vec<u8>, HelperError>,
) -> Result<NativeHelpers, HelperError> {
    let mut expected = manager.release()?;
    expected.source = HelperSource::Downloaded;
    manager.install(expected.clone(), || {
        extract(&fetch(&manager.release_url())?, &expected)
    })
}

pub(super) fn fetch(url: &str) -> Result<Vec<u8>, HelperError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .into();
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| HelperError::Download(Box::new(e)))?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_FILE)
        .read_to_vec()
        .map_err(|e| HelperError::Download(Box::new(e)))?;
    Ok(bytes)
}

fn extract(bytes: &[u8], manifest: &Manifest) -> Result<Vec<Vec<u8>>, HelperError> {
    if manifest.archive_sha256.as_deref() != Some(&digest(bytes)) {
        return Err(HelperError::Checksum("release archive".into()));
    }
    let mut result = Vec::new();
    let mut append = |name: &[u8], reader: &mut dyn Read| -> Result<(), HelperError> {
        let expected = manifest
            .files
            .get(result.len())
            .ok_or(HelperError::Archive)?;
        if name != expected.name.as_bytes() {
            return Err(HelperError::Archive);
        }
        let mut data = Vec::new();
        reader.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            return Err(HelperError::Archive);
        }
        expected.check(&data)?;
        result.push(data);
        Ok(())
    };
    if cfg!(windows) {
        let mut archive =
            zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| HelperError::Archive)?;
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).map_err(|_| HelperError::Archive)?;
            if !file.is_file() || file.is_symlink() {
                return Err(HelperError::Archive);
            }
            let name = file.name_raw().to_vec();
            append(&name, &mut file)?;
        }
    } else {
        let mut archive =
            tar::Archive::new(lzma_rust2::XzReader::new(bytes, false).take(MAX_FILE * 3));
        for entry in archive.entries()? {
            let mut file = entry?;
            if !file.header().entry_type().is_file() {
                return Err(HelperError::Archive);
            }
            let name = file.path_bytes().into_owned();
            append(&name, &mut file)?;
        }
    }
    if result.len() != manifest.files.len() {
        return Err(HelperError::Archive);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{private_directory, release_manager};
    use super::*;
    use std::{fs, path::PathBuf};

    #[test]
    #[ignore = "the native packaging job supplies the authenticated release archive"]
    fn release_archive_round_trip() {
        let path = PathBuf::from(std::env::var_os("CAGEFORGE_TEST_ARCHIVE").unwrap());
        let dir = path.parent().unwrap();
        let mut manifest: Manifest =
            serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let home = private_directory();
        let cache = home.path().canonicalize().unwrap().join("cache");
        let manager = release_manager(&cache);
        let expected_url = format!(
            "{}/releases/download/v{}/{}",
            env!("CARGO_PKG_REPOSITORY"),
            env!("CARGO_PKG_VERSION"),
            path.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!(manager.release_url(), expected_url);
        assert!(matches!(
            fetch("http://127.0.0.1:1/archive"),
            Err(HelperError::Download(err)) if matches!(*err, ureq::Error::RequireHttpsOnly(_))
        ));
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        assert!(matches!(
            install(&manager, |_| Ok(corrupt)),
            Err(HelperError::Checksum(_))
        ));
        assert!(!cache.join("manifest.json").exists());
        let installed = install(&manager, |url| {
            assert_eq!(url, expected_url);
            Ok(bytes.clone())
        })
        .unwrap();
        assert_eq!(installed.source(), HelperSource::Downloaded);
        manager.verify().unwrap();
        assert_eq!(manager.resolve().unwrap(), installed);
        assert_eq!(
            install(&manager, |_| panic!(
                "cached download requested a network connection"
            ))
            .unwrap(),
            installed
        );
        assert_eq!(manager.download().unwrap(), installed);
        let files = extract(&bytes, &manifest).unwrap();
        for (file, data) in manifest.files.iter().zip(&files) {
            if file.name.starts_with("cageforge-") {
                assert_eq!(*data, fs::read(dir.join(&file.name)).unwrap());
            }
        }
        bytes[0] ^= 1;
        assert!(matches!(
            extract(&bytes, &manifest),
            Err(HelperError::Checksum(_))
        ));
        bytes[0] ^= 1;
        manifest.files[0].sha256 = "0".repeat(64);
        assert!(matches!(
            extract(&bytes, &manifest),
            Err(HelperError::Checksum(_))
        ));
        manifest.files[0].name = "../unexpected".into();
        assert!(matches!(
            extract(&bytes, &manifest),
            Err(HelperError::Archive)
        ));
        manifest.files.clear();
        assert!(matches!(
            extract(&bytes, &manifest),
            Err(HelperError::Archive)
        ));
    }
}
