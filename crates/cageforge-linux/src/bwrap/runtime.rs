// SPDX-License-Identifier: Apache-2.0

//! Diagnose an unsuccessful help probe using the open ELF file. Neither
//! the launcher's output nor an exit code can establish a library version.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::process::ExitStatus;

use object::{LittleEndian, elf, read::elf::FileHeader};

use crate::{BubblewrapOrigin, GlibcVersion, LinuxBackendError};

pub(super) fn help_failure(
    file: &File,
    origin: BubblewrapOrigin,
    status: ExitStatus,
) -> LinuxBackendError {
    classify_failure(file, origin, status, host_glibc())
}

fn classify_failure(
    file: &File,
    origin: BubblewrapOrigin,
    status: ExitStatus,
    host: Option<GlibcVersion>,
) -> LinuxBackendError {
    if let Some(host) = host
        && let Some(required) = required_glibc(file)
        && required > host
    {
        return LinuxBackendError::BubblewrapGlibcIncompatible {
            origin,
            required,
            host,
        };
    }
    LinuxBackendError::BubblewrapHelpFailed { origin, status }
}

#[cfg(target_env = "gnu")]
#[allow(unsafe_code)]
fn host_glibc() -> Option<GlibcVersion> {
    // SAFETY: glibc returns a static, NUL-terminated release string.
    version(unsafe { std::ffi::CStr::from_ptr(libc::gnu_get_libc_version()) }.to_bytes())
}

#[cfg(not(target_env = "gnu"))]
fn host_glibc() -> Option<GlibcVersion> {
    None
}

fn version(bytes: &[u8]) -> Option<GlibcVersion> {
    let mut fields = std::str::from_utf8(bytes).ok()?.split('.');
    let major = fields.next()?.parse().ok()?;
    let minor = fields.next()?.parse().ok()?;
    let patch = fields.next().unwrap_or("0").parse().ok()?;
    fields.next().is_none().then_some(GlibcVersion {
        major,
        minor,
        patch,
    })
}

fn required_glibc(file: &File) -> Option<GlibcVersion> {
    // Limit diagnostic work even for a host-supplied executable. Positional
    // reads preserve the position of the sealed descriptor.
    let len = file.metadata().ok()?.len();
    if len > 8 * 1024 * 1024 {
        return None;
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact_at(&mut bytes, 0).ok()?;
    elf_requirement(&bytes)
}

fn elf_requirement(bytes: &[u8]) -> Option<GlibcVersion> {
    let header = elf::FileHeader64::<LittleEndian>::parse(bytes).ok()?;
    let endian = header.endian().ok()?;
    let sections = header.sections(endian, bytes).ok()?;
    let (mut needs, index) = sections.gnu_verneed(endian, bytes).ok()??;
    let strings = sections.strings(endian, bytes, index).ok()?;
    let mut required = None;
    // Restrict iteration independently of offsets and counts in the ELF file.
    for _ in 0..256 {
        let Some((library, mut symbols)) = needs.next().ok()? else {
            return required;
        };
        if library.file(endian, strings).ok()? != b"libc.so.6" {
            continue;
        }
        for _ in 0..256 {
            let Some(symbol) = symbols.next().ok()? else {
                return required;
            };
            if !symbol.vna_flags.get(endian).contains(elf::VER_FLG_WEAK)
                && let Some(name) = symbol.name(endian, strings).ok()?.strip_prefix(b"GLIBC_")
            {
                required = required.max(version(name));
            }
        }
        return None;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn versions_compare_numerically_and_preserve_patch_releases() {
        assert!(version(b"2.9").unwrap() < version(b"2.10").unwrap());
        assert!(version(b"2.2.5").unwrap() > version(b"2.2").unwrap());
        assert_eq!(version(b"2.2.5").unwrap().to_string(), "2.2.5");
        assert_eq!(version(b"2.35").unwrap().to_string(), "2.35");
        for invalid in [b"PRIVATE".as_slice(), b"2", b"2.38.0.1", b"2.99999"] {
            assert_eq!(version(invalid), None);
        }
    }

    #[test]
    fn loader_text_and_exit_status_alone_do_not_establish_a_version_mismatch() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"\x7fELF version 'GLIBC_9.99' not found")
            .unwrap();
        let status = ExitStatus::from_raw(127 << 8);
        let failure = help_failure(&file, BubblewrapOrigin::System, status);
        assert!(matches!(failure, LinuxBackendError::BubblewrapHelpFailed {
            origin: BubblewrapOrigin::System, status: actual
        } if actual == status));
        assert!(super::super::can_fall_back_to_bundled(&failure));
    }

    #[cfg(feature = "bundled-bubblewrap")]
    #[test]
    fn real_bundled_elf_reports_a_mismatch_only_on_an_older_host() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(cageforge_bwrap::bundled_bubblewrap())
            .unwrap();
        let required = required_glibc(&file).unwrap();
        let older = version(b"2.0").unwrap();
        let failed = |host| {
            classify_failure(
                &file,
                BubblewrapOrigin::Bundled,
                ExitStatus::from_raw(1 << 8),
                host,
            )
        };
        assert!(
            matches!(failed(Some(older)), LinuxBackendError::BubblewrapGlibcIncompatible {
            origin: BubblewrapOrigin::Bundled, required: observed, host,
        } if host == older && observed == required)
        );
        for host in [Some(required), None] {
            assert!(matches!(
                failed(host),
                LinuxBackendError::BubblewrapHelpFailed { .. }
            ));
        }
    }
}
