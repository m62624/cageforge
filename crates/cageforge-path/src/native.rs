// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::path::Component;

#[cfg(windows)]
use std::borrow::Cow;
#[cfg(windows)]
use std::os::windows::ffi::{OsStrExt, OsStringExt};
#[cfg(windows)]
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum NativeComponentKey {
    Prefix(NativeOsKey),
    RootDir,
    CurDir,
    ParentDir,
    Normal(NativeOsKey),
}

#[cfg(not(windows))]
pub(crate) type NativeOsKey = OsString;

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum NativeOsKey {
    Folded(Vec<u16>),
    IllFormed(Vec<u16>),
}

pub(crate) fn component_key(component: Component<'_>) -> NativeComponentKey {
    match component {
        Component::Prefix(prefix) => NativeComponentKey::Prefix(native_os_key(prefix.as_os_str())),
        Component::RootDir => NativeComponentKey::RootDir,
        Component::CurDir => NativeComponentKey::CurDir,
        Component::ParentDir => NativeComponentKey::ParentDir,
        Component::Normal(value) => NativeComponentKey::Normal(native_os_key(value)),
    }
}

pub(crate) fn components_equal(left: Component<'_>, right: Component<'_>) -> bool {
    component_key(left) == component_key(right)
}

#[cfg(not(windows))]
fn native_os_key(value: &OsStr) -> NativeOsKey {
    value.to_os_string()
}

// An unambiguous verbatim drive path has the same components after
// device expansion and lexical reconstruction. Borrow its ordinary
// spelling for key construction without round-tripping the whole path.
#[cfg(windows)]
pub(crate) fn simple_drive_key(path: &Path) -> Option<Vec<NativeComponentKey>> {
    let drive = path.to_str()?.strip_prefix(r"\\?\")?;
    let [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\', rest @ ..] = drive.as_bytes() else {
        return None;
    };
    if rest.contains(&b':') || rest.contains(&b'/') {
        return None;
    }
    // Count components during validation. The prefix and root each
    // contribute one more entry than the components of the suffix.
    let mut count = 2;
    for component in rest.split(|b| *b == b'\\') {
        if matches!(component, b"" | b"." | b"..") {
            return None;
        }
        count += 1;
    }
    let mut key = Vec::with_capacity(count);
    key.extend(Path::new(drive).components().map(component_key));
    Some(key)
}

#[cfg(windows)]
pub(crate) fn normalize_windows_device_path(path: &Path) -> Cow<'_, Path> {
    // Ordinary paths cannot have a device introducer. An ASCII prefix
    // check avoids transcoding the entire path on this common branch.
    if !matches!(
        path.as_os_str().as_encoded_bytes(),
        [b'\\' | b'/', b'\\' | b'/', b'?' | b'.', b'\\' | b'/', ..]
    ) {
        return Cow::Borrowed(path);
    }
    let units = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let remainder = &units[4..];
    if remainder.len() >= 4
        && eq_ascii_case(remainder[0], b'U')
        && eq_ascii_case(remainder[1], b'N')
        && eq_ascii_case(remainder[2], b'C')
        && is_separator(remainder[3])
    {
        let mut normalized = vec![b'\\' as u16, b'\\' as u16];
        normalized.extend_from_slice(&remainder[4..]);
        return Cow::Owned(PathBuf::from(OsString::from_wide(&normalized)));
    }

    if remainder.len() >= 3
        && is_ascii_alpha(remainder[0])
        && remainder[1] == b':' as u16
        && is_separator(remainder[2])
    {
        return Cow::Owned(PathBuf::from(OsString::from_wide(remainder)));
    }

    Cow::Borrowed(path)
}

#[cfg(windows)]
fn is_separator(unit: u16) -> bool {
    matches!(unit, value if value == b'\\' as u16 || value == b'/' as u16)
}

#[cfg(windows)]
fn is_ascii_alpha(unit: u16) -> bool {
    unit <= u16::from(u8::MAX) && (unit as u8).is_ascii_alphabetic()
}

#[cfg(windows)]
fn eq_ascii_case(unit: u16, expected: u8) -> bool {
    unit <= u16::from(u8::MAX) && (unit as u8).eq_ignore_ascii_case(&expected)
}

#[cfg(windows)]
fn native_os_key(value: &OsStr) -> NativeOsKey {
    match value.to_str() {
        Some(value) if value.is_ascii() => NativeOsKey::Folded(
            value
                .bytes()
                .map(|byte| u16::from(byte.to_ascii_lowercase()))
                .collect(),
        ),
        Some(value) => NativeOsKey::Folded(value.to_lowercase().encode_utf16().collect()),
        None => NativeOsKey::IllFormed(value.encode_wide().collect()),
    }
}
