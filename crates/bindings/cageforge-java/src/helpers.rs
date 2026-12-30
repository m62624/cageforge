// SPDX-License-Identifier: Apache-2.0

//! Explicit host operations for the Rust-managed helper directory. JVM
//! package extraction and the protected Windows installation are separate.

use std::sync::Arc;

use cageforge::{HelperError, HelperStatus, NativeHelpers};
use jni::{
    EnvUnowned,
    objects::{JByteArray, JClass, JObjectArray, JString},
    sys::{jboolean, jbyteArray, jlong, jobjectArray, jstring},
};

use super::{
    error::{BindingError, BindingErrorKind, ffi_call_kind},
    handles::HELPERS,
    java_string, java_string_array, optional_path,
    review::native_text,
};

pub(super) fn helper_error(error: HelperError) -> BindingError {
    BindingError::with_report(
        BindingErrorKind::Initialization,
        cageforge_bindings_core::helper_report(&error),
    )
}

pub(super) fn helper_ref(id: jlong) -> Result<Arc<NativeHelpers>, BindingError> {
    HELPERS.get(id).ok_or_else(|| {
        BindingError::new(
            BindingErrorKind::Initialization,
            "Native helpers are closed",
        )
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeManageHelpers<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    operation: JString<'a>,
    directory: JString<'a>,
    source: JString<'a>,
    replace: jboolean,
    manifest: JByteArray<'a>,
    manifest_file: JString<'a>,
    missing_directory: JObjectArray<'a, JString<'a>>,
) -> jlong {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let mut manager = cageforge::Cageforge::helpers();
        if let Some(path) = optional_path(env, directory, "helper directory")? {
            manager = manager.directory(path);
        }
        if let Some(path) = optional_path(env, source, "helper source")? {
            manager = manager.source(path);
        }
        if !manifest.is_null() {
            manager = manager.trusted_manifest(&env.convert_byte_array(&manifest)?);
        }
        if let Some(path) = optional_path(env, manifest_file, "trusted helper manifest")? {
            manager = manager.trusted_manifest_file(path).map_err(helper_error)?;
        }
        if replace {
            manager = manager.replace();
        }
        let set = match java_string(env, operation, "helper operation")?.as_str() {
            "status" => match manager.status().map_err(helper_error)? {
                HelperStatus::Verified(set) => set,
                HelperStatus::Missing(dir) => {
                    if missing_directory.is_null() || missing_directory.len(env)? != 1 {
                        return Err(BindingError::new(
                            BindingErrorKind::Configuration,
                            "Missing helper location output",
                        ));
                    }
                    let path = env.new_string(native_text(dir.as_os_str(), "helper directory")?)?;
                    missing_directory.set_element(env, 0, &path)?;
                    return Ok(0);
                }
            },
            "automatic" => match manager.automatic().map_err(helper_error)? {
                Some(set) => set,
                None => return Ok(0),
            },
            "embedded" => manager.embedded().map_err(helper_error)?,
            "prepare" => manager.prepare().map_err(helper_error)?,
            "resolve" => manager.resolve().map_err(helper_error)?,
            "download" => manager.download().map_err(helper_error)?,
            "build" => manager.build_from_source().map_err(helper_error)?,
            "remove" => {
                manager.remove().map_err(helper_error)?;
                return Ok(0);
            }
            _ => {
                return Err(BindingError::new(
                    BindingErrorKind::Configuration,
                    "Unknown helper operation",
                ));
            }
        };
        HELPERS.insert(set)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeHelperInfo<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jobjectArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let set = helper_ref(id)?;
        let mut fields = vec![
            native_text(set.directory().as_os_str(), "helper directory")?,
            set.version().to_owned(),
            set.target().to_owned(),
            format!("{:?}", set.source()),
        ];
        fields.extend(
            set.files()
                .iter()
                .flat_map(|file| [file.name().to_owned(), file.sha256().to_owned()]),
        );
        java_string_array(env, fields)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeHelperManifest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) -> jbyteArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let bytes = helper_ref(id)?.manifest().map_err(helper_error)?;
        Ok(env.byte_array_from_slice(&bytes)?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeVerifyHelpers<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |_| {
        helper_ref(id)?.verify().map_err(helper_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCloseHelpers<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |_| {
        HELPERS.remove(id);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeReleaseUrl<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
) -> jstring {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let url = cageforge::Cageforge::helpers().release_url();
        Ok(env.new_string(url)?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeReleaseManifest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
) -> jbyteArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        match cageforge::Cageforge::helpers().release_manifest() {
            Some(data) => Ok(env.byte_array_from_slice(data)?.into_raw()),
            None => Ok(std::ptr::null_mut()),
        }
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeHasEmbedded<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
) -> jboolean {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |_| {
        Ok(cageforge::Cageforge::helpers().has_embedded())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeValidateHelpers<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |_| {
        let set = helper_ref(id)?;
        cageforge::Cageforge::helpers()
            .validate(&set)
            .map_err(helper_error)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeVerifiedHelperBytes<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    name: JString<'a>,
) -> jbyteArray {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let name = java_string(env, name, "helper file")?;
        let data = helper_ref(id)?
            .verified_bytes(&name)
            .map_err(helper_error)?;
        Ok(env.byte_array_from_slice(&data)?.into_raw())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_ai_cageforge_NativeBridge_nativeCheckHelperDigest<'a>(
    mut raw: EnvUnowned<'a>,
    _: JClass<'a>,
    id: jlong,
    name: JString<'a>,
    digest: JString<'a>,
) {
    ffi_call_kind(&mut raw, BindingErrorKind::Initialization, |env| {
        let name = java_string(env, name, "helper file")?;
        let digest = java_string(env, digest, "helper digest")?;
        if id == 0 {
            cageforge::Cageforge::helpers().verify_release_file(&name, &digest)
        } else {
            helper_ref(id)?.check_digest(&name, &digest)
        }
        .map_err(helper_error)
    })
}
