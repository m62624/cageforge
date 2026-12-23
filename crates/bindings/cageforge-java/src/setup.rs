// SPDX-License-Identifier: Apache-2.0

//! Owner-scoped setup and the unsupported-platform replies for other hosts.

use super::*;

#[cfg(target_os = "windows")]
fn windows_setup_error(error: impl cageforge::BackendDiagnostic) -> BindingError {
    let mut report = error.diagnostic_report();
    if report.operation.as_deref() == Some("verify_native_helpers") {
        report.message =
            "The native helpers in the Cageforge package could not be verified.".into();
    }
    BindingError::with_report(BindingErrorKind::WindowsSetup, report)
}

#[cfg(target_os = "windows")]
fn windows_setup(native_directory: &Path) -> Result<cageforge::WindowsSetup, BindingError> {
    let setup = cageforge::WindowsSetupConfig::new()
        .with_setup_helper_path(
            native_directory.join(cageforge::PackagedNativeResource::WindowsSetup.file_name()),
        )
        .map_err(windows_setup_error)?
        .with_command_runner_path(
            native_directory.join(cageforge::PackagedNativeResource::WindowsRunner.file_name()),
        )
        .map_err(windows_setup_error)?;
    Ok(cageforge::WindowsSetup::new(setup))
}

/// Installs the Windows elevated boundary, invoking UAC when required.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsInstall<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(not(target_os = "windows"))]
        let _ = env;
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            windows_setup(&directory)?
                .install()
                .map_err(windows_setup_error)?;
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            Err::<(), _>(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    });
}

/// Reads the owner-scoped Windows setup state without changing it.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsStatus<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) -> jint {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(not(target_os = "windows"))]
        let _ = env;
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let status = windows_setup(&directory)?
                .status()
                .map_err(BindingError::setup_check)?;
            Ok(match status {
                cageforge::WindowsSetupStatus::Missing { .. } => 0,
                cageforge::WindowsSetupStatus::Stale { .. } => 1,
                cageforge::WindowsSetupStatus::Ready(_) => 2,
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            Err::<jint, _>(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

/// Requires a ready Windows setup and permits recovery of interrupted state updates.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsVerify<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(not(target_os = "windows"))]
        let _ = env;
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            windows_setup(&directory)?
                .verify()
                .map_err(BindingError::setup_check)?;
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            Err::<(), _>(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    });
}

/// Removes the Windows elevated boundary.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsUninstall<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(not(target_os = "windows"))]
        let _ = env;
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            windows_setup(&directory)?
                .uninstall()
                .map_err(windows_setup_error)?;
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = native_directory;
            Err::<(), _>(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    });
}
