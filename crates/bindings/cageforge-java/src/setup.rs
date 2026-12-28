// SPDX-License-Identifier: Apache-2.0

//! Owner-scoped setup and the unsupported-platform replies for other hosts.

#[cfg(target_os = "windows")]
use std::path::Path;

use jni::EnvUnowned;
use jni::objects::{JClass, JString};
use jni::sys::jobjectArray;

#[cfg(target_os = "windows")]
use super::{java_string, java_string_array, path};
use crate::error::{BindingError, BindingErrorKind, ffi_call_kind};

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
    target: JString<'caller>,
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
            use cageforge::WindowsSetupTarget;
            let setup = windows_setup(&directory)?;
            match java_string(env, target, "Windows setup target")?.as_str() {
                "AUTO" => setup.install(),
                "MXC" => setup.install_for(WindowsSetupTarget::Mxc),
                "ACL" => setup.install_for(WindowsSetupTarget::Acl),
                "BOTH" => setup.install_for(WindowsSetupTarget::Both),
                _ => {
                    return Err(BindingError::from(
                        "Invalid Windows setup target".to_string(),
                    ));
                }
            }
            .map_err(windows_setup_error)?;
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (native_directory, target);
            Err::<(), _>(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    });
}

/// Reads the owner-scoped Windows setup state without changing it.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsSetupStatus<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
    backend: JString<'caller>,
    uses_proxy: jni::sys::jboolean,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let requested = java_string(env, backend, "Windows backend")?;
            let mode = cageforge::WindowsBackendMode::named(&requested)
                .ok_or_else(|| BindingError::from("Invalid Windows backend".to_string()))?;
            let status = cageforge::BindingWindowsSetupStatus::read(
                &windows_setup(&directory)?,
                mode,
                uses_proxy,
            )
            .map_err(BindingError::setup_check)?;
            let mut fields = vec![
                status.state.to_owned(),
                status.stale_reason.unwrap_or_default().to_owned(),
                status.selected_backend.to_owned(),
                status.requires_setup.to_string(),
                status.install_target.unwrap_or_default().to_owned(),
                status.hint.unwrap_or_default().to_owned(),
            ];
            fields.extend(status.installed_backends.iter().copied().map(String::from));
            java_string_array(env, fields)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory, backend, uses_proxy);
            Err(BindingError::from(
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

/// Remove setup and return the restored and unresolved permission counts.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsUninstall<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let report = windows_setup(&directory)?
                .uninstall()
                .map_err(windows_setup_error)?;
            java_string_array(
                env,
                [report.restored.to_string(), report.unresolved.to_string()],
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory);
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

/// Operate only on archived permission records. Leave active setup in place.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsPruneRecovery<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
    discard: jni::sys::jboolean,
    dry_run: jni::sys::jboolean,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let report = windows_setup(&directory)?
                .prune_recovery(discard, dry_run)
                .map_err(windows_setup_error)?;
            java_string_array(
                env,
                [report.restored.to_string(), report.unresolved.to_string()],
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory, discard, dry_run);
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

#[cfg(target_os = "windows")]
fn maintenance_status(
    env: &mut jni::Env<'_>,
    status: cageforge::WindowsMaintenanceStatus,
) -> Result<jobjectArray, BindingError> {
    let settings = status.settings();
    let path = status.path().to_str().ok_or_else(|| {
        BindingError::from("The maintenance path cannot be represented as a JVM path.".to_owned())
    })?;
    java_string_array(
        env,
        [
            path.to_owned(),
            status.uses_defaults().to_string(),
            status.issue().unwrap_or_default().to_owned(),
            status
                .last_cleanup_unix_seconds()
                .map(|value| value.to_string())
                .unwrap_or_default(),
            status.deferred_records().to_string(),
            settings.revision().to_owned(),
            settings.enabled().to_string(),
            settings.check_interval_hours().to_string(),
            settings.unused_days().to_string(),
            settings.max_database_mib().to_string(),
            settings.target_database_mib().to_string(),
            settings.idle_seconds().to_string(),
        ],
    )
}

/// Read the shared ACL maintenance settings without installing or repairing setup.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsMaintenance<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let status = windows_setup(&directory)?
                .maintenance()
                .map_err(BindingError::setup_check)?;
            maintenance_status(env, status)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory);
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

/// Preserve the revision of the original snapshot so Rust can reject stale updates.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsUpdateMaintenance<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
    revision: JString<'caller>,
    enabled: jni::sys::jboolean,
    check_interval_hours: jni::sys::jlong,
    unused_days: jni::sys::jlong,
    max_database_mib: jni::sys::jlong,
    target_database_mib: jni::sys::jlong,
    idle_seconds: jni::sys::jlong,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let revision = java_string(env, revision, "maintenance revision")?;
            let number = |name: &str, value: i64| {
                u32::try_from(value).map_err(|_| {
                    BindingError::from(format!("{name} must fit an unsigned 32-bit integer."))
                })
            };
            let settings = cageforge::WindowsMaintenanceSettings::from_revision(&revision)
                .with_enabled(enabled)
                .with_check_interval_hours(number("checkIntervalHours", check_interval_hours)?)
                .with_unused_days(number("unusedDays", unused_days)?)
                .with_max_database_mib(number("maxDatabaseMib", max_database_mib)?)
                .with_target_database_mib(number("targetDatabaseMib", target_database_mib)?)
                .with_idle_seconds(number("idleSeconds", idle_seconds)?);
            let status = windows_setup(&directory)?
                .update_maintenance(settings)
                .map_err(BindingError::setup_check)?;
            maintenance_status(env, status)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (
                env,
                native_directory,
                revision,
                enabled,
                check_interval_hours,
                unused_days,
                max_database_mib,
                target_database_mib,
                idle_seconds,
            );
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

/// Read database totals and project metadata. Keep paths as separate JVM strings.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsStats<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            let stats = windows_setup(&directory)?
                .stats()
                .map_err(windows_setup_error)?;
            let mut fields = vec![
                stats.database_bytes.to_string(),
                stats.objects.to_string(),
                stats.unassigned.to_string(),
            ];
            for p in stats.projects {
                fields.extend([
                    p.id,
                    crate::review::native_text(p.root.as_os_str(), "project root")?,
                    p.profiles.to_string(),
                ]);
            }
            java_string_array(env, fields)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory);
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}

/// Preview or perform cleanup. Only an explicit all selection can omit the ID.
#[unsafe(no_mangle)]
pub extern "system" fn Java_ai_cageforge_NativeBridge_nativeWindowsPrune<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    native_directory: JString<'caller>,
    project: JString<'caller>,
    all: jni::sys::jboolean,
    dry_run: jni::sys::jboolean,
) -> jobjectArray {
    ffi_call_kind(&mut unowned_env, BindingErrorKind::WindowsSetup, |env| {
        #[cfg(target_os = "windows")]
        {
            let directory = path(
                java_string(env, native_directory, "native resource directory")?,
                "native resource directory",
            )?;
            if project.is_null() != all {
                return Err(BindingError::from(
                    "Select a project ID or all projects".to_string(),
                ));
            }
            let id = if all {
                None
            } else {
                Some(java_string(env, project, "project ID")?)
            };
            let report = windows_setup(&directory)?
                .prune(id.as_deref(), dry_run)
                .map_err(windows_setup_error)?;
            java_string_array(
                env,
                [report.restored.to_string(), report.shared.to_string()],
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (env, native_directory, project, all, dry_run);
            Err(BindingError::from(
                "Windows setup is available only on Windows".to_string(),
            ))
        }
    })
}
