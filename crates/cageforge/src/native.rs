// SPDX-License-Identifier: Apache-2.0

//! Construction of the host backend behind the common execution interface.

use std::error::Error;

use cageforge_backend_api::{
    BackendDiagnostic, BackendDiagnosticMetadata, DiagnosticCategory, DiagnosticDecisionSource,
    DiagnosticReport, DiagnosticResource, DiagnosticResourceKind, DiagnosticStage,
    SandboxExecutionError,
};

use crate::DynSandbox;

/// Backwards-compatible facade name for the shared backend diagnostic type.
pub type NativeDiagnosticMetadata = BackendDiagnosticMetadata;

/// Configuration of the backend selected for the compilation target.
#[cfg(target_os = "linux")]
pub use cageforge_linux::LinuxBackendConfig as NativeSandboxConfig;
/// Configuration of the backend selected for the compilation target.
#[cfg(target_os = "macos")]
pub use cageforge_macos::MacosBackendConfig as NativeSandboxConfig;
/// Configuration of the backend selected for the compilation target.
#[cfg(target_os = "windows")]
pub use cageforge_windows::WindowsBackendConfig as NativeSandboxConfig;

/// Failure to construct the native backend selected for this host.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NativeSandboxError {
    /// Cageforge has no native backend for this operating system.
    #[error("no native Cageforge backend is available for {target_os}")]
    UnsupportedPlatform {
        /// The target operating system.
        target_os: &'static str,
    },
    /// Native configuration, resource discovery, or setup verification failed.
    #[error("native sandbox initialization failed: {source}")]
    Initialization {
        /// The original backend error, available for downcasting.
        source: Box<dyn Error + Send + Sync>,
    },
}

/// Failure to locate a required native resource in a binding package.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NativeResourceError {
    /// The required package entry could not be identified as a regular file.
    #[error("A required packaged native resource is unavailable.")]
    Unavailable {
        /// The known package resource, not a caller-supplied path.
        resource: PackagedNativeResource,
    },
}

/// Public native resource filenames used by packaged bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackagedNativeResource {
    /// Linux helper executable.
    LinuxHelper,
    /// Linux bundled Bubblewrap executable.
    Bubblewrap,
    /// Bubblewrap digest file.
    BubblewrapDigest,
    /// Bubblewrap license text.
    BubblewrapLicense,
    /// macOS helper executable.
    MacosHelper,
    /// Windows setup executable.
    WindowsSetup,
    /// Windows command runner executable.
    WindowsRunner,
    /// Linux JVM native library.
    LinuxJvmLibrary,
    /// macOS JVM native library.
    MacosJvmLibrary,
    /// Windows JVM native library.
    WindowsJvmLibrary,
}

impl BackendDiagnostic for NativeResourceError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        let Self::Unavailable { resource } = self;
        BackendDiagnosticMetadata::new("native_resource_unavailable", None)
            .with_classification(
                "native_resource_unavailable",
                DiagnosticCategory::Setup,
                DiagnosticStage::Prepare,
                "A required packaged native resource is unavailable.",
                Some(resource.platform()),
            )
            .with_operation("locate_resources")
            .with_decision_source(DiagnosticDecisionSource::Unknown)
    }

    fn diagnostic_report(&self) -> DiagnosticReport {
        let Self::Unavailable { resource } = self;
        let mut report = self.diagnostic_metadata().diagnostic_report();
        report.resource = Some(DiagnosticResource {
            kind: DiagnosticResourceKind::Path,
            value: Some(resource.file_name().to_owned()),
        });
        report
    }
}

impl PackagedNativeResource {
    /// Known basename in the native package directory.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::LinuxHelper => "cageforge-linux-helper",
            Self::Bubblewrap => "bwrap",
            Self::BubblewrapDigest => "bwrap.sha256",
            Self::BubblewrapLicense => "bubblewrap-COPYING",
            Self::MacosHelper => "cageforge-macos-helper",
            Self::WindowsSetup => "cageforge-windows-setup.exe",
            Self::WindowsRunner => "cageforge-windows-command-runner.exe",
            Self::LinuxJvmLibrary => "libcageforge_java.so",
            Self::MacosJvmLibrary => "libcageforge_java.dylib",
            Self::WindowsJvmLibrary => "cageforge_java.dll",
        }
    }

    /// The package platform for this resource.
    pub const fn platform(self) -> &'static str {
        match self {
            Self::LinuxHelper
            | Self::Bubblewrap
            | Self::BubblewrapDigest
            | Self::BubblewrapLicense
            | Self::LinuxJvmLibrary => "linux",
            Self::MacosHelper | Self::MacosJvmLibrary => "macos",
            Self::WindowsSetup | Self::WindowsRunner | Self::WindowsJvmLibrary => "windows",
        }
    }
}

/// Classifies a typed native failure for source-aware adapters.
///
/// Target-specific classification remains in the selected native backend.
/// This facade function only dispatches to that backend; the original error
/// remains the typed source error and must be retained by the caller.
pub fn native_diagnostic_metadata(error: &(dyn Error + 'static)) -> NativeDiagnosticMetadata {
    if let Some(resource) = error.downcast_ref::<NativeResourceError>().or_else(|| {
        match find_error_source::<NativeSandboxError>(error) {
            Some(NativeSandboxError::Initialization { source }) => {
                source.downcast_ref::<NativeResourceError>()
            }
            _ => None,
        }
    }) {
        return resource.diagnostic_metadata();
    }
    #[cfg(target_os = "macos")]
    {
        find_error_source::<cageforge_macos::MacosBackendError>(error)
            .map(BackendDiagnostic::diagnostic_metadata)
            .or_else(|| {
                find_error_source::<cageforge_macos::MacosFilesystemError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_macos::MacosNetworkError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_macos::SeatbeltProfileError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_macos::MacosHelperError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_macos::MacosBackendConfigError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .unwrap_or_else(|| BackendDiagnosticMetadata::new("macos_native_error", None))
    }

    #[cfg(target_os = "linux")]
    {
        find_error_source::<cageforge_linux::LinuxBackendError>(error)
            .map(BackendDiagnostic::diagnostic_metadata)
            .or_else(|| {
                find_error_source::<cageforge_linux::LinuxBackendConfigError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .unwrap_or_else(|| BackendDiagnosticMetadata::new("linux_native_error", None))
    }

    #[cfg(target_os = "windows")]
    {
        find_error_source::<cageforge_windows::WindowsBackendError>(error)
            .map(BackendDiagnostic::diagnostic_metadata)
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsSetupError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsElevationError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsBackendConfigError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            // Account verification can own a nested account lookup failure.
            // Select the parent report before the lookup cause.
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsAccountVerificationError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsAccountLookupError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsStandardStreamError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsFilesystemShapeError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .or_else(|| {
                find_error_source::<cageforge_windows::WindowsNetworkCombinationError>(error)
                    .map(BackendDiagnostic::diagnostic_metadata)
            })
            .unwrap_or_else(|| BackendDiagnosticMetadata::new("windows_native_error", None))
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = error;
        BackendDiagnosticMetadata::new("native_error", None)
    }
}

/// Produces a portable report for a native error without requiring a TOML
/// profile or flattening the caller's original source chain. An unclassified
/// native error retains only the stage known at the dynamic facade boundary.
pub fn native_diagnostic_report(error: &(dyn Error + 'static)) -> DiagnosticReport {
    if let Some(SandboxExecutionError::WithRelated {
        primary, related, ..
    }) = find_error_source::<SandboxExecutionError>(error)
    {
        let mut report = native_diagnostic_report(primary.as_ref());
        for secondary in related {
            report = report.with_related(native_diagnostic_report(secondary));
        }
        return report;
    }
    let metadata = native_diagnostic_metadata(error);
    let owned = backend_owned_report(error);
    let unclassified = owned.is_none() && !metadata.is_classified();
    let mut report = owned.unwrap_or_else(|| metadata.diagnostic_report());
    if unclassified {
        if let Some(error) = find_error_source::<SandboxExecutionError>(error) {
            use DiagnosticCategory as Category;
            use DiagnosticStage as Stage;
            let (code, category, stage, operation, summary) = match error {
                SandboxExecutionError::Prepare { .. } => (
                    "native_prepare_failed",
                    Category::Setup,
                    Stage::Prepare,
                    "prepare",
                    "Sandbox preparation failed.",
                ),
                SandboxExecutionError::Spawn { .. } => (
                    "native_spawn_failed",
                    Category::Launch,
                    Stage::Spawn,
                    "launch",
                    "Sandbox launch failed.",
                ),
                SandboxExecutionError::TryWait { .. } => (
                    "native_try_wait_failed",
                    Category::Runtime,
                    Stage::Wait,
                    "try_wait",
                    "Checking sandbox completion failed.",
                ),
                SandboxExecutionError::Wait { .. } => (
                    "native_wait_failed",
                    Category::Runtime,
                    Stage::Wait,
                    "wait",
                    "Waiting for the sandbox failed.",
                ),
                SandboxExecutionError::Kill { .. } => (
                    "native_termination_failed",
                    Category::Cleanup,
                    Stage::Cleanup,
                    "terminate",
                    "Sandbox termination failed.",
                ),
                _ => (
                    "native_operation_failed",
                    Category::Internal,
                    Stage::Unknown,
                    "manage_sandbox",
                    "A sandbox operation failed.",
                ),
            };
            report.code = code.to_owned();
            report.category = category;
            report.stage = stage;
            report.operation = Some(operation.to_owned());
            report.message = format!("{summary} The exact authorization cause is not established.");
        } else if let Some(error) = find_error_source::<NativeSandboxError>(error) {
            match error {
                NativeSandboxError::UnsupportedPlatform { target_os } => {
                    report.platform = Some((*target_os).to_owned());
                    report.category = DiagnosticCategory::Unsupported;
                    report.code = "native_unsupported_platform".to_owned();
                    report.message =
                        "This target does not have a native Cageforge backend.".to_owned();
                }
                NativeSandboxError::Initialization { .. } => {
                    report.category = DiagnosticCategory::Setup;
                    report.code = "native_initialization_failed".to_owned();
                    report.message =
                        "Native sandbox initialization failed. The exact cause is not established."
                            .to_owned();
                }
            }
            report.stage = DiagnosticStage::Prepare;
            report.operation = Some("initialize_backend".to_owned());
        }
        // An opaque error may still retain a real, typed I/O status. Report
        // it in the host namespace without inferring an authorization rule
        // or copying a localized error message or unknown object name.
        if let Some(fact) =
            find_error_source::<std::io::Error>(error).and_then(crate::diagnostic::host_io_fact)
        {
            report.native.push(fact);
            report.decision_source = Some(DiagnosticDecisionSource::Os);
        } else {
            report.decision_source = Some(DiagnosticDecisionSource::Unknown);
        }
    }
    report
        .platform
        .get_or_insert_with(|| std::env::consts::OS.to_owned());
    report
}

fn backend_owned_report(error: &(dyn Error + 'static)) -> Option<DiagnosticReport> {
    #[cfg(target_os = "linux")]
    if let Some(error) = find_error_source::<cageforge_linux::LinuxBackendError>(error) {
        return Some(error.diagnostic_report());
    }
    #[cfg(target_os = "linux")]
    if let Some(error) = find_error_source::<cageforge_linux::LinuxBackendConfigError>(error) {
        return Some(error.diagnostic_report());
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(error) = find_error_source::<cageforge_macos::MacosBackendError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_macos::MacosFilesystemError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_macos::MacosNetworkError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_macos::SeatbeltProfileError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_macos::MacosHelperError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_macos::MacosBackendConfigError>(error) {
            return Some(error.diagnostic_report());
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(error) = find_error_source::<cageforge_windows::WindowsBackendError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_windows::WindowsSetupError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) = find_error_source::<cageforge_windows::WindowsElevationError>(error) {
            return Some(error.diagnostic_report());
        }
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsBackendConfigError>(error)
        {
            return Some(error.diagnostic_report());
        }
        // Verification is the primary operation; account lookup is its cause.
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsAccountVerificationError>(error)
        {
            return Some(error.diagnostic_report());
        }
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsAccountLookupError>(error)
        {
            return Some(error.diagnostic_report());
        }
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsStandardStreamError>(error)
        {
            return Some(error.diagnostic_report());
        }
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsFilesystemShapeError>(error)
        {
            return Some(error.diagnostic_report());
        }
        if let Some(error) =
            find_error_source::<cageforge_windows::WindowsNetworkCombinationError>(error)
        {
            return Some(error.diagnostic_report());
        }
    }
    find_error_source::<NativeResourceError>(error)
        .map(BackendDiagnostic::diagnostic_report)
        .or_else(|| {
            find_error_source::<cageforge_backend_api::BackendContractError>(error)
                .map(BackendDiagnostic::diagnostic_report)
        })
}

/// Adds configuration context to the native report. The command argument is
/// the executable alone; raw argv must not be copied into this report.
#[cfg(feature = "config")]
pub fn native_diagnostic_report_with_source(
    source: &cageforge_config::ProfileSourceContext,
    executable: Option<&std::ffi::OsStr>,
    error: &(dyn Error + 'static),
) -> DiagnosticReport {
    let mut report = native_diagnostic_report(error);
    report.profile = Some(source.profile().to_owned());
    report.config_path = source.config_path().map(|path| path.display().to_string());
    report.command = executable.map(|value| value.to_string_lossy().into_owned());
    report.location = report
        .field
        .as_deref()
        .and_then(|field| source.field_location(field))
        .or_else(|| source.profile_location())
        .map(|location| cageforge_backend_api::DiagnosticLocation {
            line: location.line,
            column: location.column,
            offset: location.offset,
            length: location.length,
        });
    report
}

/// Builds the common source-aware diagnostic for a native launch failure.
///
/// The selected backend supplies the stable code and logical field through
/// [`BackendDiagnostic`]. The configuration layer supplies the profile,
/// platform, TOML path, and source location. The original error remains the
/// caller's typed source error; this helper only combines presentation
/// metadata for an application using the `config` feature.
#[cfg(feature = "config")]
pub fn config_diagnostic_for_runtime_failure(
    source: &cageforge_config::ProfileSourceContext,
    command: Option<&str>,
    error: &(dyn Error + 'static),
) -> cageforge_config::ConfigDiagnostic {
    let source = command.map_or_else(
        || source.clone(),
        |command| source.clone().with_command(command.to_owned()),
    );
    let metadata = native_diagnostic_metadata(error);
    let report = native_diagnostic_report(error);
    cageforge_config::ConfigDiagnostic::for_runtime_failure(
        &source,
        metadata.code(),
        error.to_string(),
        report.field.as_deref().or(metadata.field()),
    )
    .with_guidance(metadata.guidance())
}

fn find_error_source<'a, T: Error + 'static>(error: &'a (dyn Error + 'static)) -> Option<&'a T> {
    if let Some(value) = error.downcast_ref::<T>() {
        return Some(value);
    }

    let mut source = error.source();
    while let Some(value) = source {
        if let Some(value) = value.downcast_ref::<T>() {
            return Some(value);
        }
        source = value.source();
    }
    None
}

/// Creates the host's native backend with its default configuration.
///
/// The native backend is selected from the compilation target. Missing native
/// prerequisites return errors. On Windows, provisioning through
/// `WindowsSetup::install` is an explicit preceding step; this function only
/// verifies the existing setup. Each subsequent `launch` creates an
/// independent sandbox boundary.
pub fn native_sandbox() -> Result<Box<dyn DynSandbox>, NativeSandboxError> {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    {
        native_sandbox_with(NativeSandboxConfig::new())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let target_os = std::env::consts::OS;
        Err(NativeSandboxError::UnsupportedPlatform { target_os })
    }
}

/// Creates the Linux backend using caller-supplied native configuration.
#[cfg(target_os = "linux")]
pub fn native_sandbox_with(
    config: NativeSandboxConfig,
) -> Result<Box<dyn DynSandbox>, NativeSandboxError> {
    let backend = cageforge_linux::LinuxBackend::new(config).map_err(|source| {
        NativeSandboxError::Initialization {
            source: Box::new(source),
        }
    })?;
    Ok(Box::new(backend))
}

/// Creates the Windows backend using caller-supplied native configuration.
///
/// The configuration must point to an already installed `WindowsSetup`.
#[cfg(target_os = "windows")]
pub fn native_sandbox_with(
    config: NativeSandboxConfig,
) -> Result<Box<dyn DynSandbox>, NativeSandboxError> {
    let backend = cageforge_windows::WindowsBackend::new(config).map_err(|source| {
        NativeSandboxError::Initialization {
            source: Box::new(source),
        }
    })?;
    Ok(Box::new(backend))
}

/// Creates the macOS backend using caller-supplied native configuration.
#[cfg(target_os = "macos")]
pub fn native_sandbox_with(
    config: NativeSandboxConfig,
) -> Result<Box<dyn DynSandbox>, NativeSandboxError> {
    let backend = cageforge_macos::MacosBackend::new(config).map_err(|source| {
        NativeSandboxError::Initialization {
            source: Box::new(source),
        }
    })?;
    Ok(Box::new(backend))
}

/// Constructs the native backend from a trusted package directory.
/// Linux selects system Bubblewrap first and uses a 300-second default
/// timeout. Windows verifies the installed setup without elevating.
/// The directory must be absolute and contain no parent components.
pub fn packaged_sandbox(
    native_directory: &std::path::Path,
    network_gateway: crate::GatewayConfig,
) -> Result<Box<dyn DynSandbox>, NativeSandboxError> {
    crate::PathSelector::absolute(native_directory).map_err(|source| {
        NativeSandboxError::Initialization {
            source: Box::new(source),
        }
    })?;
    #[cfg(target_os = "linux")]
    {
        let config = NativeSandboxConfig::new()
            .with_system_then_bundled_bubblewrap()
            .with_resource_directory(native_directory.to_path_buf())
            .with_hardening_helper_path(
                native_directory.join(PackagedNativeResource::LinuxHelper.file_name()),
            )
            .with_network_gateway(network_gateway)
            .with_default_timeout(std::time::Duration::from_secs(300))
            .map_err(|source| NativeSandboxError::Initialization {
                source: Box::new(source),
            })?;
        native_sandbox_with(config)
    }
    #[cfg(target_os = "macos")]
    {
        let config = NativeSandboxConfig::new()
            .with_helper_executable(
                native_directory.join(PackagedNativeResource::MacosHelper.file_name()),
            )
            .map_err(|source| NativeSandboxError::Initialization {
                source: Box::new(source),
            })?
            .with_network_gateway(network_gateway);
        native_sandbox_with(config)
    }
    #[cfg(target_os = "windows")]
    {
        let setup = crate::WindowsSetupConfig::new()
            .with_setup_helper_path(
                native_directory.join(PackagedNativeResource::WindowsSetup.file_name()),
            )
            .map_err(|source| NativeSandboxError::Initialization {
                source: Box::new(source),
            })?
            .with_command_runner_path(
                native_directory.join(PackagedNativeResource::WindowsRunner.file_name()),
            )
            .map_err(|source| NativeSandboxError::Initialization {
                source: Box::new(source),
            })?;
        native_sandbox_with(
            NativeSandboxConfig::new()
                .with_setup(setup)
                .with_network_gateway(network_gateway),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = native_directory;
        let _ = network_gateway;
        Err(NativeSandboxError::UnsupportedPlatform {
            target_os: std::env::consts::OS,
        })
    }
}
