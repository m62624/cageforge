// SPDX-License-Identifier: Apache-2.0

//! Windows-specific classification of typed native errors.

use cageforge_backend_api::{BackendDiagnostic, BackendDiagnosticMetadata};

use crate::error::WindowsBackendError;

impl BackendDiagnostic for WindowsBackendError {
    fn diagnostic_metadata(&self) -> BackendDiagnosticMetadata {
        match self {
            Self::UnsupportedCapability {
                capability: cageforge_backend_api::BackendCapability::NetworkWindowsNamedPipeRules,
            } => BackendDiagnosticMetadata::new(
                "windows_unsupported_capability",
                Some("local_ipc.windows_named_pipe_mode"),
            )
            .with_guidance("unsupported", crate::error::PIPE_HINT),
            Self::UnsupportedCapability { .. } => {
                BackendDiagnosticMetadata::new("windows_unsupported_capability", Some("capability"))
            }
            _ => BackendDiagnosticMetadata::new("windows_native_error", None),
        }
    }
}
