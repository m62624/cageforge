// SPDX-License-Identifier: Apache-2.0

//! Configuration validation and optional gateway runtime failures.

#[cfg(feature = "runtime")]
mod runtime;

#[cfg(feature = "runtime")]
pub use runtime::{GatewayError, UnsupportedNetworkRequirement};
use thiserror::Error;

/// Invalid gateway configuration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayConfigError {
    /// A timeout was zero and would disable the intended bound.
    #[error("{field} timeout must be greater than zero")]
    ZeroTimeout {
        /// Name of the rejected timeout.
        field: &'static str,
    },
    /// Hyper requires at least its minimum HTTP/1 buffer size.
    #[error("HTTP header limit {actual} is below the minimum {minimum}")]
    HttpHeaderLimitTooSmall {
        /// Required minimum.
        minimum: usize,
        /// Rejected value.
        actual: usize,
    },
    /// The concurrency count exceeds Tokio's representable semaphore range.
    #[error("{field} {actual} exceeds the maximum {maximum}")]
    LimitTooLarge {
        /// Name of the rejected setting.
        field: &'static str,
        /// Maximum supported value.
        maximum: usize,
        /// Rejected value.
        actual: usize,
    },
}

/// Stable presentation facts for a gateway configuration failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GatewayConfigDiagnosticMetadata {
    /// Stable detailed code.
    pub code: &'static str,
    /// Safe English summary.
    pub summary: &'static str,
    /// Logical field, not its value.
    pub field: &'static str,
}

impl GatewayConfigError {
    /// Classifies the typed validation failure without copying raw values.
    pub fn diagnostic_metadata(&self) -> GatewayConfigDiagnosticMetadata {
        let (code, summary) = match self {
            Self::ZeroTimeout { .. } => (
                "gateway_zero_timeout",
                "A gateway timeout must be greater than zero.",
            ),
            Self::HttpHeaderLimitTooSmall { .. } => (
                "gateway_http_header_limit_too_small",
                "The configured HTTP header limit is below the supported minimum.",
            ),
            Self::LimitTooLarge { .. } => (
                "gateway_limit_too_large",
                "The configured gateway limit exceeds the supported maximum.",
            ),
        };
        GatewayConfigDiagnosticMetadata {
            code,
            summary,
            field: "network.gateway",
        }
    }
}
