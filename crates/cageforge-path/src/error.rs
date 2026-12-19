// SPDX-License-Identifier: Apache-2.0

//! Lexical path validation failures.

/// The lexical validation failures returned by [`crate::resolve_lexical_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathResolutionError {
    /// The declaration is empty.
    Empty,
    /// The declaration contains a NUL byte.
    ContainsNul,
    /// The declaration contains a parent traversal component.
    ParentTraversal,
}

impl PathResolutionError {
    /// Stable diagnostic code for the lexical validation failure.
    pub const fn diagnostic_code(self) -> &'static str {
        match self {
            Self::Empty => "path_declaration_empty",
            Self::ContainsNul => "path_declaration_contains_nul",
            Self::ParentTraversal => "path_declaration_parent_traversal",
        }
    }

    /// English explanation without copying the supplied path.
    pub const fn diagnostic_summary(self) -> &'static str {
        match self {
            Self::Empty => "The path declaration is empty.",
            Self::ContainsNul => "The path declaration contains a NUL character.",
            Self::ParentTraversal => "The path declaration contains a parent traversal.",
        }
    }
}

impl std::fmt::Display for PathResolutionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Empty => "path declaration is empty",
            Self::ContainsNul => "path declaration contains NUL",
            Self::ParentTraversal => "path declaration contains parent traversal",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PathResolutionError {}
