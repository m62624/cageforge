// SPDX-License-Identifier: Apache-2.0

//! Public configuration loading and profile resolution.
//!
//! [`crate::Config`] owns the parsed document and [`crate::ResolvedProfile`]
//! is the validated handoff to policy, command, composition, and backend
//! layers. Runtime path discovery remains outside this module.

mod ceiling;
mod native;
mod validation;

pub use ceiling::LoadPolicyCeiling;
pub use native::NativePaths;

use validation::{build_approval, path_dialect, validate_raw_config};

use crate::build;
use crate::error::{
    ConfigError, ConfigErrorContext, ReportedConfigError, SourceLocation, invalid_value,
};

use crate::merge::{MergedProfile, ProfileMerger};
use crate::model::RawConfig;
use cageforge_command::{CommandRequest, StdioMode};
use cageforge_network_proxy::GatewayConfig;
use cageforge_permissions::{ApprovalConfig, PlatformId};
use cageforge_policy::SandboxPolicy;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// A parsed Cageforge TOML document.
#[derive(Debug, Clone)]
pub struct Config {
    raw: RawConfig,
    source: SourceDocument,
}

/// A fully resolved profile ready for a backend or harness adapter.
#[derive(Debug, Clone)]
pub struct ResolvedProfile {
    ceilings: Vec<ceiling::OwnerLimits>,
    document_digest: [u8; 32],
    description: Option<Box<str>>,
    windows_backend: cageforge_policy::WindowsBackendMode,
    system: cageforge_policy::SystemPaths,
    temp: cageforge_policy::Temp,
    policy: SandboxPolicy,
    command: build::ProfileCommand,
    stdin_explicit: bool,
    stdout_explicit: bool,
    stderr_explicit: bool,
    network_gateway: GatewayConfig,
    approval: ApprovalConfig,
    source_context: ProfileSourceContext,
}

#[derive(Debug, Clone)]
struct SourceDocument {
    digest: [u8; 32],
    text: Box<str>,
    path: Option<PathBuf>,
}

/// Source metadata retained with a resolved profile for runtime diagnostics.
///
/// Backends receive validated policy values and must not parse TOML. This
/// context lets an adapter report where an effective value came from without
/// coupling native enforcement to the configuration format.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProfileSourceContext {
    profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<PlatformId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_location: Option<SourceLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    field_locations: BTreeMap<String, SourceLocation>,
}

struct ResolveFrame {
    name: String,
    next_parent: usize,
}

// Canonicalize only physical line endings. In particular, do not trim
// values, rewrite escaped characters or change whether a final LF exists.
fn canonical_source(source: &str) -> std::borrow::Cow<'_, str> {
    if !source.as_bytes().contains(&b'\r') {
        return std::borrow::Cow::Borrowed(source);
    }
    let mut out = String::with_capacity(source.len());
    let mut chunks = source.split('\r');
    out.push_str(chunks.next().unwrap_or_default());
    for chunk in chunks {
        out.push('\n');
        out.push_str(chunk.strip_prefix('\n').unwrap_or(chunk));
    }
    std::borrow::Cow::Owned(out)
}

impl Config {
    /// Compute the default approval digest from a TOML string. CRLF and
    /// CR become LF, as in [Self::from_file] and [Self::from_toml].
    /// An explicit digest supplied by a host remains the host's responsibility.
    pub fn source_digest(source: &str) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(canonical_source(source).as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Parses a strict Cageforge TOML document.
    pub fn from_toml(source: &str) -> Result<Self, ConfigError> {
        Self::from_toml_reported(source).map_err(ReportedConfigError::into_error)
    }

    /// Parses TOML and retains a safe excerpt if a source error occurs.
    pub fn from_toml_reported(source: &str) -> Result<Self, ReportedConfigError> {
        Self::from_source(source.to_owned(), None, None)
    }

    /// Reads and parses a Cageforge TOML document from a file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::from_file_reported(path).map_err(ReportedConfigError::into_error)
    }

    /// Reads and parses a file once, retaining a safe excerpt on source errors.
    pub fn from_file_reported(path: impl AsRef<Path>) -> Result<Self, ReportedConfigError> {
        let original = path.as_ref();
        let mut path = std::path::absolute(original).map_err(|error| ConfigError::ReadFile {
            path: original.to_owned(),
            message: error.to_string(),
            context: None,
        })?;
        // Resolve parent components against the actual directory once.
        if cageforge_path::contains_parent_traversal(&path)
            && let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        {
            path = parent
                .canonicalize()
                .map_err(|error| ConfigError::ReadFile {
                    path: original.to_owned(),
                    message: error.to_string(),
                    context: None,
                })?
                .join(name);
        }
        let source = std::fs::read_to_string(&path).map_err(|error| ConfigError::ReadFile {
            path: original.to_owned(),
            message: error.to_string(),
            context: Some(Box::new(ConfigErrorContext {
                config_path: Some(original.to_owned()),
                platform: None,
                location: None,
            })),
        })?;
        // Preserve the supplied spelling for load diagnostics. A successful
        // document retains the captured absolute path through later cwd changes.
        let mut config = Self::from_source(source, Some(original.to_owned()), None)?;
        config.source.path = Some(path);
        Ok(config)
    }

    /// Computes a caller-selected fingerprint over the LF-normalized TOML used for parsing.
    /// A later change to the backing file cannot change this profile's identity.
    pub fn source_fingerprint<T>(&self, digest: impl FnOnce(&[u8]) -> T) -> T {
        digest(self.source.text.as_bytes())
    }

    fn from_source(
        source: String,
        path: Option<PathBuf>,
        native: Option<&NativePaths>,
    ) -> Result<Self, ReportedConfigError> {
        let source = match canonical_source(&source) {
            std::borrow::Cow::Borrowed(_) => source,
            std::borrow::Cow::Owned(normalized) => normalized,
        };
        let mut raw = toml::from_str(&source).map_err(|error| {
            let location = error.span().map(|span| source_location(&source, span));
            ReportedConfigError::with_source(
                ConfigError::InvalidToml {
                    message: error.to_string(),
                    location,
                    context: Some(Box::new(ConfigErrorContext {
                        config_path: path.clone(),
                        platform: None,
                        location,
                    })),
                },
                &source,
            )
        })?;
        use sha2::Digest;
        if let Some(paths) = native {
            paths.bind(&mut raw);
        }
        let config = Self {
            raw,
            source: SourceDocument {
                digest: sha2::Sha256::digest(source.as_bytes()).into(),
                text: source.into_boxed_str(),
                path,
            },
        };
        validate_raw_config(&config.raw)
            .map_err(|error| config.report_error(config.decorate(error, None)))?;
        Ok(config)
    }

    /// Supplements an error from this document's resolution with a safe
    /// excerpt of the original source, without reading the file again.
    pub fn report_error(&self, error: ConfigError) -> ReportedConfigError {
        ReportedConfigError::with_source(error, &self.source.text)
    }

    fn decorate(&self, error: ConfigError, platform: Option<PlatformId>) -> ConfigError {
        let (profile, field) = error.profile_field();
        let profile = profile.map(str::to_owned);
        let field = field.map(str::to_owned);
        error.with_context(ConfigErrorContext {
            config_path: self.source.path.clone(),
            platform,
            location: self
                .source
                .location_for(profile.as_deref(), platform, field.as_deref()),
        })
    }

    /// Returns profile names in deterministic lexical order.
    pub fn profile_names(&self) -> impl Iterator<Item = &str> {
        self.raw.profiles.keys().map(String::as_str)
    }

    /// Lists profile names and descriptions in name order.
    ///
    /// A platform description replaces the profile text. A child profile has
    /// its own description. Listing does not prepare a command or resolve permissions.
    pub fn profile_descriptions(
        &self,
        platform: Option<PlatformId>,
    ) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.raw
            .profiles
            .iter()
            .map(move |(name, profile)| (name.as_str(), profile.description_for(platform)))
    }

    /// Returns the configured default profile name, if one exists.
    pub fn default_profile_name(&self) -> Option<&str> {
        self.raw.default_profile.as_deref()
    }

    /// Resolves one named profile through its inheritance graph.
    pub fn resolve(&self, name: &str) -> Result<ResolvedProfile, ConfigError> {
        self.resolve_with_platform(name, None)
    }

    /// Resolves one named profile and applies its overlay for `platform`.
    pub fn resolve_for_platform(
        &self,
        name: &str,
        platform: PlatformId,
    ) -> Result<ResolvedProfile, ConfigError> {
        self.resolve_with_platform(name, Some(platform))
    }

    fn resolve_with_platform(
        &self,
        name: &str,
        platform: Option<PlatformId>,
    ) -> Result<ResolvedProfile, ConfigError> {
        let (merged, gui_location) = self
            .resolve_raw(name, platform)
            .map_err(|error| self.decorate(error, platform))?;
        self.resolve_with_platform_inner(name, platform, merged, gui_location)
            .map_err(|error| {
                if gui_location.is_some() && error.profile_field().1 == Some("gui.mode") {
                    error.with_context(ConfigErrorContext {
                        config_path: self.source.path.clone(),
                        platform,
                        location: gui_location,
                    })
                } else {
                    self.decorate(error, platform)
                }
            })
    }

    fn resolve_with_platform_inner(
        &self,
        name: &str,
        platform: Option<PlatformId>,
        merged: MergedProfile,
        gui_location: Option<SourceLocation>,
    ) -> Result<ResolvedProfile, ConfigError> {
        if merged
            .local_ipc
            .as_ref()
            .is_some_and(|ipc| ipc.named_pipes.is_some())
        {
            return Err(invalid_value(
                name,
                "local_ipc.named_pipes",
                crate::error::WINDOWS_PIPE_LIST_UNSUPPORTED,
            ));
        }
        let policy = build::build_policy(
            merged.filesystem.as_ref(),
            merged.network.as_ref(),
            merged.network_limits.into(),
            merged.local_ipc.as_ref(),
            merged.linux_gui,
            name,
        )?;
        let command = build::build_command(merged.command.as_ref(), name)?;
        let stdio = merged
            .command
            .as_ref()
            .and_then(|command| command.stdio.as_ref());
        let network_gateway = build::build_gateway_config(
            merged
                .network
                .as_ref()
                .and_then(|network| network.gateway.as_ref()),
            name,
        )?;
        let approval = build_approval(merged.approval.as_ref(), name)?;
        let source_context = self.source_context(name, platform, command.template(), gui_location);
        let ceilings = merged
            .ceilings
            .iter()
            .map(|name| self.owner_limits(name, platform))
            .collect::<Result<_, _>>()?;
        Ok(ResolvedProfile {
            ceilings,
            document_digest: self.source.digest,
            description: merged.description.map(String::into_boxed_str),
            system: merged
                .filesystem
                .as_ref()
                .and_then(|f| f.system.as_ref())
                .map(Into::into)
                .unwrap_or_default(),
            temp: merged
                .filesystem
                .as_ref()
                .and_then(|f| f.temp)
                .map(Into::into)
                .unwrap_or_default(),
            windows_backend: merged.windows_backend,
            policy,
            command,
            stdin_explicit: stdio.is_some_and(|s| s.stdin.is_some()),
            stdout_explicit: stdio.is_some_and(|s| s.stdout.is_some()),
            stderr_explicit: stdio.is_some_and(|s| s.stderr.is_some()),
            network_gateway,
            approval,
            source_context,
        })
    }

    /// Resolves the name in `default_profile`.
    /// Returns an error if the key is absent, even for a single profile.
    pub fn resolve_default(&self) -> Result<ResolvedProfile, ConfigError> {
        let name = self
            .default_profile_name()
            .ok_or_else(|| self.decorate(ConfigError::NoDefaultProfile { context: None }, None))?;
        self.resolve(name)
    }

    /// Resolves the configured default profile with its platform overlay.
    pub fn resolve_default_for_platform(
        &self,
        platform: PlatformId,
    ) -> Result<ResolvedProfile, ConfigError> {
        let name = self.default_profile_name().ok_or_else(|| {
            self.decorate(
                ConfigError::NoDefaultProfile { context: None },
                Some(platform),
            )
        })?;
        self.resolve_for_platform(name, platform)
    }

    fn resolve_raw(
        &self,
        name: &str,
        platform: Option<PlatformId>,
    ) -> Result<(MergedProfile, Option<SourceLocation>), ConfigError> {
        if !self.raw.profiles.contains_key(name) {
            return Err(ConfigError::UnknownProfile {
                name: name.to_owned(),
                context: None,
            });
        }

        let mut frames = vec![ResolveFrame::new(name.to_owned())];
        let mut active = HashMap::new();
        let mut active_names = Vec::new();
        let mut completed = HashSet::new();
        let mut order = Vec::new();
        active.insert(name.to_owned(), 0);
        active_names.push(name.to_owned());

        loop {
            let frame_index = frames.len() - 1;
            let frame_name = frames[frame_index].name.clone();
            let profile =
                self.raw
                    .profiles
                    .get(&frame_name)
                    .ok_or_else(|| ConfigError::UnknownProfile {
                        name: frame_name.clone(),
                        context: None,
                    })?;

            if let Some(parent_name) = profile
                .inherits
                .get(frames[frame_index].next_parent)
                .cloned()
            {
                frames[frame_index].next_parent += 1;
                if completed.contains(&parent_name) {
                    continue;
                }
                if let Some(start) = active.get(&parent_name) {
                    let mut chain = active_names[*start..].to_vec();
                    chain.push(parent_name);
                    return Err(ConfigError::ProfileCycle {
                        chain,
                        context: None,
                    });
                }
                if !self.raw.profiles.contains_key(&parent_name) {
                    return Err(ConfigError::UnknownProfile {
                        name: parent_name,
                        context: None,
                    });
                }
                active.insert(parent_name.clone(), active_names.len());
                active_names.push(parent_name.clone());
                frames.push(ResolveFrame::new(parent_name));
                continue;
            }

            let Some(frame) = frames.pop() else {
                return Err(ConfigError::ResolutionInvariant {
                    message: "resolution stack was empty while completing a profile",
                    context: None,
                });
            };
            active.remove(&frame.name);
            active_names.pop();
            completed.insert(frame.name.clone());
            order.push(frame.name);
            if frames.is_empty() {
                break;
            }
        }

        let mut merger = ProfileMerger::new(path_dialect(platform));
        let mut gui_profile = None;
        for profile_name in order {
            let Some(profile) = self.raw.profiles.get(&profile_name) else {
                return Err(ConfigError::UnknownProfile {
                    name: profile_name,
                    context: None,
                });
            };
            merger.apply(profile, platform);
            if let Some(id) = platform
                && profile
                    .platforms
                    .get(&id)
                    .is_some_and(|overlay| overlay.gui.is_some())
            {
                gui_profile = Some(profile_name);
            }
        }
        // A conflict in a child must point to the last mode it inherited.
        let gui_location = gui_profile.as_deref().and_then(|profile| {
            self.source
                .location_for(Some(profile), platform, Some("gui.mode"))
        });
        Ok((merger.finish(), gui_location))
    }

    fn source_context(
        &self,
        profile: &str,
        platform: Option<PlatformId>,
        command: Option<&CommandRequest>,
        gui_location: Option<SourceLocation>,
    ) -> ProfileSourceContext {
        let mut fields: BTreeMap<_, _> = [
            "ceiling",
            "filesystem.paths",
            "filesystem",
            "network",
            "network_limits",
            "network_limits.bytes",
            "network_limits.connections",
            "local_ipc",
            "command",
            "command.program",
            "approval",
            "filesystem.system",
            "filesystem.temp",
        ]
        .into_iter()
        .filter_map(|field| {
            self.source
                .location_for(Some(profile), platform, Some(field))
                .map(|location| (field.to_owned(), location))
        })
        .collect();
        if let Some(location) = gui_location {
            fields.insert("gui.mode".to_owned(), location);
        }
        ProfileSourceContext {
            profile: profile.to_owned(),
            config_path: self.source.path.clone(),
            platform,
            profile_location: self.source.first_profile_location(profile, platform),
            command: command.map(display_command),
            field_locations: fields,
        }
    }
}

impl ResolvedProfile {
    /// Return the SHA-256 digest of the LF-normalized TOML used for this resolution.
    /// Combine this with the profile name, platform and effective policy when
    /// matching an approval. This value does not cover runtime inputs.
    pub fn document_digest(&self) -> &[u8; 32] {
        &self.document_digest
    }

    /// Read-only runtime paths. The default is Standard.
    pub fn system(&self) -> &cageforge_policy::SystemPaths {
        &self.system
    }

    /// Scratch directory policy for each execution.
    pub const fn temp(&self) -> cageforge_policy::Temp {
        self.temp
    }

    /// Select a Windows engine without changing the resolved permissions.
    /// Auto prefers MXC. ACL supports globs and can start large projects more slowly.
    /// See [Windows backends](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
    #[must_use]
    pub fn with_windows_backend(mut self, mode: cageforge_policy::WindowsBackendMode) -> Self {
        self.windows_backend = mode;
        self
    }

    /// Backend preference from the Windows overlay.
    pub const fn windows_backend(&self) -> cageforge_policy::WindowsBackendMode {
        self.windows_backend
    }

    /// Returns the selected profile's description, if configured.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns the resolved sandbox policy.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// Returns the optional resolved command request.
    pub fn command(&self) -> Option<&CommandRequest> {
        self.command.template()
    }

    /// Directory used by a template or by host-supplied argv. A relative
    /// directory uses the profile base and grants no access to that path.
    pub fn working_directory(&self) -> Option<&Path> {
        match &self.command {
            build::ProfileCommand::Template(c) => c.working_directory(),
            build::ProfileCommand::Defaults { directory, .. } => directory.as_deref(),
        }
    }

    /// Environment defaults for commands, including profiles without a program.
    pub fn environment(&self) -> &cageforge_command::EnvironmentSpec {
        match &self.command {
            build::ProfileCommand::Template(c) => c.environment(),
            build::ProfileCommand::Defaults { environment, .. } => environment,
        }
    }

    /// Returns the stdin mode selected by the profile, its parents or a platform overlay.
    ///
    /// An omitted mode returns `None` even though [`Self::command`] defaults
    /// to null stdin. Interactive adapters can then inherit input by default
    /// while honoring an explicit `stdin = "null"`.
    pub fn configured_stdin(&self) -> Option<StdioMode> {
        self.command()
            .filter(|_| self.stdin_explicit)
            .map(|request| request.stdio().stdin())
    }

    /// Returns the merged stdout mode. An implicit output pipe returns `None`.
    pub fn configured_stdout(&self) -> Option<StdioMode> {
        self.command()
            .filter(|_| self.stdout_explicit)
            .map(|request| request.stdio().stdout())
    }

    /// Returns the merged stderr mode. An implicit error pipe returns `None`.
    pub fn configured_stderr(&self) -> Option<StdioMode> {
        self.command()
            .filter(|_| self.stderr_explicit)
            .map(|request| request.stdio().stderr())
    }

    /// Returns the validated outbound gateway runtime configuration.
    pub fn network_gateway(&self) -> &GatewayConfig {
        &self.network_gateway
    }

    /// Returns the resolved host-approval settings.
    pub fn approval(&self) -> ApprovalConfig {
        self.approval
    }

    /// Returns source metadata for diagnostics produced after resolution.
    pub fn source_context(&self) -> &ProfileSourceContext {
        &self.source_context
    }
}

impl PartialEq for ResolvedProfile {
    fn eq(&self, other: &Self) -> bool {
        self.ceilings == other.ceilings
            && self.description == other.description
            && self.system == other.system
            && self.windows_backend == other.windows_backend
            && self.temp == other.temp
            && self.policy == other.policy
            && self.command == other.command
            && self.stdin_explicit == other.stdin_explicit
            && self.stdout_explicit == other.stdout_explicit
            && self.stderr_explicit == other.stderr_explicit
            && self.network_gateway == other.network_gateway
            && self.approval == other.approval
    }
}

impl Eq for ResolvedProfile {}

impl SourceDocument {
    fn first_profile_location(
        &self,
        profile: &str,
        platform: Option<PlatformId>,
    ) -> Option<SourceLocation> {
        let base_prefix = format!("[profiles.{profile}");
        let prefixes = platform
            .map(|platform| {
                vec![
                    (
                        format!("[profiles.{profile}.platforms.{}", platform.as_str()),
                        false,
                    ),
                    (base_prefix.clone(), true),
                ]
            })
            .unwrap_or_else(|| vec![(base_prefix, true)]);

        for (prefix, is_base) in prefixes {
            let mut offset = 0;
            for line in self.text.split_inclusive('\n') {
                let current = line.trim();
                let suffix = current.strip_prefix(&prefix);
                let matches = suffix.is_some_and(|suffix| {
                    matches!(suffix.as_bytes().first(), Some(b'.' | b']'))
                        && !(is_base && suffix.starts_with(".platforms"))
                });
                if matches {
                    return Some(source_location(&self.text, offset..offset + current.len()));
                }
                offset += line.len();
            }
        }
        None
    }

    fn location_for(
        &self,
        profile: Option<&str>,
        platform: Option<PlatformId>,
        field: Option<&str>,
    ) -> Option<SourceLocation> {
        let profile = profile?;
        let key = field
            .and_then(|value| value.rsplit('.').next())
            .unwrap_or_default();
        let prefix = field.and_then(|value| value.rsplit_once('.').map(|(prefix, _)| prefix));
        let mut nested_prefixes = Vec::new();
        if let Some(field) = field {
            nested_prefixes.push(field);
        }
        if let Some(prefix) = prefix
            && !nested_prefixes.contains(&prefix)
        {
            nested_prefixes.push(prefix);
        }
        let mut headers = Vec::new();
        if let Some(platform) = platform
            && !profile.starts_with("ceilings.")
        {
            let root = format!("profiles.{profile}.platforms.{}", platform.as_str());
            for prefix in &nested_prefixes {
                headers.push(format!("[{root}.{prefix}]"));
            }
            headers.push(format!("[{root}]"));
        }
        let root = if profile.starts_with("ceilings.") {
            profile.to_owned()
        } else {
            format!("profiles.{profile}")
        };
        for prefix in &nested_prefixes {
            headers.push(format!("[{root}.{prefix}]"));
        }
        headers.push(format!("[{root}]"));

        let sections = headers.iter().filter_map(|header| {
            self.section(header)
                .map(|(start, end)| (start, end, header.len()))
        });
        let mut fallback = None;
        for (section_start, section_end, header_length) in sections {
            fallback.get_or_insert((section_start, header_length));
            if let Some(location) = find_key_location(&self.text, section_start, section_end, key) {
                return Some(location);
            }
        }
        fallback
            .map(|(start, header_length)| source_location(&self.text, start..start + header_length))
    }

    fn section(&self, header: &str) -> Option<(usize, usize)> {
        let mut offset = 0;
        let mut start = None;
        for line in self.text.split_inclusive('\n') {
            let current = line.trim().trim_end_matches('\n');
            if start.is_none() {
                if current == header {
                    start = Some(offset);
                }
            } else if line.trim_start().starts_with('[') {
                return Some((start?, offset));
            }
            offset += line.len();
        }
        start.map(|value| (value, self.text.len()))
    }
}

impl ProfileSourceContext {
    /// Returns the resolved profile name.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Returns the source TOML path, when the profile was loaded from a file.
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Returns the selected platform overlay.
    pub const fn platform(&self) -> Option<PlatformId> {
        self.platform
    }

    /// Returns the effective command rendered for diagnostics.
    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }

    /// Returns the source location for a logical field, when it was found.
    pub fn field_location(&self, field: &str) -> Option<SourceLocation> {
        self.field_locations.get(field).copied()
    }

    /// Returns the profile header location used as a fallback diagnostic span.
    pub const fn profile_location(&self) -> Option<SourceLocation> {
        self.profile_location
    }

    /// Replaces the displayed command after a CLI argv override.
    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }
}

impl ResolveFrame {
    fn new(name: String) -> Self {
        Self {
            name,
            next_parent: 0,
        }
    }
}

fn find_key_location(
    source: &str,
    section_start: usize,
    section_end: usize,
    key: &str,
) -> Option<SourceLocation> {
    if key.is_empty() {
        return None;
    }
    let section = &source[section_start..section_end];
    let mut line_offset = section_start;
    for line in section.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with(key) && trimmed[key.len()..].trim_start().starts_with('=') {
            let start = line_offset + line.len() - line.trim_start().len();
            return Some(source_location(source, start..start + key.len()));
        }
        line_offset += line.len();
    }
    None
}

fn display_command(command: &CommandRequest) -> String {
    std::iter::once(command.command().program())
        .chain(
            command
                .command()
                .args()
                .iter()
                .map(std::ffi::OsString::as_os_str),
        )
        .map(|part| part.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn source_location(source: &str, span: std::ops::Range<usize>) -> crate::SourceLocation {
    let offset = span.start.min(source.len());
    let line_start = source[..offset].rfind('\n').map_or(0, |index| index + 1);
    crate::SourceLocation {
        line: source[..offset]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            + 1,
        column: source[line_start..offset].chars().count() + 1,
        offset,
        length: span.end.saturating_sub(span.start),
    }
}
