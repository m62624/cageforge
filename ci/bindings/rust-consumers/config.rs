// SPDX-License-Identifier: Apache-2.0

#![deny(warnings)]

use cageforge_config::{
    CommandRequest, Config, ConfigDiagnostic, ConfigError, ConfigSchemaError, DiagnosticReport,
    GatewayConfig, PlatformId, PolicyCeiling, ReportedConfigError, ResolvedProfile, SandboxPolicy,
    SourceLocation, config_schema_json,
};
use std::path::Path;

pub fn resolve(source: &str, platform: PlatformId) -> Result<ResolvedProfile, ReportedConfigError> {
    let config = Config::from_toml_reported(source)?;
    config
        .resolve_default_for_platform(platform)
        .map_err(|error| config.report_error(error))
}

pub fn inspect(
    profile: &ResolvedProfile,
) -> (&SandboxPolicy, Option<&CommandRequest>, &GatewayConfig) {
    (
        profile.policy(),
        profile.command(),
        profile.network_gateway(),
    )
}

pub fn owner(profile: &ResolvedProfile, base: &Path) -> Result<Option<PolicyCeiling>, ConfigError> {
    profile.ceiling(base)
}

pub fn explain(failure: &ReportedConfigError) -> (&DiagnosticReport, Option<SourceLocation>) {
    let problem: ConfigDiagnostic = failure.error().diagnostic();
    (failure.report(), problem.location())
}

pub fn schema() -> Result<String, ConfigSchemaError> {
    config_schema_json()
}
