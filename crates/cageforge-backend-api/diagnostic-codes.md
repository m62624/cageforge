# Portable diagnostic codes

The version-one report is presentation data. It does not replace a typed Rust
error or prove a grant, process creation, an authorization decision, or a
native enforcement outcome. Legacy configuration diagnostics and native
metadata keep their existing code strings. A more precise report code can
coexist with a legacy generic code.

## Source configuration

| Report code | Category | Stage |
|---|---|---|
| invalid_toml | configuration | config_load |
| config_file_unreadable | configuration | config_load |
| invalid_profile_name | configuration | config_resolve |
| unknown_profile | configuration | config_resolve |
| missing_default_profile | configuration | config_resolve |
| profile_resolution_invariant | internal | config_resolve |
| profile_inheritance_cycle | configuration | config_resolve |
| invalid_value | configuration | config_resolve |
| missing_command_program | configuration | config_resolve |
| invalid_policy | configuration | config_resolve |
| invalid_command | configuration | config_resolve |
| invalid_network_gateway | configuration | config_resolve |

The configuration owner may supply path, profile, platform, logical field,
location and a bounded source excerpt. An excerpt is derived from the original
document, not from a parser message. Values and non-public identifiers are
masked. The marker is independent of the original byte span. A read failure
may have a known file path without a source excerpt or native error number.

## Native reports

| Report code | Category | Stage |
|---|---|---|
| linux_bubblewrap_unavailable | setup | prepare |
| linux_hardening_helper_unavailable | setup | prepare |
| linux_unsupported_capability | unsupported | prepare |
| linux_process_spawn_failed | launch | spawn |
| linux_process_timed_out | timeout | wait |
| linux_boundary_termination_unconfirmed | cleanup | cleanup |
| macos_program_requires_read | policy_denied | prepare |
| macos_program_requires_executable_root | policy_denied | prepare |
| macos_invalid_executable_root | configuration | prepare |
| macos_process_start | launch | spawn |
| macos_process_wait | runtime | wait |
| macos_process_timed_out | timeout | wait |
| macos_boundary_termination_unconfirmed | cleanup | cleanup |
| macos_unsupported_capability | unsupported | prepare |
| windows_unsupported_capability | unsupported | prepare |
| windows_runner_launch | launch | spawn |
| windows_process_timed_out | timeout | wait |
| native_unsupported_platform | unsupported | prepare |

Native platform and logical field are present when the owner identifies
them. The facade can attach profile, path, location and executable context.
The generic legacy codes `linux_native_error`, `macos_native_error`,
`windows_native_error` and `native_error` are fallback classifications;
they do not identify a detailed cause. The typed dynamic execution wrapper
can identify the stage at which an unclassified error surfaced. No rule,
native status domain or advice is inferred from the fallback code.

## CLI-owned failures

| Report code | Category | Stage |
|---|---|---|
| cli_usage_error | configuration | config_load |
| cli_config_feature_required | unsupported | config_load |
| cli_missing_command | configuration | config_resolve |
| cli_invalid_command | configuration | config_resolve |
| cli_invalid_workspace_root | configuration | config_resolve |
| cli_store_path_unavailable | configuration | config_resolve |
| cli_store_path_not_absolute | configuration | config_resolve |
| cli_permission_denied | policy_denied | authorize |
| cli_store_confirmation_required | permission | authorize |
| cli_io_failed | internal | unknown |
| cli_schema_failed | internal | unknown |
| cli_windows_system_root_unavailable | setup | prepare |
| cli_windows_system_root_not_absolute | setup | prepare |

For domain errors without detailed report classification, the CLI uses
`invalid_command`, `invalid_policy`, `composition_failed`,
`preflight_failed`, `permission_store_failed`, `windows_setup_failed` or
`macos_config_failed` as generic failure labels. They do not determine the
underlying resource or authority.

## Portable diagnostic fixtures

These fixture assertions verify report semantics, not native enforcement.

| Public operation | Applicable platforms | Scenario | Evidence and expected code | Test |
|---|---|---|---|---|
| Config::from_toml_reported | Linux, macOS, Windows | malformed source | parser span, invalid_toml | safe_source_excerpt_marks_location_without_exposing_values |
| Config::from_file_reported, CLI run | Linux, macOS, Windows | malformed source file | same parsed report and file path, invalid_toml | malformed_toml_json_matches_rust_report |
| CLI run | Linux, macOS, Windows | invalid profile field | source location and field, invalid_value | configuration_error_is_rendered_with_source_context |
| CLI argument parser | Linux, macOS, Windows | invalid arguments | usage failure, cli_usage_error; no raw arguments | usage_json_does_not_echo_raw_arguments |
| Python profile_names | Linux, macOS, Windows | malformed source | existing exception class, code, report and source marker | test_configuration_failures_are_structured |
| JVM profileNames | Linux, macOS, Windows | malformed source | existing exception class, code and report | JVM consumer typed-errors check |
| Rust native report | Linux | typed timeout value | timeout, linux_process_timed_out, original typed source | native_report_preserves_typed_classification_without_config |

Native error matches deliberately list the reviewed generic cases rather than
using a wildcard, so additions to the existing top-level error enums require
a classification decision. These fixtures do not stand in for the native
operation/capability acceptance matrix required by Specification 0026.
