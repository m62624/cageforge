# Portable diagnostic codes

To diagnose a failed command, [read the stage and category](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#reading-a-failure)
before you look up the code. A program can also return a nonzero exit code after a successful launch.

The version-one report is presentation data. It does not replace a typed Rust
error or prove a grant, process creation, an authorization decision, or a
native enforcement outcome. Legacy configuration diagnostics and native
metadata keep their existing code strings. A more precise report code can
coexist with a legacy generic code. The optional `authority` field identifies
an established role, not a person or an authorization grant. For an explicit
owner authorization decision, `trusted_owner` denotes the trusted approval
host. An unavailable approval or a native status alone does not establish
that role.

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
| path_declaration_empty | configuration | config_resolve |
| path_declaration_contains_nul | configuration | config_resolve |
| path_declaration_parent_traversal | configuration | config_resolve |

The legacy `ConfigDiagnostic` code strings `invalid_command`, `invalid_policy`
and `invalid_network_gateway` remain stable; the version-one report uses the
detailed owner codes below for wrapped command, policy and gateway errors.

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
| linux_config_zero_default_timeout | configuration | config_load |
| linux_boundary_termination_unconfirmed | cleanup | cleanup |
| linux_bubblewrap_open_failed | setup | prepare |
| linux_bubblewrap_metadata_failed | setup | prepare |
| linux_bubblewrap_identity_failed | setup | prepare |
| linux_bubblewrap_canonicalize_failed | setup | prepare |
| linux_bubblewrap_digest_unavailable | setup | prepare |
| linux_bubblewrap_digest_read_failed | setup | prepare |
| linux_bubblewrap_digest_mismatch | setup | prepare |
| linux_bubblewrap_changed | setup | prepare |
| linux_executable_snapshot_failed | setup | prepare |
| linux_resource_directory_unavailable | setup | prepare |
| linux_resource_directory_canonicalize_failed | setup | prepare |
| linux_bundled_bubblewrap_materialization | setup | prepare |
| linux_bubblewrap_hash_failed | setup | prepare |
| linux_hardening_helper_path_collision | configuration | prepare |
| linux_bubblewrap_glibc_incompatible | unsupported | prepare |
| linux_bubblewrap_help_failed | setup | prepare |
| linux_bubblewrap_incompatible | unsupported | prepare |
| linux_bubblewrap_probe_failed | setup | prepare |
| linux_bubblewrap_probe_timed_out | timeout | prepare |
| linux_bubblewrap_probe_output_limit_exceeded | limit | prepare |
| linux_bubblewrap_probe_pipe_missing | setup | prepare |
| linux_namespace_unavailable | setup | prepare |
| linux_capability_drop_unavailable | setup | prepare |
| linux_nested_user_namespace_isolation_unavailable | setup | prepare |
| linux_proc_mount_unavailable | setup | prepare |
| linux_unsupported_seccomp_architecture | unsupported | prepare |
| linux_filesystem_lowering_failed | composition | prepare |
| linux_network_lowering_failed | composition | prepare |
| linux_unsupported_network_combination | unsupported | prepare |
| linux_network_gateway_initialization | setup | prepare |
| linux_local_ipc_frame | setup | prepare |
| linux_network_bridge_token_generation | setup | prepare |
| linux_network_gateway_setup | setup | prepare |
| linux_network_gateway_runtime_failed | runtime | run |
| linux_unsafe_glob_scan | composition | prepare |
| linux_glob_scan_failed | setup | prepare |
| linux_glob_match_limit_exceeded | limit | prepare |
| linux_glob_scan_entry_limit_exceeded | limit | prepare |
| linux_policy_lowering_mismatch | internal | prepare |
| linux_setup_lock_failed | setup | prepare |
| linux_setup_lock_timeout | timeout | prepare |
| linux_unsafe_setup_lock | setup | prepare |
| linux_synthetic_mount_target_failed | runtime | unknown |
| linux_synthetic_mount_target_changed | cleanup | cleanup |
| linux_protected_path_appeared_before_launch | setup | prepare |
| linux_protected_path_created | runtime | run |
| linux_protected_path_changed | cleanup | cleanup |
| linux_protected_path_monitor_setup_failed | setup | prepare |
| linux_protected_path_monitor_failed | runtime | run |
| linux_protected_path_monitor_panicked | internal | run |
| linux_setup_handshake_failed | setup | spawn |
| linux_helper_command_start_failed | launch | spawn |
| linux_command_status_failed | runtime | wait |
| linux_hardening_helper_runtime_failed | runtime | run |
| linux_process_descriptor_mapping_collision | internal | prepare |
| linux_process_descriptor_range_exhausted | limit | prepare |
| linux_environment_preparation_failed | composition | prepare |
| linux_timeout_watchdog_setup_failed | setup | prepare |
| linux_timeout_pid_out_of_range | unsupported | prepare |
| linux_timeout_watchdog_failed | runtime | run |
| linux_timeout_watchdog_panicked | internal | run |
| linux_process_wait_failed | runtime | wait |
| linux_boundary_owned_by_recovery | cleanup | cleanup |
| macos_program_requires_read | policy_denied | prepare |
| macos_process_start | launch | spawn |
| macos_process_wait | runtime | wait |
| macos_process_timed_out | timeout | wait |
| macos_boundary_termination_unconfirmed | cleanup | cleanup |
| macos_unsupported_capability | unsupported | prepare |
| windows_psec_unavailable | unsupported | prepare |
| windows_unsupported_capability | unsupported | prepare |
| windows_runner_launch | launch | spawn |
| windows_runner_setup_failed | setup | spawn |
| windows_process_creation_failed | launch | spawn |
| windows_runner_wait_failed | runtime | wait |
| windows_runner_cleanup_failed | cleanup | cleanup |
| windows_process_timed_out | timeout | wait |
| macos_filesystem_external_ownership | unsupported | prepare |
| macos_filesystem_required_path_missing | configuration | prepare |
| macos_filesystem_metadata | setup | prepare |
| macos_filesystem_symlink | configuration | prepare |
| macos_filesystem_read_only_outside_root | configuration | prepare |
| macos_filesystem_invalid_scope | configuration | prepare |
| macos_filesystem_glob_root_not_utf8 | unsupported | prepare |
| macos_filesystem_glob_canonical_path_not_utf8 | unsupported | prepare |
| macos_filesystem_non_deny_glob | unsupported | prepare |
| macos_parent_death_channel | setup | prepare |
| macos_boundary_owned_by_recovery | cleanup | cleanup |
| macos_timeout_watchdog_setup | setup | prepare |
| macos_timeout_watchdog_panicked | internal | run |
| macos_timeout_watchdog_lock_poisoned | internal | unknown |
| macos_timeout_out_of_range | unsupported | prepare |
| macos_process_group | runtime | unknown |
| macos_versioned_process_signalling_unavailable | unsupported | cleanup |
| macos_process_group_pid_out_of_range | unsupported | unknown |
| macos_process_group_id_invalid | internal | unknown |
| macos_environment_preparation | composition | prepare |
| macos_seatbelt_executable | setup | prepare |
| macos_seatbelt_executable_symlink | configuration | prepare |
| macos_seatbelt_executable_not_regular | configuration | prepare |
| macos_network_external_ownership | unsupported | prepare |
| macos_network_unix_socket_policy | unsupported | prepare |
| macos_network_gateway | setup | prepare |
| macos_network_listener | setup | prepare |
| macos_network_runtime_construction | setup | prepare |
| macos_network_listener_registration | setup | prepare |
| macos_network_thread_spawn | setup | prepare |
| macos_network_runtime_listener | runtime | run |
| macos_network_startup_channel_closed | setup | prepare |
| macos_network_startup_timeout | timeout | prepare |
| macos_network_runtime_stopped | runtime | run |
| macos_network_runtime_shutdown_timeout | timeout | cleanup |
| macos_network_runtime_panicked | internal | run |
| macos_seatbelt_path_metadata | setup | prepare |
| macos_seatbelt_symlinked_root | configuration | prepare |
| macos_seatbelt_path_contains_nul | configuration | prepare |
| macos_seatbelt_glob_contains_nul | configuration | prepare |
| macos_seatbelt_invalid_definition_name | internal | prepare |
| macos_seatbelt_invalid_fragment | internal | prepare |
| macos_config_helper_not_absolute | configuration | config_load |
| macos_config_zero_default_timeout | configuration | config_load |
| macos_config_seatbelt_executable_not_absolute | configuration | config_load |
| windows_mxc_unavailable | unsupported | prepare |
| windows_mxc_probe | setup | prepare |
| windows_mxc_glob_unsupported | unsupported | prepare |
| windows_mxc_policy | unsupported | prepare |
| windows_mxc_private_temp_proxy | unsupported | prepare |
| windows_mxc_private_temp_sockets | unsupported | prepare |
| windows_mxc_process | runtime | unknown |
| windows_filesystem_shape | unsupported | prepare |
| windows_network_combination | unsupported | prepare |
| windows_filesystem_external_ownership | unsupported | prepare |
| windows_filesystem_base_unavailable | unsupported | prepare |
| windows_filesystem_scope_unsupported | unsupported | prepare |
| windows_filesystem_glob_unbounded | unsupported | prepare |
| windows_network_external_ownership | unsupported | prepare |
| windows_network_unix_socket_policy | unsupported | prepare |
| windows_network_filesystem_combination_unsupported | unsupported | prepare |
| windows_network_identity_combination_unsupported | unsupported | prepare |
| windows_network_gateway | setup | prepare |
| windows_network_runtime | runtime | run |
| windows_local_ipc_enforcement | runtime | unknown |
| windows_invalid_lowering_modes | internal | prepare |
| windows_environment_preparation | composition | prepare |
| windows_request_encoding | configuration | prepare |
| windows_filesystem_planning | composition | prepare |
| windows_filesystem_enforcement | runtime | unknown |
| windows_runner_protocol | runtime | unknown |
| windows_standard_stream | stream | prepare |
| windows_stream_pipe_create | stream | prepare |
| windows_stream_invalid_pipe | stream | prepare |
| windows_stream_missing_inherited_handle | stream | prepare |
| windows_stream_inherited_handle_query | stream | prepare |
| windows_stream_null_open | stream | prepare |
| windows_stream_handle_duplicate | stream | prepare |
| windows_stream_invalid_handle_duplicate | stream | prepare |
| windows_runner_boundary | runtime | unknown |
| windows_runner_dispatcher_start | setup | prepare |
| windows_timeout_watchdog_start | setup | prepare |
| windows_runner_lifecycle | runtime | unknown |
| macos_helper_storage | runtime | unknown |
| macos_helper_io | varies by typed operation | varies by typed operation |
| macos_helper_protocol | runtime | unknown |
| macos_helper_field | runtime | unknown |
| macos_helper_boundary | runtime | unknown |
| macos_helper_path | configuration | prepare |
| macos_helper_control | varies by typed operation | varies by typed operation |
| macos_helper_timeout | timeout | varies by typed operation |
| macos_helper_unexpected_response | runtime | unknown |
| macos_helper_remote_failure | varies by typed stage | varies by typed stage |
| macos_helper_recovery_owned | cleanup | cleanup |
| windows_setup_program_data_unavailable | setup | prepare |
| windows_setup_current_user_sid | setup | prepare |
| windows_setup_maintenance_file | setup | prepare |
| windows_setup_maintenance_conflict | setup | prepare |
| windows_setup_maintenance_invalid | configuration | config_load |
| windows_setup_missing | setup | prepare |
| windows_setup_state_read | setup | prepare |
| windows_setup_state_path_unsafe | setup | prepare |
| windows_setup_state_decode | setup | prepare |
| windows_setup_version_mismatch | setup | prepare |
| windows_setup_owner_mismatch | setup | prepare |
| windows_setup_account_identity_mismatch | setup | prepare |
| windows_setup_legacy_acl | setup | prepare |
| windows_setup_verification | setup | prepare |
| windows_volume_sync_unavailable | setup | prepare |
| windows_setup_acl_missing | setup | prepare |
| windows_setup_mxc_missing | setup | prepare |
| windows_setup_project_cleanup | cleanup | cleanup |
| windows_project_unknown | cleanup | cleanup |
| windows_project_unassigned | cleanup | cleanup |
| windows_project_restore_failed | cleanup | cleanup |
| windows_project_journal_locked | cleanup | cleanup |
| windows_project_journal_invalid | cleanup | cleanup |
| windows_project_journal_io | cleanup | cleanup |
| windows_project_journal_write_failed | cleanup | cleanup |
| windows_setup_account_lookup | setup | prepare |
| windows_setup_account_verification | setup | prepare |
| windows_setup_current_executable | setup | prepare |
| windows_setup_bundled_resource_missing | setup | prepare |
| windows_setup_executable_directory_missing | setup | prepare |
| windows_setup_helper_resource_read | setup | prepare |
| windows_setup_helper_resource_unsafe | setup | prepare |
| windows_setup_request_temporary_directory | setup | prepare |
| windows_setup_request_serialize | internal | prepare |
| windows_setup_request_too_large | limit | prepare |
| windows_setup_request_write | setup | prepare |
| windows_setup_helper_launch | setup | unknown |
| windows_setup_helper_response_missing | setup | wait |
| windows_setup_response_read | setup | wait |
| windows_setup_response_too_large | limit | wait |
| windows_setup_response_decode | setup | wait |
| windows_setup_response_version_mismatch | setup | wait |
| windows_setup_helper_exit_mismatch | setup | wait |
| windows_setup_elevation_canceled | permission | authorize |
| windows_setup_active_sandboxes | cleanup | cleanup |
| windows_setup_owner_setup_conflict | setup | prepare |
| windows_setup_setup_lifecycle_active | setup | unknown |
| windows_setup_uninstall_coordination | cleanup | cleanup |
| windows_setup_uninstall_filesystem_cleanup | cleanup | cleanup |
| windows_setup_helper_failed | varies by typed stage | varies by typed stage |
| windows_elevation_current_process_token | setup | prepare |
| windows_elevation_token_elevation | setup | prepare |
| windows_elevation_token_elevation_record_truncated | setup | prepare |
| windows_elevation_shell_execute | setup | spawn |
| windows_elevation_direct_launch | setup | unknown |
| windows_elevation_missing_process_handle | setup | spawn |
| windows_elevation_wait | setup | wait |
| windows_elevation_unexpected_wait_result | setup | wait |
| windows_elevation_exit_code | setup | wait |
| windows_config_zero_default_timeout | configuration | config_load |
| windows_config_relative_state_directory | configuration | config_load |
| windows_config_relative_setup_helper | configuration | config_load |
| windows_config_relative_command_runner | configuration | config_load |
| windows_account_lookup_sid_size_query | setup | prepare |
| windows_account_lookup_sid_read | setup | prepare |
| windows_account_lookup_sid_format | setup | prepare |
| windows_account_verify_user_record_read | setup | prepare |
| windows_account_verify_not_regular_user | setup | prepare |
| windows_account_verify_disabled | setup | prepare |
| windows_account_verify_locked | setup | prepare |
| windows_account_verify_group_enumeration | setup | prepare |
| windows_account_verify_invalid_group_entry | setup | prepare |
| windows_account_verify_group_sid_lookup | setup | prepare |
| windows_account_verify_missing_managed_group | setup | prepare |
| windows_account_verify_privileged_group_membership | setup | prepare |
| windows_account_verify_unexpected_group_membership | setup | prepare |
| native_unsupported_platform | unsupported | prepare |
| native_initialization_failed | setup | prepare |
| native_resource_unavailable | setup | prepare |
| native_prepare_failed | setup | prepare |
| native_spawn_failed | launch | spawn |
| native_try_wait_failed | runtime | wait |
| native_wait_failed | runtime | wait |
| native_termination_failed | cleanup | cleanup |
| native_operation_failed | internal | unknown |
| linux_native_error | internal | unknown |
| macos_native_error | internal | unknown |
| windows_native_error | internal | unknown |
| native_error | internal | unknown |

Native platform and logical field are present when the owner identifies
them. The facade can attach profile, path, location and executable context.
The native owner may preserve an observed errno or Win32 status. The
envelope distinguishes these from NTSTATUS, HRESULT and signal namespaces;
Windows status bit patterns are unsigned. A status number alone establishes
neither a missing grant nor a rule owner. Confirmed preflight policy denials
can identify the configured resource and the decision source, but do not
guess an owning rule or suggest changing permissions.

The generic legacy codes `linux_native_error`, `macos_native_error`,
`windows_native_error` and `native_error` are fallback classifications;
they do not identify a detailed cause. The typed dynamic execution wrapper
selects a distinct fallback report code and the stage/operation at which an
unclassified error surfaced. A retained typed I/O source can supply a numeric
host status even when the failing resource is unknown. No rule, status domain
or advice is inferred from the fallback code itself.

## CLI-owned failures

| Report code | Category | Stage |
|---|---|---|
| cli_usage_error | configuration | config_load |
| cli_config_feature_required | unsupported | config_load |
| cli_missing_command | configuration | config_resolve |
| cli_invalid_options | configuration | config_resolve |
| cli_launch_rejected | configuration | config_resolve |
| cli_invalid_command | configuration | config_resolve |
| cli_invalid_workspace_root | configuration | config_resolve |
| cli_store_path_unavailable | configuration | config_resolve |
| cli_store_path_not_absolute | configuration | config_resolve |
| cli_permission_denied | policy_denied | authorize |
| cli_permission_approval_unavailable | permission | authorize |
| cli_store_confirmation_required | permission | authorize |
| cli_io_failed | internal | unknown |
| cli_schema_failed | internal | unknown |
| cli_windows_system_root_unavailable | setup | prepare |
| cli_windows_system_root_not_absolute | setup | prepare |

The Windows setup and backend-configuration owners provide detailed codes.

## Portable backend contract

| Report code | Category | Stage |
|---|---|---|
| backend_unsupported_capability | unsupported | prepare |
| backend_command_environment_mismatch | configuration | prepare |
| backend_invalid_runtime_context | composition | prepare |
| backend_environment_preparation_failed | composition | prepare |
| backend_filesystem_evaluation_failed | composition | prepare |
| backend_working_directory_denied | policy_denied | prepare |
| backend_working_directory_resolution_failed | configuration | prepare |
| backend_missing_runtime_current_directory | configuration | prepare |
| backend_network_evaluation_failed | composition | prepare |
| backend_identity_mismatch | internal | prepare |
| backend_capabilities_mismatch | internal | prepare |

Unsupported capability reports include the stable capability wire name, with
a total, exhaustive match on the public capability enum. All such reports are
applicable to the portable prepare contract on Linux, macOS and Windows; they
do not claim that a native backend advertises or enforces a capability.
Working-directory failures can carry the caller's requested path. A failed
evaluation is not itself proof of a policy denial.

## Permission domain

| Report code | Category | Stage |
|---|---|---|
| permission_invalid_capability | permission | authorize |
| permission_invalid_identity | permission | authorize |
| permission_invalid_digest | permission | authorize |
| permission_invalid_grant_id | permission | authorize |
| permission_invalid_scope | permission | authorize |
| permission_grant_exceeds_request | permission | authorize |
| permission_invalid_expiration | permission | authorize |
| permission_invalid_timeout | permission | authorize |
| permission_invalid_escalation_reason | permission | authorize |
| permission_empty_escalation | permission | authorize |
| permission_store_path_not_absolute | permission | authorize |
| permission_store_read_failed | permission | authorize |
| permission_store_invalid_format | permission | authorize |
| permission_store_unsupported_schema | unsupported | authorize |
| permission_store_lock_poisoned | internal | authorize |
| permission_store_grant_mismatch | permission | authorize |
| permission_store_non_persistent_grant | permission | authorize |
| permission_store_write_failed | permission | authorize |
| permission_store_grant_not_found | permission | authorize |
| permission_store_listing_expired | permission | authorize |
| permission_store_invalid_page_size | permission | authorize |
| permission_store_invalid_cursor | permission | authorize |
| permission_store_lock_failed | permission | authorize |
| owner_directory_path_not_absolute | permission | authorize |
| owner_directory_parent_traversal | permission | authorize |
| owner_directory_not_directory | permission | authorize |
| owner_directory_reparse_point | permission | authorize |
| owner_directory_owner_mismatch | permission | authorize |
| owner_directory_excess_access | permission | authorize |
| owner_directory_unsupported | unsupported | authorize |
| owner_directory_inspection_failed | permission | authorize |

The permission domain provides its own stable metadata and the facade
translates it into the shared report. Store failures that retain only an
underlying text message do not fabricate a native status or expose the
untrusted store contents in the report.

## Command, policy, composition, gateway and preflight

| Report code | Category | Stage |
|---|---|---|
| command_empty_program | configuration | config_resolve |
| command_program_contains_nul | configuration | config_resolve |
| command_argument_contains_nul | configuration | config_resolve |
| command_empty_working_directory | configuration | config_resolve |
| command_working_directory_contains_nul | configuration | config_resolve |
| command_working_directory_parent_traversal | configuration | config_resolve |
| command_empty_environment_name | configuration | config_resolve |
| command_environment_name_contains_equals | configuration | config_resolve |
| command_environment_name_contains_nul | configuration | config_resolve |
| command_environment_value_contains_nul | configuration | config_resolve |
| command_empty_environment_pattern | configuration | config_resolve |
| command_environment_pattern_contains_nul | configuration | config_resolve |
| command_environment_pattern_contains_equals | configuration | config_resolve |
| command_environment_base_too_permissive | configuration | config_resolve |
| policy_empty_path | configuration | config_resolve |
| policy_expected_absolute_path | configuration | config_resolve |
| policy_expected_relative_path | configuration | config_resolve |
| policy_path_contains_nul | configuration | config_resolve |
| policy_parent_traversal | configuration | config_resolve |
| policy_invalid_domain_pattern | configuration | config_resolve |
| policy_cidr_host_bits | configuration | config_resolve |
| policy_resolved_address_mismatch | configuration | config_resolve |
| policy_invalid_glob_pattern | configuration | config_resolve |
| policy_invalid_protected_path | configuration | config_resolve |
| policy_invalid_context | configuration | config_resolve |
| policy_invalid_rule | configuration | config_resolve |
| policy_invalid_local_ipc_endpoint | configuration | config_resolve |
| policy_unsupported_glob_access | unsupported | config_resolve |
| composition_invalid_requested_policy | composition | compose |
| composition_network_limits_require_proxy | composition | compose |
| composition_invalid_ceiling | composition | compose |
| composition_invalid_workspace_root | composition | compose |
| composition_invalid_path_context | composition | compose |
| composition_path_context_mismatch | composition | compose |
| composition_environment_base_too_permissive | composition | compose |
| composition_environment_application_failed | composition | compose |
| composition_enforcement_ownership_conflict | composition | compose |
| composition_external_owner_mismatch | composition | compose |
| composition_unexpected_external_owner | composition | compose |
| composition_policy_evaluation_failed | composition | compose |
| composition_workspace_root_not_granted | policy_denied | compose |
| gateway_zero_timeout | configuration | config_resolve |
| gateway_http_header_limit_too_small | configuration | config_resolve |
| gateway_limit_too_large | configuration | config_resolve |
| preflight_grant_mismatch | permission | authorize |
| preflight_grant_required | permission | authorize |
| preflight_command_mismatch | permission | authorize |
| preflight_escalation_disabled | permission | authorize |
| preflight_grant_expired | permission | authorize |
| preflight_approval_timeout | timeout | authorize |
| preflight_narrowing_failed | composition | authorize |
| preflight_partial_grant_unsupported | unsupported | authorize |
| preflight_unsupported_mode | unsupported | prepare |
| preflight_escalation_unsupported | unsupported | prepare |
| preflight_escalation_capability_unsupported | unsupported | prepare |
| preflight_platform_unsupported | unsupported | prepare |

The owners supply safe labels, operations and summaries without depending on
the report model. A configured command or policy error carries the same
detailed code as its direct portable error; the source-aware adapter adds
profile and location. Compound composition/backend-contract failures may
include up to eight classified causal summaries. The original typed Rust
sources are preserved.

## Host process access

| Report code | Category | Stage |
|---|---|---|
| process_handle_closed | runtime | unknown |
| process_runtime_state_unavailable | internal | unknown |
| process_state_unavailable | internal | unknown |
| stream_state_unavailable | internal | run |
| stream_unavailable | stream | run |
| stream_direction_unsupported | stream | run |
| stream_invalid_read_size | stream | run |
| diagnostic_log_open_failed | stream | prepare |
| stream_read_failed | stream | run |
| stream_write_failed | stream | run |

A host-side stream or handle failure does not identify a native policy denial.
The typed I/O source remains available; an observed OS status keeps its own
namespace. No stream contents are included in the report.

## Capability matrix

The [capability diagnostic matrix](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/capability-diagnostic-matrix.md) lists every
portable `BackendCapability` with its required-but-unadvertised scenario and
checked report contract. Its exhaustive fixture checks owner, facade and
CLI parity for all variants, without asserting native enforcement.

## Public operation report contracts

The rows below identify report contracts and the tests that exercise them.
Typed fixtures verify presentation semantics; an installed consumer or native
CLI smoke test additionally exercises the ordinary operation on its named
platform. Neither kind of test is a substitute for native enforcement coverage.

| Public operation | Applicable platforms | Scenario | Evidence and expected code | Test |
|---|---|---|---|---|
| Config::from_toml_reported | Linux, macOS, Windows | malformed source | parser span, invalid_toml | safe_source_excerpt_marks_location_without_exposing_values |
| Config::from_toml_reported, CLI run | Linux, macOS, Windows | unknown field close to an expected public field | redacted excerpt, optional suggestion | unknown_assignment_field_suggests_only_public_schema_names, unknown_toml_field_suggestion_matches_in_human_and_json |
| Config::from_file_reported, CLI run | Linux, macOS, Windows | malformed source file | same parsed report and file path, invalid_toml | malformed_toml_json_matches_rust_report |
| CLI run | Linux, macOS, Windows | invalid profile field | source location and field, invalid_value | configuration_error_is_rendered_with_source_context |
| Rust / CLI / binding runtime input construction | Linux, macOS, Windows | lexical path, runtime context or composition failure | owning domain code, typed source; workspace field when known | lexical_path_and_runtime_input_reports_preserve_the_owner |
| Rust / Python / JVM packaged initialization | Linux, macOS, Windows | unavailable required native package entry | setup, native_resource_unavailable; known basename, no invented OS result | packaged_native_resource_reports_identify_only_known_basename; test_missing_native_package_resource_report; missingPackagedResourceHasReportBeforeJniLoads |
| CLI argument parser | Linux, macOS, Windows | invalid arguments | usage failure, cli_usage_error; no raw arguments | usage_json_does_not_echo_raw_arguments |
| Python profile_names | Linux, macOS, Windows | malformed source | existing exception class, code, report and source marker | test_configuration_failures_are_structured |
| JVM profileNames | Linux, macOS, Windows | malformed source | existing exception class, code and report | JVM consumer typed-errors check |
| Rust native report | Linux | typed timeout value | timeout, linux_process_timed_out, original typed source | native_report_preserves_typed_classification_without_config |
| Rust dynamic execution / CLI | Linux, macOS, Windows | opaque native failure with or without typed I/O source | operation-specific native_* fallback code, known stage, actual host status when retained, unknown authorization cause/object | opaque_native_operation_reports_retain_only_observed_facts |
| Rust portable backend contract | Linux, macOS, Windows | required capability not advertised | unsupported, backend_unsupported_capability, stable capability name | every_capability_has_a_human_readable_description |
| Rust facade | Linux | typed process-start error | launch, typed errno and unknown authorization cause | typed_launch_errno_report_is_shared_without_toml |
| Rust facade | Linux | typed portable backend contract error | unsupported, backend_unsupported_capability, same owner report | portable_contract_report_survives_native_wrapper_without_toml |
| Rust native owner / facade / CLI | Linux | each top-level typed native error | corresponding Linux registry row, operation and observed typed numeric status when available | linux_classified_errors_have_named_reports; linux_extended_report_codes_have_individual_snapshots |
| Rust native owner / facade / CLI | macOS | top-level and filesystem, network, helper, profile and configuration typed errors | corresponding macOS registry row, known operation/stage and observed typed status when available | macos_typed_error_reports_match_snapshotted_contract; macos_reports_have_named_snapshots_and_typed_parity; macos_components_reports_have_named_snapshots_and_typed_parity |
| Rust native owner / facade / CLI | Windows | top-level typed native errors | corresponding Windows registry row and observed typed status when available | windows_typed_error_reports_match_snapshotted_contract; windows_reports_have_named_snapshots_and_typed_parity |
| Rust / CLI / installed Python / JVM consumer | Windows | verification reports missing setup without installing | setup, windows_setup_missing, prepare, verify_setup; no unverified authorization inference | windows_setup_reports_have_named_snapshots_and_typed_parity; test_windows_setup_verify_reports_missing_without_installing; Windows Java consumer missing-setup check |
| Rust / installed Python / JVM consumer | Linux | ordinary missing executable in the existing smoke profile | setup, linux_setup_handshake_failed, errno and typed launch cause without authorization inference | linux_missing_program_report_retains_typed_start_cause; Linux QEMU Python and JVM missing-command checks |
| Rust / installed Python / JVM consumer | macOS | program outside the allowed read paths | policy_denied, macos_program_requires_read, command.program, validate_executable, workload not created | macos_typed_error_reports_match_snapshotted_contract; test_macos_program_requires_read_has_typed_report; macOS Java consumer program read check |
| Rust native owner / facade / CLI | Windows | setup, elevation, account and configuration typed error | corresponding registry row, observed HRESULT/Win32/NetAPI/process-exit or explicitly unclassified status when supplied | windows_setup_reports_have_named_snapshots_and_typed_parity; windows_setup_components_reports_have_named_snapshots_and_typed_parity |
| Rust shared envelope | Linux, macOS, Windows | native status serialization | distinct domains and unsigned Windows bit patterns | native_fact_namespaces_and_unsigned_statuses_are_distinct |
| Process/stream adapter / Python / JVM | Linux, macOS, Windows | closed handle, unavailable stream, typed I/O failure | runtime/stream/internal code from shared ProcessAccessError; no unverified policy inference | process_access_errors_have_named_reports; standard_stream_io_preserves_status_namespace_not_policy_denial; installed consumer closed-handle checks |
| Rust / CLI permissions list | Linux, macOS, Windows | invalid page size without profile | permission, permission_store_invalid_page_size | permission_store_validation_json_matches_rust_without_toml |
| Python and JVM public store API | Linux, macOS, Windows | invalid page size without profile | existing exception type and report | test_permission_store_report_without_toml; JVM consumer store check |
| Rust / Python / JVM owner-directory verification | Linux, macOS, Windows | ordinary file instead of directory | permission, owner_directory_not_directory; existing exception class; no invented authorization cause | owner_directory_variants_have_named_reports; test_owner_directory_policy_uses_native_permissions; JVM consumer owner-directory-report check |
| Rust owner-directory verification | Linux, macOS, Windows | typed I/O failure | permission, owner_directory_inspection_failed; errno or Win32 in its original namespace | owner_directory_native_io_namespaces_have_named_reports |
| Rust / CLI Windows standard stream preparation | Windows | typed stream preparation error | stream, corresponding windows_stream_* registry row; known standard stream, optional Win32 status | windows_standard_stream_reports_have_named_snapshots_and_typed_parity |
| CLI run | Linux, macOS, Windows | no interactive approval and no grant | permission, cli_permission_approval_unavailable; no owner decision, workload not created | noninteractive_preflight_reports_missing_approval_not_owner_denial |
| Rust / installed Python / JVM preflight runtime creation | Linux, macOS, Windows | required grant absent | permission, preflight_grant_required; no owner decision, workload not created | preflight_access_errors_have_named_reports; test_missing_preflight_grant_report_does_not_infer_owner_denial; JVM missing-preflight-grant-report |
| CLI report | Linux, macOS, Windows | typed explicit owner denial | policy_denied, cli_permission_denied; owner decision, workload not created | approval_unavailable_is_not_an_owner_denial |

## Outcome and trace contracts

Successful operations and ordinary process exits do not have error categories
or diagnostic error codes. Trace failure classification never manufactures a
native event, even when a native test exercises the underlying operation.

| Public operation | Applicable platforms | Scenario | Expected outcome / evidence | Test |
|---|---|---|---|---|
| Installed Python / JVM launch and wait | Linux, macOS, Windows | ordinary successful command | process result, exit 0 and child stdout; no error report | Python native profile launch and QEMU smoke; JVM consumer-smoke |
| Installed Python / JVM launch and wait | Linux, macOS, Windows | ordinary nonzero command exit | process result, exit 7 on Unix or 513 on Windows, not a policy failure | test_native_nonzero_exit_is_an_ordinary_process_result; Python QEMU nonzero-exit check; JVM nonzero-exit-result |
| CLI run (bundled native smoke) | Linux | ordinary nonzero exit, plain/human/JSON trace | unchanged child stdout, stderr prefix and exit 7; workload exit observation | linux_cli_starts_a_sandbox_with_its_embedded_native_helper |
| CLI binary / shared trace recorder | Windows | full-width process status | unchanged OS status bit pattern; unsigned trace exit code | binary_exit_preserves_windows_status_beyond_eight_bits; windows_workload_exit_keeps_the_unsigned_status_in_both_formats |
| JVM launch | Linux, macOS, Windows | concurrent ordinary commands | each process returns its own result | installed JVM concurrent-instances check |
| Shared trace recorder | Linux, macOS, Windows | concurrent recorders | distinct execution IDs and sequences | parallel_recorders_have_separate_sequences |
| Dynamic public launch / CLI | Linux, macOS, Windows | prepare, spawn and combined launch lifecycle | each observed step runs once; a failing prepare does not start spawn; original typed failure retained | dynamic_launch_trace_observes_each_public_step_once |
| CLI trace sink | Linux, macOS, Windows | unwritable stderr | original successful or failed command outcome and stdout unchanged | unwritable_trace_stderr_preserves_cli_result |
| Shared trace recorder | Linux, macOS, Windows | trace budget exhausted | explicit truncation and dropped count | counts_and_bytes_are_independently_bounded |
| Shared report | Linux, macOS, Windows | multiple independent failures, including repeats | primary preserved and ordered related reports; bounded omitted counts | multiple_failures_preserve_primary_and_independent_repetitions (typed envelope fixture, not native cleanup evidence) |
| Rust dynamic execution / CLI | Linux, macOS, Windows | independently returned typed failures | primary source chain retained; separate typed secondary errors and bounded report entries | typed_execution_errors_preserve_primary_and_related_sources (typed fixture, not native cleanup evidence) |
| CLI trace / shared recorder | Linux, macOS, Windows | native operation collector unavailable | explicit unavailable state; no fabricated events, rule, owner or advice | trace_success_preserves_schema_output_and_status; observation_preserves_original_result_and_does_not_repeat_the_action |

The `diagnostic_reports` CLI integration suite has individually named human
and JSON report snapshots for every portable backend-contract and store error variant, every command, policy, composition, permission,
preflight, config and gateway-configuration variant, and the expressly
classified Linux, macOS and Windows cases. The
macOS/Windows expected wire contracts are checked on every host; the
OS-guarded typed-error comparison checks the actual owner and CLI on its
corresponding host. They are typed fixtures, not launched workloads.

The Linux, macOS and Windows top-level errors have explicit exhaustive
classification, with portable contract wrappers delegating to their owner.
The native matches use no wildcard, so additions require a classification
decision. The snapshot helper checks registered category and stage for each
real report and separately checks the registered category of its causal
summaries. Further nested native causes still require detailed classification
and fixtures where appropriate. This contract table does not stand in for
native operation/capability acceptance: lifecycle observations do not establish
native denial attribution, and the related-report fixture is not evidence of an
actual secondary native cleanup failure.
