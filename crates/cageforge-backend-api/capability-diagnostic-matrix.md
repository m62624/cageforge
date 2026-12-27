# Capability diagnostic contract matrix

For a rejected capability, check the [reported code](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/diagnostic-codes.md#native-reports)
and the capability that the selected backend reported.

This matrix describes the **portable capability negotiation** step of
`BackendRequest::prepare_for` on Linux, macOS and Windows. It is not an
inventory of native mechanisms or proof of native authorization. Each row
applies conditionally on the selected backend's advertised capability set.

For every capability, a required but unadvertised capability produces a
classified `UnsupportedCapability` result before native execution. The
report identifies only the capability and preparation stage; it must not
claim an observed OS event or a confirmed policy denial. An advertised
capability passes this particular negotiation check, but does not establish
that a later native operation succeeded. External ownership likewise is
not evidence of enforcement by the local backend.

The fixture `capability_diagnostic_matrix_is_exhaustive` checks the
classification, portable resource name, absence of invented native facts,
facade/CLI parity, and one named report snapshot per row. The exhaustive
match in the test requires a new row for new enum variants. See the
[public operation and outcome contracts](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/diagnostic-codes.md#public-operation-report-contracts)
for report and ordinary lifecycle scenarios. Native acceptance of operations
remains a separate gate; these fixtures do not execute a workload.

| Capability (wire name) | Public preparation domain | Platforms at portable boundary | Scenario | Category / code | Evidence | Test |
|---|---|---|---|---|---|---|
| `command_execution` | Command execution | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `working_directory` | Working directory | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `stdio_inherit` | Standard streams | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `stdio_null` | Standard streams | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `stdio_pipe` | Standard streams | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `timeout_backend_default` | Timeout policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `timeout_limit` | Timeout policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `timeout_disabled` | Timeout policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_restricted` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_unrestricted` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_external` | External filesystem ownership | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_executable_mapping` | Executable roots | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_absolute_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_workspace_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_root_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_runtime_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_tmpdir_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_conventional_temporary_scopes` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_globs` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_glob_scan_depth` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_read_only_subpaths` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_missing_path_behavior` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `filesystem_protected_paths` | Filesystem policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_disabled` | Network policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_enabled` | Network policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_external` | External network ownership | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_domain_rules` | Network policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_local_address_restrictions` | Network policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_resolved_targets` | Network policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_local_ipc_isolation` | Local IPC policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_local_ipc_rules` | Local IPC policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_local_ipc_deny_rules` | Local IPC policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_windows_named_pipe_rules` | Local IPC policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `network_windows_named_pipe_os_policy` | Local IPC policy | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `environment_all` | Environment | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `environment_core` | Environment | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `environment_none` | Environment | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `environment_filters` | Environment | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
| `environment_overrides` | Environment | Linux / macOS / Windows | required capability not advertised | unsupported / `backend_unsupported_capability` | typed capability, prepare stage | `capability_diagnostic_matrix_is_exhaustive` |
