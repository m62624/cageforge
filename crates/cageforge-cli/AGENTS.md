# cageforge-cli

## Ownership

Read the root instructions and Specifications 0009, 0018, 0019, 0025 and 0026. Follow
the Windows compatibility contract in 0016 for Windows-specific options.

- Keep `main` as a call to `cageforge_cli::run_process()`. Keep command handling
  testable. Use the facade for policy, path resolution, approval, launch and cleanup.
- Own Clap parsing, source selection, shell-facing I/O, exit codes, action hints,
  help and the offline manual. Group files under `src/` by task. Share common
  logic and keep OS handlers in the relevant task's modules.

## Boundaries

- Gate platform modules, imports, calls, error variants and hints with
  `#[cfg(target_os = "...")]`. Enumerate Linux and macOS for shared Unix code.
  Respect Cargo features and the compilation target. Neither `cfg!()` nor a runtime
  branch excludes foreign code. Tests must preserve the same target guards.
  Keep portable profiles and schemas readable on every target.
- Get engine compatibility from the facade. Do not compose a second policy,
  grant access independently or modify ACLs directly.
- Preserve explicit argv after `--`. Never add a shell or launch outside the sandbox.
  Use the native target and validate the selected engine.
- Keep configuration selection explicit. Honor `--config`, the documented environment
  option, `--profile` and `default_profile`. Select profiles only in the chosen file.
  Never select the first profile by accident or infer a grant from the command.
  Derive Clap choices, help, manual entries and raw TOML exports from
  `cageforge::CONFIG_TEMPLATES` in every build. Never duplicate the list in an enum.
  Keep example lookup independent of policy selection and the `config` feature.
- Keep `check` free of target execution. Use `explain` to show profile selection, path
  base and effective restrictions. Use `run` for one approved command. Never turn a
  successful check into a grant.
- Render typed library errors at the CLI boundary. Show a concise next action for the
  actual conflict. Keep CLI commands out of library exceptions. Do not expose secrets.
- Use the same `WindowsSetup` as the bindings for ACL maintenance. Keep inspections
  read-only, including when settings are missing or invalid. Leave migration,
  scheduling and cleanup coordination to the backend. Apply only explicit edits
  to the settings just read. Report a conflict instead of retrying over another edit.

## Verification

- Test source conflicts, `doctor`, `explain`, `check`, `run`, JSON and a positive
  control for each rejected launch. Check real CLI behavior and snapshots on
  the corresponding host. In CI check the active Cargo graph for the target and
  exercise platform guards with a negative fixture. Word searches or strings
  in an optimized binary cannot establish which handlers compile.
- Update help, the offline manual and examples together. Test exit codes, output
  streams, snapshots and real behavior for allowed, denied and unsupported cases. Cover
  user-visible warning controls.

Related specifications [0009](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md) · [0016](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md) · [0018](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md) · [0019](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md) · [0025](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md) · [0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md).
