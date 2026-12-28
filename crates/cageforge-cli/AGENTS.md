# CLI

Read the root instructions and Specifications 0009, 0018, 0019, 0025 and 0026. Follow
the Windows compatibility contract in 0016 for Windows-specific options.

- Keep `main` as a call to `cageforge_cli::run_process()`. Keep command handling
  testable. Use the facade for policy, path resolution, approval, launch and cleanup.
- Preserve explicit argv after `--`. Never add a shell or launch outside the sandbox.
  Use the native target and validate the selected engine.
- Keep configuration selection explicit. Honor `--config`, the documented environment
  option, `--profile` and `default_profile`. Never select the first profile by accident
  or infer a grant from the command.
- Keep `check` free of target execution. Use `explain` to show profile selection, path
  base and effective restrictions. Use `run` for one approved command. Never turn a
  successful check into a grant.
- Render typed library errors at the CLI boundary. Show a concise next action for the
  actual conflict. Keep CLI commands out of library exceptions. Do not expose secrets.
- Use the same `WindowsSetup` as the bindings for ACL maintenance. Keep inspections
  read-only, including when settings are missing or invalid. Leave migration,
  scheduling and cleanup coordination to the backend. Apply only explicit edits
  to the settings just read. Report a conflict instead of retrying over another edit.
- Update help, the offline manual and examples together. Test exit codes, output
  streams, snapshots and real behavior for allowed, denied and unsupported cases. Cover
  user-visible warning controls.
