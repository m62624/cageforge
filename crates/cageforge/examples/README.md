# Rust examples

Use these programs to try the [cageforge](https://crates.io/crates/cageforge) API in a source checkout.
To use the published crate, start with the [Rust guide](https://docs.rs/cageforge/latest/cageforge/#run-a-command).

## Run the first example

1. From the repository root, [prepare the native helpers](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout).
2. On Windows, check [which backend needs setup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-setup-selection).
   The launch examples allow Windows to control access to named pipes.
3. Run the session example.

```sh
cargo run --locked --quiet -p cageforge --example session
```

The example creates a temporary project and a report.
It runs a copy of itself as the reader. Expect `Read 1: passed` and `Read 2: passed`.
Both commands share the session's read permission.

To see the boundary, run `permission_launch` next. The reader can open the
report only for the approved command. Then try `permission_session` to see
how `apply()` changes access for later commands.

## Choose a task

Replace `session` in the command above with an example name.
Use the default Cargo features and no arguments unless the table specifies them.
All examples support Linux, macOS and Windows. On Windows, launch examples use Auto unless specified.
**Silent** means no output from the program and exit code 0.

| Example | Task and requirements | Expected result |
| --- | --- | --- |
| [session](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session.rs) | Run two commands with one read rule. | Both lines end in `passed`. |
| [reusable_command](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/reusable_command.rs) | Bind a `CommandRequest` to two sessions and close the first. | Silent. Only the second plan can run. |
| [session_preflight](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session_preflight.rs) | Check the command, then type `yes` to [approve it once](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes). | Prints `Report read` on approval or `Skipped` otherwise. |
| [session_lifecycle](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session_lifecycle.rs) | Poll a running child and stop the session. | Silent. The first reader exits normally. The second reports `Terminated`. |
| [one_shot](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/one_shot.rs) | Grant read access to a session, then start a separate command. | The session reads the report. OneShot prints `read denied`. |
| [command_options](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/command_options.rs) | Set the directory, environment, streams and timeout for one command. | Silent. The next command uses the session defaults. |
| [profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/profile.rs) | Enable `config`. Pass a TOML file and an optional profile name. | Prints the program, network route and policy without running the command. |
| [permission_launch](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_launch.rs) | Approve a read for one command. | The same read fails before and after the approved command. |
| [permission_session](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_session.rs) | Change access while a reader waits. Windows requires ACL. | New commands lose write access, then read access. The first reader still reads the report. |
| [permission_ceiling](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_ceiling.rs) | Reuse [file and network limits](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) in two sandboxes. | Silent. Both can request read access. Both reject a write request. |
| [network](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs) | Use system `curl` with two local HTTP services. On Windows, prepare Proxy and optionally pass `acl` or `mxc`. | Silent. Close a port, approve a new request, then reopen it with `apply()`. With `config`, also switch a TOML profile from Direct to Proxy and keep the inherited timeout. |
| [network_limits](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network_limits.rs) | Interrupt a download and reuse its slot. Approve a larger shared [session budget](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#session-network-limits) while a download is running. Use the same Windows setup as above. | The first session uses 24 bytes and the second uses 8. |
| [helpers](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/helpers.rs) | Pass an absolute directory outside the project. This writes missing helpers there. | Prints the version, paths and checksums. A second run reuses verified files. |
| [embedded_gateway](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/embedded_gateway.rs) | Set DNS and connection timeouts on the native configuration. | Silent. The plan uses the selected proxy settings. No connection is made. |
| [embedded_runtime](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/embedded_runtime.rs) | Supply the host's path context, limits and environment without TOML. | Silent. The plan contains `MODE`. A different workspace fails validation. |

For `profile`, pass the file after `--`. This command selects the `errors` profile in
[log.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml)
and prints `Network Offline`. Omit `errors` to use the default profile.

```sh
cargo run --locked --quiet -p cageforge --features config --example profile -- crates/cageforge-config/examples/log.toml errors
```

For `helpers`, use `--example helpers -- PATH`. Replace `PATH` with the absolute path of an empty test directory.
Keep the files for the second run. See [helper management](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md#managing-helpers) for removal.

## Find the Rust API

- Check a [launch plan](https://docs.rs/cageforge/latest/cageforge/struct.LaunchPlan.html) and its effective policy before starting a program.
- Set arguments, streams and time limits on a [command](https://docs.rs/cageforge/latest/cageforge/struct.Command.html).
  Use the [child methods](https://docs.rs/cageforge/latest/cageforge/trait.SandboxChild.html) to read, wait or stop it.
- Review or narrow a [launch request](https://docs.rs/cageforge/latest/cageforge/struct.LaunchRequest.html)
  or [session request](https://docs.rs/cageforge/latest/cageforge/struct.SessionRequest.html) before approval. Check its expiry.
- For [persistent grants](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application),
  use a [permission store](https://docs.rs/cageforge/latest/cageforge/struct.PermissionStore.html) outside the sandbox's writable paths.
- Inspect a [run error](https://docs.rs/cageforge/latest/cageforge/enum.RunError.html) or record events in a
  [trace journal](https://docs.rs/cageforge/latest/cageforge/struct.TraceJournal.html).
