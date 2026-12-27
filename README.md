# Cageforge

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

## Start with the CLI

[Install the CLI](https://github.com/m62624/cageforge/blob/main/INSTALL.md) for your system.
Each `run` starts a separate `OneShot` sandbox. On Windows, run `cageforge-cli doctor`. ACL and the MXC proxy require setup.
See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
Open a terminal in a new, empty directory.
Leave `CAGEFORGE_CONFIG` unset for these examples.

```sh
cageforge-cli doctor
cageforge-cli explain --read .
```

`doctor` checks your computer without installing anything. On Linux and macOS,
if the helper cache is empty, run `cageforge-cli helpers embedded` and repeat
the check. A normal first launch can also prepare these files offline.
`explain` shows the permissions without starting a program.
The default policy reads standard system files and blocks network access.
Use `--read .` to read the launch directory. Use `--read-write .` to edit it.
The program receives no project access from its arguments.

Find the line number of an error in a log.
The first command creates a sample file. Skip it if you already have a `job.log` file.
The second command runs the search tool in the sandbox.

<details>
<summary>Linux — find a line in a log</summary>

```sh
printf 'start\nerror: missing input\nstop\n' > job.log
cageforge-cli run --read . -- /usr/bin/grep -n error job.log
```

</details>

<details>
<summary>macOS — find a line in a log</summary>

```sh
printf 'start\nerror: missing input\nstop\n' > job.log
cageforge-cli run --read . -- /usr/bin/grep -n error job.log
```

</details>

<details>
<summary>Windows — find a line in a log with PowerShell</summary>

Use this example only if you accept the Windows access rules for named pipes.
The sandbox account can use pipes that allow access to its token.

```powershell
'start', 'error: missing input', 'stop' | Set-Content job.log -Encoding ascii
cageforge-cli run --read . --windows-os-pipes -- "$env:SystemRoot\System32\findstr.exe" /n error job.log
```

</details>

Cageforge runs the program after `--`. For the sample file, expect `2:error: missing input`.

## Choose the next step

| Task | Guide |
| --- | --- |
| Write an output file or make an HTTPS request | [CLI examples by system](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) |
| Run the same search from a file | [TOML guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log) and [sample profiles](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md) |
| Control access to local services | [Sockets and named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md) |
| Ask for approval before launch | [Permission requests](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#preflight-approval-and-the-permission-request) |
| Find the cause of a failed command | [Diagnostic reports](https://docs.rs/cageforge-cli/latest/cageforge_cli/#diagnostic-reports) |
| Check file access and blocked connections on Windows | [Set up Windows auditing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#windows-diagnostic-auditing) |

## Use a library

Use the [cageforge](https://crates.io/crates/cageforge) Rust crate to run commands from your application.
Use `one_shot()` for a single command. The crate selects the native backend.
[Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
[Start a session](https://docs.rs/cageforge/latest/cageforge/#run-a-command) to run several commands with the same permissions.
For other languages, see the [Python](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md)
and [Java or Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md) guides.

<details>
<summary>Find a Rust crate by task</summary>

| Task | Crate |
| --- | --- |
| Run a program from a terminal | [cageforge-cli](https://crates.io/crates/cageforge-cli) |
| Read a TOML file | [cageforge-config](https://crates.io/crates/cageforge-config) |
| Set arguments, streams and time limits | [cageforge-command](https://crates.io/crates/cageforge-command) |
| Compare native paths | [cageforge-path](https://crates.io/crates/cageforge-path) |
| Define access and apply host limits | [cageforge-policy](https://crates.io/crates/cageforge-policy) and [cageforge-policy-compose](https://crates.io/crates/cageforge-policy-compose) |
| Review and store grants | [cageforge-permissions](https://crates.io/crates/cageforge-permissions) |
| Prepare a request for a backend | [cageforge-backend-api](https://crates.io/crates/cageforge-backend-api) |
| Check outbound connections | [cageforge-network-proxy](https://crates.io/crates/cageforge-network-proxy) |
| Use a native backend directly | [cageforge-linux](https://crates.io/crates/cageforge-linux), [cageforge-macos](https://crates.io/crates/cageforge-macos) or [cageforge-windows](https://crates.io/crates/cageforge-windows) |
| Build Bubblewrap for Linux | [cageforge-bwrap](https://crates.io/crates/cageforge-bwrap) |

</details>

For local development, see [Build from a Git checkout](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout).

## How it works

Cageforge checks the [requested permissions](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#composition-contract) against the limits set by the host.
Before [launch](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#execution), the backend checks that it can enforce the result.

- **Linux** uses [namespaces and mounts](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#filesystem) to control which files the program sees.
  [Seccomp](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#helper-and-hardening) limits system calls.
- **macOS** applies a [Seatbelt profile](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#host-and-policy) to each command.
  A [`launchd` service](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#process-ownership) tracks its processes.
- **Windows** uses Microsoft MXC when available. The ACL backend uses a dedicated account, a [restricted token and a Job Object](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
  [Network access](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#network-lowering) and [named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) have separate rules.

## Isolation and licenses

If the system cannot enforce a required restriction, Cageforge refuses to start the program.

Cageforge uses the [Apache-2.0 license](https://github.com/m62624/cageforge/blob/main/LICENSE).
Bubblewrap retains its [LGPL-2.1-or-later license](https://github.com/m62624/cageforge/blob/main/licenses/bubblewrap-COPYING).
The [upstream record](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) describes the review of the OpenAI Codex sandbox.
See the [charter](https://github.com/m62624/cageforge/blob/main/specs/0001-project-charter-and-licensing.md#licensing-policy),
[NOTICE](https://github.com/m62624/cageforge/blob/main/NOTICE) and [third-party notices](https://github.com/m62624/cageforge/blob/main/THIRD_PARTY_NOTICES.md).
