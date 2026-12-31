# Cageforge

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine. Programs can use installed tools
and libraries within the permissions you grant. Changes to writable files
persist after the program exits.

## Start with the CLI

[Install the CLI](https://github.com/m62624/cageforge/blob/main/INSTALL.md).
Open a terminal in an empty directory. This example assumes `CAGEFORGE_CONFIG` is unset.

```sh
cageforge-cli doctor
cageforge-cli explain --read .
```

`doctor` checks your computer without installing anything. On Windows, check the
[selected backend](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
ACL and MXC Proxy require [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
On Linux and macOS, a first launch can prepare missing helpers offline.
Use `cageforge-cli helpers embedded` to prepare them in advance.

`explain` previews the access rules. By default, commands can read standard
system files but have no network access. `--read .` lets them read the whole
current directory. Passing a file name alone grants no access.

Create `job.log` with these three lines.

```text
start
ready
done
```

**Linux and macOS**

```sh
cageforge-cli run --read . -- /usr/bin/grep -n ready job.log
```

**Windows PowerShell**

Use `--windows-os-pipes` only if you accept Windows access rules for
[named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy).

```powershell
cageforge-cli run --read . --windows-os-pipes -- "$env:SystemRoot\System32\findstr.exe" /n ready job.log
```

The command prints `2:ready` and exits with code 0. The `2` is the line number.
Each `run` starts a separate `OneShot` sandbox.
Run `cageforge-cli manual examples` to choose a [TOML example](https://docs.rs/cageforge-cli/latest/cageforge_cli/#start-from-an-offline-example)
you can save and edit. Rust, Python and Java/Kotlin expose the same
[TOML documents](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples).
Use `--profile NAME` to select a profile in a file.

**Block access to one file.** Copy `job.log` to `private.log` and search the copy.
Once you see `2:ready`, repeat the search with `--deny private.log` before `--`.
The same search now fails because the command cannot read the file.

**Limit network access.** Run `cageforge-cli manual examples network-cidr` to print
a policy that allows port 443 on a [subnet with one exception](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules).

## Use a library

Start a `Session` for several commands that share a policy. Use `OneShot` for a
single command. Your application chooses the program and reviews permission requests.
Check a new policy on test data first.

| Task | Guide |
| --- | --- |
| Embed Cageforge in Rust | [First session](https://docs.rs/cageforge/latest/cageforge/#run-a-command) · [Runnable examples](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/README.md) |
| Run commands from Python | [Python package and examples](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md) |
| Use Java or Kotlin | [JVM package and examples](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md) |
| Reuse a policy | [Run the search from TOML](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log) · [Profiles by task](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md) |
| Write a file or allow HTTPS | [CLI examples by system](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) |
| Review a request or diagnose a failure | [Approvals](https://docs.rs/cageforge-cli/latest/cageforge_cli/#manage-approvals) · [Diagnostic reports](https://docs.rs/cageforge-cli/latest/cageforge_cli/#diagnostic-reports) |

<details>
<summary>Find a Rust crate by task</summary>

| Task | Crate |
| --- | --- |
| Run commands from Rust | [cageforge](https://crates.io/crates/cageforge) |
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

See the [specifications by task](https://github.com/m62624/cageforge/blob/main/specs/README.md).
For local development, see [Build from a Git checkout](https://github.com/m62624/cageforge/blob/main/ci/README.md#build-from-a-git-checkout).

## How it works

Cageforge checks the [requested permissions](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#composition-contract) against the limits set by the host.
A tool can fail if it cannot read a library, a file or an environment variable it needs.
A sandbox rule cannot override a restriction on your computer.
Before [launch](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#execution), the backend checks that it can enforce the result.

- **Linux** uses [namespaces and mounts](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#filesystem) to control which files the program sees.
  [Seccomp](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#helper-and-hardening) limits system calls.
- **macOS** applies a [Seatbelt profile](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#host-and-policy) to each command.
  A [`launchd` service](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#process-ownership) tracks its processes.
- **Windows** uses Microsoft MXC on [supported Windows 11 builds](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements). [ACL](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can take longer to prepare large trees. It uses a dedicated account, a [restricted token and a Job Object](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
  [Network access](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#network-lowering) and [named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) have separate rules.

## Isolation and licenses

If the system cannot enforce a required restriction, Cageforge refuses to start the program.

Cageforge uses the [Apache-2.0 license](https://github.com/m62624/cageforge/blob/main/LICENSE).
Bubblewrap retains its [LGPL-2.1-or-later license](https://github.com/m62624/cageforge/blob/main/licenses/bubblewrap-COPYING).
The [upstream record](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) describes the review of the OpenAI Codex sandbox.
See the [charter](https://github.com/m62624/cageforge/blob/main/specs/0001-project-charter-and-licensing.md#licensing-policy),
[NOTICE](https://github.com/m62624/cageforge/blob/main/NOTICE) and [third-party notices](https://github.com/m62624/cageforge/blob/main/THIRD_PARTY_NOTICES.md).
