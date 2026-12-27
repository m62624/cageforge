# Cageforge

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

Cageforge runs programs on Linux, macOS and Windows under access rules you set.
An AI agent or a local automation tool can use it to limit which files a command
can read or change and which servers it can reach.

Commands use tools and libraries on your computer. The operating system restricts
the program and its child processes. Cageforge does not start a virtual machine.
Changes to files you let a program write remain after it exits.

## Start with the CLI

[Install the CLI](https://github.com/m62624/cageforge/blob/main/INSTALL.md).
Use a new, empty directory for this test. Leave `CAGEFORGE_CONFIG` unset.

```sh
cageforge-cli doctor
cageforge-cli explain --read .
```

`doctor` checks your computer without installing anything. On Windows, check the
[selected backend](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility).
ACL and MXC Proxy require [setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
On Linux and macOS, a first launch can prepare missing helpers offline.
Use `cageforge-cli helpers embedded` to prepare them in advance.

`explain` previews the policy. The default allows reads of standard system files
and blocks IP connections. `--read .` adds read access to the entire current
directory. Passing a file name to a program grants no access by itself.
A tool can fail if its libraries, settings or environment variables are
unavailable. A rule cannot override a restriction that the system enforces.

Save these lines as `job.log` outside the sandbox. Use ASCII or UTF-8 without a
byte order mark. Keep existing files intact.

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

Expect `2:ready` and exit code 0. The program after `--` found the text on line 2.
Each `run` starts a separate `OneShot` sandbox.

**Check a denial.** Save the same lines in a new file named `private.log`.
Repeat the search with that file. Then add `--deny private.log` before `--`.
Expect a nonzero exit code and no matching line. The first search confirms
that the file contains the text. A search without a match can also return a nonzero code.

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
A tool that runs on the host can still need access to a library, a path or an environment variable.
Before [launch](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#execution), the backend checks that it can enforce the result.

- **Linux** uses [namespaces and mounts](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#filesystem) to control which files the program sees.
  [Seccomp](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#helper-and-hardening) limits system calls.
- **macOS** applies a [Seatbelt profile](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#host-and-policy) to each command.
  A [`launchd` service](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md#process-ownership) tracks its processes.
- **Windows** uses Microsoft MXC when available. [ACL](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can take longer to prepare large trees. It uses a dedicated account, a [restricted token and a Job Object](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#launch-and-process-ownership).
  [Network access](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#network-lowering) and [named pipes](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy) have separate rules.

## Isolation and licenses

If the system cannot enforce a required restriction, Cageforge refuses to start the program.

Cageforge uses the [Apache-2.0 license](https://github.com/m62624/cageforge/blob/main/LICENSE).
Bubblewrap retains its [LGPL-2.1-or-later license](https://github.com/m62624/cageforge/blob/main/licenses/bubblewrap-COPYING).
The [upstream record](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) describes the review of the OpenAI Codex sandbox.
See the [charter](https://github.com/m62624/cageforge/blob/main/specs/0001-project-charter-and-licensing.md#licensing-policy),
[NOTICE](https://github.com/m62624/cageforge/blob/main/NOTICE) and [third-party notices](https://github.com/m62624/cageforge/blob/main/THIRD_PARTY_NOTICES.md).
