# Cageforge TOML examples

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

For a starting policy, choose a [shared TOML example](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples).
The files below demonstrate additional settings and can be loaded by path.

Start with [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml) and the
[sample log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
On Windows, use the profile only if you accept Windows permissions for named pipes.
Run `cageforge-cli run --config search.toml` and expect `2:ready`.
For a different task, check the inputs in the tables. If a profile omits the
program, supply it after `--`.
Replace sample paths and server names before you run it. Resolve relative paths
from the directory containing the selected TOML file.

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for file permissions, private temp and network modes.

## Files and programs

| Example | What to change or check |
| --- | --- |
| [Closed input](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/log.toml) | Supply a log with a line containing `error`. This variant selects ACL on Windows to close stdin. |
| [Command options](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/command-options.toml) | Read `app/job.log` with a ten-second limit and closed stdin. |
| [Environment limit](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/environment-limits.toml) | Set `LANG` and exclude `DEMO_PRIVATE` even after a request. |
| [Read-only workspace](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/minimal-policy.toml) | Supply your program after `--`. Check that it can read the input and cannot change it. |
| [Private temp](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/private-temp.toml) | Read one input. Write temporary output in the private directory. |
| [Development workspace](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/workspace-development.toml) | Set the workspace paths. Create `project` for the working directory. |
| [Runtime files](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/additional-runtime-paths.toml) | Give the program access to one extra file or installation directory. |
| [Git metadata](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/trusted-metadata-write.toml) | Use a disposable directory. This profile permits writes to `.git`. |
| [Environment](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/environment-order.toml) | Check that `OVERRIDE` has the value `explicit`. |
| [Profile inheritance](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/profile-inheritance.toml) | Compare the workspace rules for `base` and `ci`. |

## Approval and connections

Check the [approval modes](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes) before requesting access.
Compare [which permissions can change](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) with and without a ceiling.

| Example | When to use it |
| --- | --- |
| [Owner ceiling](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml) | Follow the [owner limit example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits) to request read access to reports. |
| [Private display](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/linux-desktop.toml) | Offer a private Linux display while keeping IP access off everywhere. |
| [Platform limits](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/ceiling-platforms.toml) | Allow the same log on three systems. Linux also limits the environment and file rules. |
| [Shared ceiling](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling-shared.toml) | Compare the writer and reviewer. Keep `app/private` closed to both. |
| [Network deny](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-deny.toml) | Check that a specific host and port stay blocked inside an allowed domain pattern. |
| [Session](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-session.toml) or [persistent approval](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-preflight.toml) | Review access before launch. Choose how long the host can reuse the grant. |
| [Approval inheritance](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-inheritance.toml) | Check how the Windows section changes a child profile. |
| [On demand](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml) | Request access for a [command or session](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#requesting-access-for-a-command-or-a-session) from a host application. |
| [Gateway](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml) | Limit destinations and ports. The local example excludes port 9005. |
| [Session limits](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-limits.toml) | [Read a local response](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#limit-traffic-in-a-session) with a limit on bytes and simultaneous connections. |
| [Windows network profiles](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/network.toml) | Compare offline, Proxy and Direct. Both `mxc-proxy` and `acl-proxy` cover child processes. |
| [Direct network](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/direct-network.toml) | Permit unrestricted IP access, including localhost. |
| [Local services](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/local-ipc-platforms.toml) | Select socket paths or Windows pipe permissions with IP disabled. |

## Build in a separate workspace

For a Linux checkout of Cageforge itself, see [building with an empty Cargo cache](https://docs.rs/cageforge-cli/latest/cageforge_cli/#build-cageforge-with-an-empty-cargo-cache).
The following template is for cloning and building a project in a new directory.

Keep [build.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/build.toml) beside an empty directory named `work`. The profile selects it for writes and for the command's working directory.
The profile allows Git metadata changes. It puts the Cargo cache in `.cargo-home`.
Review the three HTTPS destinations. Each rule permits the entire host on port 443.
Add [read access](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#additional-files-and-runtime-directories)
to the Git HTTP helper, Rust toolchain and CA bundle.
For rustup, use the actual compiler and Cargo paths.
Keep build output and temporary files in the workspace.

On Windows, replace `work` in both `path` and `working_directory` if you use another location such as `C:\build-work`.
The profile selects ACL so the Git HTTPS helper can use the restricted proxy.
Git can require access to parent directories. Check the Windows network requirements below.

## Linux

The [Linux startup profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/linux/smoke.toml) requests approval for workspace writes.
Use the [Unix reference](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/platform-targets-unix.toml) to select paths and deny patterns.

## macOS

Start with the [macOS startup profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/smoke.toml).
To [run an installed tool](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#macos-programs),
update both the program path and the read rule in
[runtime-executable.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/macos/runtime-executable.toml).

## Windows

The [Windows startup profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/windows/smoke.toml) uses ACL and Windows pipe permissions.
It permits workspace writes and blocks Unix sockets.
The [Windows path reference](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/platform-targets-windows.toml) keeps strict isolation.
It can resolve, but the backend must refuse to launch it.
Check [network requirements](https://docs.rs/cageforge-windows/latest/cageforge_windows/#windows-builds-for-network-access)
before you use a network profile.
