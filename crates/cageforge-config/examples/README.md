# Cageforge TOML examples

> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

Choose the example for the command you want to run. Copy the linked smoke profile outside a disposable workspace. From inside the workspace, run the installed CLI with the path to that copy. The command asks for preflight approval unless you pass `--approve`.

| Profile | Command | Output |
|---|---|---|
| [Linux](runnable/linux/smoke.toml) | `cageforge-cli run --approve --config ../smoke.toml` | `cageforge-linux-smoke` |
| [macOS](runnable/macos/smoke.toml) | `cageforge-cli run --approve --config ../smoke.toml` | `cageforge-macos-smoke` |
| [Windows](runnable/windows/smoke.toml) | `cageforge-cli run --approve --config ../smoke.toml` | `cageforge-windows-smoke` |

Windows requires a one-time `cageforge-cli setup install`. Each smoke profile grants read access to the platform runtime and write access to the workspace, with IP networking disabled. For source builds, see the [setup commands for each OS](CONFIGURATION_GUIDE.md#first-launch-and-local-ipc).

## Choose a policy

Use `cageforge-cli run --config FILE -- PROGRAM ARG...` to supply a command. Workspace declarations are relative to the directory where you start the CLI. Replace example installation paths, workspace directories, servers and socket names with the ones your command actually uses.

| Example | What to try |
|---|---|
| [Read-only workspace](minimal-policy.toml) | Read a workspace file and try writing it. The original contents should survive. |
| [Writable development workspace](workspace-development.toml) | Declare your workspace directories, create the `project` working directory, and run a build with a timeout. Grant the toolchain installation separately if needed. |
| [Additional runtime paths](additional-runtime-paths.toml) | Grant read access to one host configuration file or installation. The macOS overlay also permits executable mapping in the runtime directory. |
| [Trusted Git metadata writer](trusted-metadata-write.toml) | Write metadata under `.git` in a disposable workspace while keeping `.cargo` and `.env` protected. |
| [Environment order](environment-order.toml) | Inspect `OVERRIDE` in the child. It has value `explicit`. Inherited token variables are filtered out. Supply your own environment-printing command. |
| [Profile inheritance](profile-inheritance.toml) | Select `base` or `ci` with `--profile`. The child changes workspace access, environment filters and destinations. |
| [Persistent approval](permission-preflight.toml) | Replace the site configuration path. Approve once with `--approve --permission-store PATH`, then repeat the same command and profile using the same store. |
| [Session approval](permission-session.toml) | Approve the request in memory. A new CLI process asks again. |
| [Approval inheritance](permission-inheritance.toml) | Compare the persistent parent with its session-scoped child. The Windows child explicitly disables preflight approval. |
| [On-demand approval](permission-on-demand.toml) | Use a Rust, Python or JVM host to request an additional permission and launch with the returned grant. The standalone CLI supports static preflight approval. [Host flow](CONFIGURATION_GUIDE.md#requesting-additional-access-for-a-new-sandbox) |
| [Direct network](direct-network.toml) | Give a process unrestricted outbound network access, including localhost, while the workspace remains read-only. Local sockets are enabled. |
| [Restricted gateway](network-gateway.toml) | Select `restricted-network` for domain restrictions and gateway limits, or `local-tools` for localhost port 8080 and ports 9000–9010 except 9005. The latter profile illustrates network rules; supply the filesystem policy and command for your client. |
| [Git clone and Cargo build](build.toml) | Put the policy outside a disposable build directory. Grant the Git and Rust installations and select your HTTPS destinations. [Build walkthrough](https://github.com/m62624/cageforge#clone-and-build-in-a-sandbox) |
| [Local IPC with IP disabled](local-ipc-platforms.toml) | Select one pathname socket on Linux or macOS. On Windows the server's pipe ACL and the sandbox token determine access. |

### Linux

Start with the [Linux smoke profile](runnable/linux/smoke.toml). An offline command that connects to a named Unix socket requires Landlock ABI 9, and its socket must be visible in the sandbox. The [Unix target reference](platform-targets-unix.toml) includes absolute paths, workspace paths, globs and a socket for a site that supplies those resources.

### macOS

Start with the [macOS smoke profile](runnable/macos/smoke.toml). For a Mach-O program outside the system runtime, the [runtime executable example](runnable/macos/runtime-executable.toml) grants read access and executable mapping for the same directory. Replace the placeholder with the installed executable and its runtime. The [Unix target reference](platform-targets-unix.toml) also applies to macOS.

### Windows

Start with the [Windows smoke profile](runnable/windows/smoke.toml). The runnable Windows profiles explicitly select `windows_named_pipe_mode = "os_policy"`: a child can use pipes allowed by its token and each server's ACL. The [Windows target reference](platform-targets-windows.toml) deliberately retains strict IPC and drive-qualified paths. Its TOML resolves, but a native launch must refuse the unsupported isolation requirement.

For IP networking, the [Direct](direct-network.toml) and [restricted build](build.toml) examples explicitly enable OS-managed pathname sockets. Check the [Windows build and PSEC requirements](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/README.md#windows-builds-for-network-access) before choosing either profile. Offline file access can run without PSEC.

## Field reference

The [configuration guide](CONFIGURATION_GUIDE.md) explains selectors, approval and platform overlays. Run `cageforge-cli schema` for the full structural schema. Native support also depends on the combination of requested permissions and the host's capabilities.
