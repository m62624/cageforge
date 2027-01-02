# Specification 0008: Portable Command Model

`CommandRequest` describes one program, its native arguments and its execution settings.

- `from_argv` takes a nonempty sequence. The first value is the program. Empty arguments are valid.
- `with_argv` returns a new request and preserves cwd, environment, standard streams and timeout.
- Reject NUL and parent traversal at the relevant constructor. No builder interprets shell text.
- The host selects the environment base. Apply exclusions, explicit changes and then inclusions.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-command/command.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/command.rs) | Program and argument validation |
| [`cageforge-command/request.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/request.rs) | Request builders and timeout policy |
| [`cageforge-command/environment.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/environment.rs) | Environment transformations |
| [`cageforge-command/stdio.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/stdio.rs) | Stream routing |
| [`cageforge-command/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/error.rs) | Argument and environment failures |

## Program and arguments

Pass the program and its arguments after `--`. Quote each argument for your
terminal. Cageforge passes the resulting values to the program without
another round of shell expansion.

Omit the program to run the command defined in the profile. An explicit
program replaces that command and its arguments. The profile still controls
the working directory, environment and timeout.

The CLI inherits stdin, stdout and stderr on Linux, macOS and Windows.
Shell pipelines and redirection work with these defaults. A regular
`spawn` in Rust, Python, Java or Kotlin starts with closed input and
separate output and error pipes.

Set `--stdin null` to give the child end-of-file. Set `--stdout null` or
`--stderr null` to discard that output. With `pipe`, the CLI forwards
bytes through a separate channel. Approval prompts and diagnostics still
belong to the CLI. In a profile, set each stream under `command.stdio`.
A replacement command keeps those choices.

On Windows, MXC requires all three streams to inherit together or each
stream to use `null` or `pipe`. To close input and still see the output
on MXC, use `--stdin null --stdout pipe --stderr pipe`.

## Canonical model

### `CommandSpec`

An argv vector consists of one non-empty executable program and zero or more
native `OsString` arguments. The program and arguments reject NUL characters at
construction time. Shell parsing is never implicit. A caller that wants a
shell must place the shell executable and its arguments in the vector.
For Windows scripts, see [CMD and batch files](0016-windows-backend-implementation.md#cmd-and-batch-files).

### `EnvironmentSpec`

The caller chooses an `All`, `Core`, or `None` base environment and then
applies canonical wildcard filters whose actions are `Include` or `Exclude`.
The default is `Core`; callers must opt in explicitly to `All`. Set-to-empty
and removal are distinct. Variable names reject empty values, `=`, and NUL;
values and filter patterns reject NUL. `*` matches zero or more characters and
`?` matches one character.

The command crate stores the portable request only. `Core` is intentionally a
backend-defined conservative environment set because safe variables are
platform-specific. Environment variable matching is case-insensitive so the
same request has safe behavior on Windows and POSIX systems. The portable
application order is `inherit → exclude → set/remove → include`.
Debug output omits environment values, including those in owner limits and
input snapshots. Approval identity still includes the native bytes of each
command and owner assignment.

The `*`/`?` matcher is provided by the `wildmatch` crate, which is also the
matcher used by the corresponding Codex environment model; Cageforge keeps
validation and policy precedence in its own API.
`EnvironmentInput::all` and `CoreEnvironment::from_selected` validate native
variable names and values before constructing a snapshot. `EnvironmentSpec::apply_to` accepts an `EnvironmentInput` tagged with the base
map that the backend selected according to `All`, `Core`, or `None`. It rejects
an input whose tag is broader than the specification before applying any
transformation and returns the tagged result. A variable removed
by an exclude is not restored by an include; an explicit set can intentionally
restore its named variable at the later set stage. Explicit names and filter
patterns are canonicalized case-insensitively, so case variants cannot create
two logical variables. `EnvironmentPattern` uses that same canonical identity
for equality, hashing, and ordering, while `as_str()` preserves declaration
spelling for diagnostics and serialization. Canonical identity folds each
Unicode scalar independently, exactly as the matcher does, so one scalar whose
lowercase form expands cannot collide with several separately matched scalars.
Conflicting set/remove requests are rejected by the config layer. The portable
crate does not define the contents of `Core`;
each native backend supplies that platform's conservative base map before
calling `apply_to`.

`EnvironmentInput::all` and `CoreEnvironment::from_selected` apply the same
canonical namespace when collecting variables: a later case variant replaces
the earlier value before the snapshot is exposed. This prevents a backend from
receiving two platform-equivalent names through the public `variables()` map.
`EnvironmentSpec` equality follows the logical override identity rather than
the preserved spelling of an override key, so separately constructed
case-variant specifications cannot fail composition merely because of casing.

The type intentionally does not reproduce Codex's product-specific secret
patterns, environment discovery, shell profiles, or configuration compatibility
rules. It stores only generic filter intent; config parsing resolves profile
data into this canonical model rather than introducing a second launch
representation.

### `StdioSpec`

Each of stdin, stdout and stderr uses `Inherit`, `Null` or `Pipe`.
`CommandRequest::without_stdin()` selects the null device for stdin and
keeps both output modes. A later `with_stdio` call replaces all three modes.
The backend or adapter handles PTY allocation and terminal resizing.

#### Standard stream compatibility

The CLI defaults to `inherit / inherit / inherit`. A regular `spawn` in Rust,
Python, Java or Kotlin defaults to `null / pipe / pipe`. These defaults are
the same on Linux, macOS and Windows.

`inherit` uses the stream the caller already has. For example, if your shell
redirects stdout to a file or pipes it to another program, the CLI keeps
all three default modes. MXC accepts this. Setting `--stdout pipe`
alone asks Cageforge to create a separate channel and leaves stdin and stderr
inherited. MXC rejects that combination.

Apply the [CLI stream rules](0019-cageforge-cli.md#standard-input) before
checking compatibility. The table covers all 27 final combinations.

| Final modes for stdin, stdout and stderr | Combinations | Linux | macOS | ACL | MXC |
| --- | --- | --- | --- | --- | --- |
| All three use `inherit` | 1 | ✅ | ✅ | ✅ | ✅ |
| Each uses `null` or `pipe` independently | 8 | ✅ | ✅ | ✅ | ✅ |
| One or two use `inherit` and the rest use `null` or `pipe` | 18 | ✅ | ✅ | ✅ | ❌ |

For example, setting only `stdin = "null"` in the CLI leaves both outputs
inherited. On Windows that combination requires ACL.
The [Windows backend](0016-windows-backend-implementation.md#environment-and-standard-streams)
checks the selected engine without changing the requested modes. The CLI
checks before requesting or recording approval.

A standard stream in `pipe` mode connects the caller and the child.
Access to [Windows named pipes and Unix sockets](0023-local-ipc-capability.md)
has separate rules.
For windows and desktop input, see [graphical applications](#graphical-applications).

### `TimeoutPolicy`

Timeout intent has three states:

- `BackendDefault` uses the default selected by the backend or resolved
  profile;
- `Limit(Duration)` applies an explicit maximum duration;
- `Disabled` removes the automatic timeout.

Cancellation is intentionally not a fourth timeout variant. It is a separate
execution-lifecycle signal that can terminate a request regardless of its
timeout policy, matching the separation in Codex's `ExecExpiration` and native
Windows execution inputs.

### `CommandRequest`

Cloning a request shares immutable arguments and environment rules.
A [plan](0018-cageforge-facade.md#check-a-plan) can outlive the borrowed input.
Editing a copy never changes an existing plan or supplies permissions.

The request combines a command, optional native working directory, environment,
stdio routing and a `TimeoutPolicy`. Reject empty working directories, NUL
characters and parent traversal. A portable request may retain a relative
directory. The [facade](0018-cageforge-facade.md) resolves such a directory
against the bound base. A low-level caller that passes a relative directory
to [backend preparation](0011-backend-api-contract.md#preflight-behavior)
must supply an absolute runtime directory. Both paths require an effective
filesystem check. Choosing a directory grants no access.

A command builder starts with the template settings. Passing a complete
request to `plan` supplies its own arguments, directory, environment, streams
and timeout. Both forms keep the sandbox policy and owner limits. Apply
`env` and `env_remove` in call order for the same logical name, then
check the final explicit assignments against every owner. An environment
change applies only to this command. An approval for a file or destination
cannot lift an environment restriction.

## Graphical applications

Display access and network access are independent. An application can
open a window while offline. To let it reach one HTTPS destination through
the proxy, add `--net example.com:443`. The application must use the proxy.

| Capability | Linux | Windows MXC | Windows ACL |
| --- | --- | --- | --- |
| Needs `--gui` or an equivalent setting | Yes | No | No |
| Display isolation | Private Wayland or X11 display | MXC UI isolation | Private Windows desktop |
| Window visible on your desktop | Yes, in the viewer | Yes | No |
| Offline (default) | ✅ | ✅ | ✅ |
| Proxy | ✅ | ✅ | ✅ |
| Direct | ❌ | ✅ | ✅ |

**Linux.** A graphical application normally connects to a display server
through a Unix socket. A trusted client on a [shared X11 display](https://www.x.org/guide/communication/)
can interact with other applications on that display. With `--gui auto`,
Cageforge starts a [private display](0014-linux-backend-implementation.md#private-display-boundary)
for the command and its children. Only the viewer connects to your desktop.
It shows the application's windows and forwards input. With GUI disabled,
Cageforge starts neither the display service nor the viewer.

**Windows.** Both backends use Windows desktop services directly. MXC sets
`ProcessContainerUiIsolation::Container` and can show a window on your
desktop. ACL creates a separate desktop for each launch. An application
can draw there, but you cannot see or interact with it from your desktop.
Neither backend needs a separate Cageforge display server or viewer.

See the applications and network modes tested on
[Linux](0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux)
and [Windows](0016-windows-backend-implementation.md#graphical-applications-tested-with-cageforge-on-windows).
On macOS, the [AppKit check](0017-macos-backend-implementation.md#appkit-windows)
compares window drawing on the host and under Seatbelt. macOS has no `--gui` option.

## Upstream design inputs

The design was checked against the frozen Codex baseline recorded in
[UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md), especially:

- `codex-rs/sandboxing/src/spawn.rs` for argv, cwd, environment, stdio intent,
  and timeout-adjacent launch inputs;
- `codex-rs/core/src/sandboxing/mod.rs` and `codex-rs/core/src/spawn.rs` for
  the execution boundary that consumes those launch inputs;
- `codex-rs/app-server-protocol/src/protocol/v2/command_exec.rs` for command,
  cwd, environment overrides, output/streaming controls, and timeout concepts;
- `codex-rs/protocol/src/models.rs` for the product-bound local shell request;
- `codex-rs/protocol/src/config_types.rs` for environment inheritance and
  filtering semantics.
- `codex-rs/protocol/src/shell_environment.rs` and
  `codex-rs/core/src/exec_env.rs` for the final environment application
  boundary, excluding Codex-only context-variable scrubbing.

Cageforge defines independent command types. Its API excludes
Codex protocol types, legacy configuration names, approval state, proxy state,
telemetry, PTY handles, or Codex process/session identifiers.

## Integration

[Profile resolution](0009-config-model.md) creates the request. [Composition](0010-policy-composition.md) limits the
environment. [Preparation](0011-backend-api-contract.md) checks what the backend can enforce. The portable
command suite has a 90% coverage target. Native CI exercises
process behavior.
