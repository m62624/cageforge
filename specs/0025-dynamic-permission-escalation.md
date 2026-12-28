# Specification 0025: Dynamic permission approval

Choose what the host must approve before it starts a process.

| Profile mode | Command within the policy | Additional access |
| --- | --- | --- |
| `disabled` | Run | Reject |
| `preflight` | Require approval | Reject |
| `on-demand` | Run | Require approval |
| `preflight-and-on-demand` | Require approval | Require approval |

Use `on-demand` to run commands within the policy without a prompt.
To review every command, use `preflight` with launch scope. Select
`preflight-and-on-demand` if the agent can also request more access.
Keep the queue in the host. Build the request when the user can review it.
Discard a denied request. Ask again if the request expires.

## Review deadlines

The approval mode selects which actions need a decision. Persistence limits
which decisions the host can remember. Scope selects a lifetime for one grant.

| Limit | Clock | Effect |
| --- | --- | --- |
| Approval timeout | From completion of the initial identity snapshot through host review and the identity check in `approve` | Deny a late decision. Time spent in `check` and the host queue counts. Narrowing does not reset the clock. |
| Grant expiry | Absolute Unix seconds | Reject a grant after its deadline, including a delayed launch. |
| Command timeout | Native execution limit | Stop the workload and report a timeout. |
| Wait timeout | One caller's wait | Return control to the caller. The process can continue. |

## Binding contract

Python and JVM bindings must use the [public Rust API](https://docs.rs/cageforge/latest/cageforge/)
for every permission decision. They can adapt names and return types.
They must preserve the target, available scopes, denial and grant lifetime.

1. Build the immutable request. Review the target, command, paths, domains,
   restrictions and scope. Use `narrow` to remove additions before approval.
   Show the revised request again. Keep the executable and explicit denies.
2. The trusted host calls `approve(request, scope)` only after confirmation.
   Use `GrantAuthority` in Rust or `PermissionApprover` in Python and the JVM.
   Pass a typed scope. The library does not ask the user.
3. Apply the grant once. A failed launch also consumes its grant.

| Request | Scope | Result |
| --- | --- | --- |
| `session.request()` with changes | Session | Apply a `SessionGrant` with `session.apply(grant)`. |
| `command.request()` with changes | Launch | Use a `LaunchGrant` with `request.run(grant)` or `request.spawn(grant)`. |
| Command without changes | Launch | Approve this exact preflight once. |
| Session command without changes | Session | Remember this exact preflight in this session. Return a launch grant for the first command. |
| Exact command with or without changes | Persistent | Return a launch grant. The host can [save the decision](0022-permission-store-management.md#using-grants-in-an-application) before launch. |

The profile limits the available scopes. Session and persistent preflight
decisions require a verified executable path. A different argument requires
a new decision. Other scope combinations fail. To change a command request
to a session change, build and review a separate session request.

For a command, `can_remember()` in Rust and Python or `canRemember()` on the
JVM reports whether the executable identity was verified. This check does
not grant access. Read the grant scope before launch with `scope()` in Rust
and Python, `getScope()` in Java or `scope` in Kotlin.

If an absolute program path is missing at review, return
`approval_program_not_found`. If the program disappears or changes after
review, return `approval_target_changed`. Neither case starts a process.

Use `review_json()` in Rust and Python or `getReviewJson()` in Java.
The JSON shows the base policy, additions and proposed access. It omits
environment values and arguments. Review arguments separately. Escape
user-controlled text for the display. Do not log the review.

## Approve one command

Start with the [on-demand profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
Select an existing file outside the project that the policy permits the host to add.
Pass its path as an argument to the reader and as a separate read request.

| Host | Request | After confirmation |
| --- | --- | --- |
| Rust | `session.command(reader).arg(file).request().path(file, Access::Read).build()?` | `request.run(host.approve(&request, PermissionScope::Launch)?)?` |
| Python | `session.command(argv).request().path(file, Access.READ).build()` | `request.run(host.approve(request, PermissionScope.LAUNCH))` |
| JVM | `session.command(argv).request().path(file, Access.READ).build()` | Approve with `PermissionScope.LAUNCH`. Call `request.run(grant)` and close the handles. |

In Python and the JVM, `argv` includes the reader and the file name.
For `run`, select null standard input and two output pipes before review.
For interactive input, select a pipe and call `spawn` with a fresh grant.
Do not change the streams after approval.
To change access for later commands, review a [session request](#changing-access).
See the examples for [Rust](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_session.rs),
[Python](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md#approve-a-read)
and [Java or Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md#approve-access-in-java-or-kotlin).
The [CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#manage-approvals) runs one command per invocation.

## Capability scope

Use `path` for one file or directory, `paths` for a collection and `net`
for one permitted domain in a compatible network mode. Relative paths use
the fixed sandbox base. Show the resolved paths. Duplicate rules coalesce.
Reject conflicting access, volume roots and any new rule that violates the
host ceiling. Preserve denies, protected paths, IPC limits and system rules.
A read grant does not add an executable mapping, new IPC address or Direct
network access. Never infer a grant from argv, the working directory or an error.

`reason` is optional. Omit it or pass null in the bindings. Trim spaces.
Omit empty text. Reject control characters, line breaks, direction controls
and more than 160 Unicode characters. Never use the explanation as authority
or include it in a stored key. `with_expiry` (`withExpiry` on the JVM) limits
a command decision to a Unix timestamp in seconds. It cannot extend an
existing deadline or set a time limit on a session change.

## Changing access

Use `path(path, access)` to set Read, ReadWrite or Deny. Use
`net(destination, access)` for Allow or Deny. A destination without a
port covers every port. A host-wide deny revokes access if any port is
allowed across all layers, including grants from wildcards or port ranges.
Reject a repeated deny when no port remains open. A deny for a single port
leaves other ports unchanged. A direct network cannot filter domains.
Show the change to Proxy and check the backend before approval.
Never change the engine.
Use `offline()` to close IP access. A later allow opens only its destination.
Keep local IPC separate.

With on-demand approval, the initial policy determines which requests
can reach the host. The same rules apply to files and network destinations.

| Why is `api.example.org:443` blocked? | Can the host approve access? |
| --- | --- |
| The session started offline or the allowlist omits this port. | Yes, if the owner permits it. Request this endpoint. |
| An earlier `apply` closed this port. | Yes. Request the same endpoint again and apply a fresh grant. |
| The initial profile explicitly denies the host or port. | No. The request fails at `build()`. |
| An owner limit excludes it. | No. The request fails at `build()`. |

Approval alone leaves the port closed. In the [network example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs),
the proxy still returns 403 after `approve`. New commands reach the
service after `apply`. Gateway timeouts and limits stay unchanged.
The selected backend must support the resulting policy. On Windows,
check [Proxy and Unix socket requirements](0016-windows-backend-implementation.md#windows-backend-compatibility).

Review additions and revocations together. A reduction requires on-demand
approval too. A session request must change access. A command without
changes uses preflight. Narrowing can remove additions. It cannot remove
restrictions. Reject conflicting settings for one target in one request.
Keep initial denies, owner limits and nested exclusions. Adding a
readable parent keeps an existing writable child. Reducing a writable
parent to read-only also removes write access below that parent. A later decision
can change a dynamic restriction within those limits. Check the complete
result before issuing a grant. Keep the old version on any failure.

## Security contract

Bind each grant to its request and current policy. Check the process identity,
arguments, environment, working directory, backend and approved objects
again before use. Reject foreign, expired and stale decisions. Two concurrent
users of the same grant cannot both succeed. Diagnostic reports omit secrets.

Hash an absolute program in bounded chunks when building a request, checking
it, approving it and admitting the launch. A delayed authorization still
requires a fresh check at launch. Never trust a cached digest across those
calls. Bind native arguments byte for byte. When a program or permission
path cannot be represented in the Unicode permission record, report
`approval_path_encoding` before issuing a grant.

Publish a new session policy only after preparation and a second version
check. A concurrent update or close cancels publication. On failure keep the
previous policy. Give a command with additional access its own boundary.
If private temp is enabled, use a separate directory for that command.
Keep the command under the session's supervision.

A running service and any children it starts later keep their original rights.
This also applies when a grant removes access. A policy change does not undo
previous writes. Other processes can still read data copied to paths they can access.

On Windows ACL, [automatic maintenance](0016-windows-backend-implementation.md#automatic-acl-maintenance)
must keep the session's current policy even when the session is idle.
Protect a new policy before handing it to a command. After `apply` succeeds,
keep the old policy for every process tree that still uses it, including
children started later. A one-time grant needs the same protection until its
tree exits. Cleanup may retire unrelated policies while the session is open.
It must preserve shared permissions and denies used by any live policy.

See [which process starts the next command](0018-cageforge-facade.md#session-lifetime)
for a script that waits during `apply`, or [CLI approval](0019-cageforge-cli.md#approval)
for a single invocation.
