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
| `session.request()` with additions | Session | Apply a `SessionGrant` with `session.extend(grant)`. |
| `command.request()` with additions | Launch | Use a `LaunchGrant` with `request.run(grant)` or `request.spawn(grant)`. |
| Command without additions | Launch | Approve this exact preflight once. |
| Session command without additions | Session | Remember this exact preflight in this session. Return a launch grant for the first command. |
| Exact command with or without additions | Persistent | Return a launch grant. The host can [save the decision](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) before launch. |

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
For later commands, [extend the session](https://docs.rs/cageforge/latest/cageforge/#approve-more-access) instead.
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

## Security contract

Bind each grant to its request and current policy. Check the process identity,
arguments, environment, working directory, backend and approved objects
again before use. Reject foreign, expired and stale decisions. Two concurrent
users of the same grant cannot both succeed. Diagnostic reports omit secrets.

Publish a new session policy only after preparation and a second version
check. A concurrent update or close cancels publication. On failure keep the
previous policy. Give a command with additional access its own boundary and
private temporary storage. Keep it under the session's supervision.

**A running service keeps its old rights.** If it reports access denied,
retrying the same operation in that process still fails. Its future children
also keep those rights. After `extend` succeeds, stop the service when safe
and start a new command from the session. Cageforge does not restart a service,
repeat an operation or undo a previous write. Data copied to shared paths
is visible to other processes that can read those paths.

See [session lifetime](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime) and
[CLI approval](https://github.com/m62624/cageforge/blob/main/specs/0019-cageforge-cli.md#approval).
