> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Python

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

Cageforge is an OS-level process sandbox. It runs programs directly on your
computer without starting a virtual machine.

## Install

The [wheel](https://pypi.org/project/cageforge/) includes the native extension and helpers for your system.

Use Python 3.10 or later. A private virtual environment is recommended.
On Windows, run pip from a regular terminal. Only the separate
[Windows setup](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md#check-windows-setup) can require administrator approval.

```sh
python -m pip install cageforge
```

## Read a log

On Windows, [check setup](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md#check-windows-setup) first.
Auto uses MXC when available and ACL otherwise.
Continue only if you accept Windows permissions
for named pipes. The example selects this option with `windows_os_pipes()`.

In an empty directory, create `job.log` with these three lines.

```text
start
ready
done
```

Run this script from that directory. It searches the log twice in one session.
`Access.READ` lets both commands read the whole directory.
The system search tool is available by default. Network access is off.
A command can also [run binaries in a readable directory](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#read-access-and-execution)
when the operating system permits it.

```python
import os
from pathlib import Path
from cageforge import Access, Cageforge, RuntimeContext

policy = Cageforge.builder(RuntimeContext(Path.cwd())).path(".", Access.READ).offline()
tool, flag = "/usr/bin/grep", "-n"
if os.name == "nt":
    policy.windows_os_pipes()
    tool, flag = str(Path(os.environ["SystemRoot"]) / "System32/findstr.exe"), "/n"

with policy.build() as sandbox, sandbox.start() as session:
    for word in ("ready", "done"):
        result = session.command([tool, flag, word, "job.log"]).output()
        if result.exit_code != 0:
            raise RuntimeError(f"Search exited with {result.exit_code}")
        print(result.stdout.decode("ascii").strip())
```

Expect `2:ready` and `3:done`. The numbers identify the matching lines.
Both searches exit with code 0. A nonzero code can mean no match.
Check `result.stderr` before changing permissions.

## Run one command from TOML

Save [search.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml)
next to `job.log` and run the script there. The profile selects the search
program for your system.
Use `one_shot()` for one run with the initial policy.
For repeated searches, reuse a session. [Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings)
can slow the first launch on large trees.

```python
from pathlib import Path
from cageforge import Cageforge

with Cageforge.from_toml_file("search.toml") as sandbox:
    command = sandbox.one_shot().command().current_dir(Path.cwd())
    command.env("LANG", "C").timeout_ms(10_000)
    command.check()
    result = command.output()
    if result.exit_code != 0:
        raise RuntimeError(f"Search exited with {result.exit_code}")
    print(result.stdout.decode("ascii").strip())
```

Expect `2:ready`. The file's parent anchors relative rules. Changing
the working directory affects only this invocation. `check()` checks the
command without running it. Use `sandbox.explain()` to inspect the policy.
Read the effective route from `sandbox.network_route` or `session.network_route`.
Read proxy settings from `sandbox.gateway` or `session.gateway`, for example
`session.gateway.dns_timeout_ms`. Use `session.network_limits` for the
[shared limits](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md#session-limits)
and `session.network_usage` for total payload bytes and open connections.

For a string, use `Cageforge.from_toml(text, context=RuntimeContext(root))`
with an absolute base. Pass `context` to the file loader to override its base.
Validate profiles with `check_toml` or `check_toml_file`.
When building a sandbox in Python, use `builder.current_dir(path)` and
`builder.env(name, value)` to set defaults for its commands.
Use `Cageforge.config_toml` to export an offline policy.

Call `Cageforge.template_names()` to list the [TOML examples](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md#shared-toml-examples)
in the installed wheel. Use `Cageforge.template_toml("read-only")` to get a
complete document. Both calls work offline without starting a sandbox.
Use `Cageforge.profile_names(text)` to list the profiles in a particular
document. Unknown example names raise `CageforgeConfigurationError`.

## Run a graphical application

On Linux, use `builder.linux_gui(LinuxGuiMode.AUTO)` to give each
command its own [private display](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md#graphical-applications-tested-with-cageforge-on-linux).
The command starts offline by default. For an application that uses the
proxy, add `builder.net("example.org:443", DomainAccess.ALLOW)`. A private
display cannot use direct networking or external Unix sockets.

Read the mode from `sandbox.linux_gui` or `session.linux_gui`. The host
chooses it at build time. The default is `DISABLED`.

For one TOML file across platforms, put the mode under
`[profiles.default.platforms.linux.gui]`. Windows and macOS ignore that
section. Enabling a Linux display explicitly on either system raises
`UnsupportedPlatformError` at `build()`.
[Compare display isolation and network modes](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md#graphical-applications).

## Approve a read

Save [permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
in a new test directory. Create all three directories in the profile,
including the blocked directory `private`. Put `error in app` in `app/job.log`
and `error missing report` in `reports/job.log`. Run the script beside the profile.

The profile lets commands read `app`. Its owner allows the host to approve
reads of `reports` but blocks `private`. Type `yes` to allow the read for this
session or `no` to leave access unchanged. The default approval window is
ten seconds. If it expires, build and review a fresh request.

```python
import os
from pathlib import Path
from cageforge import (
    Access, Cageforge, CommandRequest, FilesystemOperation, PermissionApprover, PermissionScope,
)

reports = Path.cwd() / "reports"
tool = r"C:\Windows\System32\findstr.exe" if os.name == "nt" else "/usr/bin/grep"
search = CommandRequest([tool, "error", str(reports / "job.log")]).current_dir("app")
with Cageforge.from_toml_file("permission-ceiling.toml") as sandbox, sandbox.start() as session:
    request = session.request().path(reports, Access.READ).build()
    added = request.additional()
    if added.filesystem != [(FilesystemOperation.READ, reports)] or added.network:
        raise PermissionError("Unexpected access request")
    request.check()
    print(f"Allow this session to read {reports}?")
    approved = input() == "yes"
    if approved:
        grant = PermissionApprover().approve(request, PermissionScope.SESSION)
        session.apply(grant)
    result = session.command(search).output()
    if approved:
        if result.exit_code != 0:
            raise RuntimeError(f"Search exited with {result.exit_code}")
        print(result.stdout.decode("ascii").strip())
    elif result.exit_code in (None, 0) or result.stdout:
        raise RuntimeError("Expected the report to stay unreadable")
    else:
        print("No access")
```

A confirmed read prints `error missing report`. A refusal prints `No access`.

Use `command()` for the profile command or `command(argv)` to replace only
its program and arguments. A `CommandRequest` supplies its own settings.
Each setter returns a new request. Reuse the same search across sessions.
Each session checks its own permissions.

For a [Windows batch file](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#cmd-and-batch-files),
use `CommandRequest(["cmd.exe", "/d", "/c", str(script)])`.

`approve()` returns a grant. Only `session.apply(grant)` changes the rights
of future commands. It keeps the session open and returns without waiting.
A waiting script and any children it starts later keep the old rights.
To use new rights, stop the service when safe and start it again with
`session.command(search)`. Cageforge does not repeat failed work.

Use `session.is_idle()` for a snapshot. `session.wait_idle(ms)` keeps accepting
commands and returns `False` on timeout. `session.close(ms)` rejects new
commands and waits. On timeout, active commands continue. Retry `close(ms)` or
call `shutdown()` to stop them. Leaving the session's `with` block calls
`shutdown()`. See the [session example](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

Set an optional [owner limit](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) with `PolicyCeiling.from_toml_file(owner_file, "owner")`
and pass it as `ceiling=limits`. Inspect `limits.layers` to see which owner
restricts each resource. Repeated `builder.ceiling(limits)` calls enforce all
the limits together. A limit alone grants no access.
Use `Access.DENY` to revoke a path.

Inspect `request.proposed().route` and `request.proposed().permissions`
before approval. The owner can block a host listed in `requested_domains`.
On a command request, `environment_overrides()` shows the final assignments
and removals. Avoid logging these values.

With on-demand approval, you can request a destination missing from the
profile's allowlist. This example starts offline, but the owner allows a
request for `github.com:443`. If the initial profile explicitly denies the
destination or the owner blocks it, `build()` fails before approval.

If you close a port with `DomainAccess.DENY` and `apply()`, you can
[reopen it](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#changing-access).
Request `DomainAccess.ALLOW` for the same host and port, then get a fresh
approval and apply the new grant.

To raise the session's allowance to 500 MiB, pass
`NetworkLimits(bytes=500 * 1024**2, connections=session.network_limits.connections)`
to `session.request().network_limits(...)`. Build, review, approve and apply
the request as above. Check `session.network_usage` for bytes already
charged to the [session budget](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#session-network-limits).

The [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes) determines when to ask.
Use `ApprovalPersistence` in the policy to limit how long the host can
remember a decision. Choose a `PermissionScope` for each approval.
Review `current()`, `additional()`, `revoked()`, `proposed()` and `scopes()`.
For one command, set the final streams before `command.request().build()`.
Show `request.argv()` separately. Approve with `PermissionScope.LAUNCH`,
then use `request.run(grant)` for captured output or `request.spawn(grant)`
for a process. Check `can_remember()` before offering to save a decision.
[Store decisions](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application)
in a private host directory. Keep arguments and environment values out of logs.

## Run the complete example

Save [permissions.py](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/examples/permissions.py)
next to `permission-ceiling.toml` and run `python permissions.py permission-ceiling.toml`.
It creates temporary logs and prints checks ending in `=ok`.
`one-launch-read=ok` means the next command still cannot read the report.
`session-read-revoked=ok` means future commands gained access and then lost it.
`builder-read=ok` reuses the same owner limits in a new sandbox.
`session-subnet=ok` checks a [CIDR request](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
without connecting to the example network. The session starts offline.
Its owner can approve `192.168.0.16/28:443`, close it and reopen it.
A /16 request exceeds the /24 ceiling and fails before approval.
On Windows without PSEC, `apply()` rejects the change and the example
prints `session-subnet=offline`. The session keeps its original rules.

## Manage a process

Use `search.toml` and `job.log` from the first search. This example reads
output as it arrives and discards stderr. Expect `2:ready`.

```python
import sys
from cageforge import Cageforge, StdioMode

with Cageforge.from_toml_file("search.toml") as sandbox, sandbox.start() as session:
    command = session.command().stdin(StdioMode.NULL).stdout(StdioMode.PIPE).stderr(StdioMode.NULL)
    with command.spawn() as child:
        while chunk := child.read_stdout(4096):
            sys.stdout.buffer.write(chunk)
        result = child.wait()
        if result.exit_code != 0:
            raise RuntimeError(f"Search exited with {result.exit_code}")
```

If you pipe both outputs, read them concurrently. Close stdin after writing.
Use `command.status()` to wait without capture. It inherits unspecified
streams by default. On Windows MXC, inherit all three streams together or
set each one to `StdioMode.PIPE` or `StdioMode.NULL` for `spawn()`.
For a silent `status()`, set all three to `StdioMode.NULL`.
`command.output()` closes stdin and captures up to 1 MiB per output. Check `stdout_truncated` and
`stderr_truncated`. A result reports an `exit_code`, a Unix `signal` or
`terminated=True` for a confirmed stop without a native exit status.
`child.wait_timeout(ms)` returns `None` while the child is running.
A command timeout stops the tree.
Waiting on that child raises `CageforgeProcessError`. Use `child.kill()` to stop it early.
For asyncio, import `wait_for_async` from `cageforge` and call
`await wait_for_async(child)`. [Cancelling the wait](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#public-error-and-lifecycle-contract)
terminates the process tree.

Pass `diagnostic_log=path` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace)
on direct and approved launches. Inspect `warnings` after startup.
Catch `CageforgeError`. Use `code` and `category` for a quick check.
They match the full report in `diagnostic_json` when available.
Close the child before its session.

Use `net("example.org:443", DomainAccess.ALLOW)` to allow a destination.
For an IP subnet, use `net("192.168.0.0/24:443", DomainAccess.ALLOW)`.
Exclude one host with `net("192.168.0.42/32:443", DomainAccess.DENY)`.
See `Cageforge.template_toml("network-cidr")` and the prefix notation for
[IPv4](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1) and
[IPv6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).
On Windows, Proxy requires `windows_os_pipes()` and `windows_os_sockets()`.
Both MXC and ACL apply the same proxy rules to the command and its children,
including when you use private temp.

Use `temp(Temp.PRIVATE)`
for a private temporary directory. Commands share it under the same session
policy. After `apply()`, new commands use a new directory. Each OneShot gets its own.

## Check Windows setup

ACL requires at least Windows 10 or Windows Server 2016.
MXC requires build 26100.9278 or later on Windows 11 24H2.
Check the [minimum build for your Windows release](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#requirements).

Use the backend from your profile. Set `uses_proxy=True` for Proxy.
This check makes no changes and needs no administrator rights.

```python
from cageforge import WindowsSetup

status = WindowsSetup.status(backend="auto", uses_proxy=False)
print("Selected", status.selected_backend)
if status.hint:
    print(status.hint)
elif status.install_target is not None:
    print("Install", status.install_target)
else:
    print("No installation needed")
```

Auto selects MXC when available. ACL always needs
[setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup).
MXC needs it only for Proxy. `requires_setup` describes this requirement.
`installed_backends` lists the verified components.
If `install_target` is present, an installer can call
`WindowsSetup.install(backend=status.install_target)` after user approval.
Windows requires administrator approval to install, update or remove components.
Use `backend="both"` to prepare both engines. ACL setup creates two local
accounts. Stop all sandboxes and run `report = WindowsSetup.uninstall()`
before removing the package. This removes setup and its accounts.
Offer to retry [saved permissions](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#setup-removal)
only when `report.unresolved > 0`. Call `WindowsSetup.prune_recovery()`
when the files are available again. This keeps any new installation.
Preview discarding the records with `WindowsSetup.prune_recovery(discard=True, dry_run=True)`.
Only omit `dry_run=True` if the user accepts losing the records permanently.
File permissions stay unchanged.

For [older ACL installations](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`WindowsSetup.install()` keeps ACL. For MXC alone, wait for `uninstall()` to
succeed before calling `install(backend="mxc")`. `WindowsSetup.verify()`
can recover interrupted updates. On `helper_checksum_mismatch` with an
install hint, stop active sandboxes and install once with user approval.
See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility)
before choosing private temp, Proxy, named pipes or sockets.

## Change Windows ACL cleanup

[Automatic cleanup](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#automatic-acl-maintenance)
covers every project and app that uses this Windows ACL installation.
It works with ACL or Both. The CLI is optional. This example prepares
a change without saving it.

```python
from cageforge import WindowsSetup

current = WindowsSetup.maintenance()
if current.issue:
    raise ValueError(current.issue)
settings = current.settings.with_unused_days(14).with_max_database_mib(1024)
print(settings.unused_days, settings.max_database_mib)
```

Expect `14 1024`. Check `current.path` and review the changes.
Call `WindowsSetup.update_maintenance(settings)` to save them.
If another app changed the file, read the new settings before retrying.
Use `with_enabled(False)` to turn off automatic cleanup. You can still
preview manual cleanup with `WindowsSetup.prune(all=True, dry_run=True)`.
Read `report.restored` and `report.shared` on the returned report.
For a single project, choose an ID from `WindowsSetup.stats().projects` and
pass `project=project.id` instead of `all=True`.

## Verify native helpers

Cageforge checks the wheel's helpers when it prepares the backend.
Call `Cageforge.packaged_helpers()` to check them earlier. System installations
can belong to Administrators on Windows or root on Linux and macOS. For
`helper_unsafe_path`, check `error.hint` before reinstalling.

To use the helpers prepared by the CLI, set `CAGEFORGE_NATIVE_DIR` to the
absolute directory printed by `cageforge-cli helpers embedded`. Cageforge
checks it just like `Cageforge.helpers().directory(path).resolve()`.
On Linux, keep `cageforge-linux-helper`, `bwrap` and `bwrap.sha256` together.

For your own build, start with `manager = Cageforge.helpers().directory(path)`
in a private directory. Use `pair = manager.source(checkout).build_from_source()`
and save `pair.manifest()` separately. To reuse it later, load
`pair = manager.trusted_manifest_file(manifest_path).resolve()`.

Pass `helpers=pair` when loading the profile. On Windows, use the same
selection for `WindowsSetup.install(backend="acl", helpers=pair)`,
`WindowsSetup.verify(helpers=pair)` and `WindowsSetup.uninstall(helpers=pair)`.
See
[helper distribution](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
