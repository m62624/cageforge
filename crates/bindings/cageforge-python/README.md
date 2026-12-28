> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Python

Run a program and its child processes in a sandbox on Linux, macOS or Windows.
Choose which files the program can change and which servers it can contact.

## Install

The [wheel](https://pypi.org/project/cageforge/) includes the native extension and helpers for your system.

Use Python 3.10 or later in a private virtual environment.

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
next to `job.log`. It selects the search program for your system.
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

For a string, use `Cageforge.from_toml(text, context=RuntimeContext(root))`
with an absolute base. Pass `context` to the file loader to override its base.
Validate profiles with `check_toml` or `check_toml_file`.
Use `Cageforge.template_toml("read-only")` for a sample profile or
`Cageforge.config_toml` to export an offline policy.

## Approve a read

Save [permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
in a new test directory. Create all three directories in the profile,
including the blocked directory `private`. Put `error in app` in `app/job.log`
and `error missing report` in `reports/job.log`. Run the script beside the profile.

The host trusts this profile. It lets commands read `app` and sets the maximum
access the host can approve. Type `yes` to let this session read `reports`.

```python
import os
from pathlib import Path
from cageforge import Access, Cageforge, FilesystemOperation, PermissionApprover, PermissionScope

reports = Path.cwd() / "reports"
tool = r"C:\Windows\System32\findstr.exe" if os.name == "nt" else "/usr/bin/grep"
argv = [tool, "error", str(reports / "job.log")]
with Cageforge.from_toml_file("permission-ceiling.toml") as sandbox, sandbox.start() as session:
    request = session.request().path(reports, Access.READ).build()
    added = request.additional()
    if added.filesystem != [(FilesystemOperation.READ, reports)] or added.network:
        raise PermissionError("Unexpected access request")
    print(f"Allow this session to read {reports}?")
    if input() == "yes":
        grant = PermissionApprover().approve(request, PermissionScope.SESSION)
        session.apply(grant)
    result = session.command(argv).output()
    print(result.stdout.decode("ascii").strip() if result.exit_code == 0 else "No access")
```

A confirmed read prints `error missing report`. A refusal prints `No access`.
`apply()` keeps the session open. It does not wait for commands to finish.
A waiting script and any children it starts later keep the old rights.
To use new rights, stop the service when safe and start it again with
`session.command(argv)`. Cageforge does not repeat failed work.

Use `session.is_idle()` for a snapshot. `session.wait_idle(ms)` keeps accepting
commands and returns `False` on timeout. `session.close(ms)` rejects new
commands and waits. On timeout, active commands continue. Retry `close(ms)` or
call `shutdown()` to stop them. Leaving the session's `with` block calls
`shutdown()`. See the [session example](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md#session-lifetime).

Set a separate limit with `PolicyCeiling.from_toml_file(owner_file, "owner")`
and pass it as `ceiling=limits`. A limit alone grants no access.
Use `Access.DENY` to revoke a path or `DomainAccess.DENY` to close a destination.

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
It creates its own data, checks both allowed and denied reads, approves one
launch, applies and revokes a session grant, and reuses the owner's limits.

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
Use `command.status()` to wait without capture. `command.output()` closes
stdin and captures up to 1 MiB per output. Check `stdout_truncated` and
`stderr_truncated`. `child.wait_timeout(ms)`
returns `None` while the child is running. A command timeout stops the tree.
Waiting on that child raises `CageforgeProcessError`. Use `child.kill()` to stop it early.
[Cancel an asynchronous wait](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#public-error-and-lifecycle-contract)
with `wait_for_async` to terminate the tree.

Pass `diagnostic_log=path` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace)
on direct and approved launches. Inspect `warnings` after startup.
Catch `CageforgeError`. Use `code` and `category` for a quick check.
They match the full report in `diagnostic_json` when available.
Close the child before its session.

Use `net("example.org:443", DomainAccess.ALLOW)` to allow a destination.
Windows named pipes and sockets need separate decisions. Use `temp(Temp.PRIVATE)`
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

## Verify native helpers

Use `Cageforge.packaged_helpers().verify()` to verify the wheel's native
helpers. If you get `helper_unsafe_path`, check who can change the helper
directory and its files. Create the environment as the user who runs Python.
Hosts managing a separate cache can select an absolute directory
with `Cageforge.helpers().directory(path)`. Inspect `status()` before
choosing `download()` or `build_from_source()` explicitly. Pass the verified
selection as `helpers=selection` when loading a profile. See
[helper distribution](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
