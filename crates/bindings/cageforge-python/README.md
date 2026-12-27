> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Python

Run a [Cageforge](https://github.com/m62624/cageforge) profile from Python on Linux, macOS or Windows.
The [wheel](https://pypi.org/project/cageforge/) includes the native extension and the helpers for your platform.

## Install

Use Python 3.10 or later in a virtual environment.

```sh
python -m pip install cageforge
```

On Windows, [check setup](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md#check-windows-setup) first.
For the examples below, save [permission-ceiling.toml](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
in an empty directory. Create two subdirectories, `app` and `reports`.
Put the line `error missing input` in `app/job.log` and `error missing report`
in `reports/job.log`. Run each example from the directory containing the TOML file.

## Read a log

The profile chooses the system search program. It can read `app`.
Its owner allows the host to approve a read of `reports` later.

```python
from cageforge import Cageforge

with Cageforge.from_toml_file("permission-ceiling.toml") as sandbox:
    with sandbox.start() as session:
        command = session.command().env("LANG", "C").timeout_ms(10_000)
        command.check()
        result = command.output()
        if result.exit_code != 0:
            raise RuntimeError(f"Search exited with {result.exit_code}")
        print(result.stdout.decode("ascii").strip())
```

Expect `error missing input`. The file's directory anchors relative paths.
Use `Cageforge.from_toml(text, context=RuntimeContext(root))` to supply an
absolute base for a string. Pass `context` to the file loader to override
its base. Use `check_toml` or `check_toml_file` to validate a profile and `sandbox.explain()`
to inspect it. A host can load separate limits with
`PolicyCeiling.from_toml_file(owner_file, "owner")` and pass the result as
`ceiling=limits`. An owner limit grants no access on its own.

## Approve a read

This example trusts the supplied profile. The host checks the requested
change before asking the user. Type `yes` to let this session read the report.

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
Only future commands in this session receive the change. Existing services
and their children keep their original rights. Restart a service when safe.
Use `Access.DENY` to revoke a path or `DomainAccess.DENY` to close a destination.

Review `current()`, `additional()`, `revoked()`, `proposed()` and `scopes()`.
For one command, set the final streams before `command.request().build()`.
Show `request.argv()` separately. Approve with `PermissionScope.LAUNCH`,
then use `request.run(grant)` for captured output or `request.spawn(grant)`
for a process. Check `can_remember()` before offering to save a decision.
[Store decisions](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application)
in a private host directory. Keep arguments and environment values out of logs.

## Build a policy

For a simple policy, set paths directly. This example runs once.
The working directory and argument list grant no rights.

[Windows ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-acl-warnings) can slow the first launch when the policy covers a large directory tree.
For repeated commands with the same permissions, reuse the `Session` from `sandbox.start()`.

```python
import os
from pathlib import Path
from cageforge import Access, Cageforge, RuntimeContext

root = Path.cwd()
policy = Cageforge.builder(RuntimeContext(root)).path("app", Access.READ).offline()
if os.name == "nt":
    policy.windows_os_pipes()
tool = r"C:\Windows\System32\findstr.exe" if os.name == "nt" else "/usr/bin/grep"
with policy.build() as sandbox:
    command = sandbox.one_shot().command([tool, "error", "job.log"])
    output = command.current_dir(root / "app").output()
    print(output.stdout.decode("ascii").strip())
```

Expect `error missing input`. Use `net("example.org:443", DomainAccess.ALLOW)`
for an explicit network rule. Windows named pipes and sockets need separate
decisions. For a private temporary directory, choose `temp(Temp.PRIVATE)`.
A session shares its directory. Each OneShot gets a new one.
Use `Cageforge.template_toml("read-only")` for a sample profile or
`Cageforge.config_toml` to export an offline policy.

## Run the complete example

Save [permissions.py](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/examples/permissions.py)
next to the TOML file and run `python permissions.py permission-ceiling.toml`.
It creates its own data, checks both allowed and denied reads, approves one
launch, applies and revokes a session grant, and reuses the owner's limits.

## Manage a process

Use `spawn()` to read output as it arrives. This example prints the matching
log line and discards stderr.

```python
import sys
from cageforge import Cageforge, StdioMode

with Cageforge.from_toml_file("permission-ceiling.toml") as sandbox, sandbox.start() as session:
    command = session.command().stdout(StdioMode.PIPE).stderr(StdioMode.NULL)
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
Close the child before its session. Use `session.wait_idle(ms)` to await
idle without closing. A timed-out `session.close(ms)` keeps admission
closed. Retry close or use `shutdown()` to terminate active commands.

## Check Windows setup

Use the backend from your profile. Set `uses_proxy=True` for Proxy.
This check makes no changes.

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
Use `backend="both"` to prepare both engines.

For [older ACL installations](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#upgrade-an-older-acl-installation),
`WindowsSetup.install()` keeps ACL. For MXC alone, wait for `uninstall()` to
succeed before calling `install(backend="mxc")`. `WindowsSetup.verify()`
can recover interrupted updates. On `helper_checksum_mismatch` with an
install hint, stop active sandboxes and install once with user approval.
See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility)
before choosing private temp, Proxy, named pipes or sockets.

## Verify native helpers

Use `Cageforge.packaged_helpers().verify()` to verify the wheel's native
helpers. Hosts managing a separate cache can select an absolute directory
with `Cageforge.helpers().directory(path)`. Inspect `status()` before
choosing `download()` or `build_from_source()` explicitly. Pass the verified
selection as `helpers=selection` when loading a profile. See
[helper distribution](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
