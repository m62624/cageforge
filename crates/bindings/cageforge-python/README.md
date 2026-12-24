> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# Cageforge for Python

Run a [Cageforge](https://github.com/m62624/cageforge) profile from Python on Linux, macOS or Windows.
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to check the profile before you call it from Python.

## Install

Use Python 3.10 or later in a virtual environment.
Install the [Python package](https://pypi.org/project/cageforge/) for your system.

```sh
python -m pip install cageforge
```

Use `Cageforge.from_preset()` for the offline standard profile. Use `Cageforge.preset_toml()` to inspect it.
Set `system_access` to select the runtime. Add absolute paths to `system_paths` for read access.
On Windows, set `windows_os_pipes=True` to accept OS pipe permissions.
MXC write access also needs `windows_os_sockets=True`.
On Windows, `windows_backend="auto"` selects MXC when available. ACL and the MXC proxy require
[setup](https://github.com/m62624/cageforge/blob/main/INSTALL.md#windows-setup) before launch.
In a Python installer, check `WindowsSetup.status()` first.
Call `WindowsSetup.install()` for a missing installation with the user's approval.
`WindowsSetup.status()` leaves setup state unchanged. Use `WindowsSetup.verify()`
to require a ready installation and allow recovery from a protected backup.
After a package upgrade, the protected helpers may still belong to the previous
release. If the setup check reports `helper_checksum_mismatch` with a
`WindowsSetup.install()` hint, stop active sandboxes and call that method
once with the user's approval. No prior uninstall is required.

## Check a file

Prepare [log.toml and job.log](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#search-a-log).
Run both examples from that directory.
Check the profile against the current directory without starting the search.

```python
from pathlib import Path
from cageforge import Cageforge, RuntimeContext

workspace = Path.cwd()
policy = (workspace / "log.toml").read_text(encoding="utf-8")
Cageforge.check_toml(policy, context=RuntimeContext(workspace))
```

## Read the result

Give `from_toml_file` an absolute path. The profile selects the system search program.

```python
from pathlib import Path
from cageforge import Cageforge, RuntimeContext

workspace = Path.cwd()
context = RuntimeContext(workspace)
with Cageforge.from_toml_file(workspace / "log.toml", context=context) as sandbox:
    with sandbox.start() as session, session.launch() as child:
        while chunk := child.read_stdout(4096):
            print(chunk.decode("ascii"), end="")
        result = child.wait()
        if result.exit_code != 0:
            raise RuntimeError(f"Search exited with {result.exit_code}")
```

Use `session.launch()` again for the next command. The session stops when its block ends.
For a single command, use `with sandbox.one_shot().launch() as child:`.

Expect `2:error: missing input`. This sample has a short ASCII log.
For large jobs, read standard output and error concurrently.
In an async application, `wait_for_async` keeps the event loop free.
[Cancelling the wait](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#public-error-and-lifecycle-contract) terminates the process tree.

Keep any [approval decision](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application)
in the host. Catch `CageforgeConfigurationError` for invalid input.

## How it works

The [wheel](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#native-resource-layout) contains the native extension and helpers for one platform.
On standard CPython, the extension releases the [GIL](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#interpreter-and-abi-contract) while it waits for a command.
Pass `diagnostic_log=path` to `launch` to [record live events](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#recording-a-live-trace).
The nested `with` blocks [close the child](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md#close-ordering) before they close the runtime.
