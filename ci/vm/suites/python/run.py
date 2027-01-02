#!/usr/bin/env python3
"""Python wheel consumer executed inside the native QEMU guest."""

import asyncio
import atexit
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from cageforge import (
    Access,
    Cageforge,
    CageforgeInitializationError,
    CageforgeLaunchError,
    CageforgePermissionError,
    CageforgeProcessError,
    DomainAccess,
    LinuxGuiMode,
    NetworkRoute,
    PermissionApprover,
    PermissionScope,
    RuntimeContext,
    StdioMode,
    Temp,
    wait_for_async,
)


smoke_directory = Path(tempfile.mkdtemp(prefix="cageforge-python-smoke-")).resolve()
atexit.register(shutil.rmtree, smoke_directory, ignore_errors=True)
workspace_root = json.dumps(str(smoke_directory))

config = f"""
default_profile = "smoke"

[profiles.smoke]

[profiles.smoke.filesystem]
mode = "restricted"
paths = [
  {{ path = {workspace_root}, access = "read-write" }},
]

[profiles.smoke.network]
mode = "disabled"
"""

def check_helper_copies() -> None:
    # Only the disposable fixture is writable. Force bundled Bubblewrap even
    # if the guest image also includes a compatible system installation.
    import cageforge._cageforge as extension
    from unittest.mock import patch

    packaged = Cageforge.packaged_helpers()
    directory = smoke_directory / "native" / Cageforge.native_target()
    directory.parent.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    for name, _ in packaged.files:
        file = directory / name
        shutil.copy(packaged.directory / name, file)
        file.chmod(file.stat().st_mode & ~0o022)
    # Recreate the managed layout with the exact shared CLI and wheel release
    # payload. The library must verify the files against its own compiled pins.
    manager = Cageforge.helpers().directory(directory)
    record = directory / "manifest.json"
    record.write_bytes(manager.release_manifest())
    record.chmod(0o600)
    selected = manager.resolve()
    assert selected.files == packaged.files
    assert not (directory / "bubblewrap-COPYING").exists()
    with patch.dict(os.environ, {"PATH": str(smoke_directory)}):
        with Cageforge.builder().helpers(selected).build() as custom:
            assert custom.command(["/bin/true"]).status().exit_code == 0
        with patch.dict(os.environ, {"CAGEFORGE_NATIVE_DIR": str(directory / "missing")}):
            check_profile_session(selected)
        # A managed set contains the three files listed by the CLI.
        with patch.dict(os.environ, {"CAGEFORGE_NATIVE_DIR": str(directory)}):
            assert Cageforge.packaged_helpers().directory == directory
            with Cageforge.builder().build() as custom:
                assert custom.command(["/bin/true"]).status().exit_code == 0
            for name, _ in selected.files:
                original = selected.verified_bytes(name)
                path = directory / name
                path.write_bytes(original + b"!")
                try:
                    for inspect in (manager.verify, selected.verify, Cageforge.packaged_helpers, Cageforge.builder().build):
                        try:
                            inspect()
                        except CageforgeInitializationError as error:
                            assert error.code == "helper_checksum_mismatch", error
                        else:
                            raise AssertionError(f"accepted changed override {name}")
                finally:
                    path.write_bytes(original)
            selected.verify()
        record.unlink()
        manager.trusted_manifest(packaged.manifest()).resolve().verify()
        # The remaining checks simulate a complete wheel.
        shutil.copy(packaged.directory / "bubblewrap-COPYING", directory)
        directory.chmod(0o775)
        for file in ("bwrap", "cageforge-linux-helper"):
            (directory / file).chmod(0o775)
        try:
            selected.verify()
        except CageforgeInitializationError as error:
            assert error.code == "helper_unsafe_path"
        else:
            raise AssertionError("accepted a group-writable custom directory")
        with patch.object(extension, "__file__", str(smoke_directory / "module.so")):
            with Cageforge.builder().build() as sandbox:
                for file in ("bwrap", "cageforge-linux-helper"):
                    path = directory / file
                    original = path.read_bytes()
                    path.write_bytes(b"changed after backend creation")
                    assert sandbox.command(["/bin/true"]).status().exit_code == 0
                    try:
                        Cageforge.builder().build()
                    except CageforgeInitializationError as error:
                        assert error.code == "helper_checksum_mismatch"
                    else:
                        raise AssertionError(f"accepted changed package file {file}")
                    path.write_bytes(original)
    print("python-sealed-helpers=ok")


def check_profile_session(selected) -> None:
    # Neither the file's parent nor the command directory is the host base.
    document = smoke_directory / "document"
    host = smoke_directory / "host"
    command = host / "command"
    for folder in (document, host, command):
        folder.mkdir()
        (folder / "control").write_bytes(folder.name.encode())
    profile = document / "profile.toml"
    profile.write_text("""
default_profile = "app"
[profiles.app.approval]
mode = "on-demand"
[profiles.app.filesystem]
paths = [
  { path = "control", access = "read" },
  { path = "command", access = "read" },
  { path = "command/control", access = "deny" },
]
[profiles.app.command]
program = "/bin/pwd"
working_directory = "command"
""", encoding="utf-8")
    with (
        Cageforge.from_toml_file(profile, context=RuntimeContext(host), helpers=selected) as runtime,
        runtime.start() as session,
    ):
        def read(folder: Path) -> bytes:
            result = session.command(["/bin/cat", str(folder / "control")]).output()
            assert (result.exit_code == 0) == bool(result.stdout)
            return result.stdout

        assert session.command().output().stdout.strip() == os.fsencode(command)
        assert read(host) == b"host" and not read(document) and not read(command)
        request = session.request().path(document / "control", Access.READ).build()
        grant = PermissionApprover().approve(request, PermissionScope.SESSION)
        # The live session keeps its original sealed executables across apply.
        # Reopening this selection or consulting the environment would fail.
        path = selected.directory / "cageforge-linux-helper"
        original = path.read_bytes()
        try:
            path.write_bytes(b"changed after session start")
            session.apply(grant)
            assert read(document) == b"document" and read(host) == b"host" and not read(command)
        finally:
            path.write_bytes(original)
        selected.verify()
    print("python-profile-session=ok")


check_helper_copies()

# Default approval prepares the native backend immediately, even before a window opens.
with (
    Cageforge.builder(RuntimeContext(smoke_directory))
    .linux_gui(LinuxGuiMode.X11)
    .net("example.org:443", DomainAccess.ALLOW)
    .build() as desktop
):
    assert desktop.network_route is NetworkRoute.PROXY
    assert desktop.linux_gui is LinuxGuiMode.X11

Cageforge.check_toml(
    config, context=RuntimeContext(smoke_directory)
)
# Ordinary missing executable in the existing test workspace. The profile
# and all permissions are unchanged; no workload is created.
missing_program = smoke_directory / "missing-command"
assert not missing_program.exists()
runtime = Cageforge.from_toml(
    config, context=RuntimeContext(smoke_directory)
)
try:
    try:
        process = runtime.launch([str(missing_program)])
    except CageforgeLaunchError as error:
        assert error.diagnostic_json is not None
        report = json.loads(error.diagnostic_json)
        assert report["schema_version"] == 1
        assert report["code"] == "linux_setup_handshake_failed"
        assert report["category"] == "setup" and report["stage"] == "spawn"
        assert report["platform"] == "linux" and report["decision_source"] == "os"
        assert report["native"] == [{"domain": "errno", "code": 2}]
        assert report["causes"] == [{
            "code": "linux_helper_command_start_failed",
            "category": "launch",
            "message": "The requested program could not be started. The exact authorization cause is not established.",
        }]
        assert report["command"] == str(missing_program)
        print("linux-missing-command-report=ok")
    else:
        process.close()
        raise AssertionError("missing command was accepted as a launch")
finally:
    runtime.close()

runtime = Cageforge.from_toml(
    config, context=RuntimeContext(smoke_directory)
)
try:
    process = runtime.launch(["/bin/echo", "cageforge-python-smoke"])
    try:
        result = process.wait()
        assert result.exit_code == 0
        assert b"cageforge-python-smoke" in process.read_stdout(4096)
    finally:
        process.close()
    try:
        process.id()
    except CageforgeProcessError as error:
        assert error.diagnostic_json is not None
        closed_report = json.loads(error.diagnostic_json)
        assert closed_report["code"] == "process_handle_closed"
        assert closed_report["category"] == "runtime"
    else:
        raise AssertionError("closed process was accepted")
    process = runtime.launch(["/bin/sh", "-c", "exit 7"])
    try:
        assert process.wait().exit_code == 7
        print("linux-nonzero-exit-result=ok")
    finally:
        process.close()
finally:
    runtime.close()


async def cancel_busy_worker(process):
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
    started = asyncio.Event()
    completed = threading.Event()

    class ObservedChild:
        def wait(self):
            loop.call_soon_threadsafe(started.set)
            try:
                return process.wait()
            finally:
                completed.set()

        def kill(self):
            process.kill()

    task = asyncio.create_task(wait_for_async(ObservedChild()))
    try:
        await asyncio.wait_for(started.wait(), timeout=10)
        # Python must make progress while the sole worker waits in native code.
        assert not completed.is_set()
        task.cancel()
        done, _ = await asyncio.wait({task}, timeout=10)
        assert task in done and task.cancelled()
        assert completed.wait(5)
    finally:
        if not completed.is_set():
            process.kill()


with Cageforge.from_toml(config, context=RuntimeContext(smoke_directory)) as runtime:
    with runtime.launch(["/bin/sh", "-c", "sleep 30"]) as process:
        asyncio.run(cancel_busy_worker(process))
print("python-busy-worker-cancellation=ok")

# A working directory and an argv entry never grant access. Private temp
# is writable for this session only, including when the project is closed.
probe = smoke_directory / "input"
probe.write_text("closed", encoding="ascii")
private = Cageforge.config_toml(temp=Temp.PRIVATE)
with Cageforge.from_toml(private, context=RuntimeContext(smoke_directory)) as sandbox:
    with sandbox.start() as session:
        with session.launch(["/bin/cat", str(probe)]) as process:
            assert process.wait().exit_code != 0 and not process.read_stdout(128)
        with session.launch(["/bin/sh", "-c", 'echo ok >"$TMPDIR/marker" && echo "$TMPDIR"']) as process:
            assert process.wait().exit_code == 0
            directory = Path(process.read_stdout(4096).decode().strip())
            assert directory.is_absolute() and (directory / "marker").read_text() == "ok\n"
    assert not directory.exists()

# The Linux guest exercises the installed wheel without the host pytest suite.
null_input = config + """
[profiles.smoke.command]
program = "/bin/sh"

[profiles.smoke.command.stdio]
stdin = "null"
stdout = "pipe"
stderr = "pipe"
"""
with Cageforge.from_toml(null_input, context=RuntimeContext(smoke_directory)) as runtime:
    probe = ["/bin/sh", "-c", "if read -r line; then exit 8; fi; echo eof; echo probe-error >&2"]
    with runtime.launch(probe) as process:
        assert not process.has_stdin()
        assert process.has_stdout() and process.has_stderr()
        assert process.wait().exit_code == 0
        assert process.read_stdout(4096).strip() == b"eof"
        assert b"probe-error" in process.read_stderr(4096)
print("linux-null-stdin=ok")

with Cageforge.from_toml(config, context=RuntimeContext(smoke_directory)) as sandbox:
    with sandbox.start() as first, sandbox.start() as second:
        first.shutdown()
        first.shutdown()
        single = sandbox.one_shot()
        for launch in (second, single, second):
            with launch.launch(["/bin/echo", "session"]) as child:
                assert child.wait().exit_code == 0
                assert child.read_stdout(1024).strip() == b"session"
        for closed in (first, single):
            try:
                closed.launch(["/bin/true"])
            except CageforgeLaunchError:
                pass
            else:
                raise AssertionError("closed launcher accepted a command")
print("linux-session-lifetime=ok")

# Use the shipped on-demand profile in the Linux guest, where native Python
# execution is available. The other native consumers exercise it via pytest.
source = Path(os.environ["CAGEFORGE_SOURCE_ROOT"])
profile = source / "crates/cageforge-config/examples/permission-on-demand.toml"
with tempfile.TemporaryDirectory() as outside, ExitStack() as owned:
    additional = Path(outside) / "approved-input"
    additional.write_text("approved", encoding="utf-8")
    runtime = Cageforge.from_toml(profile.read_text(), context=RuntimeContext(smoke_directory))
    owned.callback(runtime.close)
    request = runtime.command().request().path(additional, Access.READ).reason("read a host-approved file").build()
    grant = PermissionApprover().approve(request, PermissionScope.LAUNCH)
    process = request.spawn(grant)
    owned.callback(process.close)
    assert process.wait().exit_code == 0

    # A session grant is limited to future commands of its owner.
    host = PermissionApprover()
    argv = ["/bin/cat", str(additional)]
    session = owned.enter_context(runtime.start())
    sibling = owned.enter_context(runtime.start())
    missing = additional.with_name("missing-program")
    try:
        session.command([str(missing)]).request().path(additional, Access.READ).build()
    except CageforgePermissionError as error:
        assert "approval_program_not_found" in str(error)
    else:
        raise AssertionError("reviewed a missing program")
    with session.launch(argv) as before:
        assert before.wait().exit_code != 0
    once = (
        session.command(argv)
        .stdin(StdioMode.NULL).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
        .request().path(additional, Access.READ).build()
    )
    assert json.loads(once.review_json())["target"] == "command"
    single = host.approve(once, PermissionScope.LAUNCH)
    assert once.run(single).stdout == b"approved"
    try:
        once.run(single)
    except CageforgePermissionError as error:
        assert "approval_grant_used" in str(error)
    else:
        raise AssertionError("reused launch grant")
    with session.launch(argv) as after:
        assert after.wait().exit_code != 0
    request = session.request().path(additional, Access.READ).build()
    pending = session.command(argv)
    session.apply(host.approve(request, PermissionScope.SESSION))
    try:
        request.check()
    except CageforgePermissionError as error:
        assert error.code == "approval_stale_request"
    else:
        raise AssertionError("accepted a request for the previous session policy")
    with pending.spawn() as allowed:
        assert allowed.wait().exit_code == 0
        assert allowed.read_stdout(64) == b"approved"
    assert session.wait_idle(30_000)
    session.close(30_000)
    with sibling.launch(argv) as denied:
        assert denied.wait().exit_code != 0
print("python-session-approval=ok")
# Run a clean consumer of the installed package. Keep its approval example
# identical to the one users execute with the shared configuration.
subprocess.run(
    [
        sys.executable, "-I", str(source / "ci/bindings/python-examples.py"),
        "--native", str(Path(__file__).resolve().parent),
    ],
    cwd=smoke_directory, check=True, timeout=900,
)

with Cageforge.from_toml(config, context=RuntimeContext(smoke_directory)) as sandbox:
    with sandbox.start() as session:
        # Check an empty value and a removal, then confirm that neither leaks.
        probe = ["/bin/sh", "-c", 'printf "%s" "${CF_TEST_VAR-missing}"']
        assert session.command(probe).env("CF_TEST_VAR", "").output().stdout == b""
        assert session.command(probe).env("CF_TEST_VAR", "value").env_remove("CF_TEST_VAR").output().stdout == b"missing"
        assert session.command(probe).env_remove("CF_TEST_VAR").env("CF_TEST_VAR", "last").output().stdout == b"last"
        assert session.command(probe).output().stdout == b"missing"
        with session.command(["/bin/cat"]).stdin(StdioMode.PIPE).spawn() as child:
            assert child.wait_timeout(10) is None
            assert not session.is_idle()
            assert child.write_stdin(b"a\x00b") == 3
            child.close_stdin()
            assert child.read_stdout(8) == b"a\x00b"
            assert child.wait().exit_code == 0
        assert session.command(["/bin/false"]).status().exit_code == 1
        assert session.wait_idle(30_000)
print("python-command-options=ok")
print("python-consumer-smoke=ok")
