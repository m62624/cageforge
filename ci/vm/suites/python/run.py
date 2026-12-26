#!/usr/bin/env python3
"""Python wheel consumer executed inside the native QEMU guest."""

import atexit
from contextlib import ExitStack
import json
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path

from cageforge import (
    Access,
    Cageforge,
    CageforgeLaunchError,
    CageforgePermissionError,
    CageforgeProcessError,
    PermissionApprover,
    PermissionScope,
    RuntimeContext,
    Temp,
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

runtime = Cageforge.from_toml(
    config, context=RuntimeContext(smoke_directory)
)
try:
    process = runtime.launch(["/bin/sh", "-c", "sleep 1"])
    completed = threading.Event()

    def waiter() -> None:
        process.wait()
        completed.set()

    thread = threading.Thread(target=waiter)
    thread.start()
    counter = 0
    deadline = time.monotonic() + 0.25
    while time.monotonic() < deadline:
        counter += 1
    assert counter > 1_000
    process.kill()
    thread.join(timeout=5)
    assert completed.is_set()
    process.close()
finally:
    runtime.close()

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
    once = session.command(argv).request().path(additional, Access.READ).build()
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
    session.extend(host.approve(request, PermissionScope.SESSION))
    with session.launch(argv) as allowed:
        assert allowed.wait().exit_code == 0
        assert allowed.read_stdout(64) == b"approved"
    assert session.wait_idle(30_000)
    session.close(30_000)
    with sibling.launch(argv) as denied:
        assert denied.wait().exit_code != 0
print("python-session-approval=ok")
print("python-consumer-smoke=ok")
