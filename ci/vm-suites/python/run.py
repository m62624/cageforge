#!/usr/bin/env python3
"""Python wheel consumer executed inside the native QEMU guest."""

import atexit
import json
import shutil
import tempfile
import threading
import time
from pathlib import Path

from cageforge import Cageforge, CageforgeLaunchError, CageforgeProcessError, RuntimeContext


smoke_directory = Path(tempfile.mkdtemp(prefix="cageforge-python-smoke-")).resolve()
atexit.register(shutil.rmtree, smoke_directory, ignore_errors=True)
minimal_path = smoke_directory / ".cageforge-test-runtime"
minimal_path.mkdir()
workspace_root = json.dumps(str(smoke_directory))

config = f"""
default_profile = "smoke"

[profiles.smoke]
workspace_roots = {{{workspace_root} = true}}

[profiles.smoke.filesystem]
mode = "restricted"
rules = [
  {{ target = "minimal", access = "read" }},
  {{ target = "workspace-root", access = "write" }},
]

[profiles.smoke.network]
mode = "disabled"
"""

Cageforge.check_toml(
    config, context=RuntimeContext(smoke_directory, minimal_path)
)
# Ordinary missing executable in the existing test workspace. The profile
# and all permissions are unchanged; no workload is created.
missing_program = smoke_directory / "missing-command"
assert not missing_program.exists()
runtime = Cageforge.from_toml(
    config, context=RuntimeContext(smoke_directory, minimal_path)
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
    config, context=RuntimeContext(smoke_directory, minimal_path)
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
    config, context=RuntimeContext(smoke_directory, minimal_path)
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

print("python-consumer-smoke=ok")
