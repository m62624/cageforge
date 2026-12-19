# SPDX-License-Identifier: Apache-2.0
"""Verify live, unprivileged Seatbelt reports from two independent command trees."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

CLI = Path(sys.argv[1]).resolve(strict=True)
PROFILE = Path(__file__).resolve().parents[1] / "crates/cageforge-config/examples/runnable/macos/smoke.toml"

# Builtins keep each access in the process whose PID the fixture reports.
COMMAND = """
    zmodload zsh/system || exit 9
    read -r value < "$1" && [[ "$value" == allowed ]] || exit 10
    if { read -r value < "$2" } 2>/dev/null; then exit 11; fi
    print "parent $sysparams[pid]"
    (print "child $sysparams[pid]"; if { read -r value < "$2" } 2>/dev/null; then exit 12; fi)
    (( $? == 0 )) || exit 13
    zmodload zsh/net/tcp || exit 14
    if ztcp 127.0.0.1 "$3" 2>/dev/null; then exit 15; fi
    print ready
    read -r release && [[ "$release" == release ]]
"""


def fixture_pids(proc):
    end = time.monotonic() + 20
    data = b""
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while b"ready\n" not in data:
            assert selector.select(max(0, end - time.monotonic())), "fixture startup timeout"
            chunk = os.read(proc.stdout.fileno(), 4096)
            assert chunk, proc.stderr.read()
            data += chunk
    match = re.fullmatch(rb"parent (\d+)\nchild (\d+)\nready\n", data)
    assert match, data
    parent, child = map(int, match.groups())
    assert parent != child
    return parent, child


def denials(path):
    rows = (json.loads(line) for line in path.read_bytes().split(b"\n")[:-1])
    events = [row["event"] for row in rows if row["type"] == "event"]
    assert not any(e["operation"] == "macos_sandbox_log_unavailable" for e in events), events
    return [e for e in events if e["operation"] == "macos_sandbox_denial"]


def exercise(root, index, port, rendezvous):
    workspace = root / f"workspace-{index}"
    workspace.mkdir()
    allowed = workspace / "allowed"
    denied = root / f"denied-{index}"
    foreign = root / f"denied-{1-index}"
    allowed.write_text("allowed\n")
    denied.write_text("closed\n")
    assert denied.read_text() == "closed\n"
    report = root / f"{index}.jsonl"
    profile = workspace / "sandbox.toml"
    profile.write_bytes(PROFILE.read_bytes())
    command = [
        CLI, "--diagnostic-log", report, "--diagnostic-trace=full", "run", "--config", profile,
        "--permission-store", workspace / "store", "--approve", "--", "/bin/zsh", "-fc",
        COMMAND, "fixture", allowed, denied, str(port),
    ]
    proc = subprocess.Popen(command, cwd=workspace, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        parent, child = fixture_pids(proc)
        rendezvous.wait(timeout=20)
        end = time.monotonic() + 10
        while True:
            events = denials(report)
            readers = {e["pid"] for e in events if e["kind"] == "filesystem" and e.get("target") == str(denied)}
            network = [e for e in events if e["kind"] == "network" and e["pid"] == parent]
            if readers == {parent, child} and network:
                break
            assert time.monotonic() < end, ("missing live denials", events)
            time.sleep(0.05)
        assert proc.poll() is None
        output, full = proc.communicate(b"release\n", timeout=15)
        assert (proc.returncode, output) == (0, b""), full
        assert b"Seatbelt denial" in full and os.fsencode(denied) in full, full
        for event in denials(report):
            assert event["pid"] in (parent, child), event
            assert event.get("target") not in (str(foreign), str(allowed)), event
            assert event["outcome"] == "failed", event
        print(f"Command {index}: live file denials from parent and child, network denial, independent JSONL and full trace")
    finally:
        proc.kill()
        proc.wait()


if __name__ == "__main__":
    from threading import Barrier

    assert os.geteuid() != 0
    with TemporaryDirectory() as tmp, socket.socket() as listener, ThreadPoolExecutor(2) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        rendezvous = Barrier(2)
        runs = [pool.submit(exercise, Path(tmp).resolve(), i, port, rendezvous) for i in range(2)]
        for run in runs:
            run.result()
