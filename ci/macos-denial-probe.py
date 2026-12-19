# SPDX-License-Identifier: Apache-2.0
"""Check unprivileged Seatbelt denial observations for disposable Cageforge fixtures."""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(sys.argv[1]).resolve()
PROFILE = ROOT / "crates/cageforge-config/examples/runnable/macos/smoke.toml"
PREDICATE = '(processID == 0 AND senderImagePath CONTAINS "/Sandbox") OR subsystem == "com.apple.sandbox.reporting" OR process == "sandboxd"'

@contextlib.contextmanager
def observe(command, accept):
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, start_new_session=True)
    def drain():
        for line in proc.stdout:
            try:
                accept(json.loads(line))
            except (ValueError, KeyError, TypeError):
                continue
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)
        reader.join(timeout=5)
        proc.stdout.close()


def run_pair(root, observer):
    sources = []
    base = PROFILE.read_text()
    for i in range(2):
        work = root / f"workspace-{i}"
        work.mkdir()
        allowed = work / "allowed"
        denied = root / f"denied-{i}"
        allowed.write_text("allowed\n")
        denied.write_text("closed\n")
        assert denied.read_text() == "closed\n"
        profile = work / "profile.toml"
        profile.write_text(base)
        sources.append((work, profile, allowed, denied))
    with contextlib.ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        def run(source):
            work, profile, allowed, denied = source
            # zsh builtins keep the file reads in the identified parent and child.
            program = """
                zmodload zsh/system || exit 9
                read -r value < "$1"
                [[ "$value" == allowed ]] || exit 10
                if { read -r value < "$2" } 2>/dev/null; then exit 11; fi
                print "parent $sysparams[pid]"
                (print "child $sysparams[pid]"; if { read -r value < "$2" } 2>/dev/null; then exit 12; fi)
                (( $? == 0 )) || exit 13
                zmodload zsh/net/tcp || exit 14
                if ztcp 127.0.0.1 "$3" 2>/dev/null; then exit 15; fi
                print ready
                read -r release
            """
            logfile = root / (work.name + ".jsonl")
            proc = subprocess.Popen([CLI, "--diagnostic-log", logfile, "--diagnostic-trace=full", "run", "--config", profile,
                "--permission-store", work / "store", "--approve", "--", "/bin/zsh", "-fc", program,
                "fixture", allowed, denied, str(port)], cwd=work, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                # Wait for live data with the workload held at its input gate.
                end = time.monotonic() + 20
                data = b""
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while b"ready\n" not in data:
                        assert selector.select(max(0, end-time.monotonic())), "fixture startup timeout"
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        assert chunk, proc.stderr.read()
                        data += chunk
                parent, child = [int(pid) for pid in re.findall(rb"(?:parent|child) (\d+)", data)]
                assert parent != child
                end = time.monotonic() + 10
                while True:
                    lines = logfile.read_bytes().split(b"\n")[:-1]
                    events = [r["event"] for line in lines if (r := json.loads(line))["type"] == "event"]
                    denials = [e for e in events if e["operation"] == "macos_sandbox_denial"]
                    filesystem = {(e["pid"], e.get("target")) for e in denials if e["kind"] == "filesystem"}
                    network = [e for e in denials if e["kind"] == "network" and e["pid"] == parent]
                    if {(parent, str(denied)), (child, str(denied))} <= filesystem and network:
                        break
                    if time.monotonic() >= end:
                        details = [(e["pid"], e["action"], e.get("target")) for e in denials]
                        raise AssertionError(("missing live denials", details, observer(parent, child, allowed, denied)))
                    time.sleep(0.05)
                assert proc.poll() is None
                assert all(e["pid"] in (parent, child) for e in denials), denials
                assert all(e.get("target") != str(allowed) for e in denials)
                assert all(e["outcome"] == "failed" for e in denials)
                live = observer(parent, child, allowed, denied)
                output, errors = proc.communicate(b"release\n", timeout=10)
                assert proc.returncode == 0, (output, errors)
                assert b"Seatbelt denial" in errors and os.fsencode(denied) in errors, errors
                return live
            finally:
                proc.kill()
                proc.wait()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            return list(pool.map(run, sources))


def main():
    assert os.geteuid() != 0
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp).resolve()
        records = set()
        lock = threading.Lock()
        def seatbelt(record):
            message = record.get("eventMessage", "")
            match = re.search(r"Sandbox: [^\n]*?\((\d+)\) deny(?:\(\d+\))? (file-[\w-]+|network-[\w-]+)(?: (.*))?", message)
            if match:
                pid, op, target = match.groups()
                # Retain only synthetic paths and loopback denials.
                for path in [root/"denied-0", root/"denied-1", root/"workspace-0/allowed", root/"workspace-1/allowed"]:
                    if str(path) in (target or ""):
                        with lock:
                            records.add(("log", int(pid), str(path)))
                if op.startswith("network-"):
                    with lock:
                        records.add(("log", int(pid), "network"))
        log = stack.enter_context(observe(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", PREDICATE], seatbelt))
        time.sleep(1)
        def report(parent, child, allowed, denied):
            with lock:
                return {src: {key: (src, pid, path) in records for key, pid, path in
                    [("allowed",parent,str(allowed)), ("denied",parent,str(denied)),
                     ("child_denied",child,str(denied)), ("network",parent,"network")]} for src in ("log",)}
        print("Unprivileged Seatbelt observations:", json.dumps(run_pair(root, report)), flush=True)
        print("Observer exit code while sampling:", log.poll(), flush=True)

if __name__ == "__main__":
    main()
