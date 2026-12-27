# SPDX-License-Identifier: Apache-2.0
"""Run the same service through the installed native CLI in each CI guest."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import errno
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from threading import Barrier
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
CLI = Path(sys.argv[1]).resolve(strict=True)
OS = {"darwin": "macos", "win32": "windows", "linux": "linux"}[sys.platform]


def exercise(workspace, service, profile, mode, output_format, *, audited_file=False):
    denied = mode.startswith("denied-")
    recover = mode in {"recover", "denied-recover"}
    name = "blocked.ini" if denied else "settings.ini" if mode == "success" else "missing.ini"
    path = workspace / name
    options = ["--diagnostic-trace=full", "--diagnostic-format", output_format] if output_format else []
    extra = ["--report-pid"] if audited_file else []
    result = subprocess.run(
        [CLI, *options, "run", "--config", profile, "--permission-store",
         workspace / ("store-" + mode + ".json"), "--approve", "--",
         service, path, "optional" if recover else "required", *extra],
        cwd=workspace, capture_output=True, timeout=60,
    )
    status = int(mode != "success" and not recover)
    assert result.returncode == status, (mode, result.returncode, result.stderr)
    stdout = result.stdout
    if audited_file:
        # Each parallel run has its own stdout pipe. Reporting identity here
        # leaves the shared directory unchanged during the other ACL scans.
        header, newline, stdout = stdout.partition(b"\n")
        kind, separator, pid = header.partition(b"=")
        assert newline and kind == b"fixture-pid" and separator and pid.isdigit(), header
        fixture_pid = int(pid)
        assert 0 < fixture_pid <= 0xffffffff, header
    assert stdout == (b"ready\n" if status == 0 else b""), stdout
    authored = b""
    if mode != "success":
        message = "доступ к конфигурации запрещён" if denied else "конфигурация отсутствует"
        authored = (message + "\n").encode()
    if not output_format:
        assert result.stderr == authored, result.stderr
        return
    assert result.stderr.startswith(authored), result.stderr
    trace = result.stderr[len(authored):].decode()
    if output_format == "human":
        assert f"exit code {status}" in trace
        assert "emitted by the child on inherited stdout and stderr" in trace
        assert f"trace coverage: {OS}:" in trace.lower()
    else:
        record = json.loads(trace)
        assert record["backend"] == OS
        assert record["exit_status_source"] == {
            "linux": "linux_helper_command_status",
            "macos": "macos_seatbelt_process_status",
            "windows": "windows_runner_status",
        }[OS]
        if OS == "windows":
            audit = record["windows_file_audit"]
            expected = "available" if "win32_error" not in audit or "win32_error" not in record["windows_network_audit"] or audit["denied_requests"] or audit["read_accesses"] else "unavailable"
            assert record["collectors"]["native_operations"] == expected
            requests = [e for e in record["events"] if e["operation"] == "windows_file_handle_request"]
            assert len(requests) == audit["denied_requests"]
            reads = [e for e in record["events"] if e["operation"] == "windows_file_read_access"]
            assert len(reads) == audit["read_accesses"]
            assert all(e["outcome"] == "completed" and e["attribution"] == "observation" for e in reads)
            if audited_file:
                assert "win32_error" not in audit and not audit["additional_records"], (mode, audit)
                if mode == "success":
                    assert reads, ("expected Windows Security 4663 read on the audited fixture", audit)
                if bool(requests) != denied:
                    subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                                    ROOT / "ci/cli/windows-file-audit-fixture.ps1",
                                    "-Action", "Inspect", "-FixturePath", path,
                                    "-FixturePid", str(fixture_pid)],
                                   check=True, timeout=20)
                    raise AssertionError((mode, audit))
                assert "hint" not in record
            assert all(e["outcome"] == "failed" and e["attribution"] == "observation" for e in requests)
        elif OS == "linux":
            assert record["collectors"]["native_operations"] == "available"
            accesses = [e["linux_access"] for e in record["events"] if e["kind"] == "filesystem"]
            fixture_files = {str(workspace / n) for n in ("settings.ini", "blocked.ini", "missing.ini")}
            assert {a.get("target") for a in accesses} & fixture_files == {str(path)}
            matches = [a for a in accesses if a.get("target") == str(path)]
            assert matches, (path, accesses)
            result = matches[-1]["result"]
            assert (result >= 0 if mode == "success" else result == -(errno.EACCES if denied else errno.ENOENT))
        else:
            operations = {e["operation"] for e in record["events"]}
            expected = "unavailable" if "macos_sandbox_log_unavailable" in operations else (
                "available" if "macos_sandbox_denial" in operations else "conditional")
            assert record["collectors"]["native_operations"] == expected
        assert record["workload_output"] == "child_on_inherited_streams"
        if OS == "windows":
            for field in ("windows_file_audit_policy", "windows_handle_manipulation_audit_policy"):
                policy = record[field]
                if policy["status"] == "known":
                    assert type(policy["success"]) is bool and type(policy["failure"]) is bool
                else:
                    assert policy["status"] == "unavailable" and policy["win32_code"] > 0
        else:
            assert "windows_file_audit_policy" not in record
            assert "windows_handle_manipulation_audit_policy" not in record
        assert record["file_open_limitation"]
        exits = [e for e in record["events"] if e["operation"] == "workload_exit"]
        assert len(exits) == 1 and exits[0]["exit_code"] == status, exits
        assert exits[0]["attribution"] == "observation"
        assert all(e["outcome"] != "failed" for e in record["events"]
                   if e["kind"] == "lifecycle")
    for private in ("secret-fixture-value", authored.decode().strip()):
        if private:
            assert private not in trace


@contextmanager
def connection_failure_auditing():
    """Temporarily enable only the failure bit on the disposable Windows CI host."""
    import ctypes
    import uuid
    from ctypes import wintypes

    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("network audit fixture requires a disposable hosted Windows runner")
    category = uuid.UUID("0cce9226-69ae-11d9-bed3-505054503030")
    guid = ctypes.c_ubyte * 16

    class Policy(ctypes.Structure):
        _fields_ = [("subcategory", guid), ("flags", wintypes.DWORD), ("category", guid)]

    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.AuditQuerySystemPolicy.argtypes = [ctypes.POINTER(guid), wintypes.ULONG,
                                          ctypes.POINTER(ctypes.POINTER(Policy))]
    api.AuditQuerySystemPolicy.restype = ctypes.c_ubyte
    api.AuditFree.argtypes = [ctypes.c_void_p]
    api.AuditFree.restype = None

    def failure_enabled():
        result = ctypes.POINTER(Policy)()
        if not api.AuditQuerySystemPolicy(ctypes.byref(guid.from_buffer_copy(category.bytes_le)),
                                          1, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return bool(result.contents.flags & 2)
        finally:
            api.AuditFree(result)

    original = failure_enabled()
    setting = ["auditpol.exe", "/set", f"/subcategory:{{{category}}}"]
    try:
        if not original:
            subprocess.run([*setting, "/failure:enable"], check=True)
        assert failure_enabled()
        yield
    finally:
        if not original:
            subprocess.run([*setting, "/failure:disable"], check=True)
            assert not failure_enabled()


@contextmanager
def blocked_audit_endpoint(service, address, ports):
    # Put the audit probe on the outbound path. A loopback packet can instead
    # be dropped at the receiver, which does not produce an outbound 5157.
    env = dict(os.environ, CF_RULE=f"cageforge-test-{uuid4()}", CF_PROGRAM=str(service),
               CF_ADDRESS=address, CF_PORTS=",".join(map(str, ports)))

    def firewall(command):
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference = 'Stop'; " + command],
                       env=env, check=True, timeout=30)

    firewall("New-NetFirewallRule -Name $env:CF_RULE -DisplayName $env:CF_RULE "
             "-Direction Outbound -Action Block -Profile Any -Program $env:CF_PROGRAM "
             "-Protocol TCP -RemoteAddress $env:CF_ADDRESS -RemotePort ($env:CF_PORTS -split ',') | Out-Null")
    try:
        yield
    finally:
        firewall("Remove-NetFirewallRule -Name $env:CF_RULE")


def check_network_denials(workspace, service, profile):
    def run(address, ports, mode, fmt=None):
        options = ["--diagnostic-trace=full", "--diagnostic-format", fmt] if fmt else []
        command = [CLI, *options, "run",
                   "--config", profile, "--approve", "--", service, "--connect", mode, address, *map(str, ports)]
        result = subprocess.run(command, cwd=workspace, capture_output=True, timeout=60)
        assert result.returncode == int(mode == "required"), (mode, result.stderr)
        assert not result.stdout
        authored = b"connect denied\n"
        assert result.stderr.startswith(authored), result.stderr
        if not fmt:
            assert result.stderr == authored
            return
        trace = result.stderr[len(authored):].decode()
        if fmt == "human":
            assert "Security 5157 lookup incomplete" not in trace, trace
            for port in ports:
                assert f"TCP to {address}:{port}, blocked by WFP filter " in trace, trace
            return
        record = json.loads(trace)
        audit = record["windows_network_audit"]
        assert "win32_error" not in audit and not audit["delivery_timed_out"], audit
        assert record["windows_filtering_platform_connection_audit_policy"]["failure"] is True
        events = [e for e in record["events"] if e["operation"] == "windows_outbound_connection"]
        observed = set()
        for event in events:
            assert event["attribution"] == "observation" and event["outcome"] == "failed"
            block = event["windows_security_5157"]
            assert block["protocol"] == 6 and block["destination_address"] == address
            assert block["filter_id"] > 0
            observed.add(block["destination_port"])
        assert observed == set(ports), (ports, observed, record)
        assert any(e["operation"] == "workload_exit" and e["exit_code"] == result.returncode
                   for e in record["events"])

    with ExitStack() as resources:
        ports = []
        for _ in range(4):
            listener = resources.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            ports.append(listener.getsockname()[1])
        # Keep the real offline loopback assertion independent of the audit fixture.
        run("127.0.0.1", ports, "required")
        # TEST-NET-1 is reserved for documentation. The program-specific outbound
        # block supplies a known audit stimulus without requiring a remote server.
        address = "192.0.2.1"
        with blocked_audit_endpoint(service, address, ports):
            with ThreadPoolExecutor(max_workers=2) as pool:
                tasks = [pool.submit(run, address, ports[:2], "required", "json"),
                         pool.submit(run, address, ports[2:], "optional", "json")]
                for task in tasks:
                    task.result()
            run(address, ports[:2], "optional", "human")
    print("windows: Security 5157 observed for both destinations per process, including recovered denials")


def check_missing_executable(workspace, profile, runtime):
    missing = runtime / ("missing-command.exe" if OS == "windows" else "missing-command")
    assert not missing.exists()
    # Preflight must reject an unresolved program before it can save a grant
    # or start the native launcher, even with explicit confirmation.
    store = workspace / "missing-program-store.json"
    result = subprocess.run(
        [CLI, "--diagnostic-trace", "--diagnostic-format", "json", "run", "--config",
         profile, "--permission-store", store, "--approve", "--", missing],
        cwd=workspace, capture_output=True, timeout=60,
    )
    assert result.returncode != 0 and not result.stdout and not store.exists(), result
    report = json.loads(result.stderr.splitlines()[-1])
    assert report["stage"] == "authorize" and report["code"] == "approval_program_not_found", report
    assert all(e["operation"] not in {"prepare_backend", "spawn_workload", "workload_exit"}
               for e in report["trace"]["events"]), report

    # Exercise the native failure separately with the same filesystem and
    # network rules. A base command in on-demand mode needs no preflight.
    template = profile.read_text(encoding="utf-8")
    assert template.count('mode = "preflight"') == 1
    native = workspace / "native-failure.toml"
    native.write_text(template.replace('mode = "preflight"', 'mode = "on-demand"'), encoding="utf-8")
    result = subprocess.run(
        [CLI, "--diagnostic-trace", "--diagnostic-format", "json", "run", "--config",
         native, "--", missing],
        cwd=workspace, capture_output=True, timeout=60,
    )
    assert result.returncode != 0 and not result.stdout, (result.returncode, result.stdout)
    # The launcher can write its own explanation before the CLI's JSON record.
    report = json.loads(result.stderr.splitlines()[-1])
    if OS == "macos":
        assert report["kind"] == "diagnostic_trace", report
        assert report["exit_status_source"] == "macos_seatbelt_process_status"
        exits = [e for e in report["events"] if e["operation"] == "workload_exit"]
        assert len(exits) == 1 and exits[0]["exit_code"] == result.returncode
        assert exits[0]["attribution"] == "observation"
    else:
        if OS == "linux":
            assert report["code"] == "linux_setup_handshake_failed", report
            assert any(c["code"] == "linux_helper_command_start_failed" for c in report["causes"])
            assert {"domain": "errno", "code": 2} in report["native"]
            compact = subprocess.run(
                [CLI, "--diagnostic-trace", "run", "--config", native, "--", missing],
                cwd=workspace, capture_output=True, timeout=60,
            )
            assert compact.returncode == result.returncode and not compact.stdout
            text = compact.stderr.decode()
            assert text.count("[linux_helper_command_start_failed]") == 1, text
            assert "Linux helper setup failed:" not in text and "reported failure:" not in text, text
            assert "prepare backend → spawn workload failed" in text, text
        else:
            assert report["code"] == "windows_process_creation_failed", report
            assert report["operation"] == "create_process"
            assert any(f["domain"] == "win32" and f["code"] in (2, 3) for f in report["native"])
        assert all(e["operation"] != "workload_exit" for e in report["trace"]["events"])
        assert "exit_status_source" not in report["trace"]


def check_concurrent_first_launches():
    with TemporaryDirectory() as tmp:
        workspace = Path(tmp).resolve()
        profile = workspace / "sandbox.toml"
        profile.write_bytes((ROOT / "crates/cageforge-config/examples/runnable" / OS / "smoke.toml").read_bytes())
        echo = [r"C:\Windows\System32\cmd.exe", "/d", "/c", "echo"] if OS == "windows" else ["/bin/echo"]
        workers = 20
        start = Barrier(workers, timeout=30)

        def run(worker):
            token = f"cageforge-first-launch-{worker}"
            start.wait()
            result = subprocess.run(
                [CLI, "--diagnostic-format", "json", "run", "--config", profile,
                 "--permission-store", workspace / f"store-{worker}.json", "--approve",
                 "--", *echo, token],
                cwd=workspace, capture_output=True, timeout=60,
            )
            assert result.returncode == 0, (worker, result.returncode, result.stderr)
            assert result.stdout.splitlines() == [token.encode("ascii")], (worker, result.stdout)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(run, range(workers)))
        print(f"{OS}: all {workers} parallel first launches returned their own output", flush=True)


def check_stream_presentation(workspace, service, profile):
    """Exercise unchanged child stdin, both colored streams and exit status."""
    with TemporaryDirectory() as output_dir:
        for flag, fmt, separate, color in [
            ("--diagnostic-trace", "human", False, "always"),
            ("--diagnostic-trace=full", "human", False, "always"),
            ("--diagnostic-trace=full", "human", True, "never"),
            ("--diagnostic-trace", "json", True, "always"),
        ]:
            path = Path(output_dir) / f"{fmt}-{separate}.trace"
            options = ["--diagnostic-file", path] if separate else []
            # Windows Server selects ACL in Auto. Exercise its JSON warning
            # separately from the single-report checks with the explicit ACL profile.
            auto_acl = fmt == "json" and OS == "windows" and sys.getwindowsversion().product_type == 3
            backend = ["--windows-backend", "auto"] if auto_acl else []
            result = subprocess.run(
                [CLI, flag, "--diagnostic-format", fmt, "--color", color,
                 *options, "run", *backend, "--config", profile, "--approve", "--", service, "--stdio"],
                cwd=workspace, input=b"stdio fixture\n", capture_output=True, timeout=60,
            )
            assert result.returncode == 7, (fmt, result.returncode, result.stderr)
            assert result.stdout == b"\x1b[35mchild stdout\x1b[0m\n", result.stdout
            authored = b"\x1b[34mchild stderr\x1b[0m\n"
            if fmt == "human" and flag == "--diagnostic-trace":
                assert result.stderr == authored, result.stderr
                continue
            if separate:
                assert result.stderr == authored, result.stderr
                trace = path.read_bytes()
                assert b"\x1b" not in trace, trace
            else:
                assert result.stderr.startswith(authored), result.stderr
                trace = result.stderr[len(authored):]
                assert b"\x1b[36mstarted\x1b[0m" in trace
                assert b"\x1b[32mcompleted\x1b[0m" in trace
                # A nonzero child status is a result, not a Cageforge failure.
                assert b"\x1b[38;5;214mcompleted\x1b[0m" in trace, trace
            if fmt == "json":
                if auto_acl:
                    warning, record = map(json.loads, trace.splitlines())
                    assert warning["severity"] == "warning" and warning["code"] == "windows_legacy_acl"
                    assert warning["message"]
                else:
                    record = json.loads(trace)
                assert record["kind"] == "diagnostic_trace"
                exits = [e for e in record["events"] if e["operation"] == "workload_exit"]
                assert len(exits) == 1 and exits[0]["exit_code"] == 7
                assert exits[0]["outcome"] == "completed"
            else:
                assert b"exit code 7" in trace
            assert b"child stdout" not in trace and b"child stderr" not in trace


def check_linux_network(workspace, service, offline_profile):
    # The profile grants access to its own directory, which must contain the service.
    profile = workspace / "direct-network.toml"
    profile.write_bytes((ROOT / "crates/cageforge-config/examples/direct-network.toml").read_bytes())
    with socket.socket() as live, socket.socket() as refused, socket.socket(type=socket.SOCK_DGRAM) as udp:
        endpoints = []
        for sock in (live, refused, udp):
            sock.bind(("127.0.0.1", 0))
            endpoints.append(f"127.0.0.1:{sock.getsockname()[1]}")
        live.listen(2)
        check_live_trace(workspace, service, profile, endpoint=endpoints[0])
        udp.settimeout(2)
        run = subprocess.run(
            [CLI, "--diagnostic-trace=full", "--diagnostic-format", "json", "run", "--approve",
             "--permission-store", workspace / "net-store.json", "--config", profile,
             "--", service, "--loopback", *endpoints],
            cwd=workspace, capture_output=True, timeout=20, check=True,
        )
        assert udp.recv(16) == b"ok"
        offline = subprocess.run(
            [CLI, "--diagnostic-trace=full", "--diagnostic-format", "json", "run", "--approve",
             "--permission-store", workspace / "offline-store.json", "--config", offline_profile,
             "--", service, "--offline", endpoints[0]],
            cwd=workspace, capture_output=True, timeout=20, check=True,
        )
        failures = [e["linux_access"] for e in json.loads(offline.stderr)["events"]
                    if e["kind"] == "network" and e["outcome"] == "failed"]
        assert failures, offline.stderr
        for access in failures:
            if access["syscall"] == "socket":
                assert access["target"] == "AF_INET"
            else:
                assert access["syscall"] == "connect" and access["target"] == endpoints[0]
    events = json.loads(run.stderr)["events"]
    accesses = [e["linux_access"] for e in events if e["kind"] == "network"]
    assert [(a["syscall"], a["target"], a["result"]) for a in accesses] == [
        ("connect", endpoints[0], 0), ("connect", endpoints[1], -errno.ECONNREFUSED),
        ("sendto", endpoints[2], 2),
    ], accesses


def check_linux_trace_limit(workspace, service, profile):
    run = subprocess.run(
        [CLI, "--diagnostic-trace=full", "--diagnostic-format", "json", "run", "--approve",
         "--config", profile, "--", service, "--repeat-open", workspace / "missing.ini"],
        cwd=workspace, capture_output=True, timeout=20,
    )
    assert run.returncode == 7
    trace = json.loads(run.stderr)
    assert trace["truncated"] and trace["dropped_events"] > 0
    assert len(trace["events"]) <= 128
    assert any(e.get("exit_code") == 7 for e in trace["events"])


def check_live_trace(workspace, service, profile, *, windows_audit=False, endpoint=None):
    # The fixture cannot exit before release. Seeing records first proves live delivery.
    with TemporaryDirectory() as logdir:
        path = Path(logdir) / "trace.jsonl"
        prefix = b'{"previous_run":true}\n'
        path.write_bytes(prefix)
        target = workspace / ("blocked.ini" if windows_audit else "settings.ini")
        with subprocess.Popen(
            [CLI, "--diagnostic-log", path, "run", "--approve", "--config", profile,
             "--permission-store", workspace / "live-store.json", "--", service, "--live-trace", target, *([endpoint] if endpoint else [])],
            cwd=workspace, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    lines = path.read_bytes().split(b"\n")[:-1]
                    entries = [json.loads(raw) for raw in lines[1:]]
                    events = [e["event"] for e in entries if e["type"] == "event"]
                    if OS == "linux":
                        opens = [e["linux_access"] for e in events if e["kind"] == "filesystem"]
                        parent = [op for op in opens if op.get("target") == str(target)]
                        child_path = str(target.with_name("child-only-missing.ini"))
                        child = [op for op in opens if op.get("target") == child_path]
                        seen = (len(parent) > 128 and len(child) == 1
                                and child[0]["result"] == -errno.ENOENT
                                and child[0]["tid"] not in {op["tid"] for op in parent})
                        if endpoint:
                            seen = seen and any(e.get("linux_access", {}).get("target") == endpoint
                                                and e["kind"] == "network" for e in events)
                    elif windows_audit:
                        # The fixture opens the blocked file 256 times. Observe more
                        # than one 32-event worker batch while the read stream is idle.
                        seen = sum(e["operation"] == "windows_file_handle_request" for e in events) > 32
                    else:
                        seen = any(e["operation"] == "wait" and e["outcome"] == "started" for e in events)
                    if seen:
                        break
                    if process.poll() is not None:
                        raise AssertionError((process.returncode, process.stderr.read()))
                    time.sleep(0.05)
                else:
                    raise AssertionError(("no live events before exit", events[-5:]))
                assert process.poll() is None
            finally:
                stdout, stderr = process.communicate(input=b"release\n", timeout=20)
        assert (process.returncode, stdout, stderr) == (7, b"", b"")
        assert path.read_bytes().startswith(prefix)
        records = [json.loads(raw) for raw in path.read_bytes().splitlines()[1:]]
        if windows_audit:
            gaps = [r["event"] for r in records if r.get("event", {}).get("operation") == "windows_audit_unavailable"]
            assert not gaps, gaps
        assert [r["sequence"] for r in records] == list(range(1, len(records) + 1))
        assert len({r["run_id"] for r in records}) == 1
        assert any(r.get("event", {}).get("exit_code") == 7 for r in records)


def check_windows_pair(cli, service, profile, evidence, root):
    """Both workloads hold their grants while the other attempts its reads."""
    from shutil import copy2

    with ExitStack() as stack:
        personal = root / "personal.ini"
        personal.write_text("private")
        commands = []
        for code in (17, 23):
            work = root / str(code)
            work.mkdir()
            copy2(service, work / "reader.exe")
            copy2(profile, work / "sandbox.toml")
            (work / "own.ini").write_text(str(code))
            (work / "child.ini").write_text("child")
        for code, peer in ((17, 23), (23, 17)):
            work = root / str(code)
            log = evidence / f"{code}.jsonl"
            stdout = evidence / f"{code}.stdout"
            out = stack.enter_context(stdout.open("wb"))
            err = stack.enter_context((evidence / f"{code}.stderr").open("wb"))
            proc = subprocess.Popen(
                [cli, "--diagnostic-log", log, "run", "--approve", "--config", work / "sandbox.toml",
                 "--permission-store", work / "store.json", "--", work / "reader.exe", "--isolated-read",
                 work / "own.ini", str(code), root / str(peer) / "own.ini", personal],
                cwd=work, stdin=subprocess.PIPE, stdout=out, stderr=err,
            )
            def stop(p=proc):
                if p.poll() is None:
                    p.stdin.close()
                    try:
                        p.wait(10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(5)
                p.stdin.close()
            stack.callback(stop)
            commands.append((proc, code, stdout, log))
        def file_events(records):
            return [r["event"]["windows_file_open"] for r in records
                    if r.get("event", {}).get("operation") == "windows_file_open"]

        groups = {}
        deadline = time.monotonic() + 60
        while len(groups) != len(commands):
            for proc, code, stdout, log in commands:
                assert proc.poll() is None, ("command exited before release", code)
                header = stdout.read_bytes()
                if code in groups or not header.endswith(b"\n") or not log.exists():
                    continue
                parent, child, *members = map(int, header.split())
                assert parent != child and {parent, child} <= set(members)
                records = [json.loads(line) for line in log.read_bytes().split(b"\n")[:-1]]
                opens = file_events(records)
                observed = {(e["pid"], Path(e["path"]), e["ntstatus"]) for e in opens}
                peer = 23 if code == 17 else 17
                expected = {(parent, root / str(code) / "own.ini", 0),
                            (child, root / str(code) / "child.ini", 0),
                            (parent, root / str(peer) / "own.ini", 0xc0000022),
                            (parent, personal, 0xc0000022)}
                if expected <= observed:
                    groups[code] = set(members)
            assert time.monotonic() < deadline, ("missing live Kernel-File evidence", groups)
            time.sleep(.05)
        assert groups[17].isdisjoint(groups[23]), groups
        for p, *_ in commands:
            p.stdin.write(b"release\n")
            p.stdin.flush()
        ids = set()
        for p, code, _, log in commands:
            assert p.wait(30) == code
            records = [json.loads(line) for line in log.read_bytes().splitlines()]
            assert {e["pid"] for e in file_events(records)} <= groups[code]
            run_ids = {r["run_id"] for r in records}
            assert len(run_ids) == 1
            ids.update(run_ids)
            assert [r["sequence"] for r in records] == list(range(1, len(records) + 1))
            assert {r["event"]["exit_code"] for r in records
                    if "exit_code" in r.get("event", {})} == {code}
        assert len(ids) == 2


def main():
    if OS == "linux" and sys.argv[2:3] == ["--linux-trace-fixture"]:
        from shutil import copy2

        with TemporaryDirectory() as tmp:
            workspace = Path(tmp).resolve()
            service = workspace / "config-reader"
            copy2(sys.argv[3], service)
            profile = workspace / "sandbox.toml"
            copy2(ROOT / "crates/cageforge-config/examples/runnable/linux/smoke.toml", profile)
            (workspace / "settings.ini").write_text("secret-fixture-value", encoding="utf-8")
            exercise(workspace, service, profile, "success", "json")
            exercise(workspace, service, profile, "fatal", "json")
            check_linux_network(workspace, service, profile)
            check_linux_trace_limit(workspace, service, profile)
            check_live_trace(workspace, service, profile)
        print("Native Linux file, socket and bounded trace checks passed.")
        return
    check_concurrent_first_launches()
    with TemporaryDirectory() as tmp:
        workspace = Path(tmp).resolve()
        runtime = workspace / "bin"
        runtime.mkdir()
        service = runtime / ("config-reader.exe" if OS == "windows" else "config-reader")
        subprocess.run(["rustc", "--edition=2024", ROOT / "ci/cli/config-reader.rs",
                        "-o", service], check=True)
        (workspace / "settings.ini").write_text("secret-fixture-value", encoding="utf-8")
        base = ROOT / "crates/cageforge-config/examples/runnable" / OS / "smoke.toml"
        toml = base.read_text(encoding="utf-8")
        if OS == "macos":
            toml += "\n[profiles.smoke.platforms.macos.runtime]\nexecutable_roots = [" + json.dumps(str(runtime)) + "]\n"
        profile = workspace / "sandbox.toml"
        profile.write_text(toml, encoding="utf-8")
        check_missing_executable(workspace, profile, runtime)
        check_stream_presentation(workspace, service, profile)
        check_live_trace(workspace, service, profile)
        if OS == "windows":
            with TemporaryDirectory() as logs, TemporaryDirectory() as pair_root:
                check_windows_pair(CLI, service, profile, Path(logs), Path(pair_root).resolve())
        if OS == "linux":
            check_linux_network(workspace, service, profile)
            check_linux_trace_limit(workspace, service, profile)
        audited_file = sys.argv[2:] == ["--audit-windows-fixture"]
        if sys.argv[2:] and not (audited_file and OS == "windows"):
            raise ValueError("unsupported startup-trace test options")
        modes = ["success", "fatal", "recover", "denied-fatal", "denied-recover"]
        blocked = workspace / "blocked.ini"
        if audited_file:
            # Exercise the ordinary machine configuration before installing the
            # test file's audit rule. The original child outcome is authoritative.
            exercise(workspace, service, profile, "fatal", "json")
            blocked.write_bytes(b"secret-fixture-value")
            audit_setup = ["pwsh", "-NoProfile", "-NonInteractive", "-File",
                           ROOT / "ci/cli/windows-file-audit-fixture.ps1", "-FixturePath", blocked]
            subprocess.run([*audit_setup, "-Action", "Prepare"], check=True, timeout=30)
        elif OS == "windows":
            # Opening a directory as a regular file yields access denied on
            # Windows. The service reports the status without assigning a rule.
            blocked.mkdir()
        else:
            blocked.write_bytes(b"secret-fixture-value")
            blocked.chmod(0)
        try:
            if audited_file:
                check_live_trace(workspace, service, profile, windows_audit=True)
                with connection_failure_auditing():
                    check_network_denials(workspace, service, profile)
            for mode in modes:
                exercise(workspace, service, profile, mode, None)
                exercise(workspace, service, profile, mode, "human")
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = [pool.submit(exercise, workspace, service, profile, mode, "json", audited_file=audited_file)
                           for mode in modes]
                for result in results:
                    result.result()
        finally:
            if audited_file:
                subprocess.run([*audit_setup, "-Action", "Restore"], check=True, timeout=30)
            if OS in {"linux", "macos"}:
                blocked.chmod(0o600)
        if audited_file:
            print("windows: actual Security 4656 denial observed on fatal and recovered reads")
        print(f"{OS}: service read, fatal error and recovery passed (lifecycle evidence)")


if __name__ == "__main__":
    main()
