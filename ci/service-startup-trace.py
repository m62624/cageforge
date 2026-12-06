# SPDX-License-Identifier: Apache-2.0
"""Run the same service through the installed native CLI in each CI guest."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(sys.argv[1]).resolve(strict=True)
OS = {"darwin": "macos", "win32": "windows", "linux": "linux"}[sys.platform]


def exercise(workspace, service, profile, mode, output_format, *, audited_file=False):
    denied = mode.startswith("denied-")
    recover = mode in {"recover", "denied-recover"}
    name = "blocked.ini" if denied else "settings.ini" if mode == "success" else "missing.ini"
    path = workspace / name
    options = ["--diagnostic-trace", "--diagnostic-format", output_format] if output_format else []
    identity = workspace / ("fixture-" + mode + ".pid")
    extra = [identity] if audited_file else []
    result = subprocess.run(
        [CLI, *options, "run", "--config", profile, "--permission-store",
         workspace / ("store-" + mode + ".json"), "--approve", "--",
         service, path, "optional" if recover else "required", *extra],
        cwd=workspace, capture_output=True, timeout=60,
    )
    status = int(mode != "success" and not recover)
    assert result.returncode == status, (mode, result.returncode, result.stderr)
    assert result.stdout == (b"ready\n" if status == 0 else b""), result.stdout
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
        assert "file-open evidence:" in trace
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
            expected = "available" if "win32_error" not in audit or audit["denied_requests"] or audit["read_accesses"] else "unavailable"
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
                                    ROOT / "ci/windows-file-audit-fixture.ps1",
                                    "-Action", "Inspect", "-FixturePath", path,
                                    "-FixturePid", str(int(identity.read_text()))],
                                   check=True, timeout=20)
                    raise AssertionError((mode, audit))
                assert "hint" not in record
            assert all(e["outcome"] == "failed" and e["attribution"] == "observation" for e in requests)
        else:
            assert record["collectors"]["native_operations"] == "unavailable"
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
                   if e["operation"] != "windows_file_handle_request")
    for private in ("secret-fixture-value", name, authored.decode().strip()):
        if private:
            assert private not in trace


def check_missing_executable(workspace, profile, runtime):
    missing = runtime / ("missing-command.exe" if OS == "windows" else "missing-command")
    assert not missing.exists()
    result = subprocess.run(
        [CLI, "--diagnostic-trace", "--diagnostic-format", "json", "run", "--config",
         profile, "--permission-store", workspace / "missing-program-store.json",
         "--approve", "--", missing],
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
        else:
            assert report["code"] == "windows_process_creation_failed", report
            assert report["operation"] == "create_process"
            assert any(f["domain"] == "win32" and f["code"] in (2, 3) for f in report["native"])
        assert all(e["operation"] != "workload_exit" for e in report["trace"]["events"])
        assert "exit_status_source" not in report["trace"]


def main():
    with TemporaryDirectory() as tmp:
        workspace = Path(tmp).resolve()
        runtime = workspace / "bin"
        runtime.mkdir()
        service = runtime / ("config-reader.exe" if OS == "windows" else "config-reader")
        subprocess.run(["rustc", "--edition=2024", ROOT / "ci/config-reader.rs",
                        "-o", service], check=True)
        (workspace / "settings.ini").write_text("secret-fixture-value", encoding="utf-8")
        base = ROOT / "crates/cageforge-config/examples/runnable" / OS / "smoke.toml"
        toml = base.read_text(encoding="utf-8")
        if OS == "macos":
            toml += "\n[profiles.smoke.platforms.macos.runtime]\nexecutable_roots = [" + json.dumps(str(runtime)) + "]\n"
        profile = workspace / "sandbox.toml"
        profile.write_text(toml, encoding="utf-8")
        check_missing_executable(workspace, profile, runtime)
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
                           ROOT / "ci/windows-file-audit-fixture.ps1", "-FixturePath", blocked]
            subprocess.run([*audit_setup, "-Action", "Prepare"], check=True, timeout=30)
        elif OS == "windows":
            # Opening a directory as a regular file yields access denied on
            # Windows. The service reports the status without assigning a rule.
            blocked.mkdir()
        else:
            blocked.write_bytes(b"secret-fixture-value")
            blocked.chmod(0)
        try:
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
