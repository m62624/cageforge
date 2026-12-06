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


def exercise(workspace, service, profile, mode, output_format):
    denied = mode.startswith("denied-")
    recover = mode in {"recover", "denied-recover"}
    name = "blocked.ini" if denied else "settings.ini" if mode == "success" else "missing.ini"
    path = workspace / name
    options = ["--diagnostic-trace", "--diagnostic-format", output_format] if output_format else []
    result = subprocess.run(
        [CLI, *options, "run", "--config", profile, "--permission-store",
         workspace / ("store-" + mode + ".json"), "--approve", "--",
         service, path, "optional" if recover else "required"],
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
        assert record["collectors"]["native_operations"] == "unavailable"
        assert record["workload_output"] == "child_on_inherited_streams"
        assert record["file_open_limitation"]
        exits = [e for e in record["events"] if e["operation"] == "workload_exit"]
        assert len(exits) == 1 and exits[0]["exit_code"] == status, exits
        assert exits[0]["attribution"] == "observation"
        assert all(event["outcome"] != "failed" for event in record["events"])
    for private in ("secret-fixture-value", name, authored.decode().strip()):
        if private:
            assert private not in trace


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
        modes = ["success", "fatal", "recover", "denied-fatal", "denied-recover"]
        blocked = workspace / "blocked.ini"
        if OS == "windows":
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
                results = [pool.submit(exercise, workspace, service, profile, mode, "json")
                           for mode in modes]
                for result in results:
                    result.result()
        finally:
            if OS in {"linux", "macos"}:
                blocked.chmod(0o600)
        print(f"{OS}: service read, fatal error and recovery passed (lifecycle evidence)")


if __name__ == "__main__":
    main()
