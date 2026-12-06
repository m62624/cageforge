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


def exercise(workspace, service, profile, mode, trace):
    path = workspace / ("settings.ini" if mode == "success" else "missing.ini")
    options = ["--diagnostic-trace", "--diagnostic-format", "json"] if trace else []
    result = subprocess.run(
        [CLI, *options, "run", "--config", profile, "--permission-store",
         workspace / ("store-" + mode + ".json"), "--approve", "--",
         service, path, "optional" if mode == "recover" else "required"],
        cwd=workspace, capture_output=True, timeout=60,
    )
    status = 1 if mode == "fatal" else 0
    assert result.returncode == status, (mode, result.returncode, result.stderr)
    assert result.stdout == (b"ready\n" if status == 0 else b""), result.stdout
    authored = "конфигурация отсутствует\n".encode() if mode != "success" else b""
    if not trace:
        assert result.stderr == authored, result.stderr
        return
    assert result.stderr.startswith(authored), result.stderr
    record = json.loads(result.stderr[len(authored):])
    assert record["backend"] == OS
    assert record["collectors"]["native_operations"] == "unavailable"
    assert record["workload_output"] == "child_on_inherited_streams"
    assert record["file_open_limitation"]
    exits = [event for event in record["events"] if event["operation"] == "workload_exit"]
    assert len(exits) == 1 and exits[0]["exit_code"] == status, exits
    assert exits[0]["attribution"] == "observation"
    assert all(event["outcome"] != "failed" for event in record["events"])
    for secret in ("secret-fixture-value", str(path), authored.decode().strip()):
        if secret:
            assert secret not in json.dumps(record, ensure_ascii=False)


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
        for mode in ("success", "fatal", "recover"):
            exercise(workspace, service, profile, mode, False)
        # Fatal and recovered outcomes distinguish overlapping executions even
        # though both observe the same missing file at the application boundary.
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = [pool.submit(exercise, workspace, service, profile, mode, True)
                       for mode in ("success", "fatal", "recover")]
            for result in results:
                result.result()
        print(f"{OS}: service read, fatal error and recovery passed (lifecycle evidence)")


if __name__ == "__main__":
    main()
