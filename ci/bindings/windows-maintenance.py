#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Race three ACL hosts, then check that the CLI and wheel see each other's edits."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cageforge import (
    Cageforge,
    CageforgeWindowsSetupError,
    Session,
    WindowsMaintenanceStatus,
    WindowsSetup,
    native_target,
)

ROOT = Path(__file__).resolve().parents[2]
DIST = (
    ROOT
    / "crates/bindings/cageforge-java/jvm/smoke/build/install"
    / "cageforge-java-consumer-smoke/lib"
)


def check_access(session: Session, root: Path) -> None:
    for name, expected, marker in (
        ("app/allowed", 0, b"shared"),
        ("private/denied", 7, b""),
    ):
        args = [str(root / "app/binding-process.exe"), "read", str(root / name)]
        result = session.command(args).output()
        assert (result.exit_code, result.stdout) == (expected, marker), name


def check_cli(winner: WindowsMaintenanceStatus) -> WindowsMaintenanceStatus:
    # A partial CLI edit must keep the winning value, invalidate the previous
    # revision in the wheel and be visible to the still-open Python host.
    result = subprocess.run(
        [
            ROOT / "target/debug/cageforge-cli.exe",
            "--color",
            "never",
            "setup",
            "maintenance",
            "--idle-seconds",
            "90",
        ],
        stdout=subprocess.PIPE,
        encoding="utf-8",
        timeout=120,
        check=True,
    )
    assert f"Settings: {winner.path}" in result.stdout.splitlines(), result.stdout
    report = " ".join(result.stdout.split())
    assert f"Unused permissions {winner.settings.unused_days} days" in report, report
    assert "Idle time 90 seconds" in report, report
    try:
        WindowsSetup.update_maintenance(winner.settings.with_unused_days(15))
    except CageforgeWindowsSetupError as exc:
        assert exc.code == "windows_setup_maintenance_conflict", exc
    else:
        raise AssertionError("A stale Python edit replaced the CLI settings")
    current = WindowsSetup.maintenance()
    assert current.path == winner.path and current.issue is None
    assert repr(current.settings) == repr(winner.settings.with_idle_seconds(90))
    return current


def race(root: Path, cache: Path, session: Session) -> None:
    # Wait for both consumers to read the same settings before releasing either.
    rust = [str(ROOT / "target/debug/maintenance_race.exe")]
    java = [
        str(Path(os.environ["JAVA_HOME"]) / "bin/java.exe"),
        f"-Dcageforge.native.cache={cache}",
        "-cp",
        str(DIST / "*"),
        "ai.cageforge.smoke.MaintenanceRace",
    ]
    children: list[subprocess.Popen[str]] = []
    with ThreadPoolExecutor(max_workers=2) as workers:
        try:
            for command in (rust, java):
                children.append(
                    subprocess.Popen(
                        command,
                        cwd=root,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        text=True,
                    )
                )
            check_access(session, root)
            original = WindowsSetup.maintenance()
            assert original.issue is None and original.settings.unused_days == 30
            for child in children:
                assert child.stdout is not None
                assert (
                    workers.submit(child.stdout.readline).result(timeout=120).strip()
                    == "ready"
                )
            for child in children:
                assert child.stdin is not None
                child.stdin.write("update\n")
                child.stdin.flush()
            try:
                saved = WindowsSetup.update_maintenance(
                    original.settings.with_unused_days(13)
                )
                assert saved.settings.unused_days == 13
                winners = [13]
            except CageforgeWindowsSetupError as exc:
                assert exc.code == "windows_setup_maintenance_conflict", exc
                winners = []
            check_access(session, root)
            observed = []
            for days, child in zip((11, 12), children, strict=True):
                output, _ = child.communicate(timeout=120)
                assert child.returncode == 0, (child.args, output)
                result, count = output.strip().split()
                assert result in {"saved", "conflict"}, output
                if result == "saved":
                    winners.append(days)
                observed.append(int(count))
            latest = WindowsSetup.maintenance()
            assert winners == [latest.settings.unused_days], winners
            assert observed == winners * 2, observed
            assert latest.path == original.path and latest.issue is None
            current = check_cli(latest)
            restored = WindowsSetup.update_maintenance(
                current.settings.with_unused_days(30).with_idle_seconds(
                    original.settings.idle_seconds
                )
            )
            assert repr(restored.settings) == repr(original.settings)
            check_access(session, root)
            print(
                f"Shared ACL settings and file isolation verified, winning edit {winners[0]}"
            )
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=30)


def main(fixture: Path, cache: Path) -> None:
    assert native_target() == "windows-aarch64"
    assert set(WindowsSetup.status().installed_backends) == {"acl", "mxc"}
    with tempfile.TemporaryDirectory(prefix="acl maintenance ") as directory:
        root = Path(directory).resolve()
        app = root / "app"
        app.mkdir()
        (app / "allowed").write_bytes(b"shared")
        (root / "private").mkdir()
        denied = root / "private/denied"
        denied.write_bytes(b"private")
        tool = app / "binding-process.exe"
        shutil.copyfile(fixture, tool)
        profile = root / "profile.toml"
        profile.write_text(
            f"""
default_profile = "race"
[profiles.race.filesystem]
paths = [{{path = "app", access = "read"}}, {{path = "private", access = "deny"}}]
[profiles.race.command]
program = {json.dumps(str(tool))}
working_directory = "app"
[profiles.race.platforms.windows]
backend = "acl"
[profiles.race.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
""",
            encoding="utf-8",
        )
        with Cageforge.from_toml_file(profile) as sandbox, sandbox.start() as session:
            race(root, cache, session)
        assert denied.read_bytes() == b"private"


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
