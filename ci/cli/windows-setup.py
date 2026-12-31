# SPDX-License-Identifier: Apache-2.0
"""Run only on a disposable Windows runner with no Cageforge installation."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import tomllib

ROOT = Path(os.environ["ProgramData"]) / "Cageforge/windows-sandbox"
CLI = Path(sys.argv[1]).resolve(strict=True)
EXAMPLES = runpy.run_path("ci/cli/config-examples.py")
NAMES = r"\bCgf(?:Off|On)_[0-9a-f]{12}\b"
WARNING = "can start large projects more slowly than MXC"


def run_cli(*args, **env):
    return subprocess.run([CLI, "--color", "never", *args], text=True, capture_output=True,
                          errors="replace", timeout=120, env={**os.environ, **env})


def command(*args, success=True, **env):
    result = run_cli(*args, **env)
    assert (result.returncode == 0) == success, result
    return result


def resources():
    users = subprocess.check_output(["net.exe", "user"]).decode("ascii", "replace")
    rules = subprocess.check_output([
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; (New-Object -ComObject HNetCfg.FwPolicy2).Rules | ForEach-Object { $_.Name } "
        r"| Where-Object { $_ -match '^Cageforge\.[a-f0-9]{16}\.(mxc-peer|proxy-peer)$' }",
    ], text=True)
    return set(re.findall(NAMES, users)), sorted(name.split(".")[-1] for name in rules.splitlines())


def absent():
    assert "setup is missing" in command("setup", "status").stdout
    assert not list(ROOT.glob("*/setup.json"))
    assert not list(ROOT.glob("*/credentials.json.dpapi"))
    assert not list(ROOT.glob("*/capabilities.db"))
    assert not list(ROOT.glob("*/maintenance.toml"))
    assert resources() == (set(), [])


def check_setup_helper_pins(work):
    """A rejected pair must never fall back to the CLI's intact embedded helpers."""
    # Let Cageforge create both owner-only directories even on elevated runners.
    pair = Path(work).resolve() / "trusted" / "helpers"
    command("helpers", "embedded", "--directory", pair)
    pins = (pair / "manifest.json").rename(pair.parent / "pins.json")
    original = pins.read_bytes()
    selected = ["--helpers-dir", pair, "--trusted-manifest", pins]
    for name in ("cageforge-windows-setup.exe", "cageforge-windows-command-runner.exe"):
        manifest = json.loads(original)
        entry, = [item for item in manifest["files"] if item["name"] == name]
        entry["sha256"] = "0" * 64
        pins.write_text(json.dumps(manifest), encoding="utf-8")
        for operation in ("install", "uninstall"):
            result = command("--diagnostic-format", "json", "setup", operation,
                             *selected, success=False)
            assert json.loads(result.stderr)["code"] == "helper_checksum_mismatch", result
    pins.write_bytes(original)
    # Automatic setup can select MXC even when this launch requires ACL.
    for action in ("doctor", "check", "run"):
        argv = [] if action == "doctor" else ["--windows-os-pipes", "--", "cmd.exe", "/d", "/c", "exit"]
        result = command("--diagnostic-format", "json", action, "--windows-backend", "acl",
                         *selected, *argv, success=False)
        report = EXAMPLES["failure_report"](action, result.stderr)
        assert result.returncode == 2 and report["code"] == "windows_setup_missing", result
        assert report["hint"].count("setup install") == 1, report
        assert "setup install --windows-backend acl" in report["hint"], report
        assert "same helper options" in report["hint"], report
    absent()
    return selected


def installed(target):
    status = command("setup", "status").stdout
    assert f"Installed backends: {target.title()}" in status
    marker, = ROOT.glob("*/setup.json")
    state = json.loads(marker.read_bytes())
    assert state["backends"] == target
    accounts = state.get("accounts")
    acl = target in ("acl", "both")
    settings = marker.with_name("maintenance.toml")
    assert settings.is_file() == acl
    assert ("ACL maintenance:" in status) == acl, status
    assert (f"Settings: {settings}" in status) == acl, status
    assert bool(accounts) == acl
    assert (marker.parent / "credentials.json.dpapi").is_file() == acl
    names = {accounts["offline_name"], accounts["online_name"]} if acl else set()
    rules = ["proxy-peer"] if acl else []
    if target != "acl":
        rules.insert(0, "mxc-peer")
    actual = resources()
    assert actual == (names, rules), (actual, names, rules)
    return accounts


def check_parallel_edits(settings):
    """Two successful edits must compose. A stale writer must identify its conflict."""
    expected = tomllib.loads(settings.read_text(encoding="utf-8"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        writes = {
            pool.submit(run_cli, "--diagnostic-format", "json", "setup", "maintenance",
                        "--" + key.replace("_", "-"), str(value)): (key, value)
            for key, value in (("unused_days", 21), ("idle_seconds", 45))
        }
        reader = command("setup", "maintenance")
        assert "ACL maintenance: Enabled" in reader.stdout.splitlines(), reader
    saved = 0
    for request, (key, value) in writes.items():
        result = request.result()
        if result.returncode == 0:
            expected["acl"]["cleanup"][key] = value
            saved += 1
        else:
            assert not result.stdout, result
            assert json.loads(result.stderr)["code"] == "windows_setup_maintenance_conflict", result
    assert saved > 0
    assert tomllib.loads(settings.read_text(encoding="utf-8")) == expected
    assert not settings.with_suffix(".toml.next").exists()


def check_maintenance():
    """Use one clean ACL installation before any commands create activity."""
    settings, = ROOT.glob("*/maintenance.toml")
    database = settings.with_name("capabilities.db")
    before = database.read_bytes()
    template = Path("crates/cageforge-windows/examples/maintenance.toml").read_bytes()
    assert settings.read_bytes() == template
    with TemporaryDirectory() as other:
        # An explicit root must never fall back to the default installation.
        status = command("setup", "status", "--state-dir", other)
        assert "setup is missing" in status.stdout, status
        refused = command("setup", "maintenance", "--state-dir", other, "--enabled", "false",
                          success=False)
        assert "windows_setup_missing" in refused.stderr and "setup install" not in refused.stderr
        assert not list(Path(other).iterdir())
        assert settings.read_bytes() == template

    def inspect(state, *location):
        for args in [("doctor",), ("setup", "status"), ("setup", "stats"), ("setup", "maintenance")]:
            report = command(*args, *location).stdout
            assert f"ACL maintenance: {state}" in report.splitlines(), report
            assert f"Settings: {settings}" in report.splitlines(), report
            if state == "Paused":
                assert "Invalid setting: target_database_mib" in report, report
                assert "Expected a value below max_database_mib." in report, report
            if args[-1] == "stats":
                for label in ("Database size", "Managed objects", "Projects", "Last cleanup", "Deferred records"):
                    assert label in report, report
        assert database.read_bytes() == before

    def invalid(*options):
        original = settings.read_bytes()
        result = command("--diagnostic-format", "json", "setup", "maintenance", *options, success=False)
        assert result.returncode == 2 and not result.stdout, result
        assert json.loads(result.stderr)["code"] == "windows_setup_maintenance_invalid", result
        assert settings.read_bytes() == original

    settings.unlink()
    inspect("Enabled (defaults)", "--state-dir", ROOT)
    assert not settings.exists()
    result = command("setup", "maintenance", "--enabled", "false")
    assert "ACL maintenance: Disabled" in result.stdout
    inspect("Disabled")
    command("setup", "prune", "--all", "--dry-run")
    missing = ("setup", "prune", "--project", "not-registered", "--dry-run")
    text = command(*missing, success=False)
    structured = command("--diagnostic-format", "json", *missing, success=False)
    assert text.returncode == structured.returncode == 2
    report = json.loads(structured.stderr)
    assert report["code"] == "windows_setup_project_cleanup"
    assert report["causes"][0]["code"] == "windows_project_unknown"
    assert "setup stats" not in report["message"] and "\x1b" not in structured.stderr
    assert "cageforge-cli setup stats" in report["hint"]
    assert text.stderr.count(report["hint"]) == 1
    assert "Keep the permissions journal" in text.stderr
    invalid("--unused-days", "0")
    invalid("--max-database-mib", "384")
    refused = command("setup", "maintenance", "--target-database-mib", "512", success=False)
    assert "Invalid setting: target_database_mib" in refused.stderr, refused
    assert "Expected a value below max_database_mib." in refused.stderr, refused

    settings.write_bytes(b"[acl.cleanup]\ntarget_database_mib = 512\n")
    inspect("Paused")
    invalid("--enabled", "true")
    settings.write_bytes(template)
    check_parallel_edits(settings)
    command("setup", "maintenance", "--unused-days", "14")
    command("setup", "maintenance", "--max-database-mib", "1024", "--target-database-mib", "768",
            "--check-interval-hours", "6", "--idle-seconds", "90", "--enabled", "true")
    saved = settings.read_bytes()
    assert tomllib.loads(saved.decode())["acl"]["cleanup"] == {
        "enabled": True, "check_interval_hours": 6, "unused_days": 14,
        "max_database_mib": 1024, "target_database_mib": 768, "idle_seconds": 90,
    }
    inspect("Enabled")
    report = " ".join(command("setup", "stats").stdout.split())
    for expected in ("Check interval 6 hours", "Unused permissions 14 days",
                     "Database limit 1024 MiB", "Cleanup target 768 MiB", "Idle time 90 seconds"):
        assert expected in report, report
    assert settings.read_bytes() == saved


def profile_path(sid):
    import winreg

    key = rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as profile:
            return Path(os.path.expandvars(winreg.QueryValueEx(profile, "ProfileImagePath")[0]))
    except FileNotFoundError:
        return None


def used_profiles(accounts, direct):
    if not accounts:
        return {}
    if direct:
        source = EXAMPLES["EXAMPLES"] / "runnable/windows/network.toml"
        cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
        # Use the online account without sending any network traffic.
        with TemporaryDirectory() as work:
            config = Path(work) / source.name
            config.write_bytes(source.read_bytes())
            result = subprocess.run([CLI, "run", "--approve", "--windows-backend", "acl",
                                     "--config", config, "--profile", "direct", "--", cmd,
                                     "/d", "/c", "echo", "verified"], cwd=work,
                                    capture_output=True, text=True, timeout=120, check=True)
            assert result.stdout.strip() == "verified", result
    profiles = {}
    for role in ("offline", "online"):
        sid = accounts[f"{role}_sid"]
        path = profile_path(sid)
        if role == "offline" or direct:
            assert path and path.is_dir(), f"Missing {role} profile before uninstall"
        if path:
            profiles[sid] = path
    return profiles


def profile_bytes(path):
    """Count file lengths. Do not follow profile junctions."""
    pending = [path]
    total = 0
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        total += info.st_size
        except OSError:
            return None
    return total


def check_profiles_removed(profiles):
    deadline = time.monotonic() + 5
    for sid, path in profiles.items():
        assert profile_path(sid) is None, "Uninstall retained the profile registration"
        while os.path.lexists(path) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not os.path.lexists(path), "Uninstall retained the profile directory"


def exercise(mode):
    if sys.argv[2] == "server":
        # Windows Server lacks PSEC. Exercise the offline account there.
        cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
        result = command("run", "--windows-backend", mode, "--windows-os-pipes",
                         "--", cmd, "/d", "/c", "echo", "verified")
        assert result.stdout.strip() == "verified", result
        return
    with TemporaryDirectory() as work, EXAMPLES["local_origin"]() as origin:
        curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
        url = f"http://127.0.0.1:{origin.server_port}/probe"
        EXAMPLES["check_windows_proxy"](CLI, Path(work), curl, origin, url, [mode])


def checkpoint_rows(db):
    """Compare the full installation, object and descriptor records across upgrade."""
    return (
        db.execute("SELECT id, value FROM installation ORDER BY id").fetchall(),
        db.execute("SELECT id, descriptor, value FROM acl ORDER BY id").fetchall(),
        db.execute("SELECT id, digest, value FROM descriptors ORDER BY id").fetchall(),
    )


def previous_checkpoint(database):
    """Reproduce the released v1 layout from this disposable runner's settled v2 fixture."""
    with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as db:
        assert db.execute("PRAGMA journal_mode=TRUNCATE").fetchone() == ("truncate",)
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        db.execute("BEGIN IMMEDIATE")
        records = checkpoint_rows(db)
        (key, header), = records[0]
        # Both versions bind the postcard payload to installation key zero.
        assert key == 0 and header[32] == 2
        assert header[:32] == sha256(b"\0" + header[32:]).digest()
        payload = bytes([1]) + header[33:]
        previous = sha256(b"\0" + payload).digest() + payload
        db.execute("UPDATE installation SET value=? WHERE id=0", (previous,))
        db.execute("DROP TABLE maintenance")
        db.execute("PRAGMA user_version=0")
        db.commit()
        return records


def check_legacy_upgrade(accounts):
    """Exercise a v1 journal and old marker on both Windows runners."""
    marker, = ROOT.glob("*/setup.json")
    settings = marker.with_name("maintenance.toml")
    edits = settings.read_bytes()
    database = marker.with_name("capabilities.db")
    original = marker.read_bytes()
    records = previous_checkpoint(database)
    before = database.read_bytes()
    command("setup", "stats")
    assert database.read_bytes() == before
    legacy = json.loads(original)
    assert legacy.pop("backends") == "acl"
    # Older releases have different helper hashes. Report the upgrade first.
    legacy["setup_helper_sha256"] = "0" * 64
    old = json.dumps(legacy).encode()
    mxc = sys.argv[2] == "psec"
    try:
        # An unknown backend must not be mistaken for a missing field.
        malformed = json.dumps({**legacy, "backends": None}).encode()
        marker.write_bytes(malformed)
        for args in [("doctor",), ("setup", "install")]:
            refused = command(*args, success=False)
            assert "windows_setup_state_decode" in refused.stderr, refused
            assert "Keep the setup files" in refused.stderr, refused
            assert "legacy ACL installation" not in refused.stdout
            assert marker.read_bytes() == malformed and database.read_bytes() == before
        marker.write_bytes(old)
        try:
            database.write_bytes(b"invalid test journal")
            for args in [("doctor",), ("setup", "install")]:
                refused = command(*args, success=False)
                assert "Keep the setup files" in refused.stderr, refused
                assert "setup uninstall" not in refused.stdout + refused.stderr
                assert database.read_bytes() == b"invalid test journal" and marker.read_bytes() == old
        finally:
            database.write_bytes(before)
        status = command("setup", "status")
        assert "LegacyAcl" in status.stdout, status
        result = command("doctor", success=mxc)
        assert "legacy ACL installation" in result.stdout, result
        guidance = result.stdout if mxc else result.stderr
        assert "cageforge-cli setup install" in guidance, result
        assert ("setup install --windows-backend mxc" in result.stdout) == mxc, result
        if mxc:
            assert result.stdout.index("setup uninstall") < result.stdout.index("setup install --windows-backend mxc")
        explicit = command("doctor", "--windows-backend", "acl", success=False)
        assert "windows_setup_legacy_acl" in explicit.stderr, explicit
        assert (explicit.stdout + explicit.stderr).count("cageforge-cli setup install") == 1, explicit
        structured = command("--diagnostic-format", "json", "doctor", "--windows-backend", "acl",
                             success=False)
        report = EXAMPLES["failure_report"]("doctor", structured.stderr)
        assert report["code"] == "windows_setup_legacy_acl", structured
        hint = report["hint"]
        assert "cageforge-cli setup install" in hint and explicit.stderr.count(hint) == 1, explicit
        assert "setup uninstall" not in explicit.stdout + explicit.stderr
        assert marker.read_bytes() == old and database.read_bytes() == before
    except BaseException:
        marker.write_bytes(original)
        raise
    result = command("setup", "install")
    assert "keeps its accounts" in result.stdout, result
    assert "cageforge-cli setup install" not in result.stdout, result
    assert installed("both" if mxc else "acl") == accounts
    assert settings.read_bytes() == edits
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert db.execute("SELECT id FROM maintenance").fetchall() == [(0,)]
        assert checkpoint_rows(db) == records
    assert "legacy ACL installation" not in command("doctor").stdout


def uninstall(*helpers):
    result = command("setup", "uninstall", *helpers)
    assert "Windows Cageforge setup was removed" in result.stdout, result
    assert "Cleanup records pending" not in result.stdout, result
    # This suite captures both streams. Progress belongs on the terminal.
    assert "Restoring permissions" not in result.stdout + result.stderr, result


def check_recovery_preview():
    for selector, action in [("--recovery", "retry"), ("--discard-recovery", "discard")]:
        result = command("setup", "prune", selector, "--dry-run")
        assert f"Recovery records to {action}  0" in result.stdout, result
        if action == "discard":
            assert "does not restore permissions" in result.stdout, result


def uninstall_with_moved_file(*helpers):
    """An outstanding ACL must not keep either account or require a reinstall."""
    with TemporaryDirectory() as work:
        root = Path(work) / "cache"
        root.mkdir()
        index = root / "index"
        moved = root.parent / "moved"
        index.write_bytes(b"verified")
        cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
        result = subprocess.run(
            [CLI, "--color", "never", "run", "--windows-backend", "acl",
             "--windows-os-pipes", "--read", ".", "--", cmd, "/d", "/c", "type index"],
            cwd=root, capture_output=True, text=True, timeout=120, check=True,
        )
        assert result.stdout.strip() == "verified", result
        index.rename(moved)
        result = command("setup", "uninstall", *helpers)
        assert "Cleanup records pending" in result.stdout, result
        assert "setup prune --recovery" in result.stdout, result
        assert "setup prune --discard-recovery --dry-run" in result.stdout, result
        assert "Restoring permissions" not in result.stdout + result.stderr, result
        absent()
        archive, = ROOT.glob("*/recovery-*.db")
        saved = archive.read_bytes()
        preview = command("setup", "prune", "--discard-recovery", "--dry-run")
        assert re.search(r"records to discard +[1-9]", preview.stdout), preview
        assert archive.read_bytes() == saved
        moved.rename(index)
        retried = command("setup", "prune", "--recovery")
        assert "Cleanup records pending" not in retried.stdout, retried
        assert not archive.exists() and index.read_bytes() == b"verified"


def lifecycle(first, second=None, *, quiet=False, helpers=()):
    free = shutil.disk_usage(os.environ["SystemRoot"]).free
    expected = first or ("mxc" if sys.argv[2] == "psec" else "acl")
    options = ["--windows-backend", first] if first else []
    result = command("setup", "install", *options, *helpers,
                     CAGEFORGE_ACL_WARNING="never" if quiet else "always")
    accounts = installed(expected)
    assert (WARNING in result.stderr) == (bool(accounts) and not quiet), result
    assert ("MXC is unavailable" in result.stdout) == (first is None and expected == "acl"), result
    if accounts:
        assert set(re.findall(NAMES, result.stdout)) == {accounts["offline_name"], accounts["online_name"]}
        assert "cageforge-cli setup uninstall" in result.stdout
    if expected == "acl" and not second:
        check_maintenance()
    elif expected == "mxc" and not second:
        assert "ACL maintenance:" not in command("doctor").stdout
        refused = command("--diagnostic-format", "json", "setup", "maintenance",
                          "--enabled", "true", success=False)
        assert json.loads(refused.stderr)["code"] == "windows_setup_acl_missing", refused
        assert not list(ROOT.glob("*/maintenance.toml"))
    for backend in (["mxc", "acl"] if expected == "both" else [expected]):
        exercise(backend)
    if second:
        # Check the missing component before adding it. Do not retry with a different backend.
        curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
        refused = command("--diagnostic-format", "json", "run", "--windows-backend", second,
                          "--windows-os-pipes", "--windows-os-sockets", "--net", "example.invalid",
                          "--", curl, "-q", "--version", success=False)
        report = json.loads(refused.stderr.splitlines()[-1])
        assert report["code"] == f"windows_setup_{second}_missing", report
        assert report["hint"].endswith(f"setup install --windows-backend {second}"), report
        command("setup", "install", "--windows-backend", second)
        both = installed("both")
        assert not accounts or both == accounts
        accounts = both
        exercise(second)
        command("setup", "install", "--windows-backend", "both")
        assert installed("both") == both
    profiles = used_profiles(accounts, first == "both")
    if expected == "acl" and not second:
        check_legacy_upgrade(accounts)
    if sys.argv[2] == "server":
        print("ACL profile sizes in bytes", [profile_bytes(p) for p in profiles.values()], flush=True)
        print("System volume bytes used since install", free - shutil.disk_usage(os.environ["SystemRoot"]).free, flush=True)
    if first is None:
        check_recovery_preview()
        assert "setup is ready" in command("setup", "status").stdout
    if (first is None and expected == "acl") or first == "both":
        uninstall_with_moved_file(*helpers)
    else:
        uninstall(*helpers)
    check_profiles_removed(profiles)
    if sys.argv[2] == "server":
        print("System volume net bytes after uninstall", free - shutil.disk_usage(os.environ["SystemRoot"]).free, flush=True)
    absent()
    if first is None:
        check_recovery_preview()
    uninstall()
    absent()
    print(f"Setup {first or 'auto'} -> {second or expected} and repeat uninstall passed", flush=True)


if __name__ == "__main__":
    if sys.platform != "win32" or not (os.getenv("GITHUB_ACTIONS") == "true" or
                                      os.environ["USERNAME"].lower() == "wdagutilityaccount"):
        raise SystemExit("Use a disposable Windows runner.")
    if not __debug__ or sys.argv[2] not in ("server", "psec"):
        raise SystemExit("Run with assertions on a server or psec runner.")
    absent()
    with TemporaryDirectory() as work:
        lifecycle(None, helpers=check_setup_helper_pins(work))
    if sys.argv[2] == "psec":
        lifecycle("acl", quiet=True)
        lifecycle("acl", "mxc")
        lifecycle("both")
        lifecycle("mxc", "acl")
    else:
        for target in ("mxc", "both"):
            command("setup", "install", "--windows-backend", target, success=False)
        absent()
