# SPDX-License-Identifier: Apache-2.0
"""Run only on a disposable Windows runner with no Cageforge installation."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(os.environ["ProgramData"]) / "Cageforge/windows-sandbox"
CLI = Path(sys.argv[1]).resolve(strict=True)
EXAMPLES = runpy.run_path("ci/cli/config-examples.py")
NAMES = r"\bCgf(?:Off|On)_[0-9a-f]{12}\b"
WARNING = "can start large projects more slowly than MXC"


def command(*args, success=True, **env):
    result = subprocess.run([CLI, "--color", "never", *args], text=True, capture_output=True,
                            errors="replace", timeout=120, env={**os.environ, **env})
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
    assert resources() == (set(), [])


def installed(target):
    assert f"Installed backends: {target.title()}" in command("setup", "status").stdout
    marker, = ROOT.glob("*/setup.json")
    state = json.loads(marker.read_bytes())
    assert state["backends"] == target
    accounts = state.get("accounts")
    acl = target in ("acl", "both")
    assert bool(accounts) == acl
    assert (marker.parent / "credentials.json.dpapi").is_file() == acl
    names = {accounts["offline_name"], accounts["online_name"]} if acl else set()
    rules = ["proxy-peer"] if acl else []
    if target != "acl":
        rules.insert(0, "mxc-peer")
    actual = resources()
    assert actual == (names, rules), (actual, names, rules)
    return accounts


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


def check_legacy_upgrade(accounts):
    """Exercise an old marker after journal migration on both Windows runners."""
    marker, = ROOT.glob("*/setup.json")
    database = marker.with_name("capabilities.db")
    original = marker.read_bytes()
    before = database.read_bytes()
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
        assert "cageforge-cli setup install" in result.stdout, result
        assert ("setup install --windows-backend mxc" in result.stdout) == mxc, result
        if mxc:
            assert result.stdout.index("setup uninstall") < result.stdout.index("setup install --windows-backend mxc")
        explicit = command("doctor", "--windows-backend", "acl", success=False)
        assert "windows_setup_legacy_acl" in explicit.stderr, explicit
        assert "setup uninstall" not in explicit.stdout + explicit.stderr
        assert marker.read_bytes() == old and database.read_bytes() == before
    except BaseException:
        marker.write_bytes(original)
        raise
    result = command("setup", "install")
    assert "keeps its accounts" in result.stdout, result
    assert "cageforge-cli setup install" not in result.stdout, result
    assert installed("both" if mxc else "acl") == accounts
    assert "legacy ACL installation" not in command("doctor").stdout


def uninstall():
    result = command("setup", "uninstall")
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


def uninstall_with_moved_file():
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
        result = command("setup", "uninstall")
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


def lifecycle(first, second=None, *, quiet=False):
    free = shutil.disk_usage(os.environ["SystemRoot"]).free
    expected = first or ("mxc" if sys.argv[2] == "psec" else "acl")
    options = ["--windows-backend", first] if first else []
    result = command("setup", "install", *options, CAGEFORGE_ACL_WARNING="never" if quiet else "always")
    accounts = installed(expected)
    assert (WARNING in result.stderr) == (bool(accounts) and not quiet), result
    assert ("MXC is unavailable" in result.stdout) == (first is None and expected == "acl"), result
    if accounts:
        assert set(re.findall(NAMES, result.stdout)) == {accounts["offline_name"], accounts["online_name"]}
        assert "cageforge-cli setup uninstall" in result.stdout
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
        uninstall_with_moved_file()
    else:
        uninstall()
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
    lifecycle(None)
    if sys.argv[2] == "psec":
        lifecycle("acl", quiet=True)
        lifecycle("acl", "mxc")
        lifecycle("both")
        lifecycle("mxc", "acl")
    else:
        for target in ("mxc", "both"):
            command("setup", "install", "--windows-backend", target, success=False)
        absent()
