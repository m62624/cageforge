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
        config = EXAMPLES["EXAMPLES"] / "runnable/windows/network.toml"
        cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
        # Use the online account without sending any network traffic.
        with TemporaryDirectory() as work:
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
    if sys.argv[2] == "server":
        print("ACL profile sizes in bytes", [profile_bytes(p) for p in profiles.values()], flush=True)
        print("System volume bytes used since install", free - shutil.disk_usage(os.environ["SystemRoot"]).free, flush=True)
    command("setup", "uninstall")
    check_profiles_removed(profiles)
    if sys.argv[2] == "server":
        print("System volume net bytes after uninstall", free - shutil.disk_usage(os.environ["SystemRoot"]).free, flush=True)
    absent()
    command("setup", "uninstall")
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
