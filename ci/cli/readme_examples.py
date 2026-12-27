# SPDX-License-Identifier: Apache-2.0
"""Exercise the published CLI commands with local files and the native suite's own servers."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "crates/cageforge-cli/README.md"
EXAMPLES = ROOT / "crates/cageforge-config/examples"
# Portable commands run once on Linux. Both Windows routes use the provisioned PSEC host.
SCENARIOS = {
    "sort": ("linux", "offline", "/usr/bin/sort"),
    "https": ("linux", "build", "/usr/bin/curl"),
    "plist": ("macos", "offline", "/usr/bin/plutil"),
    "windows-sort": ("windows", "network", "sort.exe"),
    "windows-proxy": ("windows", "network", "curl.exe"),
    "ceiling": ("linux", "offline", "permission-ceiling.toml"),
    "templates": ("linux", "offline", "profile export"),
    "custom": ("linux", "offline", "[profiles.standard]"),
    "explain": ("linux", "offline", "--profile rust"),
    "review": ("linux", "offline", "permission-on-demand.toml"),
    "help": ("linux", "offline", "cageforge-cli manual"),
}
# Prepare equivalent files directly, without running arbitrary shell text from a README.
PREPARATION = {
    "sort": [r"printf 'pear\napple\npear\n' > fruit.txt", "mkdir out"],
    "https": ["ca=/etc/ssl/certs/ca-certificates.crt"],
    "plist": [r"""printf '{ Name = "Sample"; }\n' > app.plist""", "mkdir out", "cat out/app.json"],
    "windows-sort": ["'pear', 'apple', 'banana' | Set-Content fruit.txt -Encoding ascii",
                     r'$system = "$env:SystemRoot\System32"', "New-Item -ItemType Directory out",
                     r"Get-Content out\list.txt"],
}


def discover(text=None):
    if text is None:
        text = README.read_text(encoding="utf-8")
    scripts = {}
    for language, code in re.findall(r"^```([^\n]*)\n(.*?)^```$", text, re.M | re.S):
        matches = [name for name, (_, _, marker) in SCENARIOS.items() if marker in code]
        if len(matches) != 1 or matches[0] in scripts:
            raise ValueError(f"Unclassified or duplicate CLI README block: {code!r}")
        name = matches[0]
        expected = "toml" if name == "custom" else "powershell" if name.startswith("windows-") else "sh"
        lines = code.replace("\\\n", " ").splitlines()
        if language != expected or (language != "toml" and
                [line for line in lines if not line.startswith("cageforge-cli ")] != PREPARATION.get(name, [])):
            raise ValueError(f"CLI README fixture changed for {name}")
        scripts[name] = code
    if scripts.keys() != SCENARIOS.keys():
        raise ValueError(f"Missing CLI README samples: {SCENARIOS.keys() - scripts.keys()}")
    return scripts


def expected(system, suite, scripts=None):
    scripts = discover() if scripts is None else scripts
    backends = {"windows": ("acl", "mxc"), "linux": ("linux",), "macos": ("seatbelt",)}
    return [{"id": name, "backend": backend, "result": "passed",
             "source": hashlib.sha256(scripts[name].encode()).hexdigest()}
            for name, (os_name, group, _) in SCENARIOS.items() if (os_name, group) == (system, suite)
            for backend in backends[system]]


def commands(script, windows=False):
    for line in script.replace("\\\n", " ").splitlines():
        if line.startswith("cageforge-cli "):
            yield [token.strip('"') for token in shlex.split(line, posix=not windows)[1:]]


def invoke(cli, cwd, args):
    result = subprocess.run([cli, *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, errors="replace", timeout=90)
    if result.returncode:
        raise ValueError(f"README {args} exited {result.returncode}: {result.stderr}")
    return result


def portable(cli, directory, scripts):
    policies = directory / "policies"
    for folder in ("app", "reports", "private"):
        (policies / folder).mkdir(parents=True)
        (policies / folder / "job.log").write_text("error\n", encoding="ascii")
    shutil.copyfile(EXAMPLES / "permission-ceiling.toml", policies / "permission-ceiling.toml")
    shutil.copyfile(EXAMPLES / "permission-on-demand.toml", directory / "permission-on-demand.toml")
    report = directory.parent / "outside.txt"
    report.write_text("sample\n", encoding="ascii")
    (directory / "target").mkdir()
    for name in ("ceiling", "templates", "explain", "review", "help"):
        if name == "explain":
            (directory / "base.toml").write_text(scripts["custom"], encoding="utf-8")
        outputs = []
        for args in commands(scripts[name]):
            redirect = args[-2:] == [">", "base.toml"]
            args = [str(report) if token == "$REPORT" else token for token in args]
            result = invoke(cli, directory, args[:-2] if redirect else args)
            if redirect:
                (directory / "base.toml").write_text(result.stdout, encoding="utf-8")
            outputs.append(result.stdout)
        if name == "templates":
            assert "read-only" in outputs[0] and "[profiles.build]" in outputs[1]
            assert tomllib.loads(outputs[2])["default_profile"] == "read-only"
        elif name == "help":
            assert "--read-write" in outputs[0] and "BUILT-IN PROFILES" in outputs[1]
        elif name == "explain":
            assert 'TOML profile "rust"' in outputs[0] and '"cargo"' in outputs[0]
        else:
            assert "Deny -> Read" in outputs[0] and ("reports" if name == "ceiling" else str(report)) in outputs[0]


def offline(cli, root, system):
    scripts = discover()
    work = root / "readme"
    work.mkdir()
    (work / "out").mkdir()
    if system == "linux":
        portable(cli, work, scripts)
        (work / "fruit.txt").write_bytes(b"pear\napple\npear\n")
        outputs = [invoke(cli, work, args).stdout for args in commands(scripts["sort"])]
        assert outputs == ["apple\npear\n", ""]
        assert (work / "out/list.txt").read_bytes() == b"apple\npear\n"
    elif system == "macos":
        (work / "app.plist").write_bytes(b'{ Name = "Sample"; }\n')
        for args in commands(scripts["plist"]):
            invoke(cli, work, args)
        assert json.loads((work / "out/app.json").read_bytes()) == {"Name": "Sample"}
    return expected(system, "offline", scripts)


def windows(cli, root, origin):
    scripts = discover()
    system = str(Path(os.environ["SystemRoot"]) / "System32")
    address = f"127.0.0.1:{origin.server_port}"
    source = (EXAMPLES / "runnable/windows/network.toml").read_text(encoding="utf-8")
    for backend in ("acl", "mxc"):
        work = root / f"readme-{backend}"
        work.mkdir()
        (work / "out").mkdir()
        (work / "fruit.txt").write_text("pear\napple\nbanana\n", encoding="ascii")
        (work / "network.toml").write_text(source.replace("127.0.0.1:8080", address), encoding="utf-8")
        outputs = []
        for args in commands(scripts["windows-sort"], windows=True):
            args = [token.replace("$system", system) for token in args]
            args[1:1] = ["--windows-backend", backend]
            outputs.append(invoke(cli, work, args).stdout)
        assert outputs[0].splitlines() == ["pear", "apple", "banana"]
        assert (work / "out/list.txt").read_text(encoding="ascii").splitlines() == ["apple", "banana", "pear"]
        args, = commands(scripts["windows-proxy"], windows=True)
        before = origin.requests
        args = [token.replace("$system", system).replace("127.0.0.1:8080", address)
                .replace("mxc-proxy", f"{backend}-proxy") for token in args]
        response = invoke(cli, work, args)
        assert response.stdout == "verified" and origin.requests == before + 1
    return expected("windows", "network", scripts)


def https(cli, work, address, cert, requests):
    scripts = discover()
    args, = commands(scripts["https"])
    replacements = {"api.github.com": address, "https://api.github.com": f"https://{address}/index/config.json",
                    "$ca": str(cert)}
    before = len(requests)
    result = invoke(cli, work, [replacements.get(token, token) for token in args])
    assert json.loads(result.stdout)["dl"].startswith(f"https://{address}/") and result.stderr
    assert requests[before:] == ["/index/config.json"]
    return expected("linux", "build", scripts)
