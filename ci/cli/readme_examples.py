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
    "sources": ("linux", "offline", "--approval-persistence launch"),
    "review-policy": ("linux", "offline", "[profiles.review]"),
    "report": ("linux", "offline", "$PWD/reports/result.txt"),
    "sort": ("linux", "offline", "/usr/bin/sort"),
    "https": ("linux", "build", "/usr/bin/curl"),
    "cold-build": ("linux", "build", "prepare-native-helpers.py"),
    "plist": ("macos", "offline", "/usr/bin/plutil"),
    "windows-sort": ("windows", "network", "sort.exe"),
    "windows-proxy": ("windows", "network", "curl.exe"),
    "ceiling": ("linux", "offline", "permission-ceiling.toml"),
    "templates": ("linux", "offline", "profile export"),
    "custom": ("linux", "offline", "[profiles.standard]"),
    "explain": ("linux", "offline", "--profile rust"),
    "review": ("linux", "offline", "permission-on-demand.toml"),
    "help": ("linux", "offline", "cageforge-cli manual"),
    "helpers": ("linux", "offline", "helpers verify --directory"),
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


def build_command(script, sysroot, cert, work, index, archive):
    """Substitute only known paths and origins. Never send arbitrary Markdown to sh."""
    mkdir, blank, command = script.replace("\\\n", " ").splitlines()
    prefix = "env -u CAGEFORGE_CONFIG cageforge-cli "
    if mkdir != "mkdir -p target crates/cageforge-linux/native-assets" or blank or not command.startswith(prefix):
        raise ValueError("Review the Linux README build preparation")
    args = shlex.split(command[len(prefix):])
    rust = "$(rustc --print sysroot)"
    ca = "$(realpath /etc/ssl/certs/ca-certificates.crt)"
    shell = "python3 ci/dist/prepare-native-helpers.py && cargo build --workspace --locked"
    if args != [
        "run", "--read", ".", "--read", "/etc/alternatives", "--read", rust, "--read", ca,
        "--read-write", "target", "--read-write", "crates/cageforge-linux/native-assets",
        "--temp", "private", "--net", "index.crates.io:443", "--net", "static.crates.io:443",
        "--env", f"PATH={rust}/bin:/usr/bin:/bin", "--env", f"CARGO_HTTP_CAINFO={ca}",
        "--env", "CARGO_HOME=$PWD/target/cargo-home", "--", "/bin/sh", "-c", shell,
    ]:
        raise ValueError("Review the Linux README build arguments")
    if any(f'"{arg}"' not in command for arg in args if "$" in arg) or f"'{shell}'" not in command:
        raise ValueError("Quote command substitutions, paths and the build script in the Linux README")
    values = {"index.crates.io:443": index, "static.crates.io:443": archive}
    return [values.get(arg, arg).replace(rust, str(sysroot)).replace(ca, str(cert))
            .replace("$PWD", str(work)) for arg in args]


def discover(text=None):
    if text is None:
        text = README.read_text(encoding="utf-8")
    scripts = {}
    for language, code in re.findall(r"^```([^\n]*)\n(.*?)^```$", text, re.M | re.S):
        matches = [name for name, (_, _, marker) in SCENARIOS.items() if marker in code]
        if len(matches) != 1 or matches[0] in scripts:
            raise ValueError(f"Unclassified or duplicate CLI README block: {code!r}")
        name = matches[0]
        expected = "toml" if name in ("custom", "review-policy") else "powershell" if name.startswith("windows-") else "sh"
        lines = code.replace("\\\n", " ").splitlines()
        if name == "cold-build" and language == "sh":
            build_command(code, "sysroot", "cert", "workspace", "index", "archive")
        elif name == "report" and code.count('"$PWD/reports/result.txt"') != 2:
            raise ValueError("Quote the report path for both explain and run")
        elif language != expected or (language != "toml" and
                [line for line in lines if not line.startswith("cageforge-cli ")] != PREPARATION.get(name, [])):
            raise ValueError(f"CLI README fixture changed for {name}")
        scripts[name] = code
    if scripts.keys() != SCENARIOS.keys():
        raise ValueError(f"Missing CLI README samples: {SCENARIOS.keys() - scripts.keys()}")
    return scripts


def first_blocks(text=None):
    """Only accept sample data and argv. Never evaluate a shell from Markdown."""
    if text is None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
    text = text.partition("## Start with the CLI\n")[2].partition("\n## ")[0]
    blocks = re.findall(r"^```([^\n]*)\n(.*?)^```$", text, re.M | re.S)
    if [kind for kind, _ in blocks] != ["sh", "text", "sh", "powershell"]:
        raise ValueError("Review the commands in the root README")
    checks, data, unix, windows = (script for _, script in blocks)
    if data.splitlines() != ["start", "ready", "done"] or checks.splitlines() != [
        "cageforge-cli doctor", "cageforge-cli explain --read ."
    ]:
        raise ValueError("Check the first CLI example and job.log in the root README")
    prefix = ["run", "--read", "."]
    for script, win, expected in (
        (unix, False, ["--", "/usr/bin/grep", "-n"]),
        (windows, True, ["--windows-os-pipes", "--", r"$env:SystemRoot\System32\findstr.exe", "/n"]),
    ):
        if (len(script.splitlines()) != 1 or
                list(commands(script, windows=win)) != [prefix + expected + ["ready", "job.log"]]):
            raise ValueError("Check the search command and its permissions in the root README")
    return checks, data, unix, windows


def search_sample():
    return first_blocks()[1]


def first_search(cli, work, system):
    checks, data, unix, windows = first_blocks()
    for args in commands(checks):
        invoke(cli, work, args)
    (work / "job.log").write_text(data, encoding="ascii")
    win = system == "windows"
    args, = commands(windows if win else unix, windows=win)
    if win:
        args = [arg.replace("$env:SystemRoot", os.environ["SystemRoot"]) for arg in args]
    assert invoke(cli, work, args).stdout.splitlines() == ["2:ready"]
    # A missing match also returns a nonzero status. Read the same file first.
    (work / "private.log").write_text(data, encoding="ascii")
    args[-1] = "private.log"
    assert invoke(cli, work, args).stdout.splitlines() == ["2:ready"]
    split = args.index("--")
    denied = subprocess.run([cli, *args[:split], "--deny", "private.log", *args[split:]],
                            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    assert denied.returncode in (1, 2) and not denied.stdout, denied
    assert b"cageforge-cli:" not in denied.stderr.lower(), denied


def expected(system, suite, scripts=None):
    scripts = discover() if scripts is None else scripts
    backends = {"windows": ("acl", "mxc"), "linux": ("linux",), "macos": ("seatbelt",)}
    rows = [{"id": name, "backend": backend, "result": "passed",
             "source": hashlib.sha256(scripts[name].encode()).hexdigest()}
            for name, (os_name, group, _) in SCENARIOS.items() if (os_name, group) == (system, suite)
            for backend in backends[system]]
    if suite == "offline":
        checks, data, unix, windows = first_blocks()
        source = checks + data + (windows if system == "windows" else unix)
        rows.append({"id": "first-search", "backend": "auto" if system == "windows" else backends[system][0],
                     "result": "passed", "source": hashlib.sha256(source.encode()).hexdigest()})
    return rows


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


def selected_helpers(cli, directory, script):
    # Keep both the executables and the trusted manifest outside the readable workspace.
    helpers = directory.parent / "selected-helpers"
    invoke(cli, directory, ["helpers", "embedded", "--directory", helpers])
    pins = (helpers / "manifest.json").rename(directory.parent / "trusted-helpers.json")
    shutil.copyfile(EXAMPLES / "search.toml", directory / "search.toml")
    paths = {"PATH": str(helpers), "FILE": str(pins)}
    verify, doctor, check, run = (
        invoke(cli, directory, [paths.get(arg, arg) for arg in args]).stdout
        for args in commands(script)
    )
    assert str(helpers) in verify and "Verified" in verify
    assert str(helpers) in doctor and "No workload started" in check
    assert run.splitlines() == ["2:ready"]


def approved(cli, work, args):
    """Run the interactive examples with a real terminal for the question and reply."""
    from approval_terminal import decide

    code, output, prompt = decide([cli, *args], work, b"yes\n")
    assert code == 0, (args, code, output, prompt)
    return output


def sources(cli, work, scripts):
    (work / "src").mkdir(parents=True)
    (work / "src/demo.txt").touch()
    (work / "reports").mkdir()
    (work / "reports/result.txt").write_text("ready\n", encoding="ascii")
    (work / "sandbox.toml").write_text(scripts["review-policy"], encoding="utf-8")
    template, configured, preflight = commands(scripts["sources"])
    assert sorted(invoke(cli, work, template).stdout.splitlines()) == ["reports", "sandbox.toml", "src"]
    assert invoke(cli, work, configured).stdout.splitlines() == ["demo.txt"]
    subprocess.run(["git", "init", "-q"], cwd=work, check=True, timeout=30)
    assert b"sandbox.toml" in approved(cli, work, preflight)
    explain, run = ([arg.replace("$PWD", str(work)) for arg in args] for args in commands(scripts["report"]))
    preview = invoke(cli, work, explain)
    assert "Deny -> Read" in preview.stdout and "reports" in preview.stdout
    assert approved(cli, work, run) == b"ready\n"
    denied = ["--request-read-write" if arg == "--request-read" else arg for arg in run]
    result = subprocess.run([cli, "--diagnostic-format", "json", *denied], cwd=work, capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=90)
    assert result.returncode == 2 and not result.stdout, result
    assert json.loads(result.stderr)["code"] == "approval_ceiling_exceeded", result


def portable(cli, directory, scripts):
    sources(cli, directory / "sources", scripts)
    selected_helpers(cli, directory, scripts["helpers"])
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
            brief, full, manual, *pages = outputs
            assert "--read-write" in brief and "--read-write" in full and "BUILT-IN PROFILES" in manual
            topics = ("NETWORK", "FILESYSTEM", "APPROVAL", "CEILING", "GATEWAY")
            for topic, page in zip(topics, pages, strict=True):
                assert page.splitlines()[2] == topic and page.split("\n", 1)[1] in manual
        elif name == "explain":
            assert 'TOML profile "rust"' in outputs[0] and '"cargo"' in outputs[0]
        else:
            assert "Deny -> Read" in outputs[0] and ("reports" if name == "ceiling" else str(report)) in outputs[0]


def offline(cli, root, system):
    scripts = discover()
    work = root / "readme"
    work.mkdir()
    first_search(cli, work, system)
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
