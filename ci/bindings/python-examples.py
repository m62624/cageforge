#!/usr/bin/env python3
"""Discover Python examples and run them from a clean directory in a native suite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "crates/bindings/cageforge-python"
PROFILE = ROOT / "crates/cageforge-config/examples/permission-ceiling.toml"
SEARCH = PROFILE.with_name("search.toml")


@dataclass(frozen=True)
class Scenario:
    id: str
    output: tuple[str, ...]
    reply: str = ""
    windows_only: bool = False


RUNTIME = ROOT / "ci/bindings/python-runtime.py"
OPERATIONS = [
    "python-preflight-effective",
    "python-command-options",
    "python-timeout",
    "python-permission-lifetime",
    "python-close-retry",
    "python-session-network-limits",
]

BLOCKS = {
    "Read a log": [Scenario("read", ("2:ready", "3:done"))],
    "Approve a read": [
        Scenario("approve", ("error missing report",), "yes"),
        Scenario("decline", ("No access",), "no"),
    ],
    "Run one command from TOML": [Scenario("builder", ("2:ready",))],
    "Manage a process": [Scenario("stream", ("2:ready",))],
    "Change Windows ACL cleanup": [
        Scenario("windows-maintenance", ("14 1024",), windows_only=True)
    ],
    "Check Windows setup": [
        Scenario(
            "windows-setup",
            ("Selected {backend}", "No installation needed"),
            windows_only=True,
        )
    ],
}
SCRIPTS = {
    "permissions.py": [
        Scenario(
            "permissions",
            (
                "direct-read=ok",
                "owner-ceiling=ok",
                "one-launch-read=ok",
                "session-read-revoked=ok",
                "builder-read=ok",
                "session-subnet={subnet}",
            ),
        )
    ]
}


def check(operation, observed, expected):
    if observed != expected:
        raise AssertionError(
            f"Python {operation}: expected {expected!r}, got {observed!r}"
        )


def discover():
    document = (SOURCE / "README.md").read_text(encoding="utf-8")
    blocks = {}
    for section in re.split(r"^## ", document, flags=re.MULTILINE):
        title, _, text = section.partition("\n")
        for code in re.findall(
            r"^```(?:python|py)\n(.*?)^```$", text, flags=re.MULTILINE | re.DOTALL
        ):
            check(f"duplicate example in {title}", title in blocks, False)
            blocks[title] = code
    check("README.md", sorted(blocks), sorted(BLOCKS))
    directory = SOURCE / "examples"
    scripts = {
        p.relative_to(directory).as_posix(): p.read_text(encoding="utf-8")
        for p in directory.rglob("*.py")
    }
    check("examples", sorted(scripts), sorted(SCRIPTS))
    cases = {}
    for sources, rules in ((blocks, BLOCKS), (scripts, SCRIPTS)):
        for name, code in sources.items():
            compile(code, name, "exec")
            for scenario in rules[name]:
                check("duplicate operation", scenario.id in cases, False)
                cases[scenario.id] = (name, scenario, code)
    return cases


def target_cases(cases, target: str):
    for name, scenario, code in cases.values():
        if not scenario.windows_only or target.startswith("windows-"):
            yield name, scenario, code


def execute(name: str, scenario: Scenario, code: str, backend: str):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder).resolve()
        if scenario.id in {"read", "builder", "stream"}:
            (base / "job.log").write_bytes(b"start\r\nready\r\ndone\r\n")
            if scenario.id != "read":
                shutil.copyfile(SEARCH, base / SEARCH.name)
        elif scenario.id in {"approve", "decline", "permissions"}:
            shutil.copyfile(PROFILE, base / PROFILE.name)
            if scenario.reply:
                # The owner also restricts "private". Stage every path in the profile.
                for directory in ("app", "reports", "private"):
                    (base / directory).mkdir()
                (base / "app/job.log").write_bytes(b"error in app\r\n")
                (base / "reports/job.log").write_bytes(b"error missing report\r\n")
        entry = base / "consumer.py"
        entry.write_text(code, encoding="utf-8")
        args = [sys.executable, "-I", str(entry)]
        if name in SCRIPTS:
            args.append(PROFILE.name)
        result = subprocess.run(
            args,
            input=scenario.reply + "\n",
            stdout=subprocess.PIPE,
            text=True,
            cwd=base,
            timeout=180,
            check=True,
        )
        no_psec = os.name == "nt" and os.environ.get("CAGEFORGE_TEST_EXPECT_NO_PSEC") == "1"
        expected = [
            line.format(backend=backend, subnet="offline" if no_psec else "ok")
            for line in scenario.output
        ]
        if scenario.reply:
            expected.insert(0, f"Allow this session to read {base / 'reports'}?")
        check(scenario.id, result.stdout.splitlines(), expected)


def exercise_runtime(binary: Path, backend: str):
    with tempfile.TemporaryDirectory() as folder:
        result = subprocess.run(
            [sys.executable, "-I", str(RUNTIME), str(binary), backend],
            cwd=folder,
            text=True,
            stdout=subprocess.PIPE,
            check=True,
            timeout=600,
        )
    check("runtime", result.stdout.splitlines(), [f"{op}=ok" for op in OPERATIONS])


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def revision() -> str:
    value = (
        os.environ.get("CAGEFORGE_REVISION")
        or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, cwd=ROOT
        ).strip()
    )
    check("revision", re.fullmatch("[0-9a-f]{40}", value) is not None, True)
    return value


def engines(target: str, backend: str):
    platform = target.split("-")[0]
    allowed = {"acl", "mxc"} if platform == "windows" else {platform}
    check(f"backend {backend} on {target}", backend in allowed, True)
    return ["acl", "mxc"] if backend == "mxc" else [backend]


def report(
    cases, target, backend, variant, wheel, wheel_hash, binary_hash, revision_hash=None
):
    platform, arch = target.split("-")
    return {
        "id": "python-native",
        "language": "python",
        "os": platform,
        "architecture": arch,
        "target": target,
        "backend": backend,
        "status": "passed",
        "variant": variant,
        "revision": revision_hash if revision_hash is not None else revision(),
        "package": wheel,
        "sha256": wheel_hash,
        "fixture": PROFILE.name,
        "fixture_sha256": digest(PROFILE.read_bytes()),
        "documents": {
            name: digest((PROFILE.parent / name).read_bytes())
            for name in (
                PROFILE.name,
                SEARCH.name,
                "permission-ceiling-shared.toml",
                "network-gateway.toml",
            )
        },
        "examples": [
            {
                "operation": scenario.id,
                "source": name,
                "sha256": digest(code.encode()),
                "status": "passed",
            }
            for name, scenario, code in target_cases(cases, target)
        ],
        "runtime": [
            {
                "backend": engine,
                "process_sha256": binary_hash,
                "consumer_sha256": digest(RUNTIME.read_bytes()),
                "operations": OPERATIONS,
            }
            for engine in engines(target, backend)
        ],
    }


def native(args, cases):
    import cageforge

    (wheel,) = args.native.glob("cageforge-*.whl")
    variant = "free_threaded" if sysconfig.get_config_var("Py_GIL_DISABLED") else "abi3"
    if args.variant:
        check("ABI", variant, args.variant)
    # Recheck the imported package under the actual guest interpreter.
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(ROOT / "ci/bindings/python-consumer.py"),
            "--installed",
            "--variant",
            variant,
            str(wheel),
        ],
        check=True,
    )
    target = cageforge.native_target()
    backend = (
        cageforge.WindowsSetup.status().selected_backend
        if os.name == "nt"
        else target.split("-")[0]
    )
    binary = (args.process or (args.native / "binding-process")).resolve(strict=True)
    for engine in engines(target, backend):
        exercise_runtime(binary, engine if os.name == "nt" else "auto")
    for case in target_cases(cases, target):
        execute(*case, backend=backend)
    return report(
        cases,
        target,
        backend,
        variant,
        wheel.name,
        digest(wheel.read_bytes()),
        digest(binary.read_bytes()),
    )


def verify(args, cases):
    # The guest ran in a clean VM. Recompute every source, fixture and artifact
    # digest from the checkout and the archive that entered that guest.
    text = args.verify.read_text(encoding="utf-8")
    reports = [
        json.loads(line)
        for line in text.splitlines()
        if line.startswith("{") and '"language":' in line
    ]
    check("report count", len(reports), 1)
    with tarfile.open(args.archive, "r:gz") as payload:
        files = [member for member in payload if member.isfile()]
        names = [Path(member.name).name for member in files]
        (wheel,) = [
            name
            for name in names
            if name.startswith("cageforge-") and name.endswith(".whl")
        ]
        check(
            "payload",
            sorted(names),
            sorted([wheel, "binding-process", "run.py", "revision"]),
        )
        contents = {Path(m.name).name: payload.extractfile(m).read() for m in files}
    check("payload revision", contents["revision"].decode().strip(), revision())
    check(
        "payload consumer",
        digest(contents["run.py"]),
        digest((ROOT / "ci/vm/suites/python/run.py").read_bytes()),
    )
    check("payload ABI", wheel.rsplit("-", 2)[1], "abi3")
    expected = report(
        cases,
        "linux-x86_64",
        "linux",
        "abi3",
        wheel,
        digest(contents[wheel]),
        digest(contents["binding-process"]),
    )
    received = reports[0]
    check("report fields", sorted(received), sorted(expected))
    for key, value in expected.items():
        check(f"{expected['target']} {key}", received[key], value)
    return received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--discover", action="store_true")
    command.add_argument("--native", type=Path, metavar="WHEEL_DIRECTORY")
    command.add_argument("--verify", type=Path, metavar="QEMU_LOG")
    parser.add_argument("--variant", choices=("abi3", "free_threaded"))
    parser.add_argument("--process", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    cases = discover()
    if args.discover:
        print(json.dumps(sorted(cases)))
        return
    if args.verify and not args.archive:
        parser.error("--verify requires --archive")
    result = verify(args, cases) if args.verify else native(args, cases)
    record = json.dumps(result, sort_keys=True)
    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
        path = (
            args.evidence_dir
            / f"python-native-{result['target']}-{result['variant']}.json"
        )
        path.write_text(record + "\n", encoding="utf-8")
    if args.verify:
        print(f"Python report verified for {result['target']}")
    else:
        print(record)


if __name__ == "__main__":
    main()
