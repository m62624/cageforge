# SPDX-License-Identifier: Apache-2.0
"""Bind every selected Python and JVM consumer to its build and reviewed sources."""

from __future__ import annotations

import hashlib
import json
import re
import runpy
import sys
import tomllib
from pathlib import Path

import jvm_api

ROOT = Path(__file__).resolve().parents[2]
BINDINGS = ROOT / "ci/bindings"
sys.path.insert(0, str(ROOT / "ci/routing"))
import matrices
from targets import PYTHON_VERSIONS, resource_name

PYTHON = runpy.run_path(str(BINDINGS / "python-examples.py"))
JVM = runpy.run_path(str(BINDINGS / "jvm-examples.py"))
LANGUAGES = ("python", "jvm", "java", "kotlin")
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"][
    "version"
]


def require(ok: bool, reason: str):
    if not ok:
        raise ValueError(f"Binding evidence: {reason}")


def decoded(value):
    return (
        json.loads(value, object_pairs_hook=jvm_api.unique)
        if isinstance(value, str)
        else value
    )


def selected(outputs, language):
    flag = decoded(outputs.get(f"{language}_binding", False))
    matrix = decoded(outputs.get(f"{language}_matrix", {"include": []}))
    rows = matrix.get("include") if isinstance(matrix, dict) else None
    require(
        isinstance(rows, list) and flag is bool(rows),
        f"{language}: inconsistent matrix selection",
    )
    systems = set()
    for row in rows:
        require(isinstance(row, dict), f"{language}: malformed matrix entry")
        system = str(row.get("target", "")).lower()
        require(system in matrices.HOSTS, f"{language}: unknown target {system!r}")
        systems.add(system)
    expected = (
        matrices.python_bindings(systems)
        if language == "python"
        else matrices.bindings(systems)
    )
    require(
        len(expected) == len(rows) and all(r in rows for r in expected),
        f"{language}: incomplete or unexpected matrix, expected {expected}, got {rows}",
    )
    if "required" in outputs:
        jobs = decoded(outputs["required"])
        for job, needed in (
            (f"{language}-binding", flag),
            (f"{language}-linux-qemu", "linux" in systems),
        ):
            require(
                (job in jobs) == needed,
                f"{job}: required jobs disagree with selected matrix",
            )
    return expected


def required_runs(outputs, language):
    """Map each selected consumer to its build artifact and native engine."""
    for row in selected(outputs, language):
        runner = row["runner"]
        require(runner in matrices.BINDING_MACHINES, f"unknown binding runner {runner}")
        triple, backend = matrices.BINDING_MACHINES[runner]
        target = resource_name(triple)
        require(
            target.split("-")[0] == row["target"].lower(),
            f"{runner} does not run {row['target']}",
        )
        variant = row.get("variant")
        build = (
            f"python-{row['target']}-{variant}"
            if language == "python"
            else f"jvm-{row['target']}"
        )
        yield build, target, backend, variant

    # This native job builds its own ARM64 consumers, even without a Server
    # binding matrix. The gate has verified required against windows_sandbox.
    if "windows-psec-integration" in decoded(outputs.get("required", [])):
        variants = PYTHON_VERSIONS if language == "python" else (None,)
        for variant in variants:
            yield (
                "windows-psec",
                resource_name("aarch64-pc-windows-msvc"),
                "mxc",
                variant,
            )


def collect(root):
    reports = {}
    grouped = any(folder.is_dir() for folder in root.glob("api-evidence-*"))
    prefixes = tuple(f"{lang}-" for lang in LANGUAGES)
    for path in root.rglob("*.json"):
        owner = path.parent.relative_to(root).as_posix() if grouped else ""
        binding = path.name.startswith(prefixes)
        binding |= owner.startswith(
            ("api-evidence-python-", "api-evidence-java-", "api-evidence-jvm-")
        )
        try:
            row = json.loads(
                path.read_text(encoding="utf-8"), object_pairs_hook=jvm_api.unique
            )
        except ValueError as error:
            raise ValueError(f"Malformed evidence in {path}: {error}") from error
        if isinstance(row, dict):
            binding |= row.get("language") in LANGUAGES
            binding |= str(row.get("id", "")).startswith(prefixes)
        if binding:
            require(
                isinstance(row, dict) and bool(row),
                f"{path.name}: empty or malformed report",
            )
            require(path.name not in reports, f"duplicate report {path.name}")
            reports[path.name] = (owner, row)
    return reports


def consume(reports, job, identifier, target, variant=""):
    suffix = f"-{variant}" if variant else ""
    name = f"{identifier}-{target}{suffix}.json"
    require(name in reports, f"{job}: missing {name}")
    owner, row = reports.pop(name)
    if owner or job == "windows-psec":
        artifact = f"api-evidence-{job}"
        require(
            owner == artifact,
            f"{name}: expected {artifact}, got {owner}",
        )
    return row


def compare(key, expected, received):
    if type(expected) is not type(received):
        raise ValueError(
            f"{key}: expected {type(expected).__name__}, got {type(received).__name__}"
        )
    if isinstance(expected, dict):
        extra, missing = (
            received.keys() - expected.keys(),
            expected.keys() - received.keys(),
        )
        require(
            not extra and not missing,
            f"{key}: missing {sorted(missing)}, unexpected {sorted(extra)}",
        )
        for field in expected:
            compare(f"{key}.{field}", expected[field], received[field])
    elif isinstance(expected, list):
        require(
            len(expected) == len(received),
            f"{key}: expected {len(expected)} entries, got {len(received)}",
        )
        for index, (want, got) in enumerate(zip(expected, received)):
            compare(f"{key}[{index}]", want, got)
    else:
        require(expected == received, f"{key}: expected {expected!r}, got {received!r}")


def digest(key, value):
    require(
        isinstance(value, str)
        and re.fullmatch("[0-9a-f]{64}", value)
        and value != "0" * 64,
        f"{key}: invalid SHA-256 digest {value!r}",
    )
    return value


def process_hash(key, received):
    runtime = received.get("runtime")
    require(
        isinstance(runtime, list) and runtime and isinstance(runtime[0], dict),
        f"{key}: missing runtime",
    )
    return digest(f"{key}.process_sha256", runtime[0].get("process_sha256"))


def wheel_name(target, variant, actual):
    # Match the ABI floor even when Windows ARM64 uses a newer build interpreter.
    version = PYTHON_VERSIONS[variant].replace(".", "")
    interpreter = "cp" + version.removesuffix("t")
    abi = "abi3" if variant == "abi3" else "cp" + version
    platform, arch = target.split("-")
    if platform == "macos":
        tag = r"macosx_\d+_\d+_" + ("arm64" if arch == "aarch64" else arch)
    elif platform == "windows":
        tag = "win_" + ("arm64" if arch == "aarch64" else "amd64")
    else:
        tag = f"linux_{arch}"
    prefix = f"cageforge-{VERSION}-{interpreter}-{abi}-"
    require(
        isinstance(actual, str)
        and re.fullmatch(re.escape(prefix) + tag + r"\.whl", actual),
        f"python {target} package: expected {prefix}{tag}.whl, got {actual!r}",
    )
    return actual


def check_python(reports, build, variant, meta, backend, cases):
    target = meta["target"]
    key = f"python {target} {variant}"
    package = consume(reports, build, "python-package", target, variant)
    wheel = wheel_name(target, variant, package.get("package"))
    sha = digest(f"{key}.sha256", package.get("sha256"))
    profile = ROOT / "crates/cageforge-config/examples/network-gateway.toml"
    expected = {
        **meta,
        "id": "python-package",
        "language": "python",
        "variant": variant,
        "backend": None,
        "package": wheel,
        "sha256": sha,
        "documents": {
            item.name: hashlib.sha256(item.read_bytes()).hexdigest()
            for item in (profile, profile.with_name("linux-desktop.toml"))
        },
        "operations": [
            "python-installed-imports",
            "python-typed-review",
            "python-gateway-timeout",
            "python-linux-gui",
            "python-negative-controls",
        ],
    }
    compare(f"{key} package", expected, package)
    linux = meta["os"] == "linux"
    if linux and variant != "abi3":
        return
    job = "python-linux-qemu" if linux else build
    received = consume(reports, job, "python-native", target, variant)
    native = PYTHON["report"](
        cases,
        target,
        backend,
        variant,
        wheel,
        sha,
        process_hash(key, received),
        meta["revision"],
    )
    compare(f"{key} native", native, received)


def check_jvm(reports, build, meta, backend, cases, exports):
    target = meta["target"]
    key = f"jvm {target}"
    received = consume(reports, build, "jvm-abi", target)
    jar = f"cageforge-java-{VERSION}.jar"
    sha = digest(f"{key}.sha256", received.get("sha256"))
    abi = {
        **meta,
        "id": "jvm-abi",
        "language": "jvm",
        "package": jar,
        "sha256": sha,
        "contract_sha256": hashlib.sha256(jvm_api.CONTRACT.read_bytes()).hexdigest(),
        "exports": exports,
    }
    compare(key, abi, received)
    job = "java-linux-qemu" if meta["os"] == "linux" else build
    binary = None
    for language in JVM["LANGUAGES"]:
        identifier = f"{language}-native"
        record = consume(reports, job, identifier, target)
        if binary is None:
            binary = process_hash(key, record)
        native = JVM["expected_report"](
            cases, language, target, backend, jar, sha, binary, meta["revision"]
        )
        compare(f"{language} {target}", {**meta, "id": identifier, **native}, record)


def verify(root: Path, sha: str, outputs: dict) -> set[str]:
    """Return validated report filenames. Any missing or extra binding report fails the gate."""
    require(re.fullmatch("[0-9a-f]{40}", sha) is not None, "invalid checkout revision")
    reports = collect(root)
    names = set(reports)
    for language in ("python", "java"):
        rows = list(required_runs(outputs, language))
        if not rows:
            continue
        cases = (PYTHON if language == "python" else JVM)["discover"]()
        if language == "java":
            exports = sorted(
                item for items in jvm_api.check().values() for item in items
            )
        for build, target, backend, variant in rows:
            system, architecture = target.split("-")
            meta = {
                "target": target,
                "os": system,
                "architecture": architecture,
                "status": "passed",
                "revision": sha,
            }
            if language == "python":
                check_python(reports, build, variant, meta, backend, cases)
            else:
                check_jvm(reports, build, meta, backend, cases, exports)
    require(not reports, f"unselected or duplicate reports {sorted(reports)}")
    return names
