#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check each public Rust crate from a separate package with one direct dependency.

Use --run-examples after staging the native helpers. On Windows, run
--status-only before setup and --run-examples after installing the ACL component.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TESTS = Path(__file__).resolve().with_suffix("")
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
EXAMPLES = {
    "windows": {"windows_status", "windows_launch"},
    "linux": {"linux_read"},
    "macos": {"macos_read"},
    "config": set(),
}
# Heading identifies each consumer scenario. Compile and run the complete
# published source block, including no_run examples, without substituting a stub.
DOCUMENTS = {
    "config": {
        "Get a TOML example": "config_template",
        "Find the default profile": "config_default",
        "Check the program for each system": "config_log",
        "Load an owner limit": "config_owner",
    },
    "linux": {
        "Check the selected Bubblewrap": "linux_backend",
        "Use only the packaged copy": "linux_packaged",
        "Read a file": "linux_cat",
    },
    "macos": {
        "Prepare a backend": "macos_backend",
        "Set a time limit": "macos_timeout",
        "Read a file": "macos_cat",
    },
    "windows": {
        "Check the installation": "windows_installation",
        "Check ACL maintenance": "windows_maintenance",
        "Windows requirements and setup": "windows_setup",
        "Check the installed runner": "windows_runner",
        "Run an offline command": "windows_offline",
    },
}
# OS guides also show the facade. Build those blocks in the single-dependency
# facade consumer, so a native snippet cannot depend on facade imports.
FACADE = {
    "Run a session": "guide_session",
    "Run one command": "guide_one_shot",
}


def rust_blocks(crate, kind):
    # The native reader already executes with these exact two files and the
    # embedded helper feature. Reject stale preparation commands and new scripts.
    recipes = []
    if kind in {"linux", "macos"}:
        recipes.append(rf"""directory=$(mktemp -d)
printf 'demo\n' > "$directory/public.txt"
printf 'demo\n' > "$directory/private.txt"
cargo run -p cageforge-{kind} --features embedded-helpers --example {kind}_read -- "$directory"
""")
    if kind == "windows":
        recipes.extend(["""Set-Content public.txt demo -Encoding ascii
Set-Content private.txt demo -Encoding ascii
""", r"""cargo run -p cageforge-windows --features embedded-helpers --example windows_status
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo acl --trace
cargo run -p cageforge-windows --features embedded-helpers --example windows_launch -- .\demo mxc
"""])
    sources = [crate / "README.md", *sorted((crate / "src").rglob("*.rs"))]
    for file in sources:
        text = file.read_text(encoding="utf-8")
        if file.suffix == ".rs":
            text = re.sub(r"^\s*//[/!] ?", "", text, flags=re.MULTILINE)
        heading = ""
        for match in re.finditer(r"^#+ (.+)$|^```([^\n]*)\n([\s\S]*?)^```[ \t]*$", text, re.MULTILINE):
            title, attrs, content = match.groups()
            if title:
                heading = title
            elif attrs.split(",")[0] in {"", "rust", "ignore", "no_run"}:
                yield heading, content
            elif attrs == ("powershell" if kind == "windows" else "sh") and content in recipes:
                recipes.remove(content)
            else:
                raise ValueError(f"{crate.name}: unclassified {attrs} sample under {heading!r}")
    if recipes:
        raise ValueError(f"{crate.name}: missing the native reader setup example")


def binaries(crate, kind):
    sources = {file.stem: file.read_text(encoding="utf-8")
               for file in (crate / "examples").rglob("*.rs")}
    if sources.keys() != EXAMPLES[kind]:
        raise ValueError(f"{crate.name}: unclassified or missing Rust examples {sources.keys() ^ EXAMPLES[kind]}")
    expected = DOCUMENTS[kind].copy()
    if kind != "config":
        expected.update(FACADE)
    for heading, content in rust_blocks(crate, kind):
        if heading not in expected:
            raise ValueError(f"{crate.name}: unclassified Rust example under {heading!r}")
        sources[expected.pop(heading)] = content
    if expected:
        raise ValueError(f"{crate.name}: missing README or Rustdoc scenarios {sorted(expected)}")
    return sources


def host_triple():
    version = subprocess.check_output(["rustc", "-vV"], text=True)
    return next(line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: "))


def system(triple):
    for name, pattern in (("windows", "-windows-"), ("macos", "-apple-darwin"), ("linux", "-linux-")):
        if pattern in triple:
            return name
    raise ValueError(f"No native consumer for {triple}")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def revision():
    if sha := os.getenv("CAGEFORGE_REVISION"):
        return sha
    if (ROOT / ".git").exists():
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if sha := os.getenv("GITHUB_SHA"):
        return sha
    if os.getenv("CI"):
        raise RuntimeError("CAGEFORGE_REVISION is required for a CI source archive")
    return "local-source-" + digest(ROOT / "Cargo.lock")


def compile_consumer(options, directory, kind, examples):
    name = "cageforge" if kind == "facade" else f"cageforge-{kind}"
    crate = ROOT / "crates" / name
    source = kind if kind in {"facade", "config"} else "native"
    run = options.run_examples or options.status_only
    features = {"facade": ["config"], "config": ["parser"]}.get(kind, [])
    if source in {"native", "facade"} and run:
        features.append("embedded-helpers")
    project = directory / name
    (project / "src/bin").mkdir(parents=True)
    dependency = (f"path = {json.dumps(crate.as_posix())}, default-features = false, "
                  f"features = {json.dumps(features)}")
    (project / "Cargo.toml").write_text(
        '[workspace]\n[package]\n'
        f'name = "consumer-{name}"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n'
        f'[dependencies]\n{name} = {{ {dependency} }}\n', encoding="utf-8")
    shutil.copyfile(ROOT / "Cargo.lock", project / "Cargo.lock")
    shutil.copyfile(TESTS / f"{source}.rs", project / "src/lib.rs")
    for example, code in examples.items():
        (project / "src/bin" / f"{example}.rs").write_text(code, encoding="utf-8")
    if kind == "facade" and options.require_mxc:
        # Used later by the installed wheel and JAR in this same ARM64 job.
        shutil.copyfile(TESTS / "maintenance_race.rs", project / "src/bin/maintenance_race.rs")
    # The new package is deliberately outside the main workspace. Its temporary
    # lock starts at the reviewed versions and Cargo adds the new package only here.
    cargo = ["cargo", "build" if examples and run else "check", "-j", "2"]
    if options.target:
        cargo.extend(["--target", options.target])
    if options.offline:
        cargo.append("--offline")
    if options.status_only:
        cargo.extend(["--bin", "windows_installation"])
    print(f"{name}: standalone consumer {features}", flush=True)
    subprocess.run(cargo, check=True, cwd=project,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(TARGET)))


def scenarios(operating_system, *, preinstall=False, windows_mode="both"):
    """Independent expected outputs and argument vectors, including actual engine selection."""
    if preinstall:
        return {"windows_preinstall": ("windows_installation", "setup", "Missing", ())}
    cases = {
        "config_template": ("config_template", "config", "read-only", ()),
        "config_default": ("config_default", "config", "", ()),
        "config_owner": ("config_owner", "config", "", ()),
        "config_log": ("config_log", "config", 'Linux uses "/usr/bin/grep"\nMacos uses "/usr/bin/grep"\n'
                       r'Windows uses "C:\\Windows\\System32\\findstr.exe"', ()),
    }
    if operating_system == "windows":
        available, proxy = windows_mode != "acl", windows_mode == "both"
        auto = "Mxc" if available else "Acl"
        engine = auto.lower()
        status = "Ready Both" if proxy else "Ready Acl"
        readiness = f"Auto selected {auto}\nACL ready"
        if available:
            readiness += "\nMXC Offline and Direct need no setup\nMXC Proxy "
            readiness += "ready" if proxy else "setup required"
        isolation = "public.txt readable, private.txt denied"
        cases.update({
            "windows_status": ("windows_status", "setup", readiness, ()),
            "windows_installation": ("windows_installation", "setup", status, ()),
            "windows_maintenance": ("windows_maintenance", "acl", "ACL maintenance enabled", ()),
            "windows_setup": ("windows_setup", engine, "MXC needs no setup for offline commands" if available else "ACL ready", ()),
            "windows_runner": ("windows_runner", "acl", "ACL runner ready", ()),
            "windows_offline": ("windows_offline", engine, "demo", ()),
            "windows_launch": ("windows_launch", engine, f"{auto}: {isolation}", (".",)),
            "windows_launch_acl": ("windows_launch", "acl", f"Acl: {isolation}", (".", "acl", "--trace")),
        })
        if available:
            cases["windows_launch_mxc"] = ("windows_launch", "mxc", f"Mxc: {isolation}", (".", "mxc"))
    else:
        backend = {"linux": "Bubblewrap", "macos": "Seatbelt"}[operating_system]
        engine = backend.lower()
        prepare = f"{operating_system}_backend"
        read = f"{operating_system}_read"
        cases[prepare] = (prepare, backend.lower(), f"{backend} ready", ())
        cases[read] = (read, backend.lower(), "public.txt exit 0\nprivate.txt exit 1", (".",))
        cat = f"{operating_system}_cat"
        cases[cat] = (cat, backend.lower(), "demo", ())
        if operating_system == "linux":
            cases["linux_packaged"] = ("linux_packaged", "bubblewrap", "Packaged Bubblewrap ready", ())
        else:
            cases["macos_timeout"] = ("macos_timeout", "seatbelt", "Timeout 20 s", ())
    cases["guide_session"] = ("guide_session", engine, "2:ready\n3:done", ())
    cases["guide_one_shot"] = ("guide_one_shot", engine, "2:ready", ())
    return cases


def verify_examples(options, fixture, names, target):
    operating_system = system(target)
    suffix = ".exe" if operating_system == "windows" else ""
    directory = (TARGET / options.target if options.target else TARGET) / "debug"
    mode = "both"
    if not options.status_only:
        shutil.copyfile(ROOT / "crates/cageforge-config/examples/log.toml", fixture / "log.toml")
        if operating_system == "windows" and not options.require_mxc:
            # A local runner can lack the proxy component. PSEC jobs require
            # both components and always use the full set of fixed expectations.
            mxc = subprocess.check_output([directory / "windows_status.exe"], timeout=90, cwd=fixture, text=True)
            if not mxc.startswith("Auto selected Mxc\n"):
                mode = "acl"
            elif "MXC Proxy ready" not in mxc.splitlines():
                mode = "no-proxy"
        (fixture / "job.log").write_bytes(b"start\nready\ndone\n")
        for file in ["public.txt", "private.txt"]:
            (fixture / file).write_bytes(b"demo\n")
    tests = scenarios(operating_system, preinstall=options.status_only, windows_mode=mode)
    observed = {case[0] for case in tests.values()}
    if not options.status_only and observed != names.keys():
        raise ValueError(f"Unverified examples {observed ^ names.keys()}")
    rows = []
    for report_id, (example, backend, expected, args) in tests.items():
        binary = directory / (example + suffix)
        process = subprocess.run([binary, *args], cwd=fixture, timeout=90, check=True,
                                 text=True, encoding="utf-8", stdout=subprocess.PIPE)
        actual = process.stdout.rstrip("\n")
        if actual != expected:
            raise ValueError(f"{report_id} Rust {target} {backend}: expected {expected!r}, got {actual!r}")
        print(f"{report_id} Rust {target} {backend}: {actual!r}", flush=True)
        rows.append({"id": report_id, "example": example, "language": "rust",
                     "target": target, "os": operating_system, "backend": backend, "result": "passed",
                     "binary": digest(binary), "source": hashlib.sha256(names[example].encode()).hexdigest(),
                     "expected": expected, "actual": actual})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--target", help="Rust target triple for a compile-only cross check")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "target/rust-consumers")
    parser.add_argument("--require-mxc", action="store_true", help="expect Windows ACL and MXC on this runner")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--run-examples", action="store_true")
    group.add_argument("--status-only", action="store_true")
    options = parser.parse_args()
    host = host_triple()
    target = options.target or host
    os_name = system(target)
    native = options.run_examples or options.status_only
    if native and host != target:
        parser.error("execution requires the native Rust target")
    if options.status_only and os_name != "windows":
        parser.error("--status-only requires Windows")
    if options.require_mxc and (os_name != "windows" or not options.run_examples):
        parser.error("--require-mxc needs --run-examples on Windows")
    suffix = "-preinstall" if options.status_only else ""
    evidence = options.evidence_dir / f"rust-consumers-{target}{suffix}.json"
    if native:
        evidence.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="rust-consumers-") as directory:
        root = Path(directory)
        platform = binaries(ROOT / "crates" / f"cageforge-{os_name}", os_name)
        facade = {name: platform.pop(name) for name in FACADE.values()}
        consumers = {}
        if not options.status_only:
            consumers["config"] = binaries(ROOT / "crates/cageforge-config", "config")
            consumers["facade"] = facade
        consumers[os_name] = platform
        examples = {}
        for kind, programs in consumers.items():
            compile_consumer(options, root, kind, programs)
            examples.update(programs)
        if native:
            fixture = root / "fixture"
            fixture.mkdir()
            results = verify_examples(options, fixture, examples, target)
            report = {"revision": revision(), "target": target, "os": os_name, "results": results}
            evidence.parent.mkdir(parents=True, exist_ok=True)
            evidence.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(evidence)


if __name__ == "__main__":
    main()
