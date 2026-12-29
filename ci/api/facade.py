#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and execute the published facade examples on a prepared native runner."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import facade_docs

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "crates/cageforge/examples"
MODES = {
    "helpers": "helpers.prepare",
    "session": "session.start",
    "session_lifecycle": "child.wait",
    "session_preflight": "request.check",
    "reusable_command": "command.arguments",
    "embedded_gateway": "policy.network",
    "one_shot": "oneshot.start",
    "command_options": "command.env",
    "profile": "config.review",
    "permission_launch": "grant.authorize",
    "permission_session": "session.apply",
    "permission_ceiling": "policy.ceiling",
    "network": "request.net",
    "network_limits": "session.network_limits",
    "embedded_runtime": "sandbox.build",
}


def discover():
    names = {p.stem for p in EXAMPLES.glob("*.rs")}
    if names != MODES.keys():
        raise ValueError(f"Rust facade scenarios need review: {names ^ MODES.keys()}")
    return sorted(names)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(binary, root, args=(), expected=None, stdin=None):
    child = subprocess.run([binary, *args], cwd=root, timeout=120,
                           capture_output=True, text=True, input=stdin)
    if child.returncode:
        raise RuntimeError(f"{binary.name} exited {child.returncode}: {child.stderr}")
    if expected and expected not in child.stdout:
        raise AssertionError(f"{binary.name}: expected {expected!r}, got {child.stdout!r}")


def run(binaries, root):
    records = []
    for name in discover():
        exe = binaries / (name + (".exe" if os.name == "nt" else ""))
        print(f"Running {name}", flush=True)
        if name == "helpers":
            folder = root / "embedded"
            verify(exe, root, [folder], "Extracting the embedded helpers")
            verify(exe, root, [folder], "Reusing the verified helpers")
        elif name == "session_preflight":
            verify(exe, root, expected="Skipped", stdin="no\n")
            verify(exe, root, expected="Report read", stdin="yes\n")
        elif name == "session":
            verify(exe, root, expected="Read 1: passed\nRead 2: passed")
        elif name == "one_shot":
            verify(exe, root, expected="Session: report readable\nOneShot: read denied")
        elif name in ("network", "network_limits") and os.name == "nt":
            for backend in ("acl", "mxc"):
                print(f"Running {name} with {backend}", flush=True)
                verify(exe, root, [backend])
        elif name == "permission_launch":
            verify(exe, root, expected="Before approval: read denied\n"
                   "Approved command: report readable\nNext command: read denied")
        elif name == "permission_session":
            verify(exe, root, expected="ReadWrite: report writable\n"
                   "Read: report readable, write denied\nDeny: new reader blocked\n"
                   "Original reader: report readable")
        elif name == "profile":
            doc = root / "log.toml"
            doc.write_bytes((ROOT / "crates/cageforge-config/examples/log.toml").read_bytes())
            for args in [[doc], [doc, "errors"]]:
                verify(exe, root, args, "Network Offline")
        else:
            verify(exe, root)
        records.append({"id": name, "operation": MODES[name], "result": "passed",
                        "binary": digest(exe), "source": digest(EXAMPLES / f"{name}.rs")})
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, help="use prebuilt examples")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--evidence-dir", type=Path)
    docs_only = parser.add_mutually_exclusive_group()
    docs_only.add_argument("--check-docs", action="store_true")
    docs_only.add_argument("--build-docs-only", action="store_true")
    parser.add_argument("--target", help="Rust triple for --check-docs")
    args = parser.parse_args()
    system = platform.system().lower()
    if args.target:
        if not args.check_docs:
            parser.error("--target requires --check-docs")
        system = "windows" if "-windows-" in args.target else "darwin" if "-apple-" in args.target else "linux"
    if args.check_docs or args.build_docs_only:
        facade_docs.build(system, args.offline, check=args.check_docs, target=args.target)
        return
    if args.binaries is None:
        docs = facade_docs.build(system, args.offline)
        command = ["cargo", "build", "--locked", "-p", "cageforge", "--examples",
                   "--features", "config"]
        subprocess.run(command + (["--offline"] if args.offline else []), cwd=ROOT, check=True)
        args.binaries = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug/examples"
    else:
        docs = facade_docs.binary(args.binaries.resolve().parent, system)
    with tempfile.TemporaryDirectory() as tmp:
        results = run(args.binaries.resolve(), Path(tmp).resolve())
        documentation = facade_docs.run(docs, Path(tmp).resolve(), system)
        facade_docs.validate(documentation, system)
    revision = os.getenv("CAGEFORGE_REVISION") or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True, cwd=ROOT).strip()
    data = {"id": "rust-facade", "os": platform.system().lower(), "revision": revision,
            "support": digest(EXAMPLES / "support/mod.rs"), "results": results,
            "documentation": documentation}
    payload = json.dumps(data, sort_keys=True)
    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
        (args.evidence_dir / "rust-facade.json").write_text(payload + "\n", encoding="utf-8")
    print("facade-report=" + payload)


if __name__ == "__main__":
    main()
