#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate Rust and CLI artifacts for selected native jobs against this checkout."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import runpy

from config_evidence import ROOT, digest, field_coverage, revision, validate_report

RUST = runpy.run_path(str(ROOT / "ci/bindings/rust-consumers.py"))
FACADE = runpy.run_path(str(ROOT / "ci/api/facade.py"))
TARGETS = {"linux": "x86_64-unknown-linux-gnu", "macos": "aarch64-apple-darwin",
           "windows": "aarch64-pc-windows-msvc"}
PREFIX = "cageforge-native-evidence="


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def load_report(root, name, system=None):
    paths = list(root.rglob(name))
    if name == "rust-facade.json":
        paths = [p for p in paths if json.loads(p.read_text(encoding="utf-8")).get("os") == system]
    require(len(paths) == 1, f"{system}: expected one {name}, got {len(paths)}")
    return json.loads(paths[0].read_text(encoding="utf-8"))


def unique(report):
    rows = report["results"]
    by_name = {row["id"]: row for row in rows}
    require(rows and len(by_name) == len(rows), "Empty report or duplicate result ID")
    return by_name


def verify_fields(root, sha):
    manifest = ROOT / "ci/cli/config-fields.json"
    report = load_report(root, "config-fields.json")
    require(report["manifest"] == digest(manifest) and report["revision"] == sha
            and report["package"] == "cageforge-config" and report["language"] == "rust"
            and report["os"] == "linux", "Stale TOML field report")
    checks = {}
    passed = set()
    for name, row in unique(report).items():
        checks[name] = {key: row[key] for key in ["example", "pointer", "schema", "parser"]}
        passed.update([row["test"], row["negative_test"]])
    expected = field_coverage(json.loads(manifest.read_text(encoding="utf-8")), checks, passed)
    require(expected == report["results"], "TOML field test, document or result mismatch")
    print(f"Checked {len(expected)} TOML fields")


def verify_rust(report, system, sha, *, preinstall=False, local=False):
    target = TARGETS[system]
    require((report["os"], report["target"], report["revision"]) == (system, target, sha),
            f"{target}: wrong Rust target or revision")
    sources = {}
    for kind in ["config", system]:
        sources.update(RUST["binaries"](ROOT / "crates" / f"cageforge-{kind}", kind))
    expected = RUST["scenarios"](system, preinstall=preinstall)
    rows = unique(report)
    require(rows.keys() == expected.keys(), f"{target}: Rust examples mismatch {rows.keys() ^ expected.keys()}")
    for name, (example, backend, output, _) in expected.items():
        row = rows[name]
        source = hashlib.sha256(sources[example].encode()).hexdigest()
        require(row["target"] == target and row["os"] == system and row["language"] == "rust"
                and row["backend"] == backend and row["example"] == example and row["source"] == source
                and row["result"] == "passed" and row["expected"] == row["actual"] == output
                and re.fullmatch("[a-f0-9]{64}", row["binary"]),
                f"{name} Rust {target}: expected {backend} {output!r}, got {row}")
        if local:
            require(row["binary"] == digest(RUST["TARGET"] / "debug" / example), f"{name}: wrong binary")


def verify_facade(report, system, sha, local):
    examples = FACADE["EXAMPLES"]
    require(report["id"] == "rust-facade" and report["os"] == system and report["revision"] == sha
            and report["support"] == digest(examples / "support/mod.rs"), f"{system}: stale Rust facade")
    FACADE["facade_docs"].validate(report.get("documentation"), system, local)
    rows = unique(report)
    names = set(FACADE["discover"]())
    require(rows.keys() == names, f"{system}: facade examples mismatch {rows.keys() ^ names}")
    for name, row in rows.items():
        require(row["operation"] == FACADE["MODES"][name] and row["result"] == "passed"
                and row["source"] == digest(examples / f"{name}.rs")
                and re.fullmatch("[a-f0-9]{64}", row["binary"]), f"{name}: stale or failed facade example")
        if local:
            binary = RUST["TARGET"] / "debug/examples" / name
            require(row["binary"] == digest(binary), f"{name}: wrong example binary")


def verify_native(root, system, sha, local=False, rust_only=False):
    target = TARGETS[system]
    reports = {}
    for preinstall in ([True, False] if system == "windows" else [False]):
        name = "rust-consumers-" + target + ("-preinstall" if preinstall else "") + ".json"
        report = load_report(root, name)
        verify_rust(report, system, sha, preinstall=preinstall, local=local)
        reports[name] = report
    facade_os = "darwin" if system == "macos" else system
    report = load_report(root, "rust-facade.json", facade_os)
    verify_facade(report, facade_os, sha, local)
    reports["rust-facade.json"] = report
    if rust_only:
        print(f"{target}: checked standalone Rust and facade reports")
        return reports
    binaries = {}
    for suite in ["offline", "network", "build"]:
        arch = "x86_64" if system == "windows" and suite == "offline" else target.split("-")[0]
        name = f"cli-{system}-{arch}-{suite}.json"
        report = load_report(root, name)
        binary = report["build"]["binary"]
        require(re.fullmatch("[a-f0-9]{64}", binary) and binaries.setdefault(arch, binary) == binary,
                f"{name}: inconsistent CLI build")
        if local:
            require(binary == digest(RUST["TARGET"] / "debug/cageforge-cli"), f"{name}: wrong CLI binary")
        expected = {"revision": sha, "binary": binary, "os": system, "architecture": arch,
                    "language": "CLI", "package": "cageforge-cli"}
        validate_report(report, suite, expected)
        if system == "windows" and suite == "network":
            for case in ["acl-proxy", "mxc-proxy"]:
                require(any(row["operation"].endswith("#" + case) for row in report["results"]),
                        f"Windows network: missing {case}")
            denials = {row["backend"] for row in report["results"]
                       if row["operation"].startswith("platform-targets-windows.toml#")}
            require(denials == {"mxc", "acl"}, f"Windows network: missing rejection on ACL or MXC {denials}")
        reports[name] = report
    print(f"{target}: checked CLI and Rust reports")
    return reports


def extract_guest(log, directory, sha):
    # The host uses only trusted launcher code. Never evaluate source from the
    # guest or let a guest-provided file name choose where the host writes.
    names = {"rust-facade.json", f"rust-consumers-{TARGETS['linux']}.json"}
    names.update(f"cli-linux-x86_64-{suite}.json" for suite in ["offline", "network", "build"])
    with log.open(encoding="utf-8", errors="replace") as stream:
        records = [line[len(PREFIX):].strip() for line in stream if line.startswith(PREFIX)]
    require(len(records) == 1 and len(records[0]) < 4_000_000, "Expected one bounded guest evidence record")
    reports = json.loads(base64.b64decode(records[0], validate=True))
    require(reports.keys() == names, f"Guest evidence set differs {reports.keys() ^ names}")
    directory.mkdir(parents=True, exist_ok=True)
    for name in sorted(names):
        report = reports[name]
        provenance = report["build"] if name.startswith("cli-") else report
        require(provenance["revision"] == sha and provenance["os"] == "linux" and report["results"],
                f"{name}: guest returned empty results or the wrong source")
        (directory / name).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--os", choices=TARGETS, action="append", default=[])
    parser.add_argument("--fields", action="store_true")
    guest = parser.add_mutually_exclusive_group()
    guest.add_argument("--emit-guest", action="store_true")
    guest.add_argument("--guest-rust", action="store_true")
    parser.add_argument("--extract-guest", type=Path)
    parser.add_argument("--revision")
    args = parser.parse_args()
    sha = args.revision or revision()
    if args.extract_guest:
        extract_guest(args.extract_guest, args.directory, sha)
        return
    if not args.os and not args.fields:
        parser.error("specify --os or --fields to require evidence")
    local = args.emit_guest or args.guest_rust
    if local and args.os != ["linux"]:
        parser.error("guest checks require --os linux")
    if args.fields:
        verify_fields(args.directory, sha)
    for system in args.os:
        checked = verify_native(args.directory, system, sha, local, args.guest_rust)
        if args.emit_guest:
            print(PREFIX + base64.b64encode(json.dumps(checked).encode()).decode())


if __name__ == "__main__":
    main()
