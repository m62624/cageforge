#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Require a checked example, parser and schema rejection, and behavior for every TOML field."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from config_evidence import PLATFORM, ROOT, digest, field_coverage, revision

MANIFEST = Path(__file__).with_suffix(".json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--common", action="store_true", help="collect these tests during the common package run")
    parser.add_argument("--evidence-dir", type=Path, default=ROOT / "target/cli-evidence")
    options = parser.parse_args()
    artifact = options.evidence_dir / "config-fields.json"
    artifact.unlink(missing_ok=True)
    cargo = ["cargo", "test", "--locked", "-p", "cageforge-config", "--tests", "-j", "2"]
    if options.common:
        cargo = ["bash", "ci/checks/cargo-common.sh", "test"]
    if options.offline:
        cargo.append("--offline")
    with tempfile.TemporaryDirectory(prefix="cageforge-fields-") as directory:
        data = Path(directory) / "fields.json"
        passed = set()
        with subprocess.Popen(cargo + ["--color", "never"], cwd=ROOT,
                              env=dict(os.environ, CAGEFORGE_FIELD_EVIDENCE=str(data)),
                              stdout=subprocess.PIPE, text=True, errors="replace") as process:
            for line in process.stdout:
                print(line, end="", flush=True)
                if match := re.fullmatch(r"test (\S+) \.\.\. ok", line.strip()):
                    passed.add(match[1])
            if status := process.wait():
                raise SystemExit(status)
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        checks = json.loads(data.read_text(encoding="utf-8"))
        rows = field_coverage(manifest, checks, passed)
    report = {"revision": revision(), "os": PLATFORM, "architecture": platform.machine(),
              "language": "rust", "package": "cageforge-config", "manifest": digest(MANIFEST),
              "results": rows}
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Validated {len(rows)} TOML fields. Report {artifact}")


if __name__ == "__main__":
    main()
