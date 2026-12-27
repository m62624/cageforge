#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Require the selected CI artifacts and validate each against the tested checkout."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

import binding_evidence

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci/routing"))
sys.path.insert(0, str(ROOT / "ci/cli"))
import gate

CHECKS = runpy.run_path(str(ROOT / "ci/cli/check-evidence.py"))
# Only this exact pre-report workflow on the trusted default branch lacks a
# result channel. Never infer that exception from the pull request's copy.
LEGACY_WORKFLOW_SHA256 = (
    "a9e685309a3eba06141e842cddd7259c5e36ceb834551f606eaa30eca5519cca"
)


def linux_revision(root, checkout, head, report, trusted_workflow):
    # The trusted VM consumes the immutable PR head. The other jobs build
    # the checked-out merge tree, or an explicitly requested release ref.
    expected = head or checkout
    if not re.fullmatch("[0-9a-f]{40}", expected):
        raise ValueError("Invalid Linux VM source revision")
    if report:
        if report != expected:
            raise ValueError(f"Linux VM tested {report}, expected {expected}")
        return report
    if (root / "api-evidence-linux").exists():
        raise ValueError("Linux evidence has no matching trusted VM output")
    if not trusted_workflow or not trusted_workflow.is_file():
        raise ValueError("Missing Linux VM output and trusted launcher identity")
    actual = hashlib.sha256(trusted_workflow.read_bytes()).hexdigest()
    if actual != LEGACY_WORKFLOW_SHA256:
        raise ValueError("Missing Linux VM evidence from the trusted launcher")
    print(
        "::warning::The trusted main-branch VM launcher predates report collection. "
        "Linux job status was checked. Native Linux API evidence is unavailable."
    )
    return None


def native_artifact(system, name):
    if system == "windows":
        return (
            "windows-server"
            if name == "cli-windows-x86_64-offline.json"
            else "windows-psec"
        )
    return system


def verify(
    root: Path,
    checkout: str,
    outputs: dict,
    *,
    linux_head="",
    linux_report="",
    trusted_workflow=None,
):
    """Check the same plan as the job gate, including matrix completeness."""
    gate.verify_selection(json.loads(outputs["required"]), outputs)
    bindings = binding_evidence.verify(root, checkout, outputs)
    files = {path.relative_to(root) for path in root.rglob("*") if path.is_file()}
    expected = {path for path in files if path.name in bindings}

    common = json.loads(outputs["common_matrix"])["include"]
    if any(row["target"] == "Linux" for row in common):
        CHECKS["verify_fields"](root, checkout)
        expected.add(Path("api-evidence-config/config-fields.json"))

    for system in CHECKS["TARGETS"]:
        if outputs[f"{system}_sandbox"] != "true":
            continue
        revision = checkout
        if system == "linux":
            revision = linux_revision(
                root, checkout, linux_head, linux_report, trusted_workflow
            )
            if revision is None:
                continue
        reports = CHECKS["verify_native"](root, system, revision)
        for name, report in reports.items():
            artifact = native_artifact(system, name)
            path = Path(f"api-evidence-{artifact}") / name
            # Some jobs emit identical filenames. The provenance in the
            # selected record must also match the job it came from.
            if (
                path not in files
                or json.loads((root / path).read_text(encoding="utf-8")) != report
            ):
                raise ValueError(f"{system}: missing or misplaced evidence {path}")
            expected.add(path)

    if expected != files:
        missing = sorted(map(str, expected - files))
        extra = sorted(map(str, files - expected))
        raise ValueError(f"API reports: missing {missing}, unexpected {extra}")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    workspace = Path(os.environ.get("GITHUB_WORKSPACE", ROOT))
    checkout = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=workspace, text=True
    ).strip()
    try:
        selected = verify(
            args.directory,
            checkout,
            json.loads(os.environ["SELECTION"]),
            linux_head=os.environ.get("LINUX_HEAD", ""),
            linux_report=os.environ.get("LINUX_REPORT", ""),
            trusted_workflow=workspace
            / "trusted-vm-launcher/.github/workflows/native-linux-vm.yml",
        )
    except (ValueError, KeyError, OSError, TypeError) as error:
        raise SystemExit(f"API evidence verification failed: {error}") from None
    print(f"Validated {len(selected)} selected API reports for {checkout}.")


if __name__ == "__main__":
    main()
