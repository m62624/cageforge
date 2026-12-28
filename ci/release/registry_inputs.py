# SPDX-License-Identifier: Apache-2.0
"""Require the current run's complete artifact set before any registry upload."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dist"))
from targets import TARGETS, bundle_name, resource_name


def verify(version, pages):
    expected = {
        "tested-cargo-registry", "cageforge-python-sdist",
        f"cageforge-java-maven-build-{version}", f"cageforge-java-{version}",
        *(bundle_name(target) for target in TARGETS),
        *("cageforge-python-wheel-" + resource_name(target) for target in TARGETS),
    }
    # Match download-artifact on reruns. An expired replacement must not
    # make an older, still downloadable copy count as verified.
    latest = {}
    for page in pages:
        for item in page["artifacts"]:
            name = item["name"]
            if name in expected or name.startswith(("helpers-", "cageforge-python-wheel-")):
                if name not in latest or item["id"] > latest[name]["id"]:
                    latest[name] = item
    available = {name for name, item in latest.items()
                 if item["expired"] is False and item["size_in_bytes"] > 0}
    if available != expected:
        raise ValueError(f"Inconsistent release artifacts: {sorted(expected ^ available)}")


if __name__ == "__main__":
    verify(sys.argv[1], json.load(sys.stdin))
