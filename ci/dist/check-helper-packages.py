#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the Cargo publication candidate and compare it with each tested native bundle."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
native = runpy.run_path(str(ROOT / "ci/dist/prepare-native-helpers.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    release = native["version"]()
    registry = ROOT / "target/package/tmp-registry"
    # Generated inputs are intentionally ignored by Git in developer checkouts.
    # Stage only the six allowlisted, verified sets in this disposable checkout.
    for target, (system, files) in native["TARGETS"].items():
        directory = Path("crates") / ("cageforge-" + system) / "native-assets" / target
        for name in [*files, "manifest.json"]:
            subprocess.run(["git", "add", "-f", "--", directory / name], check=True)
    subprocess.run(["cargo", "package", "--locked", "--workspace", "--allow-dirty",
                    "--no-verify"], check=True)
    for archive in registry.glob("*.crate"):
        if not 0 < archive.stat().st_size <= 10_000_000:
            raise ValueError(f"Invalid package size: {archive}")
        if args.compare and archive.read_bytes() != (args.compare / archive.name).read_bytes():
            raise ValueError(f"Unverified package changed: {archive.name}")
    for target, (system, files) in native["TARGETS"].items():
        name = "cageforge-" + system
        archive = registry / f"{name}-{release}.crate"
        index = json.loads((registry / "index/ca/ge" / name).read_text())
        if index["cksum"] != hashlib.sha256(archive.read_bytes()).hexdigest():
            raise ValueError(f"Invalid registry checksum: {archive}")
        with tarfile.open(archive) as package:
            for file in [*files, "manifest.json"]:
                relative = f"native-assets/{target}/{file}"
                expected = ROOT / "crates" / name / relative
                if package.extractfile(f"{name}-{release}/{relative}").read() != expected.read_bytes():
                    raise ValueError(f"Wrong payload {name}/{relative}")


if __name__ == "__main__":
    main()
