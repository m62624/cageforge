#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the Cargo publication candidate and compare it with each tested native bundle."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile

import native
from native import ROOT
from targets import TARGETS


def package_command(packages):
    # Unlike cargo publish, cargo package also resolves private workspace
    # members and looks for their private dependencies on crates.io.
    command = ["cargo", "package", "--locked", "--workspace", "--allow-dirty", "--no-verify"]
    for name, package in packages.items():
        if package["publish"] == []:
            command.extend(["--exclude", name])
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    packages = native.workspace()
    release = native.version(packages)
    expected = {f"{name}-{release}.crate" for name, p in packages.items() if p["publish"] != []}
    registry = ROOT / "target/package/tmp-registry"
    # Generated inputs are intentionally ignored by Git in developer checkouts.
    # Stage only the six allowlisted, verified sets in this disposable checkout.
    for target, (system, files) in TARGETS.items():
        directory = Path("crates") / ("cageforge-" + system) / "native-assets" / target
        for name in [*files, "manifest.json"]:
            subprocess.run(["git", "add", "-f", "--", directory / name], check=True)
    subprocess.run(package_command(packages), check=True)
    for directory in [registry, args.compare]:
        if directory is not None:
            found = {path.name for path in directory.glob("*.crate")}
            if found != expected:
                raise ValueError(f"Cargo package set mismatch in {directory}: {found ^ expected}")
    for archive in registry.glob("*.crate"):
        name = archive.name.removesuffix(f"-{release}.crate")
        index = json.loads((registry / "index/ca/ge" / name).read_text())
        if (index["name"] != name or index["vers"] != release or
                index["cksum"] != hashlib.sha256(archive.read_bytes()).hexdigest()):
            raise ValueError(f"Invalid Cargo registry entry: {archive}")
        if not 0 < archive.stat().st_size <= 10_000_000:
            raise ValueError(f"Invalid package size: {archive}")
        if args.compare and archive.read_bytes() != (args.compare / archive.name).read_bytes():
            raise ValueError(f"Unverified package changed: {archive.name}")
    for target, (system, files) in TARGETS.items():
        if system == "linux":
            assets = native.bubblewrap_assets(target)
            with tarfile.open(registry / f"cageforge-bwrap-{release}.crate") as package:
                for file in ("bwrap", "bwrap.sha256"):
                    member = f"cageforge-bwrap-{release}/assets/{assets.name}/{file}"
                    if package.extractfile(member).read() != (assets / file).read_bytes():
                        raise ValueError(f"Wrong packaged Bubblewrap resource for {target}")
        name = "cageforge-" + system
        archive = registry / f"{name}-{release}.crate"
        with tarfile.open(archive) as package:
            for file in [*files, "manifest.json"]:
                relative = f"native-assets/{target}/{file}"
                staged = ROOT / "crates" / name / relative
                if package.extractfile(f"{name}-{release}/{relative}").read() != staged.read_bytes():
                    raise ValueError(f"Wrong payload {name}/{relative}")


if __name__ == "__main__":
    main()
