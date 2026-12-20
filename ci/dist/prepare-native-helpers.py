#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the native launchers first. Stage only checked release inputs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from native import ROOT, bubblewrap_assets, manifest, payload, stage, version, write_archive
from targets import TARGETS, archive_name, bundle_name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target")
    parser.add_argument("--builder", choices=("build", "zigbuild"), default="build")
    parser.add_argument("--stage-all", type=Path, help="Directory of downloaded CI artifacts")
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--output", type=Path, default=ROOT / "target/native-helpers")
    args = parser.parse_args()
    release = version()
    commit = args.commit or (subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
                             if (ROOT / ".git").exists() else "local")
    if args.stage_all:
        for target in TARGETS:
            stage(target, args.stage_all / bundle_name(target), release, commit)
        return
    host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    target = args.target or host
    system, binaries = TARGETS[target]
    if args.stage:
        stage(target, args.stage, release, commit)
        return
    if system == "windows":
        os.environ["RUSTFLAGS"] = os.environ.get("RUSTFLAGS", "") + " -Ctarget-feature=+crt-static"
    cmd = ["cargo", args.builder, "--locked", "--release", "--target", target,
           "--no-default-features", "-p", "cageforge-" + system]
    for name in binaries:
        cmd += ["--bin", name.removesuffix(".exe")]
    subprocess.run(cmd, cwd=ROOT, check=True)
    built = Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")) / target / "release"
    bundle = args.output / bundle_name(target)
    bundle.mkdir(parents=True, exist_ok=True)
    for name in binaries:
        shutil.copyfile(built / name, bundle / name)
    if system == "linux":
        for name in ("bwrap", "bwrap.sha256"):
            shutil.copyfile(bubblewrap_assets(target) / name, bundle / name)
    files = payload(target, bundle)
    path = bundle / archive_name(target)
    write_archive(path, files)
    (bundle / "manifest.json").write_text(json.dumps(manifest(target, release, files, path), indent=2))
    (bundle / "commit").write_text(commit)
    stage(target, bundle, release, commit, restore_resources=False)


if __name__ == "__main__":
    main()
