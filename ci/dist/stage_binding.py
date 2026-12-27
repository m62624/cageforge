# SPDX-License-Identifier: Apache-2.0
"""Stage the verified helpers for a JVM or Python package."""
import argparse
from pathlib import Path
import shutil
import subprocess

from native import ROOT, stage, version
from targets import JVM_LIBRARIES, TARGETS, bundle_name, python_build_versions, resource_name


def prepare(target):
    bundle = ROOT / "target/native-helpers" / bundle_name(target)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    stage(target, bundle, version(), commit)
    # Actions artifact downloads do not preserve the Unix execute bit.
    for name in TARGETS[target][1]:
        dest = ROOT / "target/release" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bundle / name, dest)
        dest.chmod(0o755)


def package(target, language, helpers):
    system, binaries = TARGETS[target]
    resource = resource_name(target)
    bindings = ROOT / "crates/bindings"
    if language == "java":
        dest = bindings / "cageforge-java/jvm/build/native/META-INF/native" / resource
    elif language == "python":
        # Maturin builds and installs the extension for the selected Python ABI.
        dest = bindings / "cageforge-python/python/cageforge/native" / resource
    else:
        raise ValueError(language)
    dest.mkdir(parents=True, exist_ok=True)
    if language == "java":
        shutil.copy(ROOT / "target/release" / JVM_LIBRARIES[system], dest)
    for name in binaries:
        shutil.copy(helpers / name, dest)
        if system != "windows":
            (dest / name).chmod(0o755)
    if system == "linux":
        bwrap = ROOT / "crates/cageforge-bwrap"
        assets = bwrap / "assets" / resource
        shutil.copy(assets / "bwrap", dest)
        # The source asset ends in a newline. Ship the exact manifest payload.
        (dest / "bwrap.sha256").write_bytes((assets / "bwrap.sha256").read_bytes().strip())
        if language == "python":
            shutil.copy(bwrap / "licenses/bubblewrap-COPYING", dest)
    if language == "java":
        print("CAGEFORGE_JVM_EXPECTED_TARGET=" + resource)
    else:
        for variant, interpreter in python_build_versions(target).items():
            print(f"{variant}={interpreter}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "java", "python"))
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument("--helpers", type=Path, default=ROOT / "target/release")
    args = parser.parse_args()
    target = args.target or subprocess.check_output(["rustc", "--print", "host-tuple"], text=True).strip()
    if args.action == "prepare":
        prepare(target)
    else:
        package(target, args.action, args.helpers)
