# SPDX-License-Identifier: Apache-2.0
"""Reuse the current job graph's tested host bundle in a local JVM or Python package."""
from pathlib import Path
import shutil
import subprocess
import sys

from native import ROOT, stage, version
from targets import LIBRARIES, TARGETS, bundle_name, resource_name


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


def package(target, language):
    system, binaries = TARGETS[target]
    resource = resource_name(target)
    bindings = ROOT / "crates/bindings"
    if language == "java":
        dest = bindings / "cageforge-java/jvm/build/native/META-INF/native" / resource
    elif language == "python":
        dest = bindings / "cageforge-python/python/cageforge/native" / resource
    else:
        raise ValueError(language)
    dest.mkdir(parents=True, exist_ok=True)
    library = LIBRARIES[system][int(language == "java")]
    for name in [library, *binaries]:
        shutil.copy(ROOT / "target/release" / name, dest)
    if system == "linux":
        bwrap = ROOT / "crates/cageforge-bwrap"
        for name in ("bwrap", "bwrap.sha256"):
            shutil.copy(bwrap / "assets" / resource / name, dest)
        if language == "python":
            shutil.copy(bwrap / "licenses/bubblewrap-COPYING", dest)
    if language == "java":
        print("CAGEFORGE_JVM_EXPECTED_TARGET=" + resource)


if __name__ == "__main__":
    host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    if sys.argv[1] == "prepare":
        prepare(host)
    else:
        package(host, sys.argv[1])
