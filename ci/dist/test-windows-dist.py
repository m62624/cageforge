# SPDX-License-Identifier: Apache-2.0
"""Check the Windows ZIP writer against the real dist plan on any host."""
from importlib import import_module
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from targets import TARGETS, WINDOWS_EXES

builder = import_module("build-windows-dist")


def check_zip(plan, target, root):
    files = {name: root / name for name in WINDOWS_EXES}
    for name, path in files.items():
        path.write_bytes(f"{target}/{name}".encode())
    output = root / f"cageforge-cli-{target}.zip"
    builder.write_zip(output, files, plan["artifacts"][output.name]["assets"])
    expected = {
        **files,
        "LICENSE": Path("crates/cageforge-cli/LICENSE"),
        "README.md": Path("crates/cageforge-cli/README.md"),
        "THIRD_PARTY_NOTICES.md": Path("THIRD_PARTY_NOTICES.md"),
    }
    with ZipFile(output) as archive:
        if sorted(archive.namelist()) != sorted(expected):
            raise ValueError(f"Wrong files in {output.name}: {archive.namelist()}")
        for name, source in expected.items():
            if archive.read(name) != source.read_bytes():
                raise ValueError(f"Wrong contents for {name} in {output.name}")


if __name__ == "__main__":
    plan = json.load(sys.stdin)
    with TemporaryDirectory() as directory:
        for target, (system, _) in TARGETS.items():
            if system == "windows":
                check_zip(plan, target, Path(directory))
