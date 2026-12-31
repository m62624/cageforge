# SPDX-License-Identifier: Apache-2.0
"""Check the Windows MSI inputs and ZIP writer against the real dist plan."""
from importlib import import_module
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from targets import TARGETS, WINDOWS_EXES

builder = import_module("build-windows-dist")


def check_registration(root):
    source = builder.CLI / "wix/main.wxs"
    ids = builder.registration(source)
    if len(ids) != 1 + len(WINDOWS_EXES):
        raise ValueError("Each MSI binary requires its own key path")
    # A generated or duplicated component GUID breaks older MSI ownership.
    for wrong in ("*", ids["CAGEFORGE_MSI_SETUP"].strip("{}").lower()):
        xml = ET.parse(source)
        xml.find(".//{*}Component[@Id='binary0']").set("Guid", wrong)
        template = root / "wrong.wxs"
        xml.write(template)
        try:
            builder.registration(template)
        except ValueError:
            continue
        raise ValueError("Accepted an unstable or duplicate component ID")


def check_msi(plan, target, root):
    output = root / f"cageforge-cli-{target}.msi"
    assets = sorted(asset["path"] for asset in plan["artifacts"][output.name]["assets"])
    if assets != sorted(WINDOWS_EXES):
        raise ValueError("The inspection DLL must stay inside the MSI")
    release, = [r for r in plan["releases"] if r["app_name"] == "cageforge-cli"]
    version = release["app_version"]
    with patch.object(builder.subprocess, "run") as run:
        builder.build_msi(output, target, version, root)
        compiler, candle, light = run.call_args_list
        args = compiler.args[0]
        dll = args[args.index("-o") + 1]
        if (args[0] != "rustc" or args[args.index("--target") + 1] != target
                or f"-dInspect={dll}" not in candle.args[0]
                or builder.ARCH[target] not in candle.args[0]
                or output not in light.args[0]):
            raise ValueError(f"Wrong inspection binary for {output.name}")
        for key, value in builder.registration(builder.CLI / "wix/main.wxs").items():
            if compiler.kwargs["env"].get(key) != value:
                raise ValueError(f"Missing {key} in the MSI inspection module")
        try:
            builder.build_msi(output, target, version + ".1", root)
        except ValueError:
            return
        raise ValueError("Windows Installer ignores a fourth version field")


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
        check_registration(Path(directory))
        for target, (system, _) in TARGETS.items():
            if system == "windows":
                check_zip(plan, target, Path(directory))
                check_msi(plan, target, Path(directory))
