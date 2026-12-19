# SPDX-License-Identifier: Apache-2.0
"""Verify the merged release directory using the plan and the global upload list."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

EXES = ["cageforge-cli.exe", "cageforge-windows-command-runner.exe", "cageforge-windows-setup.exe"]
GLOBAL = {"cageforge-cli-installer.ps1", "cageforge-cli-installer.sh", "cageforge-cli.rb",
          "source.tar.gz", "source.tar.gz.sha256", "sha256.sum"}


def check_windows(directory, manifest):
    installer = (directory / "cageforge-cli-installer.ps1").read_text(encoding="utf-8-sig")
    for arch in ("aarch64", "x86_64"):
        stem = f"cageforge-cli-{arch}-pc-windows-msvc"
        for ext in (".zip", ".msi"):
            assets = manifest["artifacts"][stem + ext]["assets"]
            if sorted(a["path"] for a in assets if a["kind"] == "executable") != EXES:
                raise ValueError(f"Incorrect executable list for {stem}{ext}")
        with ZipFile(directory / (stem + ".zip")) as archive:
            if sorted(archive.namelist()) != ["LICENSE", "README.md", *EXES]:
                raise ValueError(f"Unexpected ZIP contents: {archive.namelist()}")
        for abi in ("gnu", "msvc"):
            target = f"{arch}-pc-windows-{abi}"
            block = re.findall(
                rf'"{target}"\s*=\s*@\{{\s*"artifact_name"\s*=\s*"([^"]+)"\s*"bins"\s*=\s*@\(([^)]*)\)',
                installer,
            )
            if (len(block) != 1 or block[0][0] != stem + ".zip"
                    or sorted(json.loads("[" + block[0][1] + "]")) != EXES):
                raise ValueError(f"Wrong archive or binaries in PowerShell installer for {target}")


def check(directory, manifest, simulated):
    # After Actions merges outputs, producer paths may refer to another runner.
    uploads = [Path(p).name for p in manifest["upload_files"]]
    release, = [r for r in manifest["releases"] if r["app_name"] == "cageforge-cli"]
    planned = set(release["artifacts"])
    if not GLOBAL <= planned or sorted(uploads) != sorted(planned if simulated else GLOBAL):
        raise ValueError(f"Unexpected dist upload list: {uploads}")
    if not simulated:
        plan = json.loads((directory / "plan-dist-manifest.json").read_bytes())
        if set(plan["artifacts"]) != planned:
            raise ValueError("The merged artifact list differs from the original release plan")
    sums = []
    for name in sorted(planned):
        path = directory / name
        if not path.is_file() or (not simulated and not path.stat().st_size):
            raise ValueError(f"Missing or empty release artifact: {name}")
        artifact = manifest["artifacts"][name]
        if "checksum" in artifact:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            line = f"{digest} *{name}"
            if (artifact["checksums"]["sha256"] != digest
                    or (directory / artifact["checksum"]).read_text().strip() != line):
                raise ValueError(f"Checksum mismatch: {name}")
            sums.append(line)
        print(f"Verified {name}")
    if sorted((directory / "sha256.sum").read_text().strip().splitlines()) != sorted(sums):
        raise ValueError("sha256.sum does not match the release artifacts")
    check_windows(directory, manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--simulated", action="store_true", help="Check dist --artifacts=lies")
    args = parser.parse_args()
    check(args.directory, json.loads(args.manifest.read_bytes()), args.simulated)
