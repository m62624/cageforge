# SPDX-License-Identifier: Apache-2.0
"""Verify the merged release directory using the plan and the global upload list."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tarfile
from zipfile import ZipFile

import installers
import native
from targets import TARGETS, WINDOWS_EXES, archive_name, bundle_name

EXES = sorted(WINDOWS_EXES)
GLOBAL = {"cageforge-cli-installer.ps1", "cageforge-cli-installer.sh", "cageforge-cli.rb",
          "source.tar.gz", "source.tar.gz.sha256", "sha256.sum"}


def check_plan(plan):
    packages = native.workspace()
    version = native.version(packages)
    cli = packages["cageforge-cli"]
    release, = plan["releases"]
    if (release["app_name"], release["app_version"]) != (cli["name"], version):
        raise ValueError("dist must release the workspace cageforge-cli version")
    # The guide selects the latest release. All other arguments come from dist.
    guide = (native.ROOT / "INSTALL.md").read_text(encoding="utf-8").splitlines()
    for name in ("cageforge-cli-installer.ps1", "cageforge-cli-installer.sh", "cageforge-cli.rb"):
        hint = plan["artifacts"][name]["install_hint"]
        command = hint.replace(f"/releases/download/{plan['announcement_tag']}/",
                               "/releases/latest/download/")
        if not command or guide.count(command) != 1:
            raise ValueError(f"INSTALL.md must show the dist command for {name}: {command}")
    targets = TARGETS
    jobs = plan["ci"]["github"]["artifacts_matrix"]["include"]
    if sorted(j["targets"] for j in jobs) != sorted([t] for t in targets):
        raise ValueError("Expected one dist job per native helper target")
    for job in jobs:
        if job["host"] != job["targets"][0]:
            raise ValueError(f"Native installer tests require a matching host: {job}")
    expected = GLOBAL.copy()
    for target, (system, files) in targets.items():
        backend = packages["cageforge-" + system]
        binaries = {t["name"] for t in backend["targets"] if "bin" in t["kind"]}
        required = [name.removesuffix(".exe") for name in files]
        if not set(required) <= binaries:
            raise ValueError(f"Missing Cargo binaries for {target}: {set(required) - binaries}")
        if system == "windows":
            names = cli["metadata"]["dist"]["binaries"][target]
            if sorted(names) != sorted([cli["name"], *required]):
                raise ValueError(f"Unexpected Windows installer binaries for {target}: {names}")
        for ext in (["zip", "msi"] if system == "windows" else ["tar.xz"]):
            archive = f"{cli['name']}-{target}.{ext}"
            expected.update([archive, archive + ".sha256"])
    for items in [release["artifacts"], plan["artifacts"]]:
        if sorted(items) != sorted(expected):
            raise ValueError(f"Unexpected dist artifacts: {set(items) ^ expected}")


def helpers(directory, manifest, source):
    release, = [r for r in manifest["releases"] if r["app_name"] == "cageforge-cli"]
    lines = []
    for target in TARGETS:
        name = archive_name(target)
        path = directory / name
        if source:
            bundle = source / bundle_name(target)
            shutil.copyfile(bundle / name, path)
            pins = json.loads((bundle / "manifest.json").read_text())
            if pins["target"] != target or pins["version"] != release["app_version"]:
                raise ValueError(f"Wrong target or version for {name}")
            if hashlib.sha256(path.read_bytes()).hexdigest() != pins["archive_sha256"]:
                raise ValueError(f"Unverified helper archive {name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        line = f"{digest} *{name}"
        checksum = directory / (name + ".sha256")
        if source:
            checksum.write_text(line + "\n")
        if not path.stat().st_size or checksum.read_text().strip() != line:
            raise ValueError(f"Invalid helper archive {name}")
        if TARGETS[target][0] == "linux":
            stem = f"cageforge-cli-{target}"
            with tarfile.open(directory / (stem + ".tar.xz")) as cli, tarfile.open(path) as bundle:
                native.verify_linux_embedding(
                    target, "cageforge-cli", cli.extractfile(f"{stem}/cageforge-cli").read(),
                    bundle.extractfile("cageforge-linux-helper").read(), bundle.extractfile("bwrap").read(),
                )
        lines.append(line)
    if source:
        sums = directory / "sha256.sum"
        sums.write_text(sums.read_text().rstrip() + "\n" + "\n".join(lines) + "\n")
    return lines


def check_windows(directory, manifest):
    installer = (directory / "cageforge-cli-installer.ps1").read_text(encoding="utf-8-sig")
    for arch in ("aarch64", "x86_64"):
        stem = f"cageforge-cli-{arch}-pc-windows-msvc"
        for ext in (".zip", ".msi"):
            assets = manifest["artifacts"][stem + ext]["assets"]
            if sorted(a["path"] for a in assets if a["kind"] == "executable") != EXES:
                raise ValueError(f"Incorrect executable list for {stem}{ext}")
        with ZipFile(directory / (stem + ".zip")) as archive:
            if sorted(archive.namelist()) != ["LICENSE", "README.md", "THIRD_PARTY_NOTICES.md", *EXES]:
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


def check_final(manifest, published):
    """Match dist host's public metadata to the verified build, ignoring runner paths."""
    release, = manifest["releases"]
    final, = published["releases"]
    if (published["announcement_tag"] != manifest["announcement_tag"]
            or final["app_name"] != release["app_name"]
            or final["app_version"] != release["app_version"]):
        raise ValueError("Final dist manifest differs from the tested release")
    names = sorted(release["artifacts"])
    if sorted(published["artifacts"]) != names or sorted(final["artifacts"]) != names:
        raise ValueError("Final dist manifest differs from the tested artifact set")
    for name in names:
        tested = manifest["artifacts"][name]
        artifact = published["artifacts"][name]
        if (artifact["name"] != tested["name"]
                or sorted(artifact.get("target_triples", [])) != sorted(tested.get("target_triples", []))
                or artifact.get("checksum") != tested.get("checksum")):
            raise ValueError(f"Final dist artifact mismatch: {name}")
        # The two installer scripts carry SHA-256 in the manifest without a sidecar.
        if artifact.get("checksums", {}).get("sha256") != tested.get("checksums", {}).get("sha256"):
            raise ValueError(f"Final dist checksum mismatch: {name}")


def check(directory, manifest, simulated, source=None, final=False):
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
    sums = [] if simulated else helpers(directory, manifest, source)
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
    installers.verify(directory, manifest)
    if not simulated and not source:
        # Actions merges the per-target and global uploads into one directory.
        expected = planned | {"plan-dist-manifest.json", "global-dist-manifest.json"}
        for target in TARGETS:
            archive = archive_name(target)
            expected.update([archive, archive + ".sha256", target + "-dist-manifest.json"])
        if final:
            expected.add("dist-manifest.json")
            published = json.loads((directory / "dist-manifest.json").read_bytes())
            check_final(manifest, published)
        found = {p.name for p in directory.iterdir()}
        if found != expected:
            raise ValueError(f"Unexpected merged release files: {found ^ expected}")


def check_draft(directory, draft):
    """Compare GitHub's uploaded assets with the exact files passed to gh release create."""
    if draft["isDraft"] is not True:
        raise ValueError("Expected an unpublished GitHub release")
    files = {path.name: path for path in directory.iterdir()}
    names = [asset["name"] for asset in draft["assets"]]
    if sorted(names) != sorted(files):
        raise ValueError(f"Draft asset list differs from upload: {names}")
    for asset in draft["assets"]:
        path = files[asset["name"]]
        digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if (asset["state"] != "uploaded" or asset["size"] != path.stat().st_size
                or asset["digest"] != digest):
            raise ValueError(f"Unverified draft asset: {path.name}")
    print(f"Verified {len(files)} GitHub draft assets")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--draft", action="store_true", help="Compare uploaded GitHub assets with local files")
    parser.add_argument("--plan", action="store_true", help="Check a dist plan before scheduling builders")
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--simulated", action="store_true", help="Check dist --artifacts=lies")
    parser.add_argument("--merge-helpers", type=Path)
    parser.add_argument("--final", action="store_true", help="Require the final dist manifest")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_bytes())
    if args.draft and args.directory:
        check_draft(args.directory, manifest)
    elif args.plan:
        check_plan(manifest)
    elif args.directory:
        check(args.directory, manifest, args.simulated, args.merge_helpers, args.final)
    else:
        parser.error("expected directory and manifest or --plan manifest")
