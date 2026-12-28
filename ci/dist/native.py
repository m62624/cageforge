# SPDX-License-Identifier: Apache-2.0
"""Read, validate and stage native helper bundles for the workspace."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile

from targets import TARGETS, archive_name, resource_name

ROOT = Path(__file__).resolve().parents[2]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, detail):
    if not ok:
        raise SystemExit(f"Native helper verification failed: {detail}")


def workspace():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=ROOT
    ))
    return {p["name"]: p for p in metadata["packages"] if p["id"] in metadata["workspace_members"]}


def version(packages=None):
    packages = packages or workspace()
    release = packages["cageforge-cli"]["version"]
    for package in packages.values():
        require(package["version"] == release, f"{package['name']} must match cageforge-cli {release}")
    return release


def bubblewrap_assets(target):
    return ROOT / "crates/cageforge-bwrap/assets" / resource_name(target)


def verify_architecture(target, name, data):
    system, _ = TARGETS[target]
    arm = target.startswith("aarch64")
    if system == "linux":
        ok = data.startswith(b"\x7fELF\x02\x01") and data[18:20] == (b"\xb7\0" if arm else b">\0")
    elif system == "windows":
        offset = int.from_bytes(data[60:64], "little")
        ok = data.startswith(b"MZ") and offset >= 64 and data[offset:offset+6] == b"PE\0\0" + (b"d\xaa" if arm else b"d\x86")
    else:
        ok = data.startswith(b"\xcf\xfa\xed\xfe" + (b"\x0c" if arm else b"\x07") + b"\0\0\x01")
    require(ok, f"{target} {name} architecture")


def verify_linux_embedding(target, name, executable, helper, bwrap):
    verify_architecture(target, name, executable)
    verify_architecture(target, "cageforge-linux-helper", helper)
    verify_architecture(target, "bwrap", bwrap)
    require(bwrap not in helper, f"{target} launcher contains a nested bwrap")
    for resource, data in (("cageforge-linux-helper", helper), ("bwrap", bwrap)):
        copies = executable.count(data)
        require(copies == 1, f"{target} {name} contains {copies} copies of {resource}, expected one")


def bubblewrap_payload(directory):
    binary = (directory / "bwrap").read_bytes()
    path = directory / "bwrap.sha256"
    checksum = path.read_bytes()
    require(checksum == digest(binary).encode("ascii"),
            f"{path} must match bwrap exactly (64 lowercase hex bytes, got {len(checksum)} bytes)")
    return {"bwrap": binary, "bwrap.sha256": checksum}


def payload(target, directory):
    system, binaries = TARGETS[target]
    files = {name: (directory / name).read_bytes() for name in binaries}
    for name, data in files.items():
        verify_architecture(target, name, data)
    if system == "linux":
        files.update(bubblewrap_payload(directory))
        verify_architecture(target, "bwrap", files["bwrap"])
    return files


def write_archive(path, files):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in files.items():
                archive.writestr(zipfile.ZipInfo(name), data)
    else:
        with tarfile.open(path, "w:xz", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in files.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o755 if not name.endswith(".sha256") else 0o644
                archive.addfile(item, io.BytesIO(data))


def stage(target, bundle, release, commit, *, restore_resources=True):
    system, binaries = TARGETS[target]
    path = bundle / archive_name(target)
    files = payload(target, bundle)
    pins = json.loads((bundle / "manifest.json").read_text())
    require(pins == manifest(target, release, files, path), f"{target} manifest")
    require((bundle / "commit").read_text() == commit, f"{target} commit")
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            require(z.namelist() == list(files), path)
            for name, data in files.items():
                require(z.read(name) == data, name)
    else:
        with tarfile.open(path) as tar:
            require(tar.getnames() == list(files), path)
            for name, data in files.items():
                require(tar.getmember(name).isfile() and tar.extractfile(name).read() == data, name)
    if system == "linux" and restore_resources:
        # The checked-in development resource can require a newer libc. All release
        # consumers must use the bytes authenticated by this target's archive.
        assets = bubblewrap_assets(target)
        (assets / "bwrap").write_bytes(files["bwrap"])
        (assets / "bwrap").chmod(0o755)
        (assets / "bwrap.sha256").write_bytes(files["bwrap.sha256"])
    dest = ROOT / "crates" / ("cageforge-" + system) / "native-assets" / target
    dest.mkdir(parents=True, exist_ok=True)
    for name in [*binaries, "manifest.json"]:
        shutil.copyfile(bundle / name, dest / name)


def manifest(target, release, files, path):
    return {"schema": 1, "version": release, "target": target, "source": "embedded",
            "files": [{"name": k, "sha256": digest(v)} for k, v in files.items()],
            "archive_sha256": digest(path.read_bytes())}
