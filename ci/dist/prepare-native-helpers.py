#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the native launchers first. Stage only checked release inputs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = {
    "unknown-linux-gnu": ("linux", ["cageforge-linux-helper"]),
    "apple-darwin": ("macos", ["cageforge-macos-helper"]),
    "pc-windows-msvc": ("windows", ["cageforge-windows-setup.exe", "cageforge-windows-command-runner.exe"]),
}
TARGETS = {f"{arch}-{suffix}": info for suffix, info in PLATFORMS.items()
           for arch in ("x86_64", "aarch64")}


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


def archive_name(target):
    return f"cageforge-helpers-{target}" + (".zip" if "windows" in target else ".tar.xz")


def bubblewrap_assets(target):
    arch = target.split("-")[0]
    return ROOT / "crates/cageforge-bwrap/assets" / ("linux-" + arch)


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


def payload(target, directory):
    system, binaries = TARGETS[target]
    executables = [*binaries, "bwrap"] if system == "linux" else binaries
    files = {name: (directory / name).read_bytes() for name in executables}
    for name, data in files.items():
        verify_architecture(target, name, data)
    if system == "linux":
        files["bwrap.sha256"] = (directory / "bwrap.sha256").read_bytes().strip()
        require(digest(files["bwrap"]).encode() == files["bwrap.sha256"], "Bubblewrap digest")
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
        (assets / "bwrap.sha256").write_bytes(files["bwrap.sha256"] + b"\n")
    dest = ROOT / "crates" / ("cageforge-" + system) / "native-assets" / target
    dest.mkdir(parents=True, exist_ok=True)
    for name in [*binaries, "manifest.json"]:
        shutil.copyfile(bundle / name, dest / name)


def manifest(target, release, files, path):
    return {"schema": 1, "version": release, "target": target, "source": "embedded",
            "files": [{"name": k, "sha256": digest(v)} for k, v in files.items()],
            "archive_sha256": digest(path.read_bytes())}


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
            stage(target, args.stage_all / ("helpers-" + target), release, commit)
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
    bundle = args.output / ("helpers-" + target)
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
