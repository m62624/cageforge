# SPDX-License-Identifier: Apache-2.0
"""Build the Windows artifacts in the dist plan from two Cargo packages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

from targets import WINDOWS_EXES

CLI = Path("crates/cageforge-cli")
BINS = tuple(name.removesuffix(".exe") for name in WINDOWS_EXES)
ARCH = {"x86_64-pc-windows-msvc": "x64", "aarch64-pc-windows-msvc": "arm64"}


def build_binaries(target):
    # Match dist's static MSVC runtime. Only use paths reported by this build.
    env = os.environ.copy()
    env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + " -Ctarget-feature=+crt-static"
    output = subprocess.check_output([
        "cargo", "build", "--locked", "--profile", "dist", "--target", target,
        "--all-features", "-p", "cageforge-cli",
        "--bin=cageforge-cli", "--message-format=json-render-diagnostics",
    ], env=env)
    files = {}
    for line in output.splitlines():
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message.get("executable"):
            name = message["target"]["name"]
            if name in BINS:
                files[name + ".exe"] = Path(message["executable"])
    directory = files["cageforge-cli.exe"].parent
    inputs = Path("crates/cageforge-windows/native-assets") / target
    for binary in BINS[1:]:
        name = binary + ".exe"
        files[name] = directory / name
        files[name].write_bytes((inputs / name).read_bytes())
    if set(files) != {name + ".exe" for name in BINS} or len({p.parent for p in files.values()}) != 1:
        raise ValueError(f"Expected three sibling Windows executables, got {files}")
    return files


def build_msi(output, target, version, bin_dir):
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "main.wixobj"
        subprocess.run([
            "candle.exe", "-nologo", "-arch", ARCH[target], f"-dVersion={version}",
            f"-dCargoTargetBinDir={bin_dir}", "-out", obj, CLI / "wix/main.wxs",
        ], check=True)
        subprocess.run([
            "light.exe", "-nologo", "-ext", "WixUIExtension", "-spdb", "-out", output, obj,
        ], check=True)


def write_zip(path, files, assets):
    contents = {
        **files,
        "README.md": CLI / "README.md",
        "LICENSE": CLI / "LICENSE",
        "THIRD_PARTY_NOTICES.md": Path("THIRD_PARTY_NOTICES.md"),
    }
    if sorted(asset["path"] for asset in assets) != sorted(contents):
        raise ValueError(f"Unexpected assets for {path.name}: {assets}")
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        for name, source in contents.items():
            archive.write(source, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=ARCH)
    parser.add_argument("--tag")
    args = parser.parse_args()
    # dist's Rust builder expects every binary to belong to the releasing crate.
    # Keep its artifact names, upload paths and generated installers authoritative.
    command = ["dist", "manifest", "--artifacts=local", "--output-format=json", "--target", args.target]
    if args.tag:
        command.extend(["--tag", args.tag])
    manifest = json.loads(subprocess.check_output(command))
    release, = [r for r in manifest["releases"] if r["app_name"] == "cageforge-cli"]
    uploads = [Path(p) for p in manifest["upload_files"]]
    paths = {p.name: p for p in uploads}
    stem = "cageforge-cli-" + args.target
    if len(paths) != len(uploads) or set(paths) != {
        stem + ext for ext in (".msi", ".msi.sha256", ".zip", ".zip.sha256")
    }:
        raise ValueError(f"Unexpected Windows uploads: {uploads}")

    files = build_binaries(args.target)
    for ext in (".zip", ".msi"):
        path = paths[stem + ext]
        path.parent.mkdir(parents=True, exist_ok=True)
        artifact = manifest["artifacts"][path.name]
        if ext == ".zip":
            write_zip(path, files, artifact["assets"])
        else:
            if sorted(a["path"] for a in artifact["assets"]) != sorted(files):
                raise ValueError(f"Unexpected assets for {path.name}: {artifact['assets']}")
            build_msi(path, args.target, release["app_version"], files["cageforge-cli.exe"].parent)

        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        artifact["checksums"] = {"sha256": digest}
        paths[artifact["checksum"]].write_bytes(f"{digest} *{path.name}\n".encode())
        print(digest, path.name)
    Path("dist-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


if __name__ == "__main__":
    main()
