#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Install the pinned cargo-dist archive for this GitHub Actions runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

# Published SHA-256 digests of the cargo-dist 0.34.0 release archives.
VERSION = "0.34.0"
DIGESTS = {
    "x86_64-unknown-linux-gnu": "7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5",
    "aarch64-unknown-linux-gnu": "58efb33edf01342875bfd0c3ce2befa9d73075579ca1b3e5dd75b98c88f92e83",
    "x86_64-apple-darwin": "6aa89bb1e7c18f51ae8b148ce2fc6ab00ac46ed8173d4f2ed9afa12101218773",
    "aarch64-apple-darwin": "d1eec30e63eed23e5a5bd48fe96eae314799811bffca254ec1d2264638ba1890",
    "x86_64-pc-windows-msvc": "7bb53fbc998321f77a3bbb044084a52747c8ed041cf6d6a604802aa57b9c80c6",
}


def host(system, arch):
    if system == "Windows" and arch in ("X64", "ARM64"):
        # Upstream ships one Windows tool. The build target still comes from dist plan.
        return "x86_64-pc-windows-msvc"
    cpu = {"X64": "x86_64", "ARM64": "aarch64"}.get(arch)
    suffix = {"Linux": "unknown-linux-gnu", "macOS": "apple-darwin"}.get(system)
    if not cpu or not suffix:
        raise SystemExit(f"Unsupported dist runner: {system} {arch}")
    return f"{cpu}-{suffix}"


def install(target, runner_temp, cached):
    directory = runner_temp / "dist-archive"
    directory.mkdir(exist_ok=True)
    stem = f"cargo-dist-{target}"
    windows = "windows" in target
    archive = directory / (stem + (".zip" if windows else ".tar.xz"))
    if not cached:
        url = f"https://github.com/axodotdev/cargo-dist/releases/download/v{VERSION}/{archive.name}"
        subprocess.run([
            "curl", "--disable", "--fail", "--location", "--proto", "=https", "--tlsv1.2",
            "--retry", "3", "--retry-all-errors", "--connect-timeout", "15", "--max-time", "90",
            "--output", archive, url,
        ], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGESTS[target]:
        raise SystemExit(f"SHA-256 mismatch for {archive.name}")

    # Only expose the new executable to later steps after the host has run it.
    bin_dir = Path(tempfile.mkdtemp(prefix="dist-bin-", dir=runner_temp))
    if windows:
        binary = bin_dir / "dist.exe"
        with zipfile.ZipFile(archive) as bundle:
            binary.write_bytes(bundle.read("dist.exe"))
    else:
        binary = bin_dir / "dist"
        with tarfile.open(archive, "r:xz") as bundle:
            binary.write_bytes(bundle.extractfile(f"{stem}/dist").read())
        binary.chmod(0o755)
    actual = subprocess.check_output([binary, "--version"], text=True).strip()
    if actual != f"cargo-dist {VERSION}":
        raise SystemExit(f"Unexpected dist version: {actual!r}, expected {VERSION}")
    print(f"Verified {archive.name} and {actual}")
    return bin_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cached", action="store_true", help="Require the archive from the plan job")
    args = parser.parse_args()
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--no-deps", "--format-version", "1",
    ]))
    expected = metadata["metadata"]["dist"]["cargo-dist-version"]
    if expected != VERSION:
        raise SystemExit(f"Update the dist archive pins for workspace version {expected}")
    target = host(os.environ["RUNNER_OS"], os.environ["RUNNER_ARCH"])
    directory = install(target, Path(os.environ["RUNNER_TEMP"]), args.cached)
    with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as path:
        print(directory, file=path)


if __name__ == "__main__":
    main()
