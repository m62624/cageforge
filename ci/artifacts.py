# SPDX-License-Identifier: Apache-2.0
"""Validate the CI download catalog and fetch checksum-pinned artifacts."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

CATALOG = "ci/artifacts.toml"
REQUIRED_HOSTS = {
    "noble_amd64": "cloud-images.ubuntu.com",
    "landlock_amd64": "cloud-images.ubuntu.com",
    "zig_x86_64_linux": "ziglang.org",
}


def parse(data):
    catalog = tomllib.loads(data)
    missing = REQUIRED_HOSTS.keys() - catalog.keys()
    if missing:
        raise ValueError(f"missing catalog entries: {', '.join(sorted(missing))}")
    for name, entry in catalog.items():
        if not isinstance(entry, dict) or entry.keys() != {"url", "sha256"}:
            raise ValueError(f"{name}: expected url and sha256")
        host = REQUIRED_HOSTS.get(name)
        if host is None:
            if not re.fullmatch(r"[a-z][a-z0-9_]*_(amd64|arm64)", name):
                raise ValueError(f"invalid guest image key: {name}")
            host = "cloud-images.ubuntu.com"
        url = urlsplit(entry["url"])
        if url.scheme != "https" or url.netloc != host or not url.path.startswith("/"):
            raise ValueError(f"{name}: expected an HTTPS URL on {host}")
        if not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]):
            raise ValueError(f"{name}: invalid SHA-256")
    return catalog


def read_at(ref, path):
    return subprocess.check_output(["git", "show", f"{ref}:{path}"], text=True)


def has_catalog(ref):
    return bool(subprocess.check_output(["git", "ls-tree", ref, "--", CATALOG]))


def build_catalog():
    ref = "refs/remotes/origin/main"
    if has_catalog(ref):
        return parse(read_at(ref, CATALOG))
    # When this migration itself is tested, these two consumers still have
    # their pins in main's ci.yml. Never fall back to the proposed catalog.
    workflow = read_at(ref, ".github/workflows/ci.yml")
    def value(key):
        return re.search(rf"^ +{key}: (\S+)$", workflow, re.M)[1].strip("'")
    zig = value("ZIG_VERSION")
    return {
        "noble_amd64": {"url": value("CAGEFORGE_VM_IMAGE_URL"),
                        "sha256": value("CAGEFORGE_VM_IMAGE_SHA256")},
        "zig_x86_64_linux": {"url": f"https://ziglang.org/download/{zig}/zig-x86_64-linux-{zig}.tar.xz",
                             "sha256": value("ZIG_SHA256")},
    }


def download(entry, destination):
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                    "--retry", "3", "--max-filesize", "1073741824", "--max-time", "900",
                    "--output", str(destination), "--", entry["url"]], check=True)
    with destination.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != entry["sha256"]:
        raise ValueError(f"SHA-256 mismatch for {entry['url']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build-catalog")
    verify = commands.add_parser("verify")
    verify.add_argument("base")
    verify.add_argument("head")
    fetch = commands.add_parser("fetch")
    fetch.add_argument("key", help="entry in the approved catalog")
    fetch.add_argument("destination", type=Path)
    fetch.add_argument("--catalog-json")
    args = parser.parse_args()
    if args.command == "build-catalog":
        print(json.dumps(build_catalog(), separators=(",", ":")))
    elif args.command == "verify":
        previous = parse(read_at(args.base, CATALOG)) if has_catalog(args.base) else {}
        candidate = parse(read_at(args.head, CATALOG))
        with tempfile.TemporaryDirectory() as directory:
            for name, entry in candidate.items():
                if previous.get(name) != entry:
                    print(f"Verifying {name}: {entry['url']}", flush=True)
                    download(entry, Path(directory) / name)
    else:
        catalog = json.loads(args.catalog_json) if args.catalog_json else parse(Path(CATALOG).read_text())
        download(catalog[args.key], args.destination)


if __name__ == "__main__":
    main()
