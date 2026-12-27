#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Use a private, local Cargo index of the exact .crate archives from the release gate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

import native

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
import facade_docs

ROOT = Path(__file__).resolve().parents[2]


def run(command, directory, **kwargs):
    subprocess.run(command, cwd=directory, check=True, **kwargs)


def registry(staged, root):
    index = root / "index"
    index.mkdir()
    (index / "config.json").write_text(json.dumps({
        "dl": staged.as_uri() + "/{crate}-{version}.crate"
    }))
    for source in (staged / "index/ca/ge").glob("cageforge*"):
        entry = json.loads(source.read_text())
        name = entry["name"]
        archive = staged / f'{name}-{entry["vers"]}.crate'
        if hashlib.sha256(archive.read_bytes()).hexdigest() != entry["cksum"]:
            raise ValueError(f"Unverified package {name}")
        for dep in entry["deps"]:
            if (dep.get("package") or dep["name"]).startswith("cageforge"):
                dep["registry"] = None
        dest = index / "ca/ge" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(entry) + "\n")
    run(["git", "init", "-q"], index)
    run(["git", "add", "."], index)
    run(["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-qm", "Local registry"], index)
    return index.as_uri()


def packaged_examples(staged, release):
    # Verify the README included in the exact facade archive. A separate
    # native job exercises the full set of checkout examples.
    system = {"linux": "linux", "darwin": "darwin", "win32": "windows"}[sys.platform]
    package = f"cageforge-{release}"
    with tarfile.open(staged / f"{package}.crate") as archive:
        readme = archive.extractfile(f"{package}/README.md").read().decode().replace("\r\n", "\n")
    samples = facade_docs.readme(readme, system)
    # Each standalone program defines its own main function and imports.
    blocks = ["{\n" + samples[name]["code"] + "\nmain()?;\n}\n" for name in ("session", "one_shot")]
    return "{\n" + "".join(blocks) + "Ok(())\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    staged = args.registry.resolve(strict=True)
    release = json.loads((staged / "index/ca/ge/cageforge").read_text())["vers"]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        app = root / "consumer"
        app.mkdir()
        url = registry(staged, root)
        (app / ".cargo").mkdir()
        (app / ".cargo/config.toml").write_text(f'[registries.staged]\nindex = "{url}"\n')
        (app / "Cargo.toml").write_text(
            '[package]\nname="consumer"\nversion="0.0.0"\nedition="2024"\n'
            f'[dependencies]\ncageforge={{version="={release}", registry="staged"}}\n'
        )
        shutil.copyfile(ROOT / "Cargo.lock", app / "Cargo.lock")
        (app / "src").mkdir()
        shutil.copyfile(ROOT / "ci/dist/native-consumer.rs", app / "src/main.rs")
        (app / "src/readme.rs").write_text(packaged_examples(staged, release), encoding="utf-8")
        build = root / "build"
        run(["cargo", "build", "--target-dir", build], app)
        metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=app))
        for package in metadata["packages"]:
            if package["name"].startswith("cageforge") and package["source"] != "registry+" + url:
                raise ValueError(f"Wrong package source: {package['name']} {package['source']}")
        if args.build_only:
            return
        binary = "consumer.exe" if os.name == "nt" else "consumer"
        isolated = root / "isolated"
        isolated.mkdir()
        shutil.copy2(build / "debug" / binary, isolated / binary)
        shutil.rmtree(build)
        shutil.rmtree(app)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO", "RUST"))}
        env.update(HOME=str(home), XDG_DATA_HOME=str(home), LOCALAPPDATA=str(home),
                   PATH=os.environ.get("SystemRoot", "C:\\Windows") + "\\System32" if os.name == "nt" else "/usr/bin:/bin",
                   HTTPS_PROXY="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
        # Force the Linux launch to use the embedded fallback even on hosts with system bwrap.
        if sys.platform == "linux" or any(
            shutil.which(tool, path=env["PATH"]) for tool in ("cageforge-cli", "cargo")
        ):
            env["PATH"] = str(isolated)
        project = root / "project"
        project.mkdir()
        (project / "job.log").write_text(facade_docs.JOB, encoding="ascii")
        output = subprocess.check_output([isolated / binary], cwd=project, env=env, timeout=180)
        expected = (facade_docs.SEARCH + facade_docs.ONE_SHOT).encode("ascii")
        if output.splitlines() != expected.splitlines():
            raise ValueError(f"Unexpected README search results: {output!r}")
        if sys.platform == "linux":
            bwrap, = (home / "cageforge/helpers" / release).glob("*/bwrap")
            target = bwrap.parent.name
            files = native.payload(target, bwrap.parent)
            native.verify_linux_embedding(
                target, binary, (isolated / binary).read_bytes(),
                files["cageforge-linux-helper"], files["bwrap"],
            )


if __name__ == "__main__":
    main()
