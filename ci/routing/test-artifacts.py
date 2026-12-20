# SPDX-License-Identifier: Apache-2.0
"""Check that builds keep using main and only changed downloads are verified."""
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import artifacts


def main():
    original = Path.cwd()
    artifacts.parse((Path(artifacts.__file__).resolve().parents[2] / artifacts.CATALOG).read_text())
    # The simulated main starts before optional guest images have been approved.
    data = "".join(
        f'[{name}]\nurl = "https://{host}/fixtures/{name}"\nsha256 = "{hashlib.sha256(name.encode()).hexdigest()}"\n'
        for name, host in artifacts.REQUIRED_HOSTS.items()
    )
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        try:
            def git(*args):
                subprocess.run(["git", *args], check=True, stdout=subprocess.DEVNULL)

            git("init", "-q")
            git("config", "user.name", "CI fixture")
            git("config", "user.email", "ci@example.invalid")
            git("config", "commit.gpgsign", "false")
            path = Path(artifacts.CATALOG)
            path.parent.mkdir()
            path.write_text(data)
            git("add", "--", artifacts.CATALOG)
            git("commit", "-qm", "approved catalog")
            git("update-ref", "refs/remotes/origin/main", "HEAD")

            approved = artifacts.parse(data)
            candidate_url = "https://cloud-images.ubuntu.com/releases/test.img"
            path.write_text(data.replace(approved["noble_amd64"]["url"], candidate_url))
            git("commit", "-qam", "change one image URL")
            assert artifacts.build_catalog() == approved
            with patch.object(sys, "argv", ["artifacts.py", "verify", "origin/main", "HEAD"]), \
                 patch.object(artifacts, "download") as fetch:
                artifacts.main()
                fetch.assert_called_once()
                assert fetch.call_args.args[0] == dict(approved["noble_amd64"], url=candidate_url)

            arm_url = "https://cloud-images.ubuntu.com/releases/fixture-arm64.img"
            arm_entry = f'\n[noble_arm64]\nurl = "{arm_url}"\nsha256 = "{approved["noble_amd64"]["sha256"]}"\n'
            path.write_text(data + arm_entry)
            git("commit", "-qam", "add an ARM64 image")
            assert "noble_arm64" not in artifacts.build_catalog()
            with patch.object(sys, "argv", ["artifacts.py", "verify", "origin/main", "HEAD"]), \
                 patch.object(artifacts, "download") as fetch:
                artifacts.main()
                fetch.assert_called_once()
                assert fetch.call_args.args[0]["url"] == arm_url
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            assert artifacts.build_catalog()["noble_arm64"]["url"] == arm_url
            try:
                artifacts.parse(data + arm_entry.replace("cloud-images.ubuntu.com", "example.invalid"))
            except ValueError as error:
                assert "expected an HTTPS URL" in str(error)
            else:
                raise AssertionError("unapproved image host accepted")

            payload = Path("downloaded.img")
            payload.write_bytes(b"fixture")
            with patch.object(subprocess, "run"):
                entry = dict(url=candidate_url, sha256=hashlib.sha256(b"fixture").hexdigest())
                artifacts.download(entry, payload)
                payload.write_bytes(b"truncated")
                try:
                    artifacts.download(entry, payload)
                except ValueError as error:
                    assert "SHA-256 mismatch" in str(error)
                else:
                    raise AssertionError("wrong checksum accepted")
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
