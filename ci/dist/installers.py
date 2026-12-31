# SPDX-License-Identifier: Apache-2.0
"""Keep dist's platform selection and download settings. Run only the verified candidate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from targets import TARGETS

# Fingerprints of the pinned cargo-dist 0.34 templates, after removing only
# the version, archive digests and the Linux builders' glibc version. A dist
# upgrade must review both download paths before these values can change.
TEMPLATES = {
    "sh": "e4dd49459a9dfe20cad1ccefd96f7a12373e36ecf60a363f2cf93dd86361e16e",
    "ps1": "ca544aea080b711c3ba872513ae292615cd17a20de0e379600bd92ba17d3857b",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_template(text, ext, version):
    normalized = text.replace(version, "{version}")
    if ext == "sh":
        # --artifacts=lies omits the optional checksum clauses altogether.
        normalized = re.sub(
            r'^            _checksum_style="sha256"\n            _checksum_value="[0-9a-f]{64}"\n',
            "", normalized, flags=re.M,
        )
        normalized = re.sub(r'check_glibc "[0-9]+" "[0-9]+"', 'check_glibc "{major}" "{minor}"', normalized)
    if digest(normalized.encode()) != TEMPLATES[ext]:
        raise ValueError(f"Unexpected or already modified cargo-dist installer.{ext} for {version}")


def pins(manifest):
    sums = {}
    for target, (system, _) in TARGETS.items():
        for suffix in (["zip", "msi"] if system == "windows" else ["tar.xz"]):
            name = f"cageforge-cli-{target}.{suffix}"
            entry = manifest["artifacts"][name]
            sha = entry["checksums"]["sha256"]
            if (entry["name"] != name or entry["target_triples"] != [target]
                    or not re.fullmatch("[0-9a-f]{64}", sha)):
                raise ValueError(f"Invalid installer input: {name}")
            sums[name] = sha
    return sums


def section(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


def unix_script(text, snippet, sums):
    # Keep dist's CPU / libc selection, including its minimum glibc version.
    # Rebuild the checksum table even for a dry run, which has no inline pins.
    cases = "\n".join(f'        "{name}") expected="{sha}" ;;' for name, sha in sums.items()
                      if not name.endswith(".msi"))
    return "".join([
        text[:text.index('if [ "${CAGEFORGE_CLI_DISABLE_UPDATE')],
        section(text, "AUTH_TOKEN=", "# Check if running on Windows"),
        section(text, "usage() {", "    local _bins\n").replace(
            r"\$CARGO_HOME/bin (or \$HOME/.cargo/bin)", r"\$HOME/.local/bin for new installations"),
        snippet.replace("@PINS@", cases), "\n\n",
        section(text, "select_archive_for_arch() {", "# See discussion of late-bound"),
        section(text, "get_current_exe() {", "verify_checksum() {")
        .replace('test -n "$SHELL"', 'test -n "${SHELL:-}"')
        .replace("curl -sSfL", "curl --disable --globoff --proto-redir '=https' -sSfL"),
        'user_path="${PATH:-}"\nexport PATH="/usr/bin:/bin:/usr/sbin:/sbin"\ndownload_binary_and_run_installer "$@" || exit 1\n',
    ])


def windows_script(text, snippet, sums):
    keys = "\n".join(f"    '{name}' = '{sha}'" for name, sha in sums.items() if name.endswith((".zip", ".msi")))
    return "".join([
        text[:text.index("$app_name = ")].replace(
            "$env:CARGO_HOME/bin (or $HOME/.cargo/bin)", r"$env:LOCALAPPDATA\Programs\Cageforge\bin for new installations"),
        # Limit scope even when the caller pipes the installer into Invoke-Expression.
        "& {\n",
        section(text, "$app_name = ", "if ($env:XDG_CONFIG_HOME)"),
        section(text, "function Install-Binary", "  $download_result =").replace("    Exit\n", "    return\n"),
        "  Install-VerifiedArchive $platforms[$arch]\n}\n\n",
        section(text, "function Get-TargetTriple", "function Get-ExceptionMessage"),
        section(text, "function Initialize-Environment", "function New-Temp-Dir"),
        snippet.replace("@PINS@", keys),
        "}\n",
    ])


def verify(directory, manifest):
    expected = pins(manifest)
    for ext in TEMPLATES:
        name = f"cageforge-cli-installer.{ext}"
        data = (directory / name).read_bytes()
        if manifest["artifacts"][name].get("checksums", {}).get("sha256") != digest(data):
            raise ValueError(f"Installer digest mismatch: {name}")
        text = data.decode("ascii")
        for archive, sha in expected.items():
            if (ext == "sh" and archive.endswith(".msi")) or (ext == "ps1" and archive.endswith(".tar.xz")):
                continue
            line = f'"{archive}") expected="{sha}" ;;' if ext == "sh" else f"'{archive}' = '{sha}'"
            if text.count(line) != 1:
                raise ValueError(f"Missing or duplicate SHA-256 for {archive} in {name}")
        if text.count("__install ") != 1 or text.count("CAGEFORGE_CLI_RECEIPT_TEMPLATE") != 1:
            raise ValueError(f"Missing or duplicate candidate installer in {name}")
        if ext == "ps1" and text.count("__verify-msi ") != 1:
            raise ValueError("Missing or duplicate MSI verification")


def check_syntax(ext, data):
    if ext == "sh":
        command = ["sh", "-n"]
    elif shutil.which("pwsh") or os.environ.get("GITHUB_ACTIONS"):
        command = ["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                   "$ErrorActionPreference = 'Stop'; [void][scriptblock]::Create([Console]::In.ReadToEnd())"]
    else:
        print("PowerShell is unavailable locally. CI must check installer.ps1 syntax.")
        return
    result = subprocess.run(command, input=data, capture_output=True)
    if result.returncode:
        details = result.stderr.decode(errors="replace")
        raise ValueError(f"Invalid installer.{ext} syntax: {details}")


def prepare(path):
    manifest = json.loads(path.read_bytes())
    release, = manifest["releases"]
    version = release["app_version"]
    if release["app_name"] != "cageforge-cli" or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a versioned cageforge-cli release")
    sums = pins(manifest)
    outputs = {}
    for ext, render in (("sh", unix_script), ("ps1", windows_script)):
        name = f"cageforge-cli-installer.{ext}"
        script, = [Path(f) for f in manifest["upload_files"] if Path(f).name == name]
        text = script.read_text(encoding="utf-8-sig")
        validate_template(text, ext, version)
        snippet = Path(__file__).with_name(f"install-from-archive.{ext}").read_text(encoding="ascii")
        data = render(text, snippet, sums).encode("ascii")
        check_syntax(ext, data)
        outputs[script] = data
        manifest["artifacts"][name]["checksums"] = {"sha256": digest(data)}
    directory, = {p.parent for p in outputs}
    for name, sha in sums.items():
        if digest((directory / name).read_bytes()) != sha:
            raise ValueError(f"Archive digest mismatch: {name}")
    for script, data in outputs.items():
        script.write_bytes(data)
    verify(directory, manifest)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    prepare(parser.parse_args().manifest)
