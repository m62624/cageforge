#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Package only the user-facing specification sections in the CLI crate."""

import argparse
from pathlib import Path
import re
import textwrap

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "crates/cageforge-cli"
OUTPUT = CLI / "src/manual/topics.rs"
ASSETS = CLI / "assets/manual"
# Specification, exact heading, manual section, optional compilation target.
TOPICS = (
    (9, "Choosing a profile", "PROFILES", None),
    (19, "Filesystem", "FILESYSTEM", None),
    (19, "Network", "NETWORK", None),
    (19, "Gateway", "GATEWAY", None),
    (19, "Ceiling", "CEILING", None),
    (27, "Managing helpers", "NATIVE HELPERS", None),
    (27, "Using a separate directory", "CUSTOM HELPERS", None),
    (27, "Building trusted helpers", "SOURCE BUILDS", None),
    (27, "Repair and removal", "REPAIR AND REMOVAL", None),
    (27, "Linux helper directory", "HELPER DIRECTORY", "linux"),
    (27, "macOS helper directory", "HELPER DIRECTORY", "macos"),
    (27, "Windows helper directory", "HELPER DIRECTORY", "windows"),
    (19, "Inspecting a launch", "INSPECTION", None),
    (8, "Program and arguments", "ARGUMENTS", None),
    (6, "Checking access", "ACCESS", None),
    (14, "First run", "LINUX", "linux"),
    (19, "Private displays on Linux", "PRIVATE DISPLAYS", "linux"),
    (17, "First run", "MACOS", "macos"),
    (16, "First run", "WINDOWS", "windows"),
    (19, "ACL maintenance", "ACL MAINTENANCE", "windows"),
    (23, "Linux sockets", "LOCAL SOCKETS", "linux"),
    (23, "macOS sockets", "LOCAL SOCKETS", "macos"),
    (23, "Windows pipes", "NAMED PIPES", "windows"),
    (24, "Loading programs", "LOADING PROGRAMS", "macos"),
    (19, "Approval", "APPROVAL", None),
    (22, "CLI grants", "PERSISTENT GRANTS", None),
    (22, "Linux store", "FILES", "linux"),
    (22, "macOS store", "FILES", "macos"),
    (22, "Windows store", "FILES", "windows"),
    (19, "Diagnostic options", "DIAGNOSTICS", None),
    (26, "Reading a failure", "TROUBLESHOOTING", None),
    (26, "Windows diagnostic auditing", "WINDOWS AUDITING", "windows"),
    (26, "Windows file access auditing", "FILE AUDITING", "windows"),
    (26, "Outbound connection denials", "BLOCKED CONNECTIONS", "windows"),
    (26, "Checking Windows audit results", "AUDIT RESULTS", "windows"),
    (19, "Resource and compatibility boundary", "LIMITS", None),
    (19, "Exit status", "EXIT STATUS", None),
)


def audit_table(block, source):
    """Generate the aligned rows and their narrow-screen alternatives together."""
    lines = block.splitlines()
    rows = [[cell.strip() for cell in line[1:-1].split("|")] for line in lines]
    if (
        len(rows) < 3
        or rows[0] != ["Event", "What it shows", "Audit policy", "Enable"]
        or any(not (line.startswith("|") and line.endswith("|")) for line in lines)
        or any(len(row) != 4 for row in rows)
        or any(not re.fullmatch(r"-{3,}", cell) for cell in rows[1])
    ):
        raise SystemExit(f"{source}: invalid Windows audit table")

    # Plain ASCII keeps byte offsets and terminal columns equivalent.
    bullets = []
    for event, meaning, policy, setting in rows[2:]:
        if (
            not re.fullmatch(r"[0-9]+", event)
            or not re.fullmatch(r"[A-Za-z ]+", meaning)
            or not re.fullmatch(r"[A-Za-z ]+(?: \+ [A-Za-z ]+)*", policy)
            or setting not in ("Success", "Failure")
        ):
            raise SystemExit(f"{source}: invalid audit event {event!r}")
        policies = policy.replace(" + ", " and ")
        bullets.append(f"* {event} - {meaning}. Enable {setting} for {policies}.")

    widths = [max(map(len, column)) for column in zip(*rows)]
    rows[1] = ["-" * width for width in widths]
    table = [
        "".join("  " + cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
        for row in rows
    ]
    return "\n".join(table + bullets)


def section(number, heading):
    paths = list((ROOT / "specs").glob(f"{number:04}-*.md"))
    if len(paths) != 1:
        raise SystemExit(f"Expected exactly one specification {number:04}")
    source = paths[0]
    text = source.read_text(encoding="utf-8")
    if not text.startswith(f"# Specification {number:04}: "):
        raise SystemExit(f"Incorrect specification number in {source}")
    blocks = re.split(r"^#{1,6} (.+)$", text, flags=re.MULTILINE)
    matches = [
        body.strip()
        for title, body in zip(blocks[1::2], blocks[2::2])
        if title == heading
    ]
    if len(matches) != 1 or not matches[0]:
        raise SystemExit(f"{source}: expected one nonempty section {heading!r}")
    # The printed manual has no current Markdown file for a heading link.
    body = re.sub(
        r"\[[^\[\]\n]+\]\((#[\w-]+)\)",
        rf"https://github.com/m62624/cageforge/blob/main/specs/{source.name}\1",
        matches[0],
    )
    # Square brackets in inline IPv6 examples are literal command syntax.
    plain = re.sub(r"`[^`\n]+`", "", body)
    if (
        re.search(r"(?m)^(?:[-*#>]|[0-9]+[.]) |[<>]|`{2}", body)
        or re.search(r"[\[\]]", plain)
        or body.count("`") % 2
        or any(not c.isprintable() and c != "\n" for c in body)
    ):
        raise SystemExit(f"{source}: unsupported markup in {heading!r}")
    paragraphs = []
    for paragraph in body.split("\n\n"):
        if "|" in paragraph:
            if number != 26 or heading != "Windows diagnostic auditing":
                raise SystemExit(f"{source}: unsupported table in {heading!r}")
            paragraphs.append(audit_table(paragraph, source))
            continue
        # Keep paths and commands on one line, including spaces inside code spans.
        text = " ".join(paragraph.split())
        protected = re.sub(r"`([^`]+)`", lambda m: m[1].replace(" ", "\u00a0"), text)
        wrapped = textwrap.fill(protected, 76, break_long_words=False, break_on_hyphens=False)
        paragraphs.append(wrapped.replace("\u00a0", " "))
    rendered = "\n\n".join(paragraphs)
    if '"#' in rendered or "`" in rendered:
        raise SystemExit(f"{source}: invalid inline text in {heading!r}")
    # Keep the public command spelling in the specs. The compiled manual
    # supplies the package name in the same way as the CLI help templates.
    return rendered.replace(CLI.name + " ", "{cli} ")


def generate():
    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        "",
        "//! Generated from the specifications by ci/cli/cli-manual.py --write.",
        "",
        "pub(super) const TOPICS: &[(&str, &str)] = &[",
    ]
    files = {}
    for number, heading, title, target in TOPICS:
        lines.append(f"    // {number:04} - {heading}")
        if target:
            lines.append(f'    #[cfg(target_os = "{target}")]')
        name = f"{number:04}-{heading.lower().replace(' ', '-')}.txt"
        path = ASSETS / name
        if path in files:
            raise SystemExit(f"Duplicate manual asset: {path}")
        files[path] = section(number, heading) + "\n"
        lines.extend([
            "    (",
            f'        "{title}",',
            f'        include_str!("../../assets/manual/{name}"),',
            "    ),",
        ])
    files[OUTPUT] = "\n".join([*lines, "];", ""])
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    files = generate()
    for path, text in files.items():
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        elif not path.is_file() or path.read_text(encoding="utf-8") != text:
            raise SystemExit(f"Stale {path.name}. Run python3 ci/cli/cli-manual.py --write")
    extra = set(ASSETS.glob("*.txt")) - files.keys()
    if extra:
        raise SystemExit(f"Unreferenced manual assets: {sorted(extra)}")
