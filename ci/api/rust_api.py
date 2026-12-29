#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Review compiled Rust public interfaces, including reexports and target-specific types.

The inventory groups members by their public owner. Only signatures go into
the digest. Documentation, spans, private fields and compiler item numbers
can change without forcing a new API review.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTRACT = HERE / "rust-api.json"
TARGETS = {
    "linux": "x86_64-unknown-linux-gnu",
    "macos": "x86_64-apple-darwin",
    "windows": "x86_64-pc-windows-msvc",
}
PACKAGES = (
    "cageforge", "cageforge-backend-api", "cageforge-command", "cageforge-config",
    "cageforge-network-proxy", "cageforge-path", "cageforge-permissions",
    "cageforge-policy", "cageforge-policy-compose",
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compile_docs(root, system, toolchain, offline):
    # Cross builds check the Rust surface only. TLS downloads compile on Linux.
    features = "config,network-runtime,download-helpers" if system == "linux" else "config"
    packages = (*PACKAGES, "cageforge-" + system)
    args = ["cargo", "+" + toolchain, "doc", "--locked", "--no-deps", "--lib",
            "--target", TARGETS[system], "--no-default-features", "--features", features]
    for package in packages:
        args.extend(["-p", package])
    if offline:
        args.append("--offline")
    env = dict(os.environ, RUSTDOCFLAGS="-Z unstable-options --output-format json",
               CARGO_PROFILE_DEV_DEBUG="0", LIBSQLITE3_SYS_USE_PKG_CONFIG="1")
    subprocess.run(args, cwd=root, env=env, check=True)


class Interface:
    def __init__(self, document):
        self.index = document["index"]
        self.paths = document["paths"]
        self.root = document["root"]
        self.groups = {}

    def canonical(self, obj):
        if isinstance(obj, list):
            return [self.canonical(i) for i in obj]
        if not isinstance(obj, dict):
            return obj
        result = {}
        for key, value in obj.items():
            if key == "id":
                # Numeric IDs differ across targets and even across two builds.
                result[key] = self.paths.get(str(value), {}).get("path", obj.get("path"))
            elif key not in {"has_body", "span", "docs", "links", "impls", "implementations"}:
                result[key] = self.canonical(value)
        return result

    def item(self, key):
        return self.index[str(key)]

    def child(self, ident):
        if ident is None:
            return None
        field = self.item(ident)
        return [field["name"], self.canonical(field["inner"])]

    def shape(self, kind):
        if isinstance(kind, str):
            return kind
        if "tuple" in kind:
            return [self.child(k) for k in kind["tuple"]]
        plain = kind.get("plain") or kind.get("struct") or {}
        return [self.child(k) for k in plain.get("fields", [])]

    def exported(self, key, prefix=""):
        item = self.item(key)
        name = item["name"]
        kind, obj = next(iter(item["inner"].items()))
        if kind == "use":
            name = obj["name"]
            reference = obj["id"]
            if str(reference) in self.index and self.item(reference)["crate_id"] == 0:
                item = self.item(reference)
                kind, obj = next(iter(item["inner"].items()))
            else:
                # Reexported types from other workspace crates are checked at
                # their definition as well as at the facade.
                self.groups[prefix + name] = {"@": self.canonical(obj)}
                return
        public = prefix + name
        if kind == "module":
            for child in obj["items"]:
                self.exported(child, public + "::")
            return
        members = self.groups.setdefault(public, {})
        if kind not in ("struct", "enum", "trait", "union"):
            members["@"] = [kind, self.canonical(obj)]
            return
        members["@"] = [kind, self.canonical(obj["generics"])]
        if kind == "struct":
            members["@"].append(self.shape(obj["kind"]))
        elif kind == "enum":
            for child in obj["variants"]:
                variant = self.item(child)
                value = variant["inner"]["variant"]
                members[variant["name"]] = [value["discriminant"], self.shape(value["kind"])]
        elif kind == "trait":
            members["@"].append(self.canonical(obj["bounds"]))
            for child in obj["items"]:
                self.add_member(members, child)
        elif kind == "union":
            members["@"].append([self.child(f) for f in obj["fields"]])
        for ident in obj.get("impls", []):
            impl = self.item(ident)["inner"]["impl"]
            if impl["trait"] is not None or impl["is_synthetic"]:
                continue
            for child in impl["items"]:
                if self.item(child)["visibility"] == "public":
                    self.add_member(members, child)

    def add_member(self, members, child):
        member = self.item(child)
        value = self.canonical(member["inner"])
        # A type can have the same method on different specializations.
        members.setdefault(member["name"], []).append(value)
        members[member["name"]].sort(key=digest)

    def collect(self):
        for key in self.item(self.root)["inner"]["module"]["items"]:
            self.exported(key)
        return self.groups


def scan(root, system):
    target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / TARGETS[system] / "doc"
    result = {}
    for package in (*PACKAGES, "cageforge-" + system):
        name = package.replace("-", "_")
        document = json.loads((target / (name + ".json")).read_text(encoding="utf-8"))
        for owner, members in Interface(document).collect().items():
            result[name + "::" + owner] = members
    return result


def summary(raw):
    return {owner: {"members": " ".join(sorted(set(group) - {"@"})), "sig": digest(group)}
            for owner, group in raw.items()}


def compare(expected, current, system):
    errors = []
    for key in sorted(set(current) | set(expected)):
        actual = current.get(key)
        before = expected.get(key)
        if actual != before:
            errors.append(f"{key} Rust {system}: expected {before}, got {actual}")
    if errors:
        raise ValueError("Rust interface needs classification:\n" + "\n".join(errors[:12]))


def expected_surface(contract, system):
    return {
        owner: {"members": row["members"], "sig": row["sig"]}
        for owner, rows in contract["surface"].items()
        for row in rows if system in row["targets"].split()
    }


def record(current, previous):
    # Group an unchanged type shared by all three targets into a single line.
    surface = {}
    previous_delta = {}
    for system, raw in current.items():
        before = previous[system]
        for owner in sorted(set(raw) | set(before)):
            group = raw.get(owner, {})
            old = before.get(owner, {})
            if group:
                surface.setdefault(owner, {}).setdefault(
                    (digest(group), " ".join(sorted(set(group) - {"@"}))), []
                ).append(system)
            if group != old:
                delta = " ".join(
                    ("+" if key not in old else "-" if key not in group else "~") + key
                    for key in sorted(set(group) | set(old)) if group.get(key) != old.get(key)
                )
                previous_delta.setdefault(owner, {}).setdefault(delta, []).append(system)
    output = ["{", '  "since_0_17": {']
    output.append(",\n".join(
        f'    "{owner}": ' + json.dumps({" ".join(labels): delta for delta, labels in groups.items()})
        for owner, groups in sorted(previous_delta.items())))
    output.append('  },\n  "surface": {')
    output.append(",\n".join(
        f'    "{owner}": ' + json.dumps([
            {"targets": " ".join(labels), "members": members, "sig": sig}
            for (sig, members), labels in groups.items()
        ])
        for owner, groups in sorted(surface.items())))
    output.append("  }\n}\n")
    CONTRACT.write_text("\n".join(output), encoding="utf-8")


def exports():
    # Match each method to the definition from the same compiled crate.
    # Cover reexports through the facade independently of the original owner.
    document = json.loads(CONTRACT.read_text(encoding="utf-8"))
    result = set()
    for owner, rows in document["surface"].items():
        result.add(owner)
        for row in rows:
            result.update(owner + "." + name for name in row["members"].split())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--built", action="store_true")
    parser.add_argument("--toolchain", default="nightly-2026-11-29")
    parser.add_argument("--baseline", type=Path, help="record differences from a previous checkout")
    options = parser.parse_args()
    if not options.built:
        for system in TARGETS:
            compile_docs(ROOT, system, options.toolchain, options.offline)
    current = {system: scan(ROOT, system) for system in TARGETS}
    if options.baseline:
        previous = {s: scan(options.baseline.resolve(), s) for s in TARGETS}
        record(current, previous)
    else:
        contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
        for system, raw in current.items():
            compare(expected_surface(contract, system), summary(raw), system)
            print(f"Rust {system}: {len(raw)} public items and reexports checked.")


if __name__ == "__main__":
    main()
