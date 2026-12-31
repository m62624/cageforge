# SPDX-License-Identifier: Apache-2.0
"""Check declared workspace boundaries offline, or an already built CLI target."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dist"))
from targets import TARGETS

ROOT = Path(__file__).resolve().parents[2]
BACKENDS = {"linux", "macos", "windows"}
BINDINGS = {"bindings-core", "java", "python"}
PRIVATE = BINDINGS | {"upstream-review"}

# Independent of Cargo metadata. A role lists permitted direct edges, not
# required dependencies. Native edges also require an exact target_os guard.
NATIVE = {"backend-api", "command", "network-proxy", "path", "policy", "policy-compose"}
NORMAL = {
    "path": set(), "bwrap": set(),
    "command": {"path"}, "policy": {"path"}, "permissions": {"path"},
    "upstream-review": {"path"},
    "policy-compose": {"command", "path", "policy"},
    "backend-api": {"command", "path", "permissions", "policy", "policy-compose"},
    "network-proxy": {"policy", "policy-compose"},
    "config": NATIVE | {"permissions"},
    "linux": NATIVE | {"bwrap"}, "macos": NATIVE | {"permissions"}, "windows": NATIVE,
    "facade": NATIVE | BACKENDS | {"permissions", "config"},
    "cli": {"facade"}, "bindings-core": {"facade"},
    "java": {"facade", "bindings-core"}, "python": {"facade", "bindings-core"},
}
# Test fixtures may construct profiles, permissions, requests or a local proxy.
DEV = {
    "linux": {"config", "permissions"}, "windows": {"config", "permissions"},
    "macos": {"config"}, "network-proxy": {"command"}, "cli": {"network-proxy"},
}
OPTIONAL = {
    ("network-proxy", "policy"): "runtime", ("network-proxy", "policy-compose"): "runtime",
    **{("config", role): "parser" for role in NORMAL["config"]},
    ("facade", "config"): "config-templates", ("linux", "bwrap"): "bundled-bubblewrap",
}
OWNERS = {
    "clap": {"cli", "upstream-review"},
    "pyo3": {"python"}, "pyo3-stub-gen": {"python"}, "jni": {"java"},
}
ROLES = {("cageforge" if role == "facade" else f"cageforge-{role}"): role for role in NORMAL}


def metadata():
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
    ))


def check_guide(path, name):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path}: {name} needs its own regular AGENTS.md")
    text = path.read_text(encoding="utf-8")
    if not text.startswith(f"# {name}\n"):
        raise ValueError(f"{path}: expected package heading '# {name}'")
    sections = re.split(r"^## (.+)$", text, flags=re.MULTILINE)
    bodies = dict(zip(sections[1::2], sections[2::2], strict=True))
    for title in ("Ownership", "Boundaries", "Verification"):
        if not bodies.get(title, "").strip():
            raise ValueError(f"{path}: {name} needs a nonempty '{title}' section")


def check_features(package, dep, owner, role):
    alias = dep["rename"] or dep["name"]
    features = package["features"]
    gate = OPTIONAL.get((owner, role))
    if dep["optional"] != bool(gate):
        raise ValueError(f"expected optional = {bool(gate)}")
    if gate:
        activators = {key for key, items in features.items() for item in items
                      if item == f"dep:{alias}" or item.startswith(f"{alias}/")}
        if activators != {gate} or f"dep:{alias}" not in features[gate]:
            raise ValueError(f"enable {alias} only through the {gate} feature")
    enabled = set(dep["features"])
    forwarded = {item.split("/", 1)[1] for items in features.values() for item in items
                 if item.startswith((f"{alias}/", f"{alias}?/"))}
    if owner == "facade" and role == "config":
        parser = f"{alias}?/parser"
        if (dep["uses_default_features"] or enabled or "config-templates" not in features.get("config", ())
                or parser not in features["config"] or any(
                    feature != "config" and parser in items for feature, items in features.items())):
            raise ValueError("only the facade config feature can enable the TOML parser")
    if role in {"facade", "network-proxy", "bwrap"} and dep["uses_default_features"]:
        raise ValueError("disable default features on this edge")
    if owner == "config" and role == "network-proxy" and (enabled | forwarded) & {"runtime", "default"}:
        raise ValueError("configuration must not enable the proxy runtime")
    if role == "bwrap" and ((enabled | forwarded) != {"embedded"}
                            or f"{alias}/embedded" not in features[gate]):
        raise ValueError("Linux may only enable embedded Bubblewrap")
    if owner in BINDINGS and role == "facade" and "config" not in enabled:
        raise ValueError("bindings require the facade config feature")


def check_edge(package, dep, members):
    owner = ROLES[package["name"]]
    name = dep["name"]  # Cargo keeps the actual package name even for a renamed import.
    if name in OWNERS and owner not in OWNERS[name]:
        raise ValueError(f"direct use restricted to {', '.join(sorted(OWNERS[name]))}")
    if name != "cageforge" and not name.startswith("cageforge-"):
        return
    if name not in members or dep["source"] is not None or not dep.get("path"):
        raise ValueError("expected a local workspace dependency")
    dependency = members[name]
    if Path(dep["path"]).resolve() != Path(dependency["manifest_path"]).parent.resolve():
        raise ValueError("dependency path differs from the workspace package")
    if dep["req"] != "^" + dependency["version"]:
        raise ValueError(f"expected workspace version {dependency['version']}")
    role = ROLES[name]
    kind = dep["kind"] or "normal"
    if owner not in PRIVATE and role in PRIVATE and kind != "dev":
        raise ValueError("published packages cannot depend on private packages")
    rules = {"normal": NORMAL, "dev": DEV}.get(kind, {})
    if role not in rules.get(owner, ()):
        raise ValueError("dependency not allowed for this role and kind")
    if owner == "cli" and kind == "dev":
        systems = {"linux", "macos"}
    else:
        systems = {owner, role} & BACKENDS
    allowed = {f'cfg(target_os = "{system}")' for system in systems} or {None}
    if dep["target"] not in allowed:
        raise ValueError(f"expected target {sorted(allowed)}")
    check_features(package, dep, owner, role)


def validate(data):
    import tomllib

    root = Path(data["workspace_root"])
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    if workspace.get("resolver") != "3":
        raise ValueError('Cargo.toml: set resolver = "3" in [workspace]')
    ids = set(data["workspace_members"])
    members = {p["name"]: p for p in data["packages"] if p["id"] in ids}
    if len(members) != len(ids):
        raise ValueError("Cargo.toml: incomplete or duplicate workspace members")
    unknown, stale = members.keys() - ROLES.keys(), ROLES.keys() - members.keys()
    if unknown or stale:
        raise ValueError(f"Cargo.toml: unassigned packages {sorted(unknown)}, stale roles {sorted(stale)}")
    for name, package in members.items():
        role = ROLES[name]
        folder = "crates/bindings" if role in BINDINGS else "tools" if role == "upstream-review" else "crates"
        manifest = Path(package["manifest_path"])
        if manifest != root / folder / name / "Cargo.toml" or package["source"] is not None:
            raise ValueError(f"{manifest}: expected local package {folder}/{name}")
        check_guide(manifest.with_name("AGENTS.md"), name)
        for key in ("version", "repository", "rust_version"):
            if package[key] != workspace["package"][key.replace("_", "-")]:
                raise ValueError(f"{manifest}: {name} must use the workspace {key}")
        if not package["readme"]:
            raise ValueError(f"{manifest}: {name} needs a README")
        if (package["publish"] == []) != (role in PRIVATE):
            raise ValueError(f"{manifest}: {name} has the wrong publish setting")
        if role == "bindings-core":
            types = [t["crate_types"] for t in package["targets"] if t["kind"] != ["test"]]
            if types != [["lib"]]:
                raise ValueError(f"{manifest}: {name} must remain an internal Rust library")
        for dep in package["dependencies"]:
            try:
                check_edge(package, dep, members)
            except ValueError as error:
                alias = f" as {dep['rename']}" if dep["rename"] else ""
                raise ValueError(
                    f"{manifest}: {name} -> {dep['name']}{alias} "
                    f"({dep['kind'] or 'normal'}, {dep['target'] or 'all targets'}): {error}"
                ) from error
        required = {"bindings-core": {"facade"}, "python": {"bindings-core"}, "java": {"bindings-core"},
                    "facade": BACKENDS, "cli": {"facade"}}.get(role, set())
        missing = required - {ROLES.get(d["name"]) for d in package["dependencies"]}
        if missing:
            raise ValueError(f"{manifest}: {name} missing required dependencies {sorted(missing)}")


def check_cli(target, variants):
    if not target:
        version = subprocess.check_output(["rustc", "-vV"], text=True)
        target = next(line[6:] for line in version.splitlines() if line.startswith("host: "))
    system = TARGETS[target][0]
    for variant in variants:
        flags = {"default": [], "none": ["--no-default-features"], "all": ["--all-features"]}
        args = flags.get(variant, ["--no-default-features", "--features", variant])
        # Inspect Cargo's active graph. No target SDK, executable scan or new build.
        tree = subprocess.check_output([
            "cargo", "tree", "--locked", "--offline", "--edges", "normal,build",
            "--prefix", "none", "--format", "{p}|{f}", "-p", "cageforge-cli", "--target", target, *args,
        ], text=True, cwd=ROOT)
        active = {ROLES.get(line.split()[0]) for line in tree.splitlines() if line.strip()} & BACKENDS
        if active != {system}:
            raise ValueError(f"cageforge-cli ({target}, {variant}): expected {system}, got {sorted(active)}")
        # Check the resolved features too. Cargo unifies them across incoming edges.
        catalog = [line.rsplit("|", 1)[-1].removesuffix(" (*)").split(",")
                   for line in tree.splitlines() if line.startswith("cageforge-config ")]
        parser = variant in {"default", "config", "all", "linux-bundled-bubblewrap"}
        if not catalog or any(("parser" in features) != parser for features in catalog):
            raise ValueError(f"cageforge-cli ({target}, {variant}): wrong catalog or parser features {catalog}")
        print(f"cageforge-cli ({target}, {variant}): {system} only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", nargs="+", metavar="VARIANT",
                        help="check default, none, all or a named CLI feature after building")
    parser.add_argument("--target", help="Rust CLI target triple, defaults to the host")
    args = parser.parse_args()
    if args.target and not args.cli:
        parser.error("--target requires --cli")
    try:
        if args.cli:
            check_cli(args.target, args.cli)
        else:
            validate(metadata())
            print("Workspace dependencies, publication metadata and local instructions passed.")
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Crate boundary check failed: {error}") from None


if __name__ == "__main__":
    main()
