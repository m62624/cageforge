#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the public Python package and generated PyO3 types with their capability map."""

from __future__ import annotations

import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "crates/bindings/cageforge-python/python/cageforge"
INVENTORY = Path(__file__).with_name("python-api.json")
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def require(condition, message):
    if not condition:
        raise ValueError(f"Python API: {message}")


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"duplicate key {name!r}")
        result[name] = value
    return result


def exports(module: ast.Module):
    declarations = [
        node
        for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
    ]
    require(len(declarations) == 1, "expected one public __all__")
    names = ast.literal_eval(declarations[0].value)
    require(
        isinstance(names, list) and all(isinstance(x, str) for x in names),
        "invalid __all__",
    )
    require(len(set(names)) == len(names), "duplicate export")
    return set(names)


def compare_names(context, observed, expected):
    missing, extra = sorted(expected - observed), sorted(observed - expected)
    require(
        not missing and not extra, f"{context}: missing {missing}, unexpected {extra}"
    )


def definitions(module: ast.Module):
    return unique(
        (node.name, node)
        for node in module.body
        if isinstance(node, (*FUNCTIONS, ast.ClassDef))
        and not node.name.startswith("_")
    )


def declaration(node):
    # Elide docstrings and function bodies. Preserve defaults, argument kinds,
    # return types, class bases and every decorator, including properties.
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        return ast.unparse(node)
    decorators = "".join(f"@{ast.unparse(d)} " for d in node.decorator_list)
    parameters = getattr(node, "type_params", ())
    generic = f"[{', '.join(map(ast.unparse, parameters))}]" if parameters else ""
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(map(ast.unparse, [*node.bases, *node.keywords]))
        return f"{decorators}class {node.name}{generic}({bases})"
    result = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
    return f"{decorators}{prefix}def {node.name}{generic}({ast.unparse(node.args)}){result}"


def members(name: str, cls: ast.ClassDef):
    methods = {}
    for item in cls.body:
        if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant):
            continue
        if isinstance(item, ast.Pass):
            continue
        if isinstance(item, FUNCTIONS):
            field = item.name
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            field = item.target.id
        elif (
            isinstance(item, ast.Assign)
            and len(item.targets) == 1
            and isinstance(item.targets[0], ast.Name)
        ):
            field = item.targets[0].id
        else:
            raise ValueError(
                f"Python API: unsupported member of {name}: {ast.unparse(item)}"
            )
        if field.startswith("_") and not field.endswith("__"):
            continue
        key = f"{name}.{field}"
        methods.setdefault(key, []).append(declaration(item))
    for key, entries in methods.items():
        if len(entries) > 1:
            require(
                all(s.startswith("@overload ") for s in entries[:-1]),
                f"conflicting declarations for {key}",
            )
        yield key, " | ".join(entries)


def discover(stub: str, facade: str) -> dict[str, str]:
    extension = ast.parse(stub, "_cageforge.pyi")
    implementation = ast.parse(facade, "__init__.py")
    native = definitions(extension)
    compare_names("extension exports", set(native), exports(extension))
    aliases = unique(
        (alias.name, alias.asname or alias.name)
        for node in implementation.body
        if isinstance(node, ast.ImportFrom)
        and node.level == 1
        and node.module == "_cageforge"
        for alias in node.names
    )
    compare_names("extension imports", set(aliases), set(native))
    public = definitions(implementation)
    for name, alias in aliases.items():
        # PermissionStore wraps the native _Store to provide typed overloads.
        if alias.startswith("_"):
            require(name in public, f"{name} has no public wrapper")
            continue
        require(alias == name and name not in public, f"conflicting import for {name}")
        public[name] = native[name]
    compare_names("package exports", set(public), exports(implementation))
    entries = {}
    for name, node in public.items():
        entries[name] = declaration(node)
        if isinstance(node, ast.ClassDef):
            entries.update(members(name, node))
    return entries


def classify(entries: dict[str, str], inventory: dict) -> dict[str, list[str]]:
    owners = {}
    for operation, signatures in inventory.items():
        require(
            isinstance(signatures, dict) and signatures,
            f"empty classification {operation}",
        )
        for name, signature in signatures.items():
            require(
                name not in owners,
                f"{name} belongs to both {owners.get(name)} and {operation}",
            )
            owners[name] = operation
            require(name in entries, f"{operation}: removed {name}")
            require(
                signature == entries[name],
                f"{operation} {name}: expected {signature!r}, got {entries[name]!r}",
            )
    missing = sorted(entries.keys() - owners.keys())
    require(not missing, f"unclassified: {missing}")
    return {operation: sorted(items) for operation, items in inventory.items()}


def check() -> dict[str, list[str]]:
    entries = discover(
        (PACKAGE / "_cageforge.pyi").read_text(encoding="utf-8"),
        (PACKAGE / "__init__.py").read_text(encoding="utf-8"),
    )
    inventory = json.loads(
        INVENTORY.read_text(encoding="utf-8"), object_pairs_hook=unique
    )
    return classify(entries, inventory)


if __name__ == "__main__":
    mapping = check()
    print(
        f"Python API: {sum(map(len, mapping.values()))} public entries in {len(mapping)} operations"
    )
