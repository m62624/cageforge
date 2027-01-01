#!/usr/bin/env python3
"""Exercise the installed wheel in an isolated interpreter on both CPython ABIs."""

from __future__ import annotations

import argparse
import ast
import email
import enum
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import sysconfig
import tempfile
import zipfile
from pathlib import Path

import cageforge

GATEWAY = Path(__file__).resolve().parents[2] / (
    "crates/cageforge-config/examples/network-gateway.toml"
)
DESKTOP = GATEWAY.with_name("linux-desktop.toml")

# Independent expectations. Enum members must match even if runtime and stubs
# are both updated to the same invalid spelling.
ENUMS = {
    "Access": "read read-write deny",
    "ApprovalPersistence": "launch session persistent",
    "EnvironmentBase": "all core none",
    "EnvironmentFilterAction": "include exclude",
    "FilesystemMode": "restricted unrestricted external",
    "LinuxGuiMode": "disabled auto wayland x11",
    "LocalNetworkAccess": "allow deny",
    "UnixSocketMode": "disabled enabled restricted",
    "WindowsNamedPipeMode": "strict os_policy",
    "DomainAccess": "allow deny",
    "PermissionMode": "disabled preflight on-demand preflight-and-on-demand",
    "PermissionScope": "launch session persistent",
    "SystemPaths": "standard minimal",
    "Temp": "disabled private",
    "HelperSource": "embedded downloaded built custom",
    "StdioMode": "null pipe inherit",
    "WindowsBackend": "auto acl mxc",
    "NetworkMode": "disabled enabled external",
    "NetworkRoute": "offline direct proxy external",
    "DomainMode": "disabled enabled restricted",
    "RequestTarget": "command future-commands",
    "TimeoutMode": "backend-default limit disabled",
    "FilesystemOperation": "read write deny",
}


def expect(operation, actual, expected):
    if expected != actual:
        raise AssertionError(
            f"Python {cageforge.native_target()} {operation}: expected {expected!r}, got {actual!r}"
        )


def installed_stub(wheel: Path, variant: str) -> ast.Module:
    expect("isolated interpreter", sys.flags.isolated, 1)
    package = Path(cageforge.__file__).resolve().parent
    expect(
        "installed package", package.is_relative_to(Path(sys.prefix).resolve()), True
    )
    free = variant == "free_threaded"
    expect("Py_GIL_DISABLED", bool(sysconfig.get_config_var("Py_GIL_DISABLED")), free)
    if free:
        expect("GIL after import", sys._is_gil_enabled(), False)
    abi = f"cp{sys.version_info.major}{sys.version_info.minor}t" if free else "abi3"
    expect("wheel ABI", wheel.name.rsplit("-", 2)[1], abi)
    with zipfile.ZipFile(wheel) as archive:
        (metadata,) = [
            n for n in archive.namelist() if n.endswith(".dist-info/METADATA")
        ]
        page = email.message_from_bytes(archive.read(metadata))
        expect(
            "PyPI README format",
            page["Description-Content-Type"].split(";")[0],
            "text/markdown",
        )
        readme = (
            Path(__file__).resolve().parents[2]
            / "crates/bindings/cageforge-python/README.md"
        )
        published = page.get_payload(decode=True).decode("utf-8").replace("\r\n", "\n")
        expect(
            "PyPI README",
            published.strip() == readme.read_text(encoding="utf-8").strip(),
            True,
        )
        (extension,) = [
            Path(n).name
            for n in archive.namelist()
            if n.startswith("cageforge/_cageforge.") and n.endswith((".pyd", ".so"))
        ]
        for name in ("__init__.py", "_cageforge.pyi", "py.typed", extension):
            reference = archive.read(f"cageforge/{name}")
            expect(
                name,
                hashlib.sha256((package / name).read_bytes()).hexdigest(),
                hashlib.sha256(reference).hexdigest(),
            )
    return ast.parse((package / "_cageforge.pyi").read_text(encoding="utf-8"))


def check_docs(stub: ast.Module) -> None:
    for owner, methods in (
        (cageforge.Cageforge, ("command",)),
        (cageforge.CommandRequest, ("timeout_ms",)),
        (cageforge.LaunchRequest, ("check",)),
        (cageforge.PolicyCeiling, ("intersect",)),
        (cageforge.SandboxBuilder, ("path", "net", "approval")),
        (cageforge.SessionBuilder, ("net", "build")),
        (cageforge.LaunchBuilder, ("net", "build")),
        (cageforge.Session, ("request", "apply", "is_idle", "wait_idle", "close", "shutdown")),
        (cageforge.WindowsSetup, ("maintenance", "update_maintenance")),
        (cageforge.WindowsMaintenanceSettings, ("with_enabled", "with_unused_days")),
    ):
        cls = next(
            n for n in stub.body if isinstance(n, ast.ClassDef) and n.name == owner.__name__
        )
        docs = {
            n.name: ast.get_docstring(n)
            for n in cls.body
            if isinstance(n, ast.FunctionDef)
        }
        for name in methods:
            doc = inspect.getdoc(getattr(owner, name))
            expect(f"{owner.__name__}.{name} documentation", bool(doc), True)
            expect(f"{owner.__name__}.{name} stub documentation", docs.get(name), doc)


def check_exports(stub: ast.Module, exports: dict) -> None:
    for node in stub.body:
        if not isinstance(
            node, (ast.ClassDef, ast.FunctionDef)
        ) or node.name.startswith("_"):
            continue
        expect(f"import {node.name}", node.name in exports, True)
        if not isinstance(node, ast.ClassDef):
            continue
        for fn in node.body:
            if not isinstance(fn, ast.FunctionDef) or fn.name.startswith("_"):
                continue
            name = f"{node.name}.{fn.name}"
            attr = getattr(exports[node.name], fn.name, None)
            prop = any(
                isinstance(item, ast.Name) and item.id == "property"
                for item in fn.decorator_list
            )
            if prop:
                expect(name, inspect.isdatadescriptor(attr), True)
                continue
            expect(name, callable(attr), True)
            args = fn.args
            parameters = [
                a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)
            ]
            expect(name, list(inspect.signature(attr).parameters), parameters)
    for name, values in ENUMS.items():
        expect(f"import {name}", name in exports, True)
        expected = {v.replace("-", "_").upper(): v for v in values.split()}
        expect(
            name, {k: v.value for k, v in exports[name].__members__.items()}, expected
        )


def check_review() -> tuple:
    from cageforge import (
        Access,
        Cageforge,
        CommandRequest,
        FilesystemOperation,
        PermissionMode,
        RequestTarget,
        RuntimeContext,
        StdioMode,
        TimeoutMode,
    )

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        reports = root / "reports"
        reports.mkdir()
        profile = Cageforge.builder(RuntimeContext(root)).approval(
            PermissionMode.PREFLIGHT_AND_ON_DEMAND
        )
        if sys.platform == "win32":
            profile.windows_os_pipes()
        with profile.build() as sandbox:
            argv = [sys.executable, "a b", "", "é"]
            reusable = CommandRequest(argv).stdin(StdioMode.NULL).timeout_ms(1257)
            command = sandbox.command(reusable)
            expect("command.template", reusable.argv, argv)
            request = command.request().path("reports", Access.READ).build()
            expect("command.argv", request.argv(), argv)
            mode, interval = request.timeout()
            expect("command.timeout.type", mode is TimeoutMode.LIMIT, True)
            expect("command.timeout_ms", interval, 1257)
            expect("command.stdin", request.stdio()[0] is StdioMode.NULL, True)
            expect("request.target", request.target() is RequestTarget.COMMAND, True)
            expect(
                "request.additional",
                request.additional().filesystem,
                [(FilesystemOperation.READ, reports)],
            )
            (change,) = request.changes().paths
            expect("request.change.path", change.path, reports)
            expect("request.change.after", change.after is Access.READ, True)
            return mode, interval


def check_linux_gui() -> None:
    from cageforge import Cageforge, LinuxGuiMode, RuntimeContext

    source = DESKTOP.read_text(encoding="utf-8")
    linux = cageforge.native_target().startswith("linux-")
    expected = LinuxGuiMode.AUTO if linux else LinuxGuiMode.DISABLED
    with tempfile.TemporaryDirectory() as folder:
        context = RuntimeContext(Path(folder).resolve())
        request = Cageforge.permission_request(source, context=context)
        expect("private display preflight", request.linux_gui(), expected)
        # Defer native setup to the launch jobs. No window server is needed here.
        source += '\n[profiles.desktop.approval]\nmode = "preflight"\n'
        with Cageforge.from_toml(source, context=context) as sandbox:
            expect("private display selection", sandbox.linux_gui, expected)
            review = sandbox.command(["tool"]).request().build()
            expect("private display review", review.current().linux_gui, expected)
            expect("unchanged display", review.proposed().linux_gui, expected)


def check_gateway() -> None:
    from cageforge import Cageforge, CageforgeConfigurationError, RuntimeContext

    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder).resolve()
        context = RuntimeContext(base)
        file = base / GATEWAY.name
        source = GATEWAY.read_text(encoding="utf-8")
        file.write_text(source, encoding="utf-8")
        for name in ("gateway-base", "restricted-network", "local-tools", None):
            Cageforge.check_toml(source, name, context)
            Cageforge.check_toml_file(file, name)

        # Defer native setup for this portable review. Both named profiles
        # inherit the same gateway table, except the child's own DNS limit.
        review = source + '\n[profiles.gateway-base.approval]\nmode = "preflight"\n'
        file.write_text(review, encoding="utf-8")
        field = "network.gateway.dns_timeout_ms"
        for name, expected in (
            ("gateway-base", 1200),
            ("restricted-network", 750),
            (None, 750),
        ):
            with (
                Cageforge.from_toml(review, name, context) as inline,
                Cageforge.from_toml_file(file, name) as loaded,
            ):
                for kind, sandbox in (("string", inline), ("file", loaded)):
                    limits = {
                        "handshake_timeout_ms": 1500,
                        "dns_timeout_ms": expected,
                        "connect_timeout_ms": 2500,
                        "response_header_timeout_ms": 4000,
                        "relay_idle_timeout_ms": 30000,
                        "max_concurrent_connections": 32,
                        "max_requests_per_connection": 16,
                        "max_resolved_addresses": 8,
                        "http_header_bytes": 16384,
                        "relay_byte_limit": 1048576 if name == "gateway-base" else None,
                    }
                    gateway = sandbox.gateway
                    typed = {key: getattr(gateway, key) for key in limits}
                    explained = json.loads(sandbox.explain())["gateway"]
                    expect(f"{name} {kind} typed gateway", typed, limits)
                    expect(f"{name} {kind} explained gateway", explained, limits)

        invalid = source.replace("dns_timeout_ms = 750", "dns_timeout_ms = 0")
        expect("negative DNS fixture", invalid != source, True)
        file.write_text(invalid, encoding="utf-8")
        for kind, validate in (
            ("string", lambda: Cageforge.check_toml(invalid, context=context)),
            ("file", lambda: Cageforge.check_toml_file(file)),
        ):
            try:
                validate()
            except CageforgeConfigurationError as error:
                report = json.loads(error.diagnostic_json)
                for key, expected in {
                    "code": "invalid_value",
                    "category": "configuration",
                    "stage": "config_resolve",
                    "profile": "restricted-network",
                    "field": field,
                }.items():
                    expect(f"{kind} {field} {key}", getattr(error, key), expected)
                    expect(f"{kind} {field} report {key}", report[key], expected)
            else:
                raise AssertionError(f"Python {kind} accepted zero {field}")


def negative_controls(stub: ast.Module, exports: dict, timeout: tuple) -> None:
    # Modify only an in-memory copy of the observed package. Keep the wheel,
    # the imported module, the expected contract and the installed stub intact.
    missing = exports.copy()
    del missing["Command"]
    wrong = dict(
        exports,
        DomainAccess=enum.Enum("DomainAccess", {"ALLOW": "allow", "DENY": "allow"}),
    )
    for operation, control in [
        ("import Command", lambda: check_exports(stub, missing)),
        ("DomainAccess", lambda: check_exports(stub, wrong)),
        (
            "command.timeout_ms",
            lambda: expect("command.timeout_ms", timeout[1] * 1000, 1257),
        ),
    ]:
        try:
            control()
        except AssertionError as exc:
            if f" {operation}:" not in str(exc):
                raise
        else:
            raise AssertionError(f"Undetected invalid Python {operation}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=("abi3", "free_threaded"), required=True)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--installed", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.installed:
        # Embedded Windows Python can check a staged wheel without venv.
        import venv

        # Use a new interpreter environment outside the checkout with only this
        # wheel. No build dependency may satisfy a missing runtime dependency.
        with tempfile.TemporaryDirectory() as folder:
            prefix = Path(folder) / "venv"
            builder = venv.EnvBuilder(with_pip=True, symlinks=os.name != "nt")
            builder.create(prefix)
            executable = builder.ensure_directories(prefix).env_exec_cmd
            wheel = args.wheel.resolve(strict=True)
            subprocess.run(
                [
                    executable,
                    "-I",
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-cache-dir",
                    "--no-index",
                    "--no-deps",
                    str(wheel),
                ],
                cwd=folder,
                check=True,
            )
            subprocess.run(
                [
                    executable,
                    "-I",
                    str(Path(__file__).resolve()),
                    "--installed",
                    "--variant",
                    args.variant,
                    str(wheel),
                ],
                cwd=folder,
                check=True,
            )
        if args.evidence_dir:
            revision = (
                os.environ.get("CAGEFORGE_REVISION")
                or subprocess.check_output(
                    ["git", "rev-parse", "HEAD"],
                    text=True,
                    cwd=Path(__file__).resolve().parent,
                ).strip()
            )
            expect("revision", re.fullmatch("[0-9a-f]{40}", revision) is not None, True)
            target = cageforge.native_target()
            report = {
                "id": "python-package",
                "language": "python",
                "target": target,
                "os": target.split("-")[0],
                "architecture": target.split("-")[1],
                "status": "passed",
                "variant": args.variant,
                "backend": None,
                "revision": revision,
                "package": wheel.name,
                "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
                "documents": {
                    profile.name: hashlib.sha256(profile.read_bytes()).hexdigest()
                    for profile in (GATEWAY, DESKTOP)
                },
                "operations": [
                    "python-installed-imports",
                    "python-typed-review",
                    "python-gateway-timeout",
                    "python-linux-gui",
                    "python-negative-controls",
                ],
            }
            args.evidence_dir.mkdir(parents=True, exist_ok=True)
            evidence = (
                args.evidence_dir / f"python-package-{target}-{args.variant}.json"
            )
            evidence.write_text(
                json.dumps(report, sort_keys=True) + "\n", encoding="utf-8"
            )
        return
    stub = installed_stub(args.wheel, args.variant)
    exports = {name: getattr(cageforge, name) for name in cageforge.__all__}
    check_exports(stub, exports)
    check_docs(stub)
    timeout = check_review()
    check_gateway()
    check_linux_gui()
    negative_controls(stub, exports, timeout)
    print(
        f"Python {cageforge.native_target()} {args.wheel.name} imports, types, review, gateway and controls passed"
    )


if __name__ == "__main__":
    main()
