"""Binding-level contract checks that do not compare language surfaces."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import tarfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from unittest.mock import Mock

import cageforge
import pytest


def test_package_exports_the_public_extension_api() -> None:
    extension = importlib.import_module("cageforge._cageforge")
    public = {name for name in vars(extension) if not name.startswith("_")}
    exports = set(cageforge.__all__)
    assert public <= exports
    assert exports <= vars(cageforge).keys()
    assert len(exports) == len(cageforge.__all__)


def test_template_names_are_an_independent_list_in_catalog_order() -> None:
    names: list[str] = cageforge.Cageforge.template_names()
    expected = [
        "read-only",
        "read-write",
        "network",
        "on-demand",
        "preflight",
        "ceiling",
        "gateway",
        "network-cidr",
    ]
    assert names == expected
    names.clear()
    assert cageforge.Cageforge.template_names() == expected


def test_linux_gui_controls_only_the_selected_platform(tmp_path: Path) -> None:
    from cageforge import Cageforge, LinuxGuiMode, RuntimeContext

    fixtures = Path(__file__).resolve().parents[2] / "cageforge-bindings-core/tests/fixtures"
    source = (fixtures / "linux-gui.toml").read_text(encoding="utf-8")
    file = tmp_path / "desktop.toml"
    file.write_text(source, encoding="utf-8")
    linux = sys.platform == "linux"
    context = RuntimeContext(tmp_path)
    for profile in (None, "desktop", "console", "online"):
        expected = LinuxGuiMode.WAYLAND if linux and profile != "console" else LinuxGuiMode.DISABLED
        route = (
            cageforge.NetworkRoute.PROXY
            if linux and profile == "online"
            else cageforge.NetworkRoute.OFFLINE
        )
        request = Cageforge.permission_request(source, profile, context, config_digest="f" * 64)
        assert request.linux_gui() is expected
        with (
            Cageforge.from_toml(source, profile, context) as memory,
            Cageforge.from_toml_file(file, profile) as disk,
        ):
            assert memory.linux_gui is disk.linux_gui is expected
            assert memory.network_route is disk.network_route is route
    if linux:
        with pytest.raises(cageforge.CageforgeConfigurationError) as failure:
            Cageforge.check_toml(source, "direct", context)
        assert failure.value.code == "linux_gui_network_conflict"
        assert failure.value.field == "gui.mode"
        # Review the policy here. The Linux guest also builds it with immediate native setup.
        online = (
            Cageforge.builder(context)
            .approval(cageforge.PermissionMode.PREFLIGHT)
            .linux_gui(LinuxGuiMode.X11)
            .net("example.org:443", cageforge.DomainAccess.ALLOW)
        )
        with online.build() as configured:
            review = configured.command([sys.executable]).request().build()
            assert review.current_route() is configured.network_route is cageforge.NetworkRoute.PROXY
            assert review.current().linux_gui is configured.linux_gui is LinuxGuiMode.X11
    for mode in LinuxGuiMode:
        document = Cageforge.config_toml(linux_gui=mode)
        Cageforge.check_toml(document)
        if mode is LinuxGuiMode.DISABLED:
            assert document == Cageforge.config_toml()
        else:
            assert f'[profiles.default.platforms.linux.gui]\nmode = "{mode.value}"' in document
        builder = Cageforge.builder(context).approval(cageforge.PermissionMode.PREFLIGHT_AND_ON_DEMAND)
        assert builder.linux_gui(mode) is builder
        if not linux and mode is not LinuxGuiMode.DISABLED:
            with pytest.raises(cageforge.UnsupportedPlatformError):
                builder.build()
            continue
        with builder.build() as sandbox:
            review = sandbox.command([sys.executable]).request().build()
            assert sandbox.linux_gui is review.current().linux_gui is review.proposed().linux_gui is mode
            base = json.loads(review.review_json())["base"]
            if mode is LinuxGuiMode.DISABLED:
                assert "linux_gui" not in base
                continue
            protocols = ["wayland", "x11"] if mode is LinuxGuiMode.AUTO else [mode.value]
            assert base["linux_gui"] == {"mode": mode.value, "allowed_protocols": protocols}
            proposal = (
                sandbox.command([sys.executable])
                .request()
                .net("example.org:443", cageforge.DomainAccess.ALLOW)
                .build()
            )
            assert proposal.current_route() is sandbox.network_route is cageforge.NetworkRoute.OFFLINE
            assert proposal.proposed_route() is cageforge.NetworkRoute.PROXY
            assert proposal.proposed().linux_gui is mode
            assert proposal.proposed().requested_domains == [("example.org:443", cageforge.DomainAccess.ALLOW)]
            assert sandbox.linux_gui is mode
    with pytest.raises(TypeError):
        Cageforge.builder(context).linux_gui(cageforge.WindowsBackend.AUTO)  # type: ignore[arg-type]


def test_network_limits_validate_and_round_trip_profiles(tmp_path: Path) -> None:
    from cageforge import (
        Cageforge,
        NetworkLimits,
        PermissionMode,
        PolicyCeiling,
        RuntimeContext,
    )

    assert NetworkLimits().bytes is None and NetworkLimits().connections is None
    for invalid, exc in ((0, ValueError), (-1, OverflowError), (True, TypeError)):
        with pytest.raises(exc):
            NetworkLimits(bytes=invalid)
        with pytest.raises(exc):
            NetworkLimits(connections=invalid)
    with pytest.raises(OverflowError):
        NetworkLimits(bytes=2**64)
    with pytest.raises(OverflowError):
        NetworkLimits(connections=2**32)

    context = RuntimeContext(tmp_path)
    large = NetworkLimits(bytes=2**64 - 1, connections=2**32 - 1)
    assert PolicyCeiling.builder(context).network_limits(large).build().network_limits == large
    limits_text = f"bytes = {large.bytes}\nconnections = {large.connections}"
    source = (
        'default_profile = "demo"\n[profiles.demo.approval]\nmode = "preflight"\n'
        '[profiles.demo.network_limits]\n'
        f"{limits_text}\n[ceilings.owner.network_limits]\n{limits_text}\n"
    )
    Cageforge.check_toml(source)
    assert PolicyCeiling.from_toml(source, "owner").network_limits == large
    with Cageforge.from_toml(source) as large_sandbox:
        assert large_sandbox.network_limits == large
    with pytest.raises(cageforge.CageforgeConfigurationError) as rejected:
        Cageforge.builder(context).network_limits(large).build()
    assert rejected.value.code == "invalid_value" and rejected.value.field == "network_limits.bytes"
    start = NetworkLimits(bytes=100, connections=2)
    with pytest.raises(AttributeError):
        start.bytes = 99  # type: ignore[misc]
    first = NetworkLimits(bytes=1024, connections=6)
    second = NetworkLimits(connections=4)
    owner = PolicyCeiling.builder(context).network_limits(first).build().intersect(
        PolicyCeiling.builder(context).network_limits(second).build()
    )
    assert owner.network_limits == NetworkLimits(bytes=1024, connections=4)
    assert [layer.network_limits for layer in owner.layers] == [first, second]
    profile = """
    default_profile = "agent"
    [profiles.agent]
    ceiling = "owner"
    [profiles.agent.approval]
    mode = "preflight-and-on-demand"
    [profiles.agent.network_limits]
    bytes = 100
    connections = 2
    [ceilings.owner.network_limits]
    bytes = 1024
    connections = 4
    """
    file = tmp_path / "agent.toml"
    file.write_text(profile, encoding="utf-8")
    assert PolicyCeiling.from_toml_file(file, "owner").network_limits == owner.network_limits
    builder = Cageforge.builder(context).approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
    assert builder.network_limits(start) is builder
    for sandbox in (
        builder.ceiling(owner).build(),
        Cageforge.from_toml(profile, context=context),
        Cageforge.from_toml_file(file),
    ):
        with sandbox:
            assert sandbox.network_limits == start
            command = sandbox.command([sys.executable]).request()
            assert not hasattr(command, "network_limits")
            review = command.build()
            assert review.current().network_limits == review.current_network_limits() == start
            assert review.proposed().network_limits == review.proposed_network_limits() == start
            assert review.changes().network_limits is None


def test_launch_review_and_grant_scope_without_starting_a_process(tmp_path: Path) -> None:
    profile = """
    default_profile = "review"
    [profiles.review.approval]
    mode = "preflight"
    persistence = "persistent"
    """
    host = cageforge.PermissionApprover()
    context = cageforge.RuntimeContext(tmp_path)
    with cageforge.Cageforge.from_toml(profile, context=context) as sandbox:
        unresolved = sandbox.command(["reader"]).request().build()
        assert not unresolved.can_remember()
        with pytest.raises(cageforge.CageforgePermissionError, match="approval_scope_mismatch"):
            host.approve(unresolved, cageforge.PermissionScope.PERSISTENT)
        once = host.approve(unresolved, cageforge.PermissionScope.LAUNCH)
        assert once.scope() is cageforge.PermissionScope.LAUNCH

        reviewed = sandbox.command([sys.executable]).request().build()
        assert reviewed.can_remember()
        grant = host.approve(reviewed, cageforge.PermissionScope.PERSISTENT)
        assert grant.scope() is cageforge.PermissionScope.PERSISTENT


def test_owner_checks_the_final_environment_of_each_command(tmp_path: Path) -> None:
    context = cageforge.RuntimeContext(tmp_path)
    owner = cageforge.PolicyCeiling.from_toml(
        '[ceilings.owner.environment]\nremove = ["BLOCK"]', "owner", context
    )
    profile = """
    default_profile = "app"
    [profiles.app.approval]
    mode = "preflight"
    [profiles.app.command]
    program = "tool"
    environment.set = { BLOCK = "private" }
    """
    with cageforge.Cageforge.from_toml(profile, context=context, ceiling=owner) as sandbox:
        independent = cageforge.CommandRequest(["other"])
        assert sandbox.command().env_remove("BLOCK").request().build().argv() == ["tool"]
        assert sandbox.command(independent).request().build().argv() == ["other"]
        for command in (
            sandbox.command(),
            sandbox.command(["other"]),
            sandbox.command(["other"]).env_remove("BLOCK").env("BLOCK", "new"),
            sandbox.command(independent.env("BLOCK", "new")),
        ):
            with pytest.raises(cageforge.CageforgeConfigurationError) as denied:
                command.request().build()
            assert denied.value.code == "composition_environment_override_denied"


def test_structured_errors_are_a_single_exported_hierarchy() -> None:
    concrete = (
        cageforge.CageforgeConfigurationError,
        cageforge.CageforgeInitializationError,
        cageforge.CageforgeLaunchError,
        cageforge.CageforgePermissionError,
        cageforge.CageforgeProcessError,
        cageforge.CageforgeStreamError,
        cageforge.CageforgeWindowsSetupError,
        cageforge.UnsupportedPlatformError,
    )
    assert all(issubclass(error, cageforge.CageforgeError) for error in concrete)
    assert all(error.__module__ == "cageforge._cageforge" for error in concrete)


def test_trace_support_is_available_before_launch() -> None:
    support = json.loads(cageforge.Cageforge.trace_support_json())
    assert support["backend"] == cageforge.native_target().split("-")[0]
    assert support["collectors"]["lifecycle"] == "available"
    assert support["collectors"]["native_operations"] == "conditional"
    assert support["file_open_limitation"]


def test_native_target_is_a_platform_architecture_pair() -> None:
    target = cageforge.native_target()
    assert target == cageforge.Cageforge.native_target()
    assert target.count("-") == 1


def test_windows_setup_matches_native_platform_behavior() -> None:
    with pytest.raises(ValueError, match="auto, mxc, acl or both"):
        cageforge.WindowsSetup.install(backend="invalid")
    for invalid in ("both", "Auto", "acl\0", ""):
        with pytest.raises(ValueError, match="auto, acl or mxc"):
            cageforge.WindowsSetup.status(backend=invalid)
    for snapshot in (cageforge.WindowsMaintenanceSettings, cageforge.WindowsMaintenanceStatus):
        assert snapshot.__name__ in cageforge.__all__
        with pytest.raises(TypeError):
            snapshot()
    assert callable(cageforge.WindowsSetup.update_maintenance)
    if cageforge.WindowsSetup.is_supported():
        return
    helpers = cageforge.Cageforge.packaged_helpers()
    for operation in (
        lambda: cageforge.WindowsSetup.install(helpers=helpers),
        lambda: cageforge.WindowsSetup.status(helpers=helpers),
        lambda: cageforge.WindowsSetup.verify(helpers=helpers),
        lambda: cageforge.WindowsSetup.stats(helpers=helpers),
        lambda: cageforge.WindowsSetup.maintenance(helpers=helpers),
        lambda: cageforge.WindowsSetup.prune(all=True, dry_run=True, helpers=helpers),
        lambda: cageforge.WindowsSetup.uninstall(helpers=helpers),
    ):
        with pytest.raises(cageforge.UnsupportedPlatformError):
            operation()
    for backend in ("auto", "mxc", "acl", "both"):
        with pytest.raises(cageforge.UnsupportedPlatformError):
            cageforge.WindowsSetup.install(backend=backend)
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.status()
    for requested in ("auto", "acl", "mxc"):
        with pytest.raises(cageforge.UnsupportedPlatformError):
            cageforge.WindowsSetup.status(backend=requested, uses_proxy=True)
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.maintenance()
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.stats()
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.uninstall()
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.prune_recovery()
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.prune_recovery(discard=True, dry_run=True)
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.prune(project="test", dry_run=True)
    with pytest.raises(ValueError):
        cageforge.WindowsSetup.prune()
    with pytest.raises(ValueError):
        cageforge.WindowsSetup.prune(project="test", all=True)


def test_owner_directory_policy_uses_native_permissions(tmp_path: Path) -> None:
    private = cageforge.OwnerDirectoryPolicy.EXCLUSIVE_ACCESS
    write = cageforge.OwnerDirectoryPolicy.EXCLUSIVE_WRITE
    assert issubclass(cageforge.CageforgeOwnerDirectoryError, cageforge.CageforgePermissionError)
    with pytest.raises(cageforge.CageforgeOwnerDirectoryError) as caught:
        cageforge.verify_owner_directory("relative", private)
    diagnostic = caught.value.diagnostic_json
    assert diagnostic is not None
    assert json.loads(diagnostic) == {
        "schema_version": 1,
        "category": "permission",
        "code": "owner_directory_path_not_absolute",
        "severity": "error",
        "message": "The owner directory path must be absolute.",
        "stage": "authorize",
        "operation": "verify_owner_directory",
    }
    ordinary = tmp_path / "file"
    ordinary.touch()
    with pytest.raises(cageforge.CageforgeOwnerDirectoryError) as caught:
        cageforge.verify_owner_directory(ordinary, write)
    diagnostic = caught.value.diagnostic_json
    assert diagnostic is not None
    assert json.loads(diagnostic) == {
        "schema_version": 1,
        "category": "permission",
        "code": "owner_directory_not_directory",
        "severity": "error",
        "message": "The requested object is not a directory.",
        "stage": "authorize",
        "operation": "verify_owner_directory",
    }
    if os.name == "posix":
        tmp_path.chmod(0o700)
        cageforge.verify_owner_directory(tmp_path, private)
        tmp_path.chmod(0o750)
        cageforge.verify_owner_directory(tmp_path, write)
        with pytest.raises(cageforge.CageforgeOwnerDirectoryError):
            cageforge.verify_owner_directory(tmp_path, private)


def test_windows_setup_verify_reports_missing_without_installing() -> None:
    if not cageforge.WindowsSetup.is_supported():
        pytest.skip("Windows setup verification requires Windows")
    status = cageforge.WindowsSetup.status()
    assert isinstance(status, cageforge.WindowsSetupStatus)
    state = status.state
    if os.environ.get("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") == "1":
        assert state == "missing", "the fresh CI runner must start without Cageforge setup"
    elif state != "missing":
        pytest.skip("existing setup is not modified for a diagnostic test")

    assert status.installed_backends == []
    assert status.stale_reason is None and status.hint is None
    assert status.selected_backend in ("acl", "mxc")
    assert status.requires_setup == (status.selected_backend == "acl")
    assert status.install_target == ("acl" if status.requires_setup else None)
    proxy = cageforge.WindowsSetup.status(uses_proxy=True)
    assert proxy.requires_setup and proxy.install_target == status.selected_backend
    acl = cageforge.WindowsSetup.status(backend="acl")
    assert acl.requires_setup and acl.install_target == acl.selected_backend == "acl"
    if status.selected_backend == "mxc":
        mxc = cageforge.WindowsSetup.status(backend="mxc")
        assert not mxc.requires_setup and mxc.install_target is None
    else:
        with pytest.raises(cageforge.CageforgeWindowsSetupError) as unavailable:
            cageforge.WindowsSetup.status(backend="mxc")
        assert "windows_mxc_unavailable" in str(unavailable.value)

    hint = "Stop active sandboxes and call WindowsSetup.install()."
    expected = {
        "schema_version": 1,
        "category": "setup",
        "code": "windows_setup_missing",
        "severity": "error",
        "message": "The required Windows setup is missing.",
        "stage": "prepare",
        "platform": "windows",
        "operation": "verify_setup",
        "decision_source": "unknown",
        "hint": hint,
    }
    with pytest.raises(cageforge.CageforgeWindowsSetupError) as maintenance:
        cageforge.WindowsSetup.maintenance()
    with pytest.raises(cageforge.CageforgeWindowsSetupError) as caught:
        cageforge.WindowsSetup.verify()
    with pytest.raises(cageforge.CageforgeWindowsSetupError) as explicit:
        cageforge.WindowsSetup.verify(helpers=cageforge.Cageforge.packaged_helpers())
    assert explicit.value.code == "windows_setup_missing"
    assert "WindowsSetup.install(helpers=helpers)" in str(explicit.value)
    with pytest.raises(cageforge.CageforgeInitializationError) as init:
        cageforge.Cageforge.from_toml(
            'default_profile = "smoke"\n[profiles.smoke.platforms.windows]\nbackend = "acl"\n'
        )
    for error in (maintenance.value, caught.value, init.value):
        assert error.diagnostic_json is not None
        assert json.loads(error.diagnostic_json) == expected
        assert "[windows_setup_missing]" in str(error)
        assert hint in str(error)
    assert cageforge.WindowsSetup.status().state == "missing"


def test_missing_preflight_grant_report_does_not_infer_owner_denial(tmp_path: Path) -> None:
    minimal = tmp_path / "minimal"
    minimal.mkdir()
    context = cageforge.RuntimeContext(tmp_path, minimal)
    toml = """
    default_profile = "smoke"
    [profiles.smoke]
    [profiles.smoke.command]
    program = "ordinary-missing-program"
    [profiles.smoke.approval]
    mode = "preflight"
    [profiles.smoke.filesystem]
    mode = "restricted"
    system = "standard"
    [profiles.smoke.network]
    mode = "disabled"
    """
    with cageforge.Cageforge.from_toml(toml, context=context) as sandbox, pytest.raises(cageforge.CageforgePermissionError) as caught:
        sandbox.launch()
    diagnostic = caught.value.diagnostic_json
    assert diagnostic is not None
    assert json.loads(diagnostic) == {
        "schema_version": 1,
        "category": "permission",
        "code": "preflight_grant_required",
        "severity": "error",
        "message": "A required preflight grant was not supplied.",
        "stage": "authorize",
        "operation": "authorize",
        "decision_source": "unknown",
        "workload_state": "not_created",
    }


def test_runtime_input_validation_preserves_the_typed_policy_report(tmp_path: Path) -> None:
    # An ordinary unrepresentable path in the caller-supplied context is
    # rejected during portable validation, before native initialization.
    context = cageforge.RuntimeContext(tmp_path, tmp_path / "private-fixture-value\0")
    toml = """
    default_profile = "smoke"
    [profiles.smoke]
    """
    with pytest.raises(cageforge.CageforgeConfigurationError) as caught:
        cageforge.Cageforge.check_toml(toml, context=context)
    diagnostic = caught.value.diagnostic_json
    assert diagnostic is not None
    report = json.loads(diagnostic)
    assert report["code"] == "policy_path_contains_nul"
    assert report["category"] == "configuration"
    assert report["stage"] == "config_resolve"
    assert "private-fixture-value" not in diagnostic
    assert "private-fixture-value" not in str(caught.value)


def test_missing_native_package_resource_report(tmp_path: Path) -> None:
    # Copy the public Python package front and loaded extension into a
    # private test directory, leaving the installed package untouched.
    # No native backend is initialized or workload launched.
    import cageforge._cageforge as native_module

    assert cageforge.__file__ is not None
    assert native_module.__file__ is not None
    root = tmp_path / "private-fixture-value"
    package = root / "cageforge"
    package.mkdir(parents=True)
    shutil.copy2(cageforge.__file__, package / "__init__.py")
    extension = Path(native_module.__file__)
    shutil.copy2(extension, package / extension.name)
    script = r"""
import cageforge
try:
    cageforge.Cageforge.from_toml('default_profile = "smoke"\n[profiles.smoke]\n')
except cageforge.CageforgeInitializationError as error:
    assert error.diagnostic_json is not None
    assert "private-fixture-value" not in str(error)
    print(error.diagnostic_json)
else:
    raise AssertionError("incomplete native package was accepted")
"""
    completed = subprocess.run(
        [sys.executable, "-c", script], cwd=root, capture_output=True, text=True, check=True
    )
    report = json.loads(completed.stdout)
    platform = cageforge.native_target().split("-")[0]
    expected_resource = {
        "linux": "cageforge-linux-helper",
        "macos": "cageforge-macos-helper",
        "windows": "cageforge-windows-setup.exe",
    }[platform]
    assert report == {
        "schema_version": 1,
        "category": "setup",
        "code": "native_resource_unavailable",
        "severity": "error",
        "message": "A required packaged native resource is unavailable.",
        "stage": "prepare",
        "platform": platform,
        "operation": "locate_resources",
        "resource": {"kind": "path", "value": expected_resource},
        "decision_source": "unknown",
    }
    assert "private-fixture-value" not in completed.stdout


def test_typed_builders_and_explicit_request_boundary(tmp_path: Path) -> None:
    from cageforge import (
        Access,
        Cageforge,
        DomainAccess,
        PermissionMode,
        PermissionScope,
        PolicyCeiling,
        RuntimeContext,
        StdioMode,
        SystemPaths,
        Temp,
        WindowsBackend,
    )

    for enum_type in (
        Access, DomainAccess, PermissionMode, PermissionScope, StdioMode, WindowsBackend,
        cageforge.ApprovalPersistence, cageforge.EnvironmentBase, cageforge.EnvironmentFilterAction,
        cageforge.FilesystemMode, cageforge.LocalNetworkAccess, cageforge.UnixSocketMode,
        cageforge.WindowsNamedPipeMode,
        cageforge.DomainMode, cageforge.NetworkMode, cageforge.FilesystemOperation,
    ):
        for member in enum_type:
            assert enum_type(member.value) is member
        with pytest.raises(ValueError):
            enum_type("invalid-option")

    context = RuntimeContext(tmp_path)
    limits = (
        PolicyCeiling.builder(context)
        .path(".", Access.READ_WRITE)
        .net("example.org:443", DomainAccess.ALLOW)
        .build()
    )
    builder = (
        Cageforge.builder(context)
        .ceiling(limits)
        .paths([tmp_path], Access.READ)
        .system(SystemPaths.STANDARD)
        .temp(Temp.DISABLED)
        .net("example.org:443", DomainAccess.ALLOW)
        .net("example.org:80", DomainAccess.DENY)
        .windows_backend(WindowsBackend.AUTO)
        .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND, timeout_ms=30_000)
    )
    assert builder.ceiling(limits) is builder
    with pytest.raises(TypeError):
        builder.net("example.org")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        builder.net("example.org", Access.DENY)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        builder.path(tmp_path, DomainAccess.DENY)  # type: ignore[arg-type]
    assert not hasattr(cageforge.Session, "extend")
    assert not hasattr(cageforge.Command, "build")

    argv = [sys.executable, "", "a b", 'c"d', "e\\f", "строка"]
    secret = "never-log-env-values"
    with builder.build() as sandbox:
        cmd = (
            sandbox.command(argv)
            .current_dir(tmp_path)
            .env("CAGEFORGE_TEST_FIRST", secret)
            .env("CAGEFORGE_TEST_SECOND", "")
            .env_remove("CAGEFORGE_TEST_SECOND")
            .stdin(StdioMode.NULL)
            .stdout(StdioMode.PIPE)
            .stderr(StdioMode.PIPE)
            .timeout_ms(1234)
        )
        pending = cmd.request()
        cmd.timeout_disabled().stdout(StdioMode.NULL)
        request = pending.build()
        assert request.argv() == argv
        assert request.current_dir() == tmp_path
        assert request.timeout() == ("limit", 1234)
        assert request.stdio() == (StdioMode.NULL, StdioMode.PIPE, StdioMode.PIPE)
        assert request.target() == "command"
        assert PermissionScope.LAUNCH in request.scopes()
        assert PermissionScope.SESSION not in request.scopes()
        assert request.current().requested_network_mode is cageforge.NetworkMode.ENABLED
        assert request.current().route is sandbox.network_route is cageforge.NetworkRoute.PROXY
        assert request.proposed().requested_local_network_access is cageforge.LocalNetworkAccess.DENY
        assert request.current_route() is cageforge.NetworkRoute.PROXY
        assert request.proposed_route() is cageforge.NetworkRoute.PROXY
        assert request.current().requested_domain_mode is cageforge.DomainMode.RESTRICTED
        assert ("example.org:443", DomainAccess.ALLOW) in request.proposed().requested_domains
        assert not request.additional().filesystem and not request.revoked().filesystem
        assert not request.changes().offline
        assert not request.changes().paths and not request.changes().domains
        assert secret not in request.review_json() and argv[-1] not in request.review_json()
        with pytest.raises(cageforge.CageforgeLaunchError):
            pending.build()
        with pytest.raises(cageforge.CageforgeLaunchError):
            cmd.output()

        for value in (True, False, 1.0, "1", None):
            with pytest.raises(TypeError):
                cmd.timeout_ms(value)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            cmd.timeout_ms(0)
        for invalid in (-1, 1 << 64):
            with pytest.raises(OverflowError):
                cmd.timeout_ms(invalid)
        with pytest.raises(TypeError):
            cmd.stdin("pipe")  # type: ignore[arg-type]


def test_shared_profile_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cageforge import Cageforge, PermissionApprover, PermissionScope, RuntimeContext

    fixtures = Path(__file__).resolve().parents[2] / "cageforge-bindings-core/tests/fixtures"
    source = (fixtures / "profile-selection.toml").read_text(encoding="utf-8")
    cases = (fixtures / "profile-selection.tsv").read_text(encoding="utf-8").splitlines()[1:]
    host = tmp_path / "host"
    document = tmp_path / "document"
    minimal = tmp_path / "runtime"
    minimal.mkdir()
    standalone = 'default_profile = "p"\n[profiles.p.filesystem]\nsystem = "minimal"'
    Cageforge.check_toml(standalone)
    request = Cageforge.permission_request(standalone, context=RuntimeContext(tmp_path, minimal))
    assert ("read", str(minimal)) in request.filesystem()
    for base in (document, host):
        (base / "app/command").mkdir(parents=True)
        (base / "app/readonly").mkdir()
    file = document / "profiles.toml"
    file.write_text(source, encoding="utf-8")
    monkeypatch.chdir(host)
    context = RuntimeContext()
    monkeypatch.chdir(document / "app/command")
    assert context.current_directory == host
    if sys.platform == "win32" and cageforge.WindowsSetup.status().selected_backend == "mxc":
        # The only glob belongs to the ceiling inherited by alternate.
        mxc = source.replace('backend = "acl"', 'backend = "mxc"')
        exact = mxc.replace('glob = "app/**/*.secret"', 'path = "app/file.secret"')
        Cageforge.check_toml(exact, "alternate", context)
        with pytest.raises(cageforge.CageforgeConfigurationError) as denied:
            Cageforge.check_toml(mxc, "alternate", context)
        diagnostic = denied.value.diagnostic_json
        assert diagnostic is not None
        report = json.loads(diagnostic)
        assert report["code"] == denied.value.code == "windows_mxc_glob_unsupported"
        assert report["operation"] == "prepare_filesystem"
    for row in cases:
        key, description, connections, timeout = row.split("\t")
        name = {"<omitted>": None, "<empty>": ""}.get(key, key)
        assert Cageforge.profile_description(source, name) == description
        Cageforge.check_toml_file(file, name)
        Cageforge.check_toml(source, name, context)
        with (
            Cageforge.from_toml_file(file, name) as local,
            Cageforge.from_toml_file(file, name, context) as explicit,
            Cageforge.from_toml(source, name, context) as memory,
        ):
            monkeypatch.chdir(host / "app/command")
            for sandbox, base in ((local, document), (explicit, host), (memory, host)):
                assert sandbox.network_limits.connections == int(connections)
                assert sandbox.gateway.dns_timeout_ms == int(timeout)
                review = sandbox.command().request().build()
                assert review.current_dir() == base / "app/command"
                assert review.environment_overrides() == [("PROFILE_ENV", "fixture")]
                paths = review.filesystem()
                rights = {(op, Path(path)) for op, path in paths if not path.startswith("glob:")}
                assert ("write", base / "app") in rights
                assert ("read", base / "app/readonly") in rights
                assert all(path != base for _, path in rights)
                globs = {Path(path[5:]) for op, path in paths if op == "deny" and path.startswith("glob:")}
                assert base / "app/**/*.secret" in globs
                expected = Cageforge.permission_request(source, name, RuntimeContext(base))
                assert expected.filesystem() == paths

    with monkeypatch.context() as env:
        missing = tmp_path / "uninstalled"
        env.setenv("CAGEFORGE_NATIVE_DIR", str(missing))
        Cageforge.check_toml_file(file)
        request = Cageforge.permission_request(source, context=context)
        grant = PermissionApprover().approve(request, PermissionScope.SESSION)
        assert grant.matches(Cageforge.permission_request(source, "", context))
        for value, replacement in (
            ("fixture-tool", "other-tool"),
            ("--inspect", "--replace"),
            ("app/command", "app/readonly"),
            ('PROFILE_ENV = "fixture"', 'PROFILE_ENV = "private"'),
        ):
            changed = Cageforge.permission_request(source.replace(value, replacement), context=context)
            assert not grant.matches(changed)
        assert not missing.exists()

    for text, name, expected_code in (
        (source, "missing", "unknown_profile"),
        (source.partition("\n")[2], "", "missing_default_profile"),
        (source.replace('inherits = ["reader"]', 'inherits = ["missing"]'), "alternate", "unknown_profile"),
        (source.replace('backend = "acl"', 'backend = "invalid"'), None, "invalid_toml"),
    ):
        with pytest.raises(cageforge.CageforgeConfigurationError) as error:
            Cageforge.check_toml(text, name, context)
        assert error.value.code == expected_code


def test_named_owner_reuse_and_independent_bases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cageforge import Access, Cageforge, PolicyCeiling, RuntimeContext

    project = tmp_path / "project"
    project.mkdir()
    reports = tmp_path / "reports"
    reports.mkdir()
    owner_text = """
    [ceilings.owner.filesystem]
    paths = [
        { path = "project", access = "read" },
        { path = "reports", access = "read" },
    ]
    """
    profile_text = """
    default_profile = "agent"
    [profiles.agent]
    ceiling = "owner"
    [profiles.agent.filesystem]
    paths = [{ path = ".", access = "read" }]
    [profiles.agent.approval]
    mode = "preflight-and-on-demand"
    [ceilings.owner.network]
    mode = "disabled"
    """
    owner_file = tmp_path / "owner.toml"
    profile_file = project / "profile.toml"
    owner_file.write_text(owner_text, encoding="utf-8")
    profile_file.write_text(profile_text, encoding="utf-8")
    limits = PolicyCeiling.from_toml_file(owner_file, "owner")
    memory = PolicyCeiling.from_toml(owner_text, "owner", RuntimeContext(tmp_path))
    override = PolicyCeiling.from_toml_file(owner_file, "owner", RuntimeContext(reports))
    assert ("absolute", reports / "project", Access.READ) in override.layers[0].paths
    assert ("absolute", project, Access.READ) in limits.layers[0].paths
    owner_file.write_text("invalid", encoding="utf-8")
    monkeypatch.chdir(reports)
    with pytest.raises(cageforge.CageforgeConfigurationError):
        PolicyCeiling.from_toml(owner_text, "owner")
    with pytest.raises(cageforge.CageforgeConfigurationError):
        Cageforge.from_toml(owner_text, context=RuntimeContext(tmp_path))
    with pytest.raises(cageforge.CageforgeConfigurationError) as missing:
        Cageforge.check_toml(profile_text, ceiling=memory)
    assert missing.value.code == "config_missing_base"
    with pytest.raises(cageforge.CageforgeConfigurationError):
        Cageforge.check_toml(
            profile_text.split("[ceilings.owner.network]")[0],
            context=RuntimeContext(project),
            ceiling=limits,
        )

    with (
        Cageforge.from_toml_file(profile_file, ceiling=limits) as first,
        Cageforge.from_toml(profile_text, context=RuntimeContext(project), ceiling=limits) as second,
        Cageforge.from_toml_file(profile_file, "agent", RuntimeContext(project), memory) as third,
    ):
        for sandbox in (first, second, third):
            invocation = [sys.executable, "private-argument"]
            with pytest.raises(cageforge.CageforgePermissionError) as refused:
                sandbox.command(invocation).request().path(reports, Access.READ_WRITE).build()
            diagnostic = refused.value.diagnostic_json
            assert diagnostic is not None
            report = json.loads(diagnostic)
            assert report["stage"] == refused.value.stage == "authorize"
            assert report["code"] == refused.value.code == "approval_ceiling_exceeded"
            assert refused.value.category == "permission"
            assert refused.value.field == "filesystem.paths"
            assert "private-argument" not in diagnostic
            approved = sandbox.command(invocation).request().path(reports, Access.READ).build()
            assert (cageforge.FilesystemOperation.READ, reports) in approved.additional().filesystem
            paths = approved.changes().paths
            assert len(paths) == 1 and paths[0].path == reports
            assert paths[0].after is Access.READ


def test_one_shot_consumption_and_typed_failures(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from cageforge import Cageforge, PermissionMode, RuntimeContext

    config = Cageforge.builder(RuntimeContext(tmp_path)).approval(PermissionMode.PREFLIGHT)
    with config.build() as sandbox:
        once = sandbox.one_shot()
        command = once.command([sys.executable, "never-log-argv"])
        first, alias = command.request(), command.request()
        with pytest.raises(cageforge.CageforgeLaunchError):
            once.command([sys.executable])

        def build(proposal: cageforge.LaunchBuilder) -> bool:
            try:
                return proposal.build().can_remember()
            except cageforge.CageforgeLaunchError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(build, [first, alias])) == [False, True]

        for launch in ("spawn", "output", "status"):
            cmd = sandbox.one_shot().command([sys.executable, "never-log-argv"])
            with pytest.raises(cageforge.CageforgePermissionError) as denied:
                getattr(cmd, launch)()
            assert denied.value.diagnostic_json is not None
            assert "never-log-argv" not in denied.value.diagnostic_json
            with pytest.raises(cageforge.CageforgeLaunchError):
                cmd.spawn()

        saved = sandbox.command([sys.executable])
    with pytest.raises(cageforge.CageforgeLaunchError):
        saved.spawn()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux wheel resources")
def test_packaged_helpers_match_native_release(tmp_path: Path) -> None:
    helpers = cageforge.Cageforge.packaged_helpers()
    helpers.verify()
    assert helpers.target.endswith("-unknown-linux-gnu")
    assert [name for name, _ in helpers.files] == [
        "cageforge-linux-helper", "bwrap", "bwrap.sha256"
    ]
    assert all(len(digest) == 64 for _, digest in helpers.files)
    assert (helpers.directory / "bwrap.sha256").read_bytes() == helpers.files[1][1].encode()
    assert json.loads(helpers.manifest())["target"] == helpers.target
    empty = tmp_path / "no-managed-set"
    manager = cageforge.Cageforge.helpers().directory(empty)
    status = manager.status()
    assert status.directory == empty and status.verified is None
    with pytest.raises(cageforge.CageforgeInitializationError) as caught:
        manager.verify()
    assert caught.value.diagnostic_json
    assert json.loads(caught.value.diagnostic_json)["code"] == "helper_not_found"
    assert manager.automatic() is None
    assert not manager.has_embedded()
    with pytest.raises(cageforge.CageforgeInitializationError) as unsupported:
        manager.embedded()
    assert unsupported.value.code == "helper_unavailable"
    assert not empty.exists()


def test_helper_directory_ownership_is_distinct_from_traversal(tmp_path: Path) -> None:
    manager = cageforge.Cageforge.helpers()
    with pytest.raises(cageforge.CageforgeInitializationError) as caught:
        manager.directory(tmp_path / "..").status()
    assert caught.value.code == "helper_unsafe_path"
    assert caught.value.hint is None
    assert caught.value.diagnostic_json
    assert not json.loads(caught.value.diagnostic_json).get("causes")

    if sys.platform == "win32":
        # Inspect an independently owned path without changing its permissions.
        system = Path(os.environ["SystemRoot"]) / "System32"
        with pytest.raises(cageforge.CageforgeInitializationError) as rejected:
            manager.directory(system).status()
        assert rejected.value.code == "helper_unsafe_path"
        assert rejected.value.hint and "non-elevated terminal" in rejected.value.hint
        assert rejected.value.diagnostic_json
        causes = json.loads(rejected.value.diagnostic_json)["causes"]
        assert [item["code"] for item in causes] == ["owner_directory_owner_mismatch"]


def _icacls(path: Path, *args: str) -> None:
    subprocess.run(
        ["icacls.exe", str(path), *args], check=True, timeout=30, stdout=subprocess.DEVNULL
    )


@pytest.fixture(scope="module")
def windows_identity() -> tuple[str, bool] | None:
    if sys.platform != "win32":
        return None
    sid, admin = subprocess.check_output(
        [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            (
                "$id = [Security.Principal.WindowsIdentity]::GetCurrent(); "
                "$id.User.Value; [Security.Principal.WindowsPrincipal]::new($id).IsInRole("
                "[Security.Principal.WindowsBuiltInRole]::Administrator)"
            ),
        ],
        text=True, timeout=30,
    ).split()
    return f"*{sid}", admin == "True"


@pytest.fixture
def helper_copy(tmp_path: Path, windows_identity: tuple[str, bool] | None) -> tuple[Path, Path, bool]:
    """Copy the shipped payload and independent pins into a disposable private tree."""
    root = tmp_path / "fixture"
    root.mkdir(mode=0o700)
    if windows_identity:
        # Python 3.10 can ignore mode=0o700 on Windows.
        _icacls(
            root, "/inheritance:r", "/grant:r", f"{windows_identity[0]}:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
        )
    helpers = cageforge.Cageforge.packaged_helpers()
    directory = root / "native" / cageforge.native_target()
    directory.parent.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    for name, _ in helpers.files:
        shutil.copy(helpers.directory / name, directory / name)
    pins = root / "trusted" / "pins.json"
    pins.parent.mkdir(mode=0o700)
    pins.write_bytes(helpers.manifest())
    if windows_identity is None:
        pins.chmod(0o600)
    elif windows_identity[1]:
        # Elevated Windows tokens may default to group ownership, including for pins.
        _icacls(root, "/setowner", windows_identity[0], "/T")
    return directory, pins, windows_identity is not None and windows_identity[1]


def test_host_checks_release_and_independent_pins(helper_copy: tuple[Path, Path, bool]) -> None:
    directory, pins, _ = helper_copy
    manager = cageforge.Cageforge.helpers()
    helpers = cageforge.Cageforge.packaged_helpers()
    assert isinstance(helpers.source, cageforge.HelperSource)
    assert helpers.version in manager.release_url()
    assert helpers.target in manager.release_url()
    assert manager.release_manifest()
    manager.validate(helpers)
    helpers.verify()
    for name, digest in helpers.files:
        helpers.check_digest(name, digest)
        manager.verify_release_file(name, digest)
        assert helpers.verified_bytes(name) == (directory / name).read_bytes()
    independent = manager.directory(directory).trusted_manifest_file(pins)
    assert independent.resolve().files == helpers.files
    assert independent.trusted_manifest(pins.read_bytes()).resolve().files == helpers.files
    with pytest.raises(cageforge.CageforgeInitializationError) as rejected:
        manager.directory(pins.parent).trusted_manifest_file(pins)
    assert rejected.value.code == "helper_unsafe_path"
    for verify in (helpers.check_digest, manager.verify_release_file):
        with pytest.raises(cageforge.CageforgeInitializationError) as mismatch:
            verify(helpers.files[0][0], "0" * 64)
        assert mismatch.value.code == "helper_checksum_mismatch"


def test_independent_selection_is_rechecked_before_setup_or_launch(
    helper_copy: tuple[Path, Path, bool], monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory, pins, _ = helper_copy
    selected = cageforge.Cageforge.helpers().directory(directory).trusted_manifest_file(pins).resolve()
    setup = cageforge.WindowsSetup
    windows = setup.is_supported()
    if windows:
        assert setup.status(helpers=selected).state == setup.status().state
    # Keep an intact wheel available. It must never replace a rejected selection.
    for name, _ in selected.files:
        path = directory / name
        original = selected.verified_bytes(name)
        path.write_bytes(original + b"!")
        with pytest.raises(cageforge.CageforgeInitializationError) as failed:
            cageforge.Cageforge.builder().helpers(selected).build()
        assert failed.value.code == "helper_checksum_mismatch"
        if windows:
            with pytest.raises(cageforge.CageforgeWindowsSetupError) as rejected:
                setup.status(helpers=selected)
            assert rejected.value.code == "helper_checksum_mismatch"
            # Only the disposable CI machine may attempt installation.
            if os.environ.get("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") == "1":
                with pytest.raises(cageforge.CageforgeWindowsSetupError) as rejected:
                    setup.install(backend="acl", helpers=selected)
                assert rejected.value.code == "helper_checksum_mismatch"
                assert setup.status().state == "missing"
        path.write_bytes(original)
    # Explicit selection wins even when the environment names a missing directory.
    monkeypatch.setenv("CAGEFORGE_NATIVE_DIR", str(directory / "missing"))
    if windows:
        setup.status(helpers=selected)
    with cageforge.Cageforge.from_toml(
        'default_profile = "p"\n[profiles.p.approval]\nmode = "preflight"',
        helpers=selected,
    ):
        selected.verify()


def test_native_directory_override_uses_the_managed_files(
    helper_copy: tuple[Path, Path, bool], monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory, _, _ = helper_copy
    api = cageforge.Cageforge
    selected = api.helpers().directory(directory).resolve()
    assert {path.name for path in directory.iterdir()} == {name for name, _ in selected.files}
    monkeypatch.setenv("CAGEFORGE_NATIVE_DIR", str(directory))
    override = api.packaged_helpers()
    assert override.directory == directory
    assert override.files == selected.files
    builder = api.builder().offline().approval(cageforge.PermissionMode.PREFLIGHT)
    with builder.build():
        override.verify()

    # An intact wheel cannot replace a damaged override.
    for name, _ in selected.files:
        original = selected.verified_bytes(name)
        (directory / name).write_bytes(original + b"!")
        for verify in (api.packaged_helpers, builder.build):
            with pytest.raises(cageforge.CageforgeInitializationError) as caught:
                verify()
            assert caught.value.code == "helper_checksum_mismatch"
        (directory / name).write_bytes(original)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux wheel license")
def test_wheel_license_is_required_only_for_packaged_selection(
    helper_copy: tuple[Path, Path, bool], monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory, _, _ = helper_copy
    module = importlib.import_module("cageforge._cageforge")
    assert module.__file__
    monkeypatch.setattr(module, "__file__", str(directory.parent.parent / Path(module.__file__).name))
    monkeypatch.delenv("CAGEFORGE_NATIVE_DIR", raising=False)
    api = cageforge.Cageforge
    assert not (directory / "bubblewrap-COPYING").exists()
    for verify in (api.packaged_helpers, api.builder().build):
        with pytest.raises(cageforge.CageforgeInitializationError) as missing:
            verify()
        assert missing.value.code == "native_resource_unavailable"
        assert missing.value.diagnostic_json
        assert json.loads(missing.value.diagnostic_json)["resource"]["value"] == "bubblewrap-COPYING"
    selected = api.helpers().directory(directory).resolve()
    monkeypatch.setenv("CAGEFORGE_NATIVE_DIR", str(directory))
    assert api.packaged_helpers().files == selected.files


def test_packaged_helpers_recheck_the_selected_files(
    helper_copy: tuple[Path, Path, bool], monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory, _, elevated = helper_copy
    if sys.platform == "linux":
        # Only a wheel includes the license alongside the managed files.
        license_file = cageforge.Cageforge.packaged_helpers().directory / "bubblewrap-COPYING"
        shutil.copy(license_file, directory)
    module = importlib.import_module("cageforge._cageforge")
    # Redirect resource lookup for this test only. Never patch the installed wheel.
    assert module.__file__
    monkeypatch.setattr(module, "__file__", str(directory.parent.parent / Path(module.__file__).name))
    monkeypatch.delenv("CAGEFORGE_NATIVE_DIR", raising=False)
    manager = cageforge.Cageforge.helpers()
    if elevated:
        _icacls(directory, "/setowner", "*S-1-5-32-544", "/T")
        # Only the packaged selection accepts Administrators ownership.
        with pytest.raises(cageforge.CageforgeInitializationError) as rejected:
            manager.directory(directory).resolve()
        assert rejected.value.code == "helper_unsafe_path"
        with monkeypatch.context() as override:
            override.setenv("CAGEFORGE_NATIVE_DIR", str(directory))
            with pytest.raises(cageforge.CageforgeInitializationError) as rejected:
                cageforge.Cageforge.packaged_helpers()
            assert rejected.value.code == "helper_unsafe_path"

    helpers = cageforge.Cageforge.packaged_helpers()
    assert helpers.directory == directory
    helpers.verify()
    manager.validate(helpers)

    def check_rejected(name: str, code: str, *, writable: bool = False) -> None:
        for verify in (
            cageforge.Cageforge.packaged_helpers,
            lambda: cageforge.Cageforge.builder().offline().build(),
            lambda: cageforge.Cageforge.builder().helpers(helpers).build(),
            helpers.verify,
            lambda: helpers.verified_bytes(name),
            lambda: manager.validate(helpers),
        ):
            with pytest.raises(cageforge.CageforgeInitializationError) as caught:
                verify()
            assert caught.value.code == code
            if writable:
                assert caught.value.diagnostic_json and caught.value.hint
                cause = json.loads(caught.value.diagnostic_json)["causes"][0]
                assert cause["code"] == "owner_directory_excess_access"
                if verify == cageforge.Cageforge.packaged_helpers:
                    assert ("umask" in caught.value.hint) == (sys.platform != "win32")

    for name, digest in helpers.files:
        original = helpers.verified_bytes(name)
        assert hashlib.sha256(original).hexdigest() == digest
        target = directory / name
        target.write_bytes(original + b"!")
        check_rejected(name, "helper_checksum_mismatch")
        target.write_bytes(original)

    name = helpers.files[0][0]
    target = directory / name
    link = directory.parent / "duplicate"
    link.hardlink_to(target)
    check_rejected(name, "helper_unsafe_path")
    link.unlink()
    helpers.verify()
    if sys.platform != "win32":
        target.rename(link)
        target.symlink_to(link)
        check_rejected(name, "helper_unsafe_path")
        target.unlink()
        link.rename(target)
        helpers.verify()
    for path in (target, directory):
        if sys.platform == "win32":
            # Grant Users only write-attributes on a disposable copy, never execute it.
            _icacls(path, "/grant", "*S-1-5-32-545:(WA)")
            check_rejected(name, "helper_unsafe_path", writable=True)
            _icacls(path, "/remove:g", "*S-1-5-32-545")
        else:
            path.chmod(0o775)
            cageforge.Cageforge.packaged_helpers().verify()
            with monkeypatch.context() as override:
                override.setenv("CAGEFORGE_NATIVE_DIR", str(directory))
                for inspect in (cageforge.Cageforge.packaged_helpers, cageforge.Cageforge.builder().build):
                    with pytest.raises(cageforge.CageforgeInitializationError) as denied:
                        inspect()
                    assert denied.value.code == "helper_unsafe_path"
            path.chmod(0o777)
            check_rejected(name, "helper_unsafe_path", writable=True)
            path.chmod(0o700)
        helpers.verify()


def test_scoped_launch_expiry_store_and_failed_consumption(tmp_path: Path) -> None:
    import time

    from cageforge import (
        Cageforge,
        CageforgePermissionError,
        PermissionApprover,
        PermissionMode,
        PermissionScope,
        PermissionStore,
        RuntimeContext,
        StdioMode,
    )

    host = PermissionApprover()
    profile = Cageforge.builder(RuntimeContext(tmp_path)).approval(
        PermissionMode.PREFLIGHT, persistence=cageforge.ApprovalPersistence.PERSISTENT
    )
    hidden = "private-argument-or-variable"
    argv = [sys.executable, "", hidden]
    with profile.build() as sandbox, PermissionStore(tmp_path / "host" / "store.json") as store:
        request = sandbox.command(argv).env("CF_PRIVATE", hidden).request().build()
        deadline = int(time.time()) + 120
        expiring = request.with_expiry(deadline)
        with pytest.raises(CageforgePermissionError):
            expiring.with_expiry(deadline + 1)
        with pytest.raises(CageforgePermissionError):
            request.with_expiry(1)
        grant = host.approve(expiring, PermissionScope.PERSISTENT)
        assert grant.expires_at() == deadline
        store.put(grant, expiring)
        assert hidden not in store.path().read_text(encoding="utf-8")
        cached = store.get(request)
        assert cached is not None and cached.expires_at() == deadline
        assert store.get(sandbox.command(argv).env("CF_PRIVATE", "changed").request().build()) is None
        assert store.get(sandbox.command(argv[:-1]).env("CF_PRIVATE", hidden).request().build()) is None
        assert store.revoke(request.grant_id()).value() == "revoked"
        assert store.get(request) is None
        incompatible = sandbox.command(argv).stdin(StdioMode.PIPE).request().build()
        bad = host.approve(incompatible, PermissionScope.LAUNCH)
        with pytest.raises(cageforge.CageforgeConfigurationError) as refused:
            incompatible.run(bad)
        assert refused.value.code == "command_incompatible_streams"
        with pytest.raises(CageforgePermissionError):
            bad.scope()
        with pytest.raises(cageforge.CageforgeStreamError):
            request.spawn(cached, diagnostic_log=tmp_path)
        with pytest.raises(CageforgePermissionError):
            cached.scope()


def test_managed_store_close_is_idempotent_during_reads(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    store = cageforge.PermissionStore(tmp_path / "store.json")

    def read() -> None:
        try:
            assert not store.list_page().entries
        except cageforge.CageforgePermissionError as exc:
            assert "closed" in str(exc)

    with ThreadPoolExecutor(max_workers=6) as pool:
        calls = [pool.submit(read) for _ in range(20)]
        store.close()
        store.close()
        for call in calls:
            call.result(timeout=10)
    with pytest.raises(cageforge.CageforgePermissionError):
        store.list_page()


def test_discover_installed_examples(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[4]
    manifest = subprocess.check_output(
        [sys.executable, "-I", str(root / "ci/bindings/python-examples.py"), "--discover"],
        cwd=tmp_path, text=True, timeout=30,
    )
    assert {"approve", "decline", "permissions"} <= set(json.loads(manifest))


@pytest.mark.parametrize(
    ("platform", "program"),
    [
        ("linux", PurePosixPath("/opt/app/probe")),
        ("darwin", PurePosixPath("/opt/app/probe")),
        ("win32", PureWindowsPath(r"C:\app\probe.exe")),
    ],
)
def test_native_fixture_uses_only_app_read_access(
    monkeypatch: pytest.MonkeyPatch, platform: str, program: PurePath
) -> None:
    root = Path(__file__).resolve().parents[4]
    settings = runpy.run_path(str(root / "ci/bindings/python-runtime.py"))["settings"]
    monkeypatch.setattr(sys, "platform", platform)
    profile = settings(program, "auto")
    assert f"program = {json.dumps(str(program))}" in profile
    assert 'paths = [{ path = "app", access = "read" }]' in profile
    assert "platforms.macos" not in profile


def test_qemu_report_requires_exact_native_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path(__file__).resolve().parents[4]
    script = runpy.run_path(str(root / "ci/bindings/python-examples.py"))
    revision = "c" * 40
    monkeypatch.setenv("CAGEFORGE_REVISION", revision)
    wheel = "cageforge-test-python-abi3-linux_x86_64.whl"
    data = {
        wheel: b"wheel",
        "revision": revision.encode(),
        "binding-process": b"binary",
        "run.py": (root / "ci/vm/suites/python/run.py").read_bytes(),
    }
    args = argparse.Namespace(archive=tmp_path / "payload.tar.gz", verify=tmp_path / "guest.log")
    with tarfile.open(args.archive, "w:gz") as archive:
        for name, content in data.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    cases = script["discover"]()
    report = script["report"](
        cases,
        "linux-x86_64",
        "linux",
        "abi3",
        wheel,
        hashlib.sha256(data[wheel]).hexdigest(),
        hashlib.sha256(data["binding-process"]).hexdigest(),
    )
    line = json.dumps(report, sort_keys=True) + "\n"
    args.verify.write_text(line, encoding="utf-8")
    assert script["verify"](args, cases) == report
    for text in ("", line + line):
        args.verify.write_text(text, encoding="utf-8")
        with pytest.raises(AssertionError, match="report count"):
            script["verify"](args, cases)
    invalid_fields: list[tuple[str, object]] = [
        ("revision", "b" * 40),
        ("backend", "acl"),
        ("sha256", "a" * 64),
        ("variant", "free_threaded"),
        ("examples", report["examples"][:-1]),
        ("documents", {}),
        ("runtime", []),
    ]
    for key, value in invalid_fields:
        changed = {**report, key: value}
        args.verify.write_text(json.dumps(changed, sort_keys=True), encoding="utf-8")
        with pytest.raises(AssertionError, match=f"linux-x86_64 {key}"):
            script["verify"](args, cases)


def test_mixed_changes_and_narrowing_preserve_restrictions(tmp_path: Path) -> None:
    from cageforge import (
        Access,
        Cageforge,
        DomainAccess,
        FilesystemOperation,
        PermissionMode,
        RuntimeContext,
    )

    app, reports = tmp_path / "app", tmp_path / "reports"
    app.mkdir()
    reports.mkdir()
    endpoint = "example.org:443"
    profile = (
        Cageforge.builder(RuntimeContext(tmp_path))
        .path(app, Access.READ_WRITE)
        .net(endpoint, DomainAccess.ALLOW)
        .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
    )
    if os.name == "nt":
        profile.windows_os_pipes().windows_os_sockets()
    with profile.build() as sandbox:
        request = (
            sandbox.command([sys.executable])
            .request()
            .path(app, Access.READ)
            .path(reports, Access.READ)
            .net(endpoint, DomainAccess.DENY)
            .net(endpoint, DomainAccess.DENY)
            .reason("  Review report  ")
            .build()
        )
        assert request.reason() == "Review report"
        write = (FilesystemOperation.WRITE, app)
        read = (FilesystemOperation.READ, app)
        extra = (FilesystemOperation.READ, reports)
        assert write in request.current().permissions.filesystem
        assert extra not in request.current().permissions.filesystem
        assert read in request.proposed().permissions.filesystem
        assert extra in request.proposed().permissions.filesystem
        assert write not in request.proposed().permissions.filesystem
        assert request.additional().filesystem == [extra]
        assert request.revoked().filesystem == [write]
        assert request.revoked().network == [endpoint]
        change, = request.changes().domains
        assert change.domain == endpoint
        assert change.before is DomainAccess.ALLOW and change.after is DomainAccess.DENY

        reduced = request.narrow([], [])
        assert not reduced.additional().filesystem
        assert reduced.revoked().filesystem == [write]
        assert reduced.revoked().network == [endpoint]
        assert extra not in reduced.proposed().permissions.filesystem
        assert request.additional().filesystem == [extra]
        with pytest.raises(cageforge.CageforgeEscalationError) as invalid:
            request.narrow([("execute", reports)], [])
        assert invalid.value.diagnostic_json
        assert json.loads(invalid.value.diagnostic_json) == {
            "schema_version": 1,
            "category": "permission",
            "code": "permission_invalid_capability",
            "severity": "error",
            "message": "The requested capability contains an invalid value.",
            "stage": "authorize",
            "operation": "validate_permission_request",
        }
        with pytest.raises(cageforge.CageforgePermissionError):
            request.narrow([(FilesystemOperation.WRITE, reports)], [])
        with pytest.raises(cageforge.CageforgePermissionError):
            sandbox.command([sys.executable]).request().path(app, Access.READ).path(
                app, Access.DENY
            ).build()


def test_independent_command_reuse_and_explicit_template(tmp_path: Path) -> None:
    from cageforge import (
        ApprovalPersistence,
        Cageforge,
        CageforgeConfigurationError,
        CommandRequest,
        EnvironmentBase,
        EnvironmentFilterAction,
        PermissionMode,
        PermissionScope,
        StdioMode,
        TimeoutMode,
    )

    argv = ["reader", "", "name with spaces", "строка"]
    base = CommandRequest(argv)
    argv[1] = "changed"
    assert base.argv[1] == ""
    assert base.working_directory is None and base.base is EnvironmentBase.CORE
    assert base.stdio == (StdioMode.NULL, StdioMode.PIPE, StdioMode.PIPE)
    assert base.timeout == (TimeoutMode.BACKEND_DEFAULT, None)
    secret = "private-runtime-value"
    fixed = (
        base.current_dir(tmp_path)
        .env("DEMO", secret)
        .env_remove("OLD")
        .env_filter("DEMO*", EnvironmentFilterAction.INCLUDE)
        .stdin(StdioMode.PIPE)
        .stdout(StdioMode.NULL)
        .stderr(StdioMode.INHERIT)
        .timeout_ms(324)
    )
    assert not base.overrides and not base.filters
    assert base.env("MODE", "one").env_remove("MODE").env("MODE", "two").overrides == [
        ("MODE", "two")
    ]
    assert fixed.base is EnvironmentBase.CORE
    assert fixed.filters == [("DEMO*", EnvironmentFilterAction.INCLUDE)]
    assert dict(fixed.overrides) == {"DEMO": secret, "OLD": None}
    assert secret not in repr(fixed)
    assert fixed.timeout_disabled().timeout == (TimeoutMode.DISABLED, None)
    assert fixed.timeout_backend_default().timeout == base.timeout
    for source in EnvironmentBase:
        assert CommandRequest(argv, environment_base=source).base is source
    for invalid in ([], [""], ["tool", "a\0b"]):
        with pytest.raises(CageforgeConfigurationError):
            CommandRequest(invalid)
    with pytest.raises(CageforgeConfigurationError):
        fixed.current_dir("../other")
    with pytest.raises(CageforgeConfigurationError):
        fixed.env("BAD=NAME", secret)
    with pytest.raises(TypeError):
        fixed.timeout_ms(True)
    with pytest.raises(ValueError):
        fixed.timeout_ms(0)
    with pytest.raises(OverflowError):
        fixed.timeout_ms(1 << 64)

    builder = Cageforge.builder(cageforge.RuntimeContext(tmp_path))
    with pytest.raises(TypeError):
        builder.approval(
            PermissionMode.PREFLIGHT,
            persistence=PermissionScope.LAUNCH,  # type: ignore[arg-type]
        )
    with builder.approval(
        PermissionMode.PREFLIGHT, persistence=ApprovalPersistence.LAUNCH
    ).build() as sandbox:
        with pytest.raises(CageforgeConfigurationError) as missing:
            sandbox.command([])
        assert missing.value.code == "command_empty_program"
        with pytest.raises(TypeError):
            sandbox.command("reader")
        # A PIPE explicitly set to its default still conflicts with status().
        for call in (
            sandbox.command(base.stdout(StdioMode.PIPE)).status,
            sandbox.command(base.stderr(StdioMode.PIPE)).status,
            sandbox.command(base.stdin(StdioMode.PIPE)).status,
            sandbox.command(base.stdout(StdioMode.NULL)).output,
            sandbox.command(base.stderr(StdioMode.NULL)).output,
            sandbox.command(base.stdin(StdioMode.INHERIT)).output,
        ):
            with pytest.raises(CageforgeConfigurationError) as incompatible:
                call()
            assert incompatible.value.code == "command_incompatible_streams"
        first = sandbox.command(fixed).request().build()
        second = sandbox.one_shot().command(fixed).timeout_ms(40).request().build()
        assert first.argv() == second.argv() == base.argv
        assert first.current_dir() == fixed.working_directory == tmp_path
        assert first.environment_base() is fixed.base
        assert first.environment_filters() == fixed.filters
        assert first.environment_overrides() == fixed.overrides
        assert first.timeout() == fixed.timeout == (TimeoutMode.LIMIT, 324)
        assert second.timeout() == (TimeoutMode.LIMIT, 40)
        assert first.stdio() == second.stdio() == fixed.stdio
        assert first.scopes() == [PermissionScope.LAUNCH]
        assert secret not in first.review_json()
        with pytest.raises(TypeError):
            cageforge.PermissionApprover().approve(
                first, ApprovalPersistence.LAUNCH  # type: ignore[call-overload]
            )


def test_native_paths_roundtrip_and_review_encoding(tmp_path: Path) -> None:
    from cageforge import (
        Access,
        Cageforge,
        CommandRequest,
        PermissionMode,
        RuntimeContext,
    )

    native = "\ud800" if os.name == "nt" else os.fsdecode(b"\xff")
    tool = "reader" + native
    argument = "native argument " + native
    command = CommandRequest([tool, argument]).current_dir(tmp_path / native)
    assert command.argv == [tool, argument] and command.working_directory == tmp_path / native
    path = tmp_path / native
    with pytest.raises(cageforge.CageforgeConfigurationError) as encoding:
        Cageforge.config_toml(system_paths=[path])
    assert encoding.value.code == "config_path_encoding"
    assert encoding.value.field == "filesystem.system"
    with pytest.raises(cageforge.CageforgeConfigurationError) as encoding:
        Cageforge.builder().path(path, Access.READ).build()
    assert encoding.value.code == "config_path_encoding"
    assert encoding.value.field == "filesystem.paths"
    assert encoding.value.diagnostic_json and str(tmp_path) not in encoding.value.diagnostic_json
    with (
        Cageforge.builder(RuntimeContext(tmp_path))
        .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
        .build() as sandbox
    ):
        # Approval identities are text. No fallback may replace native bytes.
        for target in (
            sandbox.command([tool, "secret"]).request(),
            sandbox.command(["reader"]).request().path(tmp_path / native, Access.READ),
        ):
            with pytest.raises(cageforge.CageforgeError) as failure:
                target.build()
            assert failure.value.code == "approval_path_encoding"
            assert failure.value.diagnostic_json and "secret" not in failure.value.diagnostic_json
        request = sandbox.command(["reader", argument]).request().build()
        assert request.argv() == ["reader", argument]
        with pytest.raises(cageforge.CageforgeError) as narrow:
            request.narrow([("read", tmp_path / native)], [])
        assert narrow.value.code == "approval_path_encoding"


def test_approval_timeout_is_independent_of_command_timeout(tmp_path: Path) -> None:
    import time

    builder = cageforge.Cageforge.builder(cageforge.RuntimeContext(tmp_path))
    builder.approval(cageforge.PermissionMode.PREFLIGHT, timeout_ms=1)
    with builder.build() as sandbox:
        command = cageforge.CommandRequest(["reader"]).timeout_ms(30_000)
        request = sandbox.command(command).request().build()
        time.sleep(0.01)
        with pytest.raises(cageforge.CageforgePermissionError) as expired:
            cageforge.PermissionApprover().approve(request, cageforge.PermissionScope.LAUNCH)
        assert expired.value.code == "preflight_approval_timeout"
        assert expired.value.category == "timeout"
        assert request.timeout() == (cageforge.TimeoutMode.LIMIT, 30_000)


def test_approval_rechecks_contents_before_accepting_a_grant(tmp_path: Path) -> None:
    # Use an ordinary file for review. No process is started.
    program = tmp_path / "review target"
    program.write_bytes(b"original")
    original = program.stat()
    builder = cageforge.Cageforge.builder(cageforge.RuntimeContext(tmp_path))
    with builder.approval(cageforge.PermissionMode.PREFLIGHT).build() as sandbox:
        description = cageforge.CommandRequest([str(program)])
        request = sandbox.command(description).request().build()
        program.write_bytes(b"modified")
        os.utime(program, ns=(original.st_atime_ns, original.st_mtime_ns))
        with pytest.raises(cageforge.CageforgePermissionError) as changed:
            cageforge.PermissionApprover().approve(request, cageforge.PermissionScope.LAUNCH)
        assert changed.value.code == "approval_target_changed"


def test_cancellation_with_the_only_executor_worker_waiting() -> None:
    async def cancel() -> None:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        ready = asyncio.Event()
        stop = threading.Event()
        loop_thread = threading.get_ident()

        def wait() -> None:
            loop.call_soon_threadsafe(ready.set)
            stop.wait(15)

        def kill() -> None:
            assert threading.get_ident() != loop_thread
            stop.set()

        child = Mock(spec=cageforge.SandboxProcess)
        child.wait.side_effect = wait
        child.kill.side_effect = kill
        task = asyncio.create_task(cageforge.wait_for_async(child))
        try:
            await asyncio.wait_for(ready.wait(), timeout=5)
            task.cancel()
            done, _ = await asyncio.wait({task}, timeout=5)
            assert task in done and task.cancelled()
            assert stop.is_set()
            child.kill.assert_called_once_with()
        finally:
            stop.set()

    asyncio.run(cancel())


def test_profile_grant_identity_and_metadata(tmp_path: Path) -> None:
    from cageforge import Cageforge, GrantId, PermissionApprover, PermissionScope

    text = Cageforge.config_toml(paths=[(tmp_path, "read")])
    expected = hashlib.sha256(text.encode()).hexdigest()
    manifest = "a" * 64
    request = Cageforge.permission_request(text, manifest_digest=manifest)
    grant = PermissionApprover().approve(request, PermissionScope.PERSISTENT)
    key = request.grant_id()
    assert request.manifest_digest() == manifest and request.config_digest() == expected
    assert request.architecture() == json.loads(request.json())["architecture"]
    assert key == request.grant_id() == GrantId.from_hex(key.hex().upper())
    assert len({key, request.grant_id()}) == 1
    assert {key: 1}[GrantId.from_hex(key.hex())] == 1
    assert grant.issued_at() > 0 and grant.is_valid_at(grant.issued_at())
    assert grant.expires_at() is None and grant.matches(request)
    assert not grant.matches(Cageforge.permission_request(text, manifest_digest="b" * 64))
    custom = Cageforge.permission_request(text, config_digest="c" * 64)
    assert custom.config_digest() == "c" * 64 and custom.grant_id() != key
    assert (cageforge.FilesystemOperation.READ, tmp_path) in grant.approved().filesystem
    with pytest.raises(TypeError):
        grant.is_valid_at(True)
    with pytest.raises(OverflowError):
        grant.is_valid_at(-1)

    file = tmp_path / "review.toml"
    for separator in ("\n", "\r\n", "\r"):
        source = text.replace("\n", separator)
        file.write_bytes(source.encode())
        Cageforge.check_toml(source)
        Cageforge.check_toml_file(file)
        current = Cageforge.permission_request(source, manifest_digest=manifest)
        assert current.grant_id() == key and grant.matches(current)
        assert current.config_digest() == expected
    request.close()
    with pytest.raises(cageforge.CageforgePermissionError):
        grant.matches(request)
    grant.close()
    with pytest.raises(cageforge.CageforgePermissionError):
        grant.approved()


def test_empty_ceiling_paths_differ_from_an_omitted_limit(tmp_path: Path) -> None:
    from cageforge import Access, Cageforge, PolicyCeiling, SystemPaths

    text = Cageforge.config_toml(paths=[(tmp_path, "read")])
    omitted = PolicyCeiling.builder().offline().build()
    assert not omitted.layers[0].source.filesystem
    allowed = Cageforge.permission_request(text, ceiling=omitted)
    assert "read" in {access for access, path in allowed.filesystem() if Path(path) == tmp_path}

    for ceiling in (
        PolicyCeiling.builder().paths([], Access.READ).build(),
        PolicyCeiling.builder().paths([], Access.READ).offline().build(),
        PolicyCeiling.builder().offline().paths([], Access.READ_WRITE).build(),
    ):
        assert ceiling.layers[0].source.filesystem and not ceiling.layers[0].paths
        limited = Cageforge.permission_request(text, ceiling=ceiling)
        assert {access for access, path in limited.filesystem() if Path(path) == tmp_path} == {"deny"}

    builder = PolicyCeiling.builder().system(SystemPaths.MINIMAL).system_paths([tmp_path])
    assert ("absolute", tmp_path, Access.READ) in builder.build().layers[0].paths
    latest = builder.system(SystemPaths.STANDARD).build().layers[0]
    assert latest.system is SystemPaths.STANDARD and not latest.paths


def test_builder_defaults_and_review_of_owner_limits(tmp_path: Path) -> None:
    from cageforge import (
        Cageforge,
        DomainAccess,
        NetworkMode,
        NetworkRoute,
        PermissionMode,
        PolicyCeiling,
        RuntimeContext,
        SystemPaths,
    )

    endpoint = "example.org:443"
    context = RuntimeContext(tmp_path)
    for mixed in (
        PolicyCeiling.builder().net(endpoint, DomainAccess.ALLOW).offline(),
        PolicyCeiling.builder().offline().net(endpoint, DomainAccess.ALLOW),
    ):
        with pytest.raises(cageforge.CageforgeConfigurationError):
            mixed.build()

    child_dir = tmp_path / "work"
    child_dir.mkdir()
    builder = (
        Cageforge.builder(context)
        .current_dir(child_dir)
        .env("MODE", "old")
        .env("MODE", "default")
        .system(SystemPaths.MINIMAL)
        .system_paths([tmp_path])
        .net(endpoint, DomainAccess.ALLOW)
        .offline()
        .approval(PermissionMode.PREFLIGHT)
    )
    with builder.build() as offline:
        assert offline.network_route is NetworkRoute.OFFLINE
    builder.system(SystemPaths.STANDARD).net(endpoint, DomainAccess.ALLOW)
    with builder.build() as unrestricted:
        assert unrestricted.network_route is NetworkRoute.PROXY
        command = unrestricted.command(["reader"]).request().build()
        assert command.current_dir() == child_dir
        assert dict(command.environment_overrides())["MODE"] == "default"
        edited = unrestricted.command(["reader"]).env("MODE", "child").request().build()
        assert dict(edited.environment_overrides())["MODE"] == "child"

    with builder.ceiling(PolicyCeiling.builder().offline().build()).build() as sandbox:
        review = sandbox.command(["reader"]).request().build().current()
        assert review.requested_network_mode is NetworkMode.ENABLED
        assert (endpoint, DomainAccess.ALLOW) in review.requested_domains
        assert sandbox.network_route is review.route is NetworkRoute.OFFLINE
        assert not review.permissions.network
