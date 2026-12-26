"""Binding-level contract checks that do not compare language surfaces."""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import cageforge
import pytest


def test_package_exports_the_public_extension_api() -> None:
    extension = importlib.import_module("cageforge._cageforge")
    public = {name for name in vars(extension) if not name.startswith("_")}
    exports = set(cageforge.__all__)
    assert public <= exports
    assert exports <= vars(cageforge).keys()
    assert len(exports) == len(cageforge.__all__)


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
        assert once.scope() == "launch"

        reviewed = sandbox.command([sys.executable]).request().build()
        assert reviewed.can_remember()
        grant = host.approve(reviewed, cageforge.PermissionScope.PERSISTENT)
        assert grant.scope() == "persistent"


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
    if cageforge.WindowsSetup.is_supported():
        return
    for backend in ("auto", "mxc", "acl", "both"):
        with pytest.raises(cageforge.UnsupportedPlatformError):
            cageforge.WindowsSetup.install(backend=backend)
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.status()
    for requested in ("auto", "acl", "mxc"):
        with pytest.raises(cageforge.UnsupportedPlatformError):
            cageforge.WindowsSetup.status(backend=requested, uses_proxy=True)
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.stats()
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
    with pytest.raises(cageforge.CageforgeWindowsSetupError) as caught:
        cageforge.WindowsSetup.verify()
    with pytest.raises(cageforge.CageforgeInitializationError) as init:
        cageforge.Cageforge.from_toml(
            'default_profile = "smoke"\n[profiles.smoke.platforms.windows]\nbackend = "acl"\n'
        )
    for error in (caught.value, init.value):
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
