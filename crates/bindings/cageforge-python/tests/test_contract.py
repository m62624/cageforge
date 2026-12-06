"""Binding-level contract checks that do not compare language surfaces."""

from __future__ import annotations

import json
import os
from pathlib import Path

import cageforge
import pytest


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


def test_native_target_is_a_platform_architecture_pair() -> None:
    target = cageforge.native_target()
    assert target == cageforge.Cageforge.native_target()
    assert target.count("-") == 1


def test_windows_setup_matches_native_platform_behavior() -> None:
    if cageforge.WindowsSetup.is_supported():
        return
    with pytest.raises(cageforge.UnsupportedPlatformError):
        cageforge.WindowsSetup.status()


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


def test_windows_setup_missing_report_from_read_only_verification() -> None:
    if not cageforge.WindowsSetup.is_supported():
        pytest.skip("Windows setup verification requires Windows")
    state = cageforge.WindowsSetup.status()
    if os.environ.get("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") == "1":
        assert state == "missing", "the fresh CI runner must start without Cageforge setup"
    elif state != "missing":
        pytest.skip("existing setup is not modified for a diagnostic test")

    # Verify is read-only. Do not remove an existing setup to create an error.
    with pytest.raises(cageforge.CageforgeWindowsSetupError) as caught:
        cageforge.WindowsSetup.verify()
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    assert json.loads(diagnostic_json) == {
        "schema_version": 1,
        "category": "setup",
        "code": "windows_setup_missing",
        "severity": "error",
        "message": "The required Windows setup is missing.",
        "stage": "prepare",
        "platform": "windows",
        "operation": "verify_setup",
        "decision_source": "unknown",
    }
    assert "[windows_setup_missing]" in str(caught.value)


def test_missing_preflight_grant_report_does_not_infer_owner_denial(tmp_path: Path) -> None:
    minimal = tmp_path / "minimal"
    minimal.mkdir()
    context = cageforge.RuntimeContext(tmp_path, minimal)
    toml = """
    default_profile = "smoke"
    [profiles.smoke]
    workspace_roots = { "." = true }
    [profiles.smoke.command]
    program = "ordinary-missing-program"
    [profiles.smoke.approval]
    mode = "preflight"
    [profiles.smoke.filesystem]
    mode = "restricted"
    rules = [{ target = "minimal", access = "read" }]
    [profiles.smoke.network]
    mode = "disabled"
    """
    with pytest.raises(cageforge.CageforgePermissionError) as caught:
        cageforge.Cageforge.from_toml(toml, context=context)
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
    workspace_roots = { "." = true }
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
