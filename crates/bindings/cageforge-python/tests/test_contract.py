"""Binding-level contract checks that do not compare language surfaces."""

from __future__ import annotations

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
    import os

    private = cageforge.OwnerDirectoryPolicy.EXCLUSIVE_ACCESS
    write = cageforge.OwnerDirectoryPolicy.EXCLUSIVE_WRITE
    assert issubclass(cageforge.CageforgeOwnerDirectoryError, cageforge.CageforgePermissionError)
    with pytest.raises(cageforge.CageforgeOwnerDirectoryError):
        cageforge.verify_owner_directory("relative", private)
    ordinary = tmp_path / "file"
    ordinary.touch()
    with pytest.raises(cageforge.CageforgeOwnerDirectoryError):
        cageforge.verify_owner_directory(ordinary, write)
    if os.name == "posix":
        tmp_path.chmod(0o700)
        cageforge.verify_owner_directory(tmp_path, private)
        tmp_path.chmod(0o750)
        cageforge.verify_owner_directory(tmp_path, write)
        with pytest.raises(cageforge.CageforgeOwnerDirectoryError):
            cageforge.verify_owner_directory(tmp_path, private)
