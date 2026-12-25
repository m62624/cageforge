"""Portable configuration and diagnostic checks shared by every native target."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cageforge import (
    Cageforge,
    CageforgeConfigurationError,
    CageforgeInvalidPageSizeError,
    CageforgePermissionError,
    PermissionStore,
    RuntimeContext,
)

CONFIG = """
default_profile = "read-only"

[profiles.read-only]

[profiles.read-only.filesystem]
mode = "restricted"
rules = [{ target = "runtime", access = "read" }]

[profiles.read-only.network]
mode = "disabled"
"""


def test_profile_resolution_and_composition() -> None:
    assert Cageforge.profile_names(CONFIG) == ["read-only"]
    Cageforge.check_toml(CONFIG, context=RuntimeContext(Path.cwd()))


def test_configuration_failures_are_structured() -> None:
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.profile_names("not valid = [")
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    report = json.loads(diagnostic_json)
    assert report["schema_version"] == 1
    assert report["category"] == "configuration"
    assert report["stage"] == "config_load"
    assert report["code"] == caught.value.code == "invalid_toml"
    assert report["location"]["line"] == caught.value.line
    assert report["location"]["column"] == caught.value.column
    assert report["source_excerpt"]["marker_column"] == caught.value.column
    assert report["source_excerpt"]["redacted"]
    with pytest.raises(CageforgeConfigurationError):
        RuntimeContext(Path("relative"))


def test_configuration_suggestion_does_not_expose_unknown_key_or_value() -> None:
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.profile_names('[profiles.demo]\nworkspce_roots = { "private-path" = true }')
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    assert json.loads(diagnostic_json)["suggestion"] == "workspace_roots"
    assert "workspce_roots" not in diagnostic_json
    assert "private-path" not in diagnostic_json


def test_permission_store_report_without_toml(tmp_path: Path) -> None:
    with (
        PermissionStore.open(tmp_path / "permissions.json") as store,
        pytest.raises(CageforgeInvalidPageSizeError) as caught,
    ):
        store.list_page(page_size=0)
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    report = json.loads(diagnostic_json)
    assert report == {
        "schema_version": 1,
        "category": "permission",
        "code": "permission_store_invalid_page_size",
        "severity": "error",
        "message": "The requested page size is outside the supported range.",
        "stage": "authorize",
        "operation": "list_permission_grants",
    }


def test_preflight_identity_report_is_preserved() -> None:
    with pytest.raises(CageforgePermissionError) as caught:
        Cageforge.permission_request(CONFIG, context=RuntimeContext(Path.cwd()), tool_id="")
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    assert json.loads(diagnostic_json) == {
        "schema_version": 1,
        "category": "permission",
        "code": "permission_invalid_identity",
        "severity": "error",
        "message": "A permission request identity field is invalid.",
        "stage": "authorize",
        "operation": "validate_permission_request",
    }


@pytest.mark.parametrize("name", ["standard", "minimal", "workspace", "build", "standard-online", "workspace-online"])
def test_preset_export(name: str) -> None:
    source = Cageforge.preset_toml(name, windows_backend="mxc", windows_os_pipes=True)
    assert name in Cageforge.profile_names(source)
    assert 'backend = "mxc"' in source
    Cageforge.check_toml(source)


def test_workspace_grant_rejects_a_filesystem_root(tmp_path: Path) -> None:
    context = RuntimeContext(Path(tmp_path.anchor))
    Cageforge.check_toml(Cageforge.preset_toml("minimal"), context=context)
    for preset in ("standard", "workspace"):
        with pytest.raises(CageforgeConfigurationError) as caught:
            Cageforge.check_toml(Cageforge.preset_toml(preset), context=context)
        assert caught.value.code == "workspace_at_filesystem_root"
        assert caught.value.field == "workspace_roots"


def test_preset_rejects_unknown_names() -> None:
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.preset_toml("read-only")
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.preset_toml(windows_backend="unknown")


@pytest.mark.parametrize("access", ["standard", "minimal", "custom"])
def test_preset_runtime_options(access: str, tmp_path: Path) -> None:
    paths = [tmp_path / "tools #1", tmp_path / "tools [2]"]
    source = Cageforge.preset_toml(
        "standard-online", system_access=access, system_paths=paths, windows_backend="acl"
    )
    assert f'system_access = "{access}"' in source
    assert 'backend = "acl"' in source
    assert "tools #1" in source and "tools [2]" in source
    Cageforge.check_toml(source)


def test_preset_options_validate_paths_before_opening_a_runtime() -> None:
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.preset_toml(system_access="unknown")
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.from_preset(system_paths=["relative"])
    assert caught.value.diagnostic_json is not None
    assert "system_paths" in caught.value.diagnostic_json
