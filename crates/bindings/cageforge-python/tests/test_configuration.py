"""Pure configuration checks shared by every native target."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cageforge import Cageforge, CageforgeConfigurationError, RuntimeContext

CONFIG = """
default_profile = "read-only"

[profiles.read-only]

[profiles.read-only.filesystem]
mode = "restricted"
rules = [{ target = "minimal", access = "read" }]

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
