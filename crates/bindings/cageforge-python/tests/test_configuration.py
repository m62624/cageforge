"""Portable configuration and diagnostic checks shared by every native target."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cageforge import (
    Access,
    Cageforge,
    CageforgeConfigurationError,
    CageforgeInvalidPageSizeError,
    CageforgePermissionError,
    PermissionStore,
    RuntimeContext,
    SystemPaths,
    Temp,
)

CONFIG_CRATE = Path(__file__).resolve().parents[3] / "cageforge-config"
EXAMPLES = CONFIG_CRATE / "examples"

CONFIG = """
default_profile = "read-only"

[profiles.read-only]

[profiles.read-only.filesystem]
mode = "restricted"
system = "standard"

[profiles.read-only.network]
mode = "disabled"
"""


def test_text_options_accept_one_known_value() -> None:
    assert Access("read-write") is Access.READ_WRITE
    assert SystemPaths("standard") is SystemPaths.STANDARD
    assert Temp("private") is Temp.PRIVATE
    for option in (Access, SystemPaths, Temp):
        with pytest.raises(ValueError):
            option("unknown")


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
        Cageforge.profile_names('[profiles.demo.filesystem]\npahts = { "private-path" = true }')
    diagnostic_json = caught.value.diagnostic_json
    assert diagnostic_json is not None
    assert json.loads(diagnostic_json)["suggestion"] == "paths"
    assert "pahts" not in diagnostic_json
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


@pytest.mark.parametrize("name", Cageforge.template_names())
def test_template_export(name: str, tmp_path: Path) -> None:
    source = Cageforge.template_toml(name)
    assert source.encode("utf-8") == (CONFIG_CRATE / "templates" / f"{name}.toml").read_bytes()
    assert Cageforge.profile_names(source) == [name]
    assert Cageforge.profile_description(source)
    for directory in ("out", "src", "reports"):
        (tmp_path / directory).mkdir()
    Cageforge.check_toml(source, context=RuntimeContext(tmp_path))
    profile = tmp_path / "sandbox.toml"
    profile.write_bytes(source.encode("utf-8"))
    Cageforge.check_toml_file(profile, name)


@pytest.mark.parametrize("name", ["development", "build", "direct", "proxy", "unknown", "Read-Only"])
def test_unknown_template(name: str) -> None:
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.template_toml(name)


def test_profile_description_selection() -> None:
    text = "я" * 160
    source = Cageforge.config_toml(description=text) + '\n[profiles.other]\ndescription = "Other"\n'
    assert Cageforge.profile_description(source) == text
    assert Cageforge.profile_description(source, "other") == "Other"
    assert Cageforge.profile_description(Cageforge.config_toml()) is None
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.config_toml(description=text + "x")
    assert caught.value.field == "description"
    with pytest.raises(CageforgeConfigurationError) as missing:
        Cageforge.profile_description("[profiles.only]")
    assert missing.value.code == "missing_default_profile"


def test_no_implicit_workspace_and_explicit_root_refused(tmp_path: Path) -> None:
    context = RuntimeContext(Path(tmp_path.anchor))
    for system in SystemPaths:
        Cageforge.check_toml(Cageforge.config_toml(system=system), context=context)
    for access in [Access.READ, Access.READ_WRITE]:
        with pytest.raises(CageforgeConfigurationError) as caught:
            Cageforge.check_toml(Cageforge.config_toml(paths=[(".", access)]), context=context)
        assert caught.value.code == "filesystem_root_grant"
        assert caught.value.field == "filesystem.paths"


def test_invalid_options() -> None:
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.config_toml(windows_backend="unknown")
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.config_toml(system="unknown")
    with pytest.raises(CageforgeConfigurationError):
        Cageforge.config_toml(system="standard", system_paths=[])
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.config_toml(system_paths=["relative"])
    assert caught.value.field == "filesystem.system"


def test_literal_paths_temp_and_read_only_system(tmp_path: Path) -> None:
    paths = [tmp_path / "tools #1", tmp_path / "tools [2]"]
    source = Cageforge.config_toml(
        system_paths=paths, windows_backend="acl", temp=Temp.PRIVATE,
        paths=[("src",Access.READ_WRITE),("src/secrets",Access.DENY),("lib, sdk",Access.READ)],
    )
    assert 'backend = "acl"' in source and 'temp = "private"' in source
    assert "tools #1" in source and "tools [2]" in source
    assert "lib, sdk" in source and "src/secrets" in source
    Cageforge.check_toml(source, context=RuntimeContext())
    conflict = Cageforge.config_toml(
        system_paths=paths, paths=[(tmp_path,Access.READ_WRITE)]
    )
    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.check_toml(conflict)
    assert caught.value.code == "system_path_write"


@pytest.mark.parametrize(
    ("document", "profiles"),
    [
        ("permission-ceiling", ["agent"]),
        ("permission-ceiling-shared", ["reader", "review", "writer"]),
        ("network-deny", ["client"]),
        ("command-options", ["search"]),
        ("environment-limits", ["app"]),
    ],
)
def test_shared_profiles_as_files_and_strings(
    tmp_path: Path, document: str, profiles: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project with spaces"
    project.mkdir()
    for folder in ("app", "reports", "app/private", "private"):
        (project / folder).mkdir()
    profile = project / f"{document}.toml"
    profile.write_bytes((EXAMPLES / profile.name).read_bytes())
    text = profile.read_text(encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert Cageforge.profile_names(text) == profiles
    context = RuntimeContext(project)
    for name in [None, *profiles]:
        Cageforge.check_toml(text, name, context)
        Cageforge.check_toml_file(profile, name)
        Cageforge.check_toml_file(profile.relative_to(tmp_path), name, context)
    assert Cageforge.profile_description(text) == Cageforge.profile_description(text, profiles[0])
    if document == "permission-ceiling-shared":
        for name, expected in [("reader", "read"), ("review", "read"), ("writer", "write")]:
            request = Cageforge.permission_request(text, name, context)
            rights = {(operation, Path(path)) for operation, path in request.filesystem()}
            assert (expected, project / "app") in rights
            assert ("deny", project / "app/private") in rights
            if expected == "read":
                assert ("write", project / "app") not in rights
    with pytest.raises(CageforgeConfigurationError) as unknown:
        Cageforge.check_toml_file(profile, "missing")
    assert unknown.value.config_path == str(profile)


def test_owner_layers_and_independent_restrictions(tmp_path: Path) -> None:
    from cageforge import (
        CommandRequest,
        DomainAccess,
        EnvironmentBase,
        EnvironmentFilterAction,
        FilesystemMode,
        LocalNetworkAccess,
        NetworkMode,
        PermissionMode,
        PolicyCeiling,
        UnixSocketMode,
        WindowsNamedPipeMode,
    )

    project = tmp_path / "project"
    project.mkdir()
    context = RuntimeContext(tmp_path)
    owner = """
    [ceilings.files.filesystem]
    system = "minimal"
    temp = "disabled"
    paths = [{path = "project", access = "read"}]
    [ceilings.files.environment]
    inherit = "core"
    filters = { "SECRET*" = "exclude" }
    remove = ["DEMO_PRIVATE"]
    [ceilings.network.network]
    mode = "enabled"
    domain_mode = "restricted"
    domains = [{pattern = "example.org:443", access = "allow"}]
    """
    file = tmp_path / "limits.toml"
    file.write_text(owner, encoding="utf-8")
    files = PolicyCeiling.from_toml_file(file, "files")
    network = PolicyCeiling.from_toml(owner, "network", context)
    combined = files.intersect(network)
    assert combined.workspace_roots is None
    first, second = combined.layers
    assert first.source.name == "files" and first.source.base_directory == tmp_path
    assert first.source.filesystem and first.source.environment
    assert not first.source.network and not first.source.local_ipc
    assert first.system is SystemPaths.MINIMAL and first.temp is Temp.DISABLED
    assert first.filesystem_mode is FilesystemMode.RESTRICTED
    assert ("absolute", project, Access.READ) in first.paths
    assert first.glob_scan_max_depth is None
    assert first.environment_base is EnvironmentBase.CORE
    assert first.environment_filters == [("SECRET*", EnvironmentFilterAction.EXCLUDE)]
    assert first.removed_variables == ["DEMO_PRIVATE"]
    assert "DEMO_PRIVATE" not in repr(first)
    assert second.source.name == "network"
    assert second.source.network and not second.source.filesystem
    assert second.network_mode is NetworkMode.ENABLED
    assert second.domains == [("example.org:443", DomainAccess.ALLOW)]
    assert second.local_network_access is LocalNetworkAccess.DENY
    assert not second.unix_sockets
    assert isinstance(second.unix_socket_mode, UnixSocketMode)
    assert isinstance(second.windows_named_pipe_mode, WindowsNamedPipeMode)
    combined.layers.clear()
    first.paths.clear()
    assert combined.layers[0].paths and len(files.layers) == len(network.layers) == 1
    with pytest.raises(AttributeError):
        setattr(first, "source", second.source)  # noqa: B010

    builder = (
        Cageforge.builder(context)
        .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
        .path(project, Access.READ)
        .system(SystemPaths.MINIMAL)
        .ceiling(files)
        .ceiling(network)
    )
    with builder.build() as sandbox, builder.build() as sibling:
        del builder, files, network
        for runtime in (sandbox, sibling):
            assert [c["name"] for c in json.loads(runtime.explain())["ceilings"]] == [
                "files", "network"
            ]
            command = CommandRequest(["reader"])
            with pytest.raises(CageforgePermissionError, match="approval_ceiling_exceeded"):
                runtime.command(command).request().path(project, Access.READ_WRITE).build()
            with pytest.raises(CageforgePermissionError, match="approval_ceiling_exceeded"):
                runtime.command(command).request().net("other.org:443", DomainAccess.ALLOW).build()
            approved = runtime.command(command).request().net("example.org:443", DomainAccess.ALLOW)
            assert approved.build().additional().network
    assert combined.layers[1].source.name == "network"


def test_cidr_review_keeps_the_original_request_and_the_delta(tmp_path: Path) -> None:
    from cageforge import DomainAccess, PermissionMode, PolicyCeiling

    context = RuntimeContext(tmp_path)
    allow = DomainAccess.ALLOW
    subnet = "192.168.0.0/24:443"
    v6 = "[fd12:3456::/48]:8000-8099"
    owner = PolicyCeiling.builder(context).net(subnet, allow).net(v6, allow).build()
    builder = (
        Cageforge.builder(context)
        .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
        .net("192.168.0.0/25:443", allow)
        .ceiling(owner)
    )
    with builder.build() as sandbox:
        request = sandbox.command(["client"]).request().net(subnet, allow).build()
        assert request.additional().network == ["192.168.0.128/25:443"]
        assert json.loads(request.review_json())["network_request"] == [
            {"domain": subnet, "access": "Allow"}
        ]
        ipv6 = sandbox.command(["client"]).request().net("[FD12:3456:0::/48]:8000-8099", allow).build()
        assert ipv6.additional().network == [v6]
        with pytest.raises(CageforgePermissionError) as denied:
            sandbox.command(["client"]).request().net("192.168.0.0/16:443", allow).build()
        assert denied.value.code == "approval_ceiling_exceeded"
        with pytest.raises(CageforgeConfigurationError) as invalid:
            sandbox.command(["client"]).request().net("192.168.0.17/28:443", allow).build()
        assert invalid.value.code == "policy_cidr_host_bits"


def test_ceiling_declarations_preserve_custom_paths_and_ipc(tmp_path: Path) -> None:
    from cageforge import PolicyCeiling, UnixSocketMode, WindowsNamedPipeMode

    layer, = PolicyCeiling.builder().system_paths([tmp_path]).build().layers
    assert layer.system is None
    assert layer.paths == [("absolute", tmp_path, Access.READ)]

    pipes, = PolicyCeiling.builder().offline().windows_os_pipes().build().layers
    sockets, = PolicyCeiling.builder().offline().windows_os_sockets().build().layers
    assert pipes.source.local_ipc and sockets.source.local_ipc
    assert pipes.windows_named_pipe_mode is WindowsNamedPipeMode.OS_POLICY
    assert pipes.unix_socket_mode is UnixSocketMode.DISABLED
    assert sockets.windows_named_pipe_mode is WindowsNamedPipeMode.STRICT
    assert sockets.unix_socket_mode is UnixSocketMode.ENABLED


def test_ceiling_overlay_stays_separate() -> None:
    import sys

    from cageforge import EnvironmentFilterAction, PolicyCeiling

    layers = PolicyCeiling.from_toml_file(EXAMPLES / "ceiling-platforms.toml", "audit").layers
    assert layers[0].source.name == "audit"
    assert layers[0].source.local_ipc
    if sys.platform == "linux":
        assert len(layers) == 2
        overlay = layers[1]
        assert overlay.source.name == "audit.platforms.linux"
        assert overlay.glob_scan_max_depth == 3
        assert Path(".cache") in overlay.protected_relative_paths
        assert overlay.environment_filters == [("DEMO_SECRET*", EnvironmentFilterAction.EXCLUDE)]
    else:
        assert len(layers) == 1
