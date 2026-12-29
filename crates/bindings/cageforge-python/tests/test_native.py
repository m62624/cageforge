"""Native Python consumer smoke tests run on the same target matrix as Java."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cageforge import (
    Access,
    Cageforge,
    CageforgeConfigurationError,
    CageforgeError,
    CageforgeInvalidCursorError,
    CageforgeInvalidGrantIdError,
    CageforgeLaunchError,
    CageforgePermissionError,
    CageforgeProcessError,
    CageforgeStorePathError,
    CageforgeStreamError,
    CageforgeWindowsSetupError,
    CommandRequest,
    GrantPageCursor,
    NetworkLimits,
    NetworkLimitsChange,
    NetworkRoute,
    NetworkUsage,
    OneShot,
    PermissionApprover,
    PermissionMode,
    PermissionScope,
    PermissionStore,
    PolicyCeiling,
    RevokeResult,
    RuntimeContext,
    SandboxProcess,
    Session,
    StdioMode,
    Temp,
    WindowsBackend,
    WindowsMaintenanceSettings,
    WindowsMaintenanceStatus,
    WindowsProject,
    WindowsPruneReport,
    WindowsSetup,
    WindowsSetupStats,
    WindowsUninstallReport,
    wait_for_async,
)

ROOT = Path(__file__).resolve().parents[4]


def smoke_config() -> Path:
    if sys.platform == "win32":
        return ROOT / "crates/cageforge-config/examples/runnable/windows/smoke.toml"
    if sys.platform == "darwin":
        return ROOT / "crates/cageforge-config/examples/runnable/macos/smoke.toml"
    return ROOT / "crates/cageforge-config/examples/runnable/linux/smoke.toml"


def smoke_toml() -> str:
    """Read TOML bytes without newline normalization on Windows."""
    return smoke_config().read_bytes().decode("utf-8")


def local_ipc_toml() -> str:
    source = smoke_toml()
    if sys.platform == "win32":
        value = "named_pipes = ['\\\\.\\pipe\\cageforge-test']"
        return source.replace('windows_named_pipe_mode = "os_policy"', value)
    overlay = "macos" if sys.platform == "darwin" else "linux"
    value = 'unix_sockets = ["/tmp/cageforge-test.sock"]'
    return f"{source}\n[profiles.smoke.platforms.{overlay}.local_ipc]\n{value}\n"


def toml_for_argv(argv: list[str]) -> str:
    source = smoke_toml()
    prefix, separator, _command = source.partition("[profiles.smoke.command]")
    assert separator
    return (
        prefix
        + separator
        + "\nprogram = "
        + json.dumps(argv[0])
        + "\nargs = "
        + json.dumps(argv[1:])
        + "\n"
    )


def require_linux_guest() -> None:
    if sys.platform == "linux" and not os.environ.get("CAGEFORGE_PYTHON_NATIVE_SMOKE"):
        pytest.skip("Linux native consumer runs in the dedicated QEMU guest")


@pytest.fixture(scope="module", autouse=True)
def remove_test_installation(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    # Only the dedicated Windows consumer runner starts with no setup.
    if sys.platform != "win32" or os.environ.get("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") != "1":
        yield
        return
    assert WindowsSetup.status().state == "missing"
    yield
    if WindowsSetup.status().state == "missing":
        return
    # Keep real references alive through uninstall, as a traceback can do.
    # Neither a closed session nor a spent OneShot may still pin the runner.
    project = tmp_path_factory.mktemp("retained")
    host = PermissionApprover()
    with Cageforge.from_toml(smoke_toml(), context=runtime_context(project)) as runtime:
        session = runtime.start()
        failed = runtime.command().request().build()
        retry_grant = host.approve(failed, PermissionScope.LAUNCH)
        with pytest.raises(CageforgeStreamError):
            failed.spawn(host.approve(failed, PermissionScope.LAUNCH), diagnostic_log=project)
        review = session.command().request().build()
        cmd = runtime.one_shot().command()
        original = cmd.request().build()
        timed = original.with_expiry(int(time.time()) + 60)
        grant = host.approve(timed, PermissionScope.LAUNCH)
        alias = host.approve(original, PermissionScope.LAUNCH)
    with session:
        review.check()
    with pytest.raises(CageforgeError):
        review.check()
    with timed.spawn(grant) as child:
        assert child.wait().exit_code == 0
    for spent, decision in ((failed, retry_grant), (original, alias)):
        with pytest.raises(CageforgePermissionError, match="approval_grant_used"):
            spent.spawn(decision)
    objects = WindowsSetup.stats().objects
    preview = WindowsSetup.prune_recovery(dry_run=True)
    assert preview.restored == 0 and preview.unresolved == 0
    assert WindowsSetup.prune_recovery().unresolved == 0
    assert WindowsSetup.status().state == "ready"
    assert WindowsSetup.stats().objects == objects
    report = WindowsSetup.uninstall()
    assert review.argv() == original.argv() == timed.argv()
    assert isinstance(report, WindowsUninstallReport)
    assert report.restored >= 0 and report.unresolved >= 0
    assert report.restored + report.unresolved >= objects
    assert WindowsSetup.status().state == "missing"
    pending = WindowsSetup.prune_recovery(discard=True, dry_run=True)
    assert pending.restored == 0 and pending.unresolved == report.unresolved
    retry = WindowsSetup.prune_recovery()
    assert retry.restored + retry.unresolved == report.unresolved
    assert WindowsSetup.uninstall().unresolved <= retry.unresolved


def ensure_windows_setup() -> None:
    if sys.platform == "win32":
        # The Windows smoke profile explicitly selects ACL, even on an MXC host.
        status = WindowsSetup.status(backend="acl")
        assert status.state != "stale", status.hint
        if status.install_target is not None:
            WindowsSetup.install(backend=status.install_target)
        WindowsSetup.verify()


def runtime_context(tmp_path: Path) -> RuntimeContext:
    return RuntimeContext(tmp_path)


def test_configuration_errors_expose_stable_source_fields() -> None:
    source = (
        'default_profile = "broken"\n\n'
        '[profiles.broken.filesystem]\n'
        'system = ["../outside"]\n'
    )

    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.check_toml(source)

    error = caught.value
    assert error.code == "invalid_value"
    assert error.category == "configuration"
    assert error.stage == "config_resolve"
    assert error.profile == "broken"
    assert error.field == "filesystem.system"
    assert error.config_path is None
    assert error.line == 4
    assert error.column == 1


def test_configuration_errors_from_file_keep_the_config_path(tmp_path: Path) -> None:
    config = tmp_path / "broken.toml"
    config.write_text(
        'default_profile = "broken"\n\n'
        '[profiles.broken.filesystem]\n'
        'system = ["../outside"]\n',
        encoding="utf-8",
    )

    with pytest.raises(CageforgeConfigurationError) as caught:
        Cageforge.from_toml_file(config)

    assert caught.value.config_path == str(config.resolve())


def smoke_argv() -> list[str]:
    if sys.platform == "win32":
        return [
            r"C:\Windows\System32\cmd.exe",
            "/d",
            "/c",
            "echo",
            "cageforge-python-native",
        ]
    return ["/bin/echo", "cageforge-python-native"]


def approved_launch(
    source: Cageforge | Session | OneShot,
    argv: list[str] | None,
    *,
    diagnostic_log: Path | None = None,
) -> SandboxProcess:
    request = source.command(argv).request().build()
    grant = PermissionApprover().approve(request, PermissionScope.LAUNCH)
    return request.spawn(grant, diagnostic_log=diagnostic_log)


@pytest.fixture(scope="session")
def windows_process_fixture(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    if sys.platform != "win32":
        return None
    binary = tmp_path_factory.mktemp("binding-process") / "binding-process.exe"
    subprocess.run(
        ["rustc", "--edition=2024", "-Ctarget-feature=+crt-static",
         ROOT / "ci/bindings/binding-process-fixture.rs", "-o", binary],
        check=True,
    )
    return binary


@pytest.fixture
def sleep_command(tmp_path: Path, windows_process_fixture: Path | None) -> list[str]:
    if windows_process_fixture is None:
        return ["/bin/sleep"]
    binary = shutil.copyfile(windows_process_fixture, tmp_path / windows_process_fixture.name)
    return [str(binary), "sleep"]


def test_persistent_grant_store_uses_the_explicit_path(tmp_path: Path) -> None:
    context = runtime_context(tmp_path)
    request = Cageforge.permission_request(smoke_toml(), context=context)
    grant = PermissionApprover().approve(request, PermissionScope.PERSISTENT)
    path = tmp_path / "host-state" / "permissions.json"
    store = PermissionStore.open(path)
    assert store.path() == path
    store.put(grant, request)
    cached = store.get(request)
    assert cached is not None
    assert cached.request_digest() == request.digest()
    store.close()
    with pytest.raises(CageforgePermissionError):
        store.get(request)
    cached.close()
    with pytest.raises(CageforgePermissionError):
        cached.request_digest()
    request.close()
    with pytest.raises(CageforgePermissionError):
        request.digest()


def test_permission_request_exposes_typed_local_ipc_endpoints(tmp_path: Path) -> None:
    if sys.platform == "win32":
        with pytest.raises(CageforgeConfigurationError) as caught:
            Cageforge.permission_request(local_ipc_toml(), context=runtime_context(tmp_path))
        assert caught.value.field == "local_ipc.named_pipes"
        assert "os_policy" in str(caught.value)
        return
    request = Cageforge.permission_request(
        local_ipc_toml(), context=runtime_context(tmp_path)
    )
    try:
        endpoints = request.local_ipc()
        assert len(endpoints) == 1
        assert endpoints[0].kind == "unix_socket"
        assert endpoints[0].value
    finally:
        request.close()


def test_persistent_store_handles_concurrent_binding_calls(tmp_path: Path) -> None:
    context = runtime_context(tmp_path)
    request = Cageforge.permission_request(smoke_toml(), context=context)
    grant = PermissionApprover().approve(request, PermissionScope.PERSISTENT)
    store = PermissionStore.open(tmp_path / "host-state" / "permissions.json")
    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            # Resolve each store overload at the call site, inside the worker.
            writes = [executor.submit(lambda: store.put(grant, request)) for _ in range(8)]
            for future in writes:
                future.result()
            reads = [executor.submit(lambda: store.get(request)) for _ in range(8)]
            assert all(future.result() is not None for future in reads)
    finally:
        store.close()
        request.close()


def test_persistent_grant_store_rejects_relative_paths() -> None:
    with pytest.raises(CageforgeStorePathError) as caught:
        PermissionStore.open(Path("private-fixture-value.json"))
    diagnostic = caught.value.diagnostic_json
    assert diagnostic is not None
    report = json.loads(diagnostic)
    assert report["code"] == "permission_store_path_not_absolute"
    assert report["category"] == "permission"
    assert report["stage"] == "authorize"
    assert "private-fixture-value" not in str(caught.value)
    assert "private-fixture-value" not in diagnostic


def test_permission_store_pages_and_revokes_by_stable_id(tmp_path: Path) -> None:
    context = runtime_context(tmp_path)
    request = Cageforge.permission_request(smoke_toml(), context=context)
    grant = PermissionApprover().approve(request, PermissionScope.PERSISTENT)
    store = PermissionStore.open(tmp_path / "host-state" / "permissions.json")
    try:
        store.put(grant, request)
        assert request.grant_id().hex() == request.digest()
        page = store.list_page(page_size=1)
        assert len(page.entries) == 1
        assert page.entries[0].id.hex() == request.grant_id().hex()
        assert page.next_cursor is None
        result = store.revoke(request.grant_id())
        assert isinstance(result, RevokeResult)
        assert result.value() == "revoked"
        assert store.get(request) is None
        assert str(store.revoke(request.grant_id())) == "not-found"
        with pytest.raises(CageforgeInvalidGrantIdError):
            type(request.grant_id()).from_hex("invalid")
        with pytest.raises(CageforgeInvalidCursorError):
            GrantPageCursor.from_token("invalid")
    finally:
        store.close()
        request.close()
        grant.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows setup uses WFP")
def test_windows_setup_is_clean_with_faulthandler_enabled() -> None:
    # The native exception handler writes to the OS handle even if Python
    # returns successfully. Observe that handle in a separate interpreter.
    probe = """
import faulthandler
from cageforge import WindowsSetup

assert faulthandler.is_enabled()
status = WindowsSetup.status(backend="acl")
assert status.state != "stale", status.hint
if status.install_target is not None:
    WindowsSetup.install(backend=status.install_target)
ready = WindowsSetup.status(backend="acl", uses_proxy=True)
assert ready.state == "ready" and ready.stale_reason is None and ready.hint is None
assert "acl" in ready.installed_backends and ready.selected_backend == "acl"
assert ready.requires_setup and ready.install_target is None
if WindowsSetup.status().selected_backend == "mxc":
    proxy = WindowsSetup.status(backend="mxc", uses_proxy=True)
    assert proxy.install_target == (None if "mxc" in ready.installed_backends else "mxc")
WindowsSetup.verify()
assert faulthandler.is_enabled()
print("setup verified")
"""
    result = subprocess.run(
        [sys.executable, "-X", "faulthandler", "-c", probe],
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert b"setup verified" in result.stdout
    assert b"Windows fatal exception" not in result.stderr


@pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP") != "1",
    reason="Only edit settings on the dedicated Windows runner",
)
def test_windows_maintenance_rejects_invalid_and_stale_edits() -> None:
    ensure_windows_setup()
    current = WindowsSetup.maintenance()
    assert isinstance(current, WindowsMaintenanceStatus)
    assert current.path.is_absolute() and current.path.name == "maintenance.toml"
    assert current.path.is_file() and not current.uses_defaults and current.issue is None
    assert current.deferred_records >= 0
    assert current.last_cleanup_unix_seconds is None or current.last_cleanup_unix_seconds >= 0
    original = current.settings
    assert isinstance(original, WindowsMaintenanceSettings)
    assert not hasattr(original, "revision") and "unused_days=30" in repr(original)
    assert original.enabled and (original.check_interval_hours, original.unused_days) == (24, 30)
    assert (original.max_database_mib, original.target_database_mib, original.idle_seconds) == (
        512, 384, 60,
    )
    with pytest.raises(OverflowError):
        original.with_idle_seconds(2**32)
    with pytest.raises(OverflowError):
        original.with_unused_days(-1)
    with pytest.raises(CageforgeWindowsSetupError) as invalid:
        WindowsSetup.update_maintenance(original.with_target_database_mib(512))
    assert invalid.value.code == "windows_setup_maintenance_invalid"
    assert invalid.value.diagnostic_json is not None
    assert json.loads(invalid.value.diagnostic_json)["code"] == invalid.value.code
    proposal = (
        original.with_enabled(False)
        .with_check_interval_hours(12)
        .with_unused_days(14)
        .with_max_database_mib(1024)
        .with_target_database_mib(768)
        .with_idle_seconds(90)
    )
    assert original.enabled and original.unused_days == 30
    saved = WindowsSetup.update_maintenance(proposal)
    assert saved.path == current.path and not saved.uses_defaults and saved.issue is None
    with pytest.raises(CageforgeWindowsSetupError) as conflict:
        WindowsSetup.update_maintenance(original.with_unused_days(2))
    assert conflict.value.code == "windows_setup_maintenance_conflict"
    assert conflict.value.diagnostic_json is not None
    assert json.loads(conflict.value.diagnostic_json)["code"] == conflict.value.code
    for snapshot in (saved, WindowsSetup.maintenance()):
        settings = snapshot.settings
        assert not settings.enabled
        assert (settings.check_interval_hours, settings.unused_days) == (12, 14)
        assert (settings.max_database_mib, settings.target_database_mib) == (1024, 768)
        assert settings.idle_seconds == 90
    assert WindowsSetup.prune(all=True, dry_run=True).shared == 0
    restored = WindowsSetup.update_maintenance(
        saved.settings.with_enabled(True)
        .with_check_interval_hours(24)
        .with_unused_days(30)
        .with_max_database_mib(512)
        .with_target_database_mib(384)
        .with_idle_seconds(60)
    )
    assert repr(restored.settings) == repr(original)


def test_custom_permission_identity_is_bound_to_grant(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    toml = smoke_toml()
    request = Cageforge.permission_request(
        toml,
        context=context,
        tool_id="custom-host-tool",
        tool_version="9.4.1",
    )
    grant = PermissionApprover().approve(request, PermissionScope.SESSION)
    assert request.tool_id() == "custom-host-tool"
    assert request.tool_version() == "9.4.1"
    assert grant.request_digest() == request.digest()
    # A policy review cannot be used as an executable launch grant.
    with Cageforge.from_toml(toml, context=context) as runtime, pytest.raises(CageforgePermissionError):
        runtime.launch()
    request.close()
    grant.close()


def test_on_demand_escalation_relaunches_with_a_new_grant(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    project = tmp_path / "work"
    project.mkdir()
    context = RuntimeContext(project)
    additional = tmp_path / "approved-input"
    additional.mkdir()
    toml = (ROOT / "crates/cageforge-config/examples/permission-on-demand.toml").read_text(encoding="utf-8")
    runtime = Cageforge.from_toml(toml, context=context)
    with runtime:
        request = (
            runtime.one_shot().command().request()
            .path(additional, Access.READ).reason("read an approved input").build()
        )
        assert request.filesystem() == [("read", str(additional))]
        assert request.reason() == "read an approved input"
        grant = PermissionApprover().approve(request, PermissionScope.LAUNCH)
        with request.spawn(grant) as process:
            assert process.warnings == []
            assert process.wait().exit_code == 0
        with pytest.raises(CageforgePermissionError):
            request.spawn(grant)


def test_conflicting_access_rejected_before_launch(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    project = tmp_path / "project"
    project.mkdir()
    config = ROOT / "crates/cageforge-config/examples/permission-on-demand.toml"
    with Cageforge.from_toml_file(config, context=RuntimeContext(project)) as runtime:
        change = runtime.command().request().path(project, Access.DENY)
        with pytest.raises(CageforgePermissionError) as caught:
            change.path(project, Access.READ_WRITE).build()
        diagnostic = caught.value.diagnostic_json
        assert diagnostic is not None
        assert json.loads(diagnostic)["code"] == "approval_access_conflict"


@pytest.mark.skipif(sys.platform != "win32", reason="native Windows pipe contract")
def test_strict_windows_pipe_policy_refuses_launch(tmp_path: Path) -> None:
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = smoke_argv()
    strict = toml_for_argv(argv).replace('windows_named_pipe_mode = "os_policy"', '')
    runtime = Cageforge.from_toml(strict, context=context)
    try:
        journal = tmp_path / "launch.jsonl"
        with pytest.raises(CageforgeLaunchError) as failure:
            approved_launch(runtime, argv, diagnostic_log=journal)
        rows = [json.loads(line) for line in journal.read_bytes().splitlines()]
        failures = [r["event"]["failure"] for r in rows
                    if r["type"] == "event" and r["event"]["operation"] == "report_failure"]
        assert [event["category"] for event in failures] == [failure.value.category]
        assert failure.value.code == "windows_unsupported_capability"
        assert failure.value.category == "unsupported"
        assert failure.value.hint and 'windows_named_pipe_mode = "os_policy"' in failure.value.hint
    finally:
        runtime.close()


@pytest.mark.skipif(os.environ.get("CAGEFORGE_TEST_EXPECT_NO_PSEC") != "1", reason="host without PSEC")
def test_unavailable_windows_network_reports_offline_option(tmp_path: Path) -> None:
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = smoke_argv()
    toml = toml_for_argv(argv).replace(
        'mode = "disabled"', 'mode = "enabled"\nunix_socket_mode = "enabled"'
    )
    with Cageforge.from_toml(toml, context=context) as runtime:
        with pytest.raises(CageforgeLaunchError) as failure:
            approved_launch(runtime, argv)
        assert failure.value.code == "windows_psec_unavailable"
        assert failure.value.category == "unsupported"
        assert failure.value.hint and 'network.mode = "disabled"' in failure.value.hint
        assert failure.value.diagnostic_json
        assert json.loads(failure.value.diagnostic_json)["stage"] == "prepare"


def test_null_stdin_keeps_output_pipes(tmp_path: Path, windows_process_fixture: Path | None) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    if windows_process_fixture is None:
        argv = ["/bin/sh", "-c", "if read -r line; then exit 8; fi; echo eof; echo probe-error >&2"]
    else:
        binary = shutil.copyfile(windows_process_fixture, tmp_path / windows_process_fixture.name)
        argv = [str(binary), "stdin-probe"]
    toml = toml_for_argv(argv) + """
[profiles.smoke.command.stdio]
stdin = "null"
stdout = "pipe"
stderr = "pipe"
"""
    with Cageforge.from_toml(toml, context=context) as runtime:
        for override in (None, argv):
            with approved_launch(runtime, override) as process:
                assert not process.has_stdin()
                assert process.has_stdout() and process.has_stderr()
                assert process.wait().exit_code == 0
                assert process.read_stdout(4096).strip() == b"eof"
                assert b"probe-error" in process.read_stderr(4096)


def test_private_temp_lifetime_and_explicit_project_access(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    windows = sys.platform == "win32"
    toml = Cageforge.config_toml(
        temp=Temp.PRIVATE, windows_os_pipes=windows, windows_backend="acl"
    )
    project_file = tmp_path / "ordinary.txt"
    project_file.write_text("private", encoding="ascii")
    shell = [r"C:\Windows\System32\cmd.exe", "/d", "/c"] if windows else ["/bin/sh", "-c"]

    def scratch(source: Session | OneShot) -> Path:
        names = (
            ["echo", "%TMPDIR%", "&&", "echo", "%TEMP%", "&&", "echo", "%TMP%"]
            if windows else ['printf "%s\\n" "$TMPDIR" "$TEMP" "$TMP"']
        )
        with source.launch([*shell, *names]) as process:
            assert process.wait().exit_code == 0
            values = process.read_stdout(4096).decode().splitlines()
        directory, temp, tmp = (Path(value.strip()) for value in values)
        assert directory == temp == tmp
        return directory

    def read(source: Session, file: Path, allowed: bool) -> None:
        argv = [*shell, "type", str(file)] if windows else ["/bin/cat", str(file)]
        with source.launch(argv) as process:
            assert (process.wait().exit_code == 0) == allowed
            if allowed:
                assert process.read_stdout(4096).strip() == b"private"

    with Cageforge.from_toml(toml, context=runtime_context(tmp_path)) as runtime:
        with runtime.start() as first, runtime.start() as second:
            data = scratch(first)
            other = scratch(second)
            assert data.is_absolute() and data.is_dir() and other.is_dir() and other != data
            assert scratch(first) == data
            marker = data / "marker"
            marker.write_text("private", encoding="ascii")
            read(first, marker, True)
            read(second, marker, False)
            read(first, project_file, False)
            transient = scratch(runtime.one_shot())
            assert transient not in (data, other)
            assert not transient.exists()
            assert data.is_dir() and other.is_dir()
        assert not data.exists() and not other.exists()


def test_session_shutdown_and_one_shot_are_independent(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = smoke_argv()
    toml = toml_for_argv(argv)
    runtime = Cageforge.from_toml(toml, context=context)
    try:
        with runtime.start() as first, runtime.start() as second:
            first.shutdown()
            first.shutdown()
            with pytest.raises(CageforgeError):
                first.launch(argv)
            if WindowsSetup.is_supported():
                with pytest.raises(CageforgeWindowsSetupError):
                    WindowsSetup.prune(all=True, dry_run=True)
            single = runtime.one_shot()
            for source in (second, single, second):
                process = approved_launch(source, argv)
                try:
                    assert process.wait().exit_code == 0
                    assert process.read_stdout(4096)
                finally:
                    process.close()
            with pytest.raises(CageforgeLaunchError):
                single.launch(argv)
        with pytest.raises(CageforgeError):
            second.launch(argv)
        if WindowsSetup.is_supported():
            before = WindowsSetup.stats()
            assert isinstance(before, WindowsSetupStats)
            assert before.database_bytes > 0 and not before.unassigned
            assert before.projects
            for project in before.projects:
                assert isinstance(project, WindowsProject)
                assert project.id and project.root.is_absolute() and project.profiles > 0
            preview = WindowsSetup.prune(all=True, dry_run=True)
            assert isinstance(preview, WindowsPruneReport)
            assert preview.restored == before.objects and preview.shared == 0
            assert WindowsSetup.stats() == before
    finally:
        runtime.close()


def test_native_profile_launch_and_streams(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = smoke_argv()
    toml = toml_for_argv(argv)
    profile = tmp_path / "smoke.toml"
    profile.write_bytes(toml.encode("utf-8"))
    runtime = Cageforge.from_toml_file(
        profile, context=context
    )
    try:
        process = approved_launch(runtime, argv)
        try:
            assert process.warnings == []
            result = process.wait()
            assert result.exit_code == 0 and not result.terminated and result.signal is None
            assert process.has_stdout()
            assert process.read_stdout(4096)
        finally:
            process.close()
            process.close()
        with pytest.raises(CageforgeProcessError) as caught:
            process.id()
        diagnostic_json = caught.value.diagnostic_json
        assert diagnostic_json is not None
        assert json.loads(diagnostic_json) == {
            "schema_version": 1,
            "category": "runtime",
            "code": "process_handle_closed",
            "severity": "error",
            "message": "The sandbox process handle is closed.",
            "stage": "unknown",
            "operation": "access_process",
        }
    finally:
        runtime.close()


def test_native_nonzero_exit_is_an_ordinary_process_result(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    expected_status = 513 if sys.platform == "win32" else 7
    argv = (
        [r"C:\Windows\System32\cmd.exe", "/d", "/c", "exit", str(expected_status)]
        if sys.platform == "win32"
        else ["/bin/sh", "-c", "exit 7"]
    )
    toml = toml_for_argv(argv)
    runtime = Cageforge.from_toml(toml, context=context)
    try:
        with pytest.raises(CageforgeStreamError) as failure:
            approved_launch(runtime, argv, diagnostic_log=tmp_path)
        report = failure.value.diagnostic_json
        assert report and json.loads(report)["code"] == "diagnostic_log_open_failed"
        journal = tmp_path / "run.jsonl"
        process = approved_launch(runtime, argv, diagnostic_log=journal)
        try:
            for result in (process.wait(), process.try_wait(), process.wait_timeout(1)):
                assert result is not None and result.exit_code == expected_status
                assert result.signal is None and not result.terminated
            rows = [json.loads(line) for line in journal.read_bytes().splitlines()]
            events = [row["event"] for row in rows if row["type"] == "event"]
            exits = [event for event in events if event["operation"] == "workload_exit"]
            assert [event["exit_code"] for event in exits] == [expected_status]
        finally:
            process.close()
    finally:
        runtime.close()


@pytest.mark.skipif(os.name == "nt", reason="Unix native argv and signals")
def test_approved_native_argv_and_signal(tmp_path: Path) -> None:
    require_linux_guest()
    raw = b"argument-\xff"
    with Cageforge.from_toml(smoke_toml(), context=runtime_context(tmp_path)) as sandbox:
        host = PermissionApprover()
        argv = ["/bin/echo", os.fsdecode(raw)]
        review = sandbox.command(CommandRequest(argv)).request().build()
        assert review.argv() == argv
        output = review.run(host.approve(review, PermissionScope.LAUNCH))
        assert output.stdout == raw + b"\n" and output.exit_code == 0
        stop = sandbox.command(["/bin/sh", "-c", "kill -TERM $$"]).request().build()
        with stop.spawn(host.approve(stop, PermissionScope.LAUNCH)) as child:
            for result in (child.wait(), child.try_wait(), child.wait_timeout(1)):
                assert result is not None and result.signal == signal.SIGTERM
                assert result.exit_code is None and not result.terminated


def test_wait_releases_the_gil(tmp_path: Path, sleep_command: list[str]) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = [*sleep_command, "2"]
    toml = toml_for_argv(argv)
    runtime = Cageforge.from_toml(
        toml, context=context
    )
    try:
        process = approved_launch(runtime, argv)
        started = threading.Event()
        completed = threading.Event()
        wait_result: list[int | None] = []

        def waiter() -> None:
            try:
                started.set()
                wait_result.append(process.wait().exit_code)
            finally:
                completed.set()

        thread = threading.Thread(target=waiter)
        thread.start()
        assert started.wait(timeout=5)
        counter = 0
        deadline = time.monotonic() + 0.25
        while time.monotonic() < deadline:
            counter += 1
        assert counter > 1_000 and not completed.is_set()
        thread.join(timeout=5)
        if not completed.is_set():
            process.kill()
            thread.join(timeout=5)
        assert completed.is_set()
        assert wait_result == [0]
        process.close()
    finally:
        runtime.close()


def test_blocking_stream_io_is_released_by_kill(tmp_path: Path, sleep_command: list[str]) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = [*sleep_command, "30"]
    toml = (
        toml_for_argv(argv)
        + """

[profiles.smoke.command.stdio]
stdin = "pipe"
stdout = "pipe"
stderr = "pipe"
"""
    )
    runtime = Cageforge.from_toml(
        toml, context=context
    )
    process = approved_launch(runtime, argv)
    executor = ThreadPoolExecutor(max_workers=2)
    read_started = threading.Event()
    write_started = threading.Event()

    def read_stdout() -> bytes:
        read_started.set()
        return process.read_stdout(1)

    def write_stdin() -> int:
        write_started.set()
        return process.write_stdin(b"x" * (16 * 1024 * 1024))

    try:
        read_future = executor.submit(read_stdout)
        write_future = executor.submit(write_stdin)
        assert read_started.wait(timeout=1)
        assert write_started.wait(timeout=1)
        process.kill()
        for future in (read_future, write_future):
            try:
                future.result(timeout=5)
            except CageforgeError:
                pass
        assert process.try_wait() is not None
    finally:
        process.close()
        executor.shutdown(wait=True, cancel_futures=True)
        runtime.close()


def test_async_wait_cancellation_terminates_the_process(tmp_path: Path, sleep_command: list[str]) -> None:
    require_linux_guest()
    ensure_windows_setup()
    context = runtime_context(tmp_path)
    argv = [*sleep_command, "30"]
    toml = toml_for_argv(argv)
    runtime = Cageforge.from_toml(
        toml, context=context
    )
    process = approved_launch(runtime, argv)
    try:
        async def cancel_wait() -> None:
            task = asyncio.create_task(wait_for_async(process))
            await asyncio.sleep(0.1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(cancel_wait())
        deadline = time.monotonic() + 5
        while process.try_wait() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        result = process.try_wait()
        assert result is not None
        assert sum((result.exit_code is not None, result.signal is not None, result.terminated)) == 1
        assert result.exit_code != 0
        repeated = process.wait()
        assert (repeated.exit_code, repeated.signal, repeated.terminated) == (
            result.exit_code, result.signal, result.terminated
        )
    finally:
        process.close()
        runtime.close()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS executable-root validation")
def test_macos_missing_executable_root_has_typed_report(tmp_path: Path) -> None:
    context = runtime_context(tmp_path)
    missing = tmp_path / "missing-runtime"
    assert not missing.exists()
    toml = (
        smoke_toml()
        + "\n[profiles.smoke.platforms.macos.runtime]\nexecutable_roots = ["
        + json.dumps(str(missing))
        + "]\n"
    )
    with Cageforge.from_toml(toml, context=context) as runtime:
        with pytest.raises(CageforgeLaunchError) as caught:
            approved_launch(runtime, ["/bin/echo"])
        diagnostic_json = caught.value.diagnostic_json
        assert diagnostic_json is not None
        report = json.loads(diagnostic_json)
        assert report["schema_version"] == 1
        assert report["code"] == "macos_executable_root_missing"
        assert report["category"] == "configuration"
        assert report["stage"] == "prepare" and report["platform"] == "macos"
        assert report["field"] == "runtime.executable_roots"
        assert report["operation"] == "validate_executable_root"
        assert report["profile"] == "smoke"
        assert "native" not in report and "causes" not in report
        assert caught.value.code == report["code"]
        assert caught.value.category == report["category"]

def verify_session_access(directory: Path, backend: str) -> None:
    """Use real file reads. An argv override must not grant the target."""
    project = directory / "work"
    reports = directory / "reports"
    project.mkdir()
    reports.mkdir()
    report = reports / "input.txt"
    report.write_bytes(b"verified\r\n")
    argv = (
        [r"C:\Windows\System32\findstr.exe", "verified", str(report)]
        if sys.platform == "win32" else ["/bin/cat", str(report)]
    )
    profile = f"""
    default_profile = "access"
    [profiles.access.approval]
    mode = "on-demand"
    [profiles.access.filesystem]
    system = "standard"
    paths = [{{path = ".", access = "read"}}]
    [profiles.access.command]
    program = {json.dumps(argv[0])}
    [profiles.access.platforms.windows]
    backend = "{backend}"
    [profiles.access.platforms.windows.local_ipc]
    windows_named_pipe_mode = "os_policy"
    """
    host = PermissionApprover()

    command = CommandRequest(argv).current_dir(project)

    def read(session: Session, allowed: bool) -> None:
        with session.launch(command) as process:
            assert (process.wait().exit_code == 0) == allowed
            assert process.read_stdout(128).strip() == (b"verified" if allowed else b"")

    with (
        Cageforge.from_toml(profile, context=RuntimeContext(project)) as sandbox,
        sandbox.start() as session,
        sandbox.start() as sibling,
    ):
        read(session, False)
        one = (
            session.command(command)
            .stdin(StdioMode.NULL).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
            .request().path(reports, Access.READ).reason(None).build()
        )
        assert one.can_remember()
        assert one.argv() == argv and one.reason() is None
        review = json.loads(one.review_json())
        assert review["target"] == "command" and "reason" not in review
        assert review["profile"] == "access" and review["base"] != review["proposed"]
        grant = host.approve(one, PermissionScope.LAUNCH)
        assert grant.scope() == "launch"
        output = one.run(grant)
        with pytest.raises(CageforgePermissionError, match="approval_grant_used"):
            grant.scope()
        assert output.exit_code == 0 and output.stdout.strip() == b"verified"
        try:
            one.run(grant)
        except CageforgePermissionError as error:
            assert "approval_grant_used" in str(error)
        else:
            raise AssertionError("a launch grant was accepted twice")
        read(session, False)
        request = session.request().paths([reports], Access.READ).reason("  отчёт  ").build()
        assert request.reason() == "отчёт"
        with pytest.raises(CageforgePermissionError) as expiring:
            request.with_expiry(int(time.time()) + 60)
        assert expiring.value.code == "approval_scope_mismatch"
        assert json.loads(request.review_json())["target"] == "future-commands"
        try:
            host.approve(request, PermissionScope.LAUNCH)
        except CageforgePermissionError as error:
            assert "approval_scope_mismatch" in str(error)
        else:
            raise AssertionError("a session request accepted a launch grant")
        pending = session.command(command)
        session.apply(host.approve(request, PermissionScope.SESSION))
        with pytest.raises(CageforgePermissionError) as stale:
            request.check()
        assert stale.value.code == "approval_stale_request"
        with pending.spawn() as process:
            assert process.wait().exit_code == 0
            assert process.read_stdout(128).strip() == b"verified"
        read(sibling, False)
        assert session.wait_idle(30_000) and session.is_idle()
        session.close(30_000)
        read(sibling, False)


def test_explicit_session_access(tmp_path: Path) -> None:
    require_linux_guest()
    ensure_windows_setup()
    verify_session_access(tmp_path, "acl")
    if sys.platform == "win32" and WindowsSetup.status().selected_backend == "mxc":
        mxc = tmp_path / "mxc"
        mxc.mkdir()
        verify_session_access(mxc, "mxc")


def test_session_network_limits(tmp_path: Path) -> None:
    ensure_windows_setup()
    context = RuntimeContext(tmp_path)
    initial = NetworkLimits(bytes=100, connections=2)
    maximum = NetworkLimits(bytes=1024, connections=4)
    owner = PolicyCeiling.builder(context).network_limits(maximum).build()
    builder = (
        Cageforge.builder(context)
        .path(tmp_path, Access.READ)
        .approval(PermissionMode.ON_DEMAND)
        .network_limits(initial)
        .ceiling(owner)
    )
    if sys.platform == "win32":
        builder.windows_os_pipes().windows_backend(WindowsBackend.ACL)
    with builder.build() as sandbox, sandbox.start() as session, sandbox.start() as sibling:
        assert session.network_route is sandbox.network_route is NetworkRoute.OFFLINE
        usage = session.network_usage
        assert isinstance(usage, NetworkUsage) and usage.bytes == usage.connections == 0
        for rejected, field in (
            (NetworkLimits(bytes=1025, connections=4), "network_limits.bytes"),
            (NetworkLimits(bytes=1024, connections=5), "network_limits.connections"),
            (NetworkLimits(), "network_limits.bytes"),
        ):
            with pytest.raises(CageforgePermissionError) as error:
                session.request().network_limits(rejected).build()
            assert error.value.code == "approval_ceiling_exceeded"
            assert error.value.field == field
        request = session.request().network_limits(maximum).build()
        assert request.current_network_limits() == request.current().network_limits == initial
        assert request.proposed_network_limits() == request.proposed().network_limits == maximum
        change = request.changes().network_limits
        assert isinstance(change, NetworkLimitsChange)
        assert change.before == initial and change.after == maximum
        assert json.loads(request.review_json())["changes"] == [
            {"network_limits": {
                "before": {"bytes": 100, "connections": 2},
                "after": {"bytes": 1024, "connections": 4},
            }}
        ]
        grant = PermissionApprover().approve(request, PermissionScope.SESSION)
        assert session.network_limits == initial
        session.apply(grant)
        assert session.network_limits == maximum
        assert session.network_usage == usage
        assert session.gateway.relay_byte_limit == sandbox.gateway.relay_byte_limit
        assert sibling.network_limits == sandbox.network_limits == initial


def test_installed_examples(tmp_path: Path, windows_process_fixture: Path | None) -> None:
    require_linux_guest()
    ensure_windows_setup()
    binary = windows_process_fixture
    if binary is None:
        binary = tmp_path / "binding-process"
        subprocess.run(
            ["rustc", "--edition=2024", ROOT / "ci/bindings/binding-process-fixture.rs", "-o", binary],
            check=True,
        )
    options = []
    if evidence := os.getenv("CAGEFORGE_PYTHON_EVIDENCE"):
        options.extend(["--evidence-dir", evidence])
    if variant := os.getenv("CAGEFORGE_PYTHON_VARIANT"):
        options.extend(["--variant", variant])
    subprocess.run(
        [
            sys.executable, "-I", str(ROOT / "ci/bindings/python-examples.py"),
            "--native", str(ROOT / "crates/bindings/cageforge-python/dist"),
            "--process", str(binary), *options,
        ],
        cwd=tmp_path, check=True, timeout=1800,
    )
