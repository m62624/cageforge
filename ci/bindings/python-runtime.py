#!/usr/bin/env python3
"""Native wheel consumer using the same byte-exact child as the JVM suite."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Barrier, Thread

from cageforge import (
    Access,
    Cageforge,
    CageforgeLaunchError,
    CageforgePermissionError,
    CageforgeProcessError,
    CommandRequest,
    DomainAccess,
    EnvironmentFilterAction,
    LaunchRequest,
    LinuxGuiMode,
    NetworkLimits,
    NetworkLimitsChange,
    NetworkRoute,
    NetworkUsage,
    PermissionApprover,
    PermissionMode,
    PermissionScope,
    PolicyCeiling,
    RuntimeContext,
    Session,
    StdioMode,
    Temp,
    WindowsBackend,
    WindowsSetup,
    native_target,
)

VARIABLE = "CAGEFORGE_FIXTURE_VAR"
MARKER = b"verified\r\n"
LIMIT = 1 << 20
GATEWAY = {
    "handshake_timeout_ms": 1100,
    "dns_timeout_ms": 555,
    "connect_timeout_ms": 2300,
    "response_header_timeout_ms": 3400,
    "relay_idle_timeout_ms": 4500,
    "max_concurrent_connections": 21,
    "max_requests_per_connection": 13,
    "max_resolved_addresses": 7,
    "http_header_bytes": 16384,
    "relay_byte_limit": None,
}


def check_gateway(source: Cageforge | Session) -> None:
    assert source.linux_gui is LinuxGuiMode.DISABLED
    gateway = source.gateway
    actual = {key: getattr(gateway, key) for key in GATEWAY}
    explained = json.loads(source.explain())["gateway"]
    assert actual == GATEWAY, actual
    assert explained == GATEWAY, explained


def settings(program: Path, backend: str) -> str:
    limits = "\n".join(
        f"{key} = {value}" if value is not None else f'{key} = "unlimited"'
        for key, value in GATEWAY.items()
    )
    return f"""
default_profile = "fixture"
[profiles.fixture.approval]
mode = "on-demand"
persistence = "session"

[profiles.fixture.filesystem]
paths = [{{ path = "app", access = "read" }}]

[profiles.fixture.network_limits]
bytes = 100
connections = 1

[profiles.fixture.network]
mode = "disabled"

[profiles.fixture.network.gateway]
{limits}

[profiles.fixture.command]
program = {json.dumps(str(program))}
args = ["env", "{VARIABLE}"]
working_directory = "app"
environment.set = {{ {VARIABLE} = "profile" }}
timeout = {{ mode = "limit", milliseconds = 30000 }}

[profiles.fixture.platforms.windows]
backend = "{backend}"
[profiles.fixture.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
"""


def preflight_effective(base: Path) -> None:
    fixture = Path(__file__).resolve().parents[2] / (
        "crates/cageforge-config/examples/permission-ceiling-shared.toml"
    )
    source = fixture.read_text(encoding="utf-8")
    app = base / "app"
    (app / "private").mkdir()
    for name, access in (("reader", "read"), ("writer", "write"), ("review", "read")):
        request = Cageforge.permission_request(source, name, RuntimeContext(base))
        rights = {(op, Path(path)) for op, path in request.filesystem()}
        assert (access, app) in rights
        assert ("deny", app / "private") in rights
        if access == "read":
            assert ("write", app) not in rights


def command_options(session: Session, tool: str, application: Path, backend: str) -> None:
    values = ["", "two words", 'a"b', "c\\d", "строка"]
    command = session.command([tool, "argv", *values])
    command.check()
    captured = command.timeout_backend_default().output()
    assert captured.exit_code == 0 and captured.stderr == b""
    assert not captured.terminated and captured.signal is None
    assert captured.stdout == b"".join(arg.encode() + b"\0" for arg in values)
    assert not captured.stdout_truncated and not captured.stderr_truncated

    alternate = application / "subfolder"
    alternate.mkdir()
    (application / "job.log").write_bytes(b"original")
    (alternate / "job.log").write_bytes(b"changed")
    read = [tool, "read", "job.log"]
    assert session.command(read).current_dir(alternate).output().stdout == b"changed"
    assert session.command(read).output().stdout == b"original"

    assert session.command().env(VARIABLE, "override").output().stdout == b"override"
    deleted = session.command().env(VARIABLE, "override").env_remove(VARIABLE).output()
    assert deleted.exit_code == 7 and not deleted.stdout
    empty = session.command().env_remove(VARIABLE).env(VARIABLE, "").output()
    assert empty.exit_code == 0 and empty.stdout == b""
    # An argv replacement inherits the template environment. A complete
    # command can be reused without importing any template values.
    argv = [tool, "env", VARIABLE]
    assert session.command(argv).output().stdout == b"profile"
    command_request = CommandRequest(argv).current_dir(application)
    status = session.command(command_request).status()
    assert status.exit_code == 7 and not status.terminated and status.signal is None
    changed = command_request.env_filter("UNUSED*", EnvironmentFilterAction.EXCLUDE)
    explicit = changed.env(VARIABLE, "request")
    quiet = explicit.stdout(StdioMode.NULL).stderr(StdioMode.NULL)
    if backend == "mxc":
        # status() inherits unspecified streams. MXC requires all or none.
        try:
            session.command(quiet).status()
        except CageforgeLaunchError as error:
            assert error.diagnostic_json
            report = json.loads(error.diagnostic_json)
            assert error.code == report["code"] == "windows_mxc_policy"
            assert error.category == report["category"] == "unsupported"
            assert report["stage"] == "prepare"
        else:
            raise AssertionError("MXC accepted mixed inherited and null streams")
        quiet = quiet.stdin(StdioMode.NULL)
    assert session.command(quiet).status().exit_code == 0
    assert session.command(quiet).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE).output().stdout == b"request"
    assert session.command(explicit).output().stdout == b"request"
    assert session.command().env_remove(VARIABLE).status().exit_code == 7
    assert session.command().output().stdout == b"profile"

    for size in (LIMIT, LIMIT + 1):
        result = (
            session.command([tool, "streams", str(size)]).timeout_disabled().output()
        )
        assert result.exit_code == 0
        assert result.stdout == b"\xff" * LIMIT and result.stderr == b"\xfe" * LIMIT
        assert result.stdout_truncated == (size > LIMIT)
        assert result.stderr_truncated == (size > LIMIT)


def timeout(session: Session, tool: str) -> None:
    try:
        session.command([tool, "sleep", "30"]).timeout_ms(300).status()
    except CageforgeLaunchError as error:
        assert error.diagnostic_json
        report = json.loads(error.diagnostic_json)
        assert (error.code, error.category) == (report["code"], report["category"])
        target = native_target().split("-")[0]
        assert report["code"] == f"{target}_process_timed_out", report
        assert report["category"] == "timeout" and report["stage"] == "wait", report
    else:
        raise AssertionError("process did not report timeout")
    assert session.wait_idle(30_000)

    # The session can observe the deadline first. Keep the handle open.
    with session.command([tool, "sleep", "30"]).timeout_ms(300).spawn() as child:
        assert session.wait_idle(5_000)
        for poll in (child.try_wait, child.wait):
            try:
                poll()
            except CageforgeProcessError as error:
                assert error.code == f"{target}_process_timed_out"
                assert error.category == "timeout"
            else:
                raise AssertionError("idle check consumed the command timeout")


def permission_lifetime(
    sandbox: Cageforge, session: Session, tool: str, report: Path
) -> None:
    command = CommandRequest([tool, "read", str(report)]).current_dir(Path(tool).parent)
    host = PermissionApprover()

    def probe(source: Session, allowed: bool) -> None:
        outcome = source.command(command).output()
        assert (outcome.exit_code, outcome.stdout) == (
            (0, MARKER) if allowed else (7, b"")
        )

    with sandbox.start() as sibling:
        initial = NetworkLimits(bytes=100, connections=1)
        increased = NetworkLimits(bytes=200, connections=2)
        assert sandbox.network_limits == session.network_limits == initial
        quota = session.request().network_limits(increased).build()
        quota.check()
        assert quota.current_network_limits() == initial
        assert quota.proposed_network_limits() == increased
        increase = host.approve(quota, PermissionScope.SESSION)
        assert session.network_limits == initial
        session.apply(increase)
        assert session.network_limits == increased
        assert sibling.network_limits == initial
        assert session.network_usage.bytes == session.network_usage.connections == 0
        check_gateway(session)
        probe(session, False)

        def read_request() -> LaunchRequest:
            return (
                session.command(command)
                .stdin(StdioMode.NULL)
                .stdout(StdioMode.PIPE)
                .stderr(StdioMode.PIPE)
                .request()
                .path(report.parent, Access.READ)
                .build()
            )

        once = read_request()
        once.check()
        foreign = sibling.command(command).request().path(report.parent, Access.READ).build()
        try:
            foreign.run(host.approve(once, PermissionScope.LAUNCH))
        except CageforgePermissionError as error:
            assert error.code == "approval_foreign_grant"
        else:
            raise AssertionError("accepted a sibling session's launch grant")
        grant = host.approve(once, PermissionScope.LAUNCH)

        def consume() -> str:
            try:
                output = once.run(grant)
            except CageforgePermissionError as error:
                assert error.code == "approval_grant_used"
                return "consumed"
            assert output.exit_code == 0 and output.stdout == MARKER
            return "read"

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(lambda _: consume(), range(2))) == [
                "consumed",
                "read",
            ]
        probe(session, False)
        streamed = read_request()
        permission = host.approve(streamed, PermissionScope.LAUNCH)
        with streamed.spawn(permission) as reader:
            result = reader.wait_timeout(30_000)
            assert result is not None and result.exit_code == 0
            assert not result.terminated and result.signal is None
            assert reader.read_stdout(1024) == MARKER
            assert reader.read_stderr(1024) == b""
        try:
            streamed.run(permission)
        except CageforgePermissionError as error:
            assert error.code == "approval_grant_used"
        else:
            raise AssertionError("reused a launch grant after spawn")
        probe(session, False)
        probe(sibling, False)
        assert sandbox.one_shot().command(command).output().exit_code == 7

        for access, old_permission in ((Access.READ, False), (Access.DENY, True)):
            request = session.request().path(report.parent, access).build()
            request.check()
            change = host.approve(request, PermissionScope.SESSION)
            # The waiting parent starts its reader only after the new policy
            # is active. Both belong to the previous process tree.
            waiting = session.command([tool, "read-after-stdin", str(report)]).stdin(
                StdioMode.PIPE
            )
            with waiting.spawn() as child:
                assert child.read_stdout(1) == b"R"
                assert child.wait_timeout(10) is None and not session.is_idle()
                # A second approval racing apply must be stale at the latest
                # by the time it is used.
                with ThreadPoolExecutor(max_workers=1) as pool:
                    decision = pool.submit(host.approve, request, PermissionScope.SESSION)
                    session.apply(change)
                check_gateway(session)
                try:
                    session.apply(decision.result())
                except CageforgePermissionError as error:
                    assert error.code == "approval_stale_request"
                else:
                    raise AssertionError("applied a stale grant")
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results = [
                        pool.submit(probe, session, not old_permission),
                        pool.submit(probe, sibling, False),
                    ]
                    for completed in results:
                        completed.result()
                assert child.write_stdin(b"x") == 1
                child.close_stdin()
                result = child.wait_timeout(30_000)
                assert result is not None
                assert result.exit_code == (0 if old_permission else 7)
                assert child.read_stdout(1024) == (MARKER if old_permission else b"")
            assert sandbox.one_shot().command(command).output().exit_code == 7
            assert session.command().output().stdout == b"profile"
            check_gateway(session)
        shutdown_race(sibling, command)


def shutdown_race(session: Session, command: CommandRequest) -> None:
    # Each operation can be admitted before shutdown or rejected by it.
    checking, starting = session.command(command), session.command(command)
    barrier = Barrier(3, timeout=30)

    def check() -> None:
        barrier.wait()
        checking.check()

    def spawn() -> None:
        barrier.wait()
        with starting.spawn() as child:
            assert child.wait_timeout(30_000) is not None

    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [pool.submit(check), pool.submit(spawn)]
        barrier.wait()
        session.shutdown()
        for call in calls:
            try:
                call.result(timeout=30)
            except CageforgeLaunchError as error:
                assert error.code == "session_closed"
    session.shutdown()


def close_retry(session: Session, tool: str) -> None:
    assert session.wait_idle(30_000)
    saved = session.command()
    with session.command([tool, "sleep", "30"]).spawn() as child:
        assert child.id() and child.try_wait() is None
        assert not session.wait_idle(1)
        try:
            session.close(1)
        except CageforgeLaunchError as error:
            assert error.code == "session_close_timeout"
        else:
            raise AssertionError("closed a busy session")
        assert child.wait_timeout(1) is None
        try:
            saved.spawn()
        except CageforgeLaunchError as error:
            assert error.code == "session_closed"
        else:
            raise AssertionError("reopened a closing session")
        child.kill()
        killed = child.wait_timeout(30_000)
        assert killed is not None
        final = (killed.exit_code, killed.signal, killed.terminated)
        assert sum((killed.exit_code is not None, killed.signal is not None, killed.terminated)) == 1
        for result in (child.try_wait(), child.wait(), child.wait_timeout(1)):
            assert result is not None
            assert (result.exit_code, result.signal, result.terminated) == final
    session.close(30_000)
    session.close(30_000)


def windows_private_streams(program: Path, backend: str) -> None:
    mode = WindowsBackend(backend)
    builder = (
        Cageforge.builder(RuntimeContext(program.parent)).windows_backend(mode)
        .windows_os_pipes().temp(Temp.PRIVATE).path(program.parent, Access.READ)
    )
    if mode is WindowsBackend.MXC:
        builder.windows_os_sockets()
    with builder.build() as sandbox, sandbox.start() as session:
        captured = session.command([str(program), "env", "TMPDIR"]).output()
        assert captured.exit_code == 0 and captured.stdout
        data = Path(captured.stdout.decode())
        inherited = (
            session.command([str(program), "private-temp"])
            .stdin(StdioMode.INHERIT).stdout(StdioMode.INHERIT).stderr(StdioMode.INHERIT)
            .timeout_ms(30_000)
        )
        with inherited.spawn() as child:
            assert not (child.has_stdin() or child.has_stdout() or child.has_stderr())
            assert child.wait().exit_code == 37
        assert (data / "marker").read_bytes() == b"inherited"
    assert not data.exists()


def mxc_child_proxy(base: Path) -> None:
    requests: list[str] = []

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            self.send_response_only(204)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Origin) as origin:
        worker = Thread(target=origin.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            builder = (
                Cageforge.builder(RuntimeContext(base))
                .windows_backend(WindowsBackend.MXC)
                .windows_os_pipes()
                .windows_os_sockets()
                .path(base, Access.READ)
                .temp(Temp.PRIVATE)
                .net(f"127.0.0.1/32:{origin.server_port}", DomainAccess.ALLOW)
            )
            with builder.build() as sandbox, sandbox.start() as session:
                assert session.network_route is NetworkRoute.PROXY
                cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
                for host, status in (("127.0.0.1", b"204"), ("localhost", b"403")):
                    args = [
                        str(cmd), "/d", "/c", "curl.exe", "-q", "-sS", "--max-time", "5",
                        "-o", "NUL", "-w", "%{http_code}", f"http://{host}:{origin.server_port}/probe",
                    ]
                    result = session.command(args).timeout_ms(30_000).output()
                    assert (result.exit_code, result.stdout) == (0, status), result.stderr
                assert requests == ["/probe"], requests
        finally:
            origin.shutdown()
            worker.join()


def session_network_limits(tmp_path: Path, backend: str) -> None:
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
        mode = WindowsBackend.MXC if backend == "mxc" else WindowsBackend.ACL
        builder.windows_os_pipes().windows_backend(mode)
    with builder.build() as sandbox, sandbox.start() as session, sandbox.start() as sibling:
        assert session.network_route is sandbox.network_route is NetworkRoute.OFFLINE
        usage = session.network_usage
        assert isinstance(usage, NetworkUsage) and usage.bytes == usage.connections == 0
        for rejected, field in (
            (NetworkLimits(bytes=1025, connections=4), "network_limits.bytes"),
            (NetworkLimits(bytes=1024, connections=5), "network_limits.connections"),
            (NetworkLimits(), "network_limits.bytes"),
        ):
            try:
                session.request().network_limits(rejected).build()
            except CageforgePermissionError as error:
                assert error.code == "approval_ceiling_exceeded"
                assert error.field == field
            else:
                raise AssertionError(f"accepted a request above {field}")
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


def main(binary: Path, backend: str) -> None:
    if not __debug__:
        raise RuntimeError("native assertions must be enabled")
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder).resolve()
        app, reports = base / "app", base / "reports"
        app.mkdir()
        reports.mkdir()
        if backend == "mxc" and "mxc" in WindowsSetup.status().installed_backends:
            mxc_child_proxy(base)
        preflight_effective(base)
        session_network_limits(base, backend)
        report = reports / "job.log"
        report.write_bytes(MARKER)
        program = Path(shutil.copy2(binary, app / binary.name))
        if sys.platform == "win32":
            windows_private_streams(program, backend)
        profile = settings(program, backend)
        Cageforge.check_toml(profile, context=RuntimeContext(base))
        with (
            Cageforge.from_toml(
                profile, context=RuntimeContext(base), helpers=Cageforge.packaged_helpers()
            ) as sandbox,
            sandbox.start() as session,
        ):
            check_gateway(sandbox)
            check_gateway(session)
            command_options(session, str(program), app, backend)
            timeout(session, str(program))
            permission_lifetime(sandbox, session, str(program), report)
            assert session.network_limits == NetworkLimits(bytes=200, connections=2)
            close_retry(session, str(program))
        print("python-preflight-effective=ok")
        print("python-command-options=ok")
        print("python-timeout=ok")
        print("python-permission-lifetime=ok")
        print("python-close-retry=ok")
        print("python-session-network-limits=ok")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
