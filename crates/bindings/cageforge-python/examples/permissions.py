"""Run with the installed wheel and the shared permission-ceiling.toml profile."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from cageforge import (
    Access,
    Cageforge,
    CageforgePermissionError,
    CommandRequest,
    FilesystemOperation,
    Output,
    PermissionApprover,
    PermissionScope,
    PolicyCeiling,
    RuntimeContext,
    Session,
)


def check_read(result: Output, marker: bytes, allowed: bool) -> None:
    assert result.exit_code is not None
    assert (result.exit_code == 0) == allowed
    if allowed:
        assert marker in result.stdout
    else:
        assert result.stdout == b""
    assert not result.stdout_truncated and not result.stderr_truncated


def report_access(sandbox: Cageforge, session: Session, root: Path, tool: str) -> None:
    """Approve only a read of this sample's report directory."""
    reports = root / "reports"
    argv = [tool, "error", str(reports / "job.log")]
    # This request carries its own arguments and working directory. Each
    # session supplies the policy that applies when the command runs.
    command = CommandRequest(argv).current_dir(root / "app")
    marker = b"report marker"
    check_read(session.command(command).output(), marker, False)
    request = session.command(command).request().path("reports", Access.READ).build()
    request.check()
    if (
        request.argv() != argv
        or request.additional().filesystem != [(FilesystemOperation.READ, reports)]
        or request.additional().network
        or request.revoked().filesystem
        or request.revoked().network
    ):
        raise PermissionError("Unexpected command or permissions")
    host = PermissionApprover()
    result = request.run(host.approve(request, PermissionScope.LAUNCH))
    check_read(result, marker, True)
    check_read(session.command(command).output(), marker, False)
    print("one-launch-read=ok")

    # A separate review changes future commands in this session.
    change = session.request().path("reports", Access.READ).build()
    if (
        change.scopes() != [PermissionScope.SESSION]
        or change.additional().filesystem != [(FilesystemOperation.READ, reports)]
        or change.additional().network
        or change.revoked().filesystem
        or change.revoked().network
    ):
        raise PermissionError("Unexpected scope or session permissions")
    grant = host.approve(change, PermissionScope.SESSION)
    session.apply(grant)
    check_read(session.command(command).output(), marker, True)
    check_read(sandbox.one_shot().command(command).output(), marker, False)

    revoke = session.request().path("reports", Access.DENY).build()
    if (
        revoke.revoked().filesystem != [(FilesystemOperation.READ, reports)]
        or revoke.additional().filesystem
        or revoke.additional().network
    ):
        raise PermissionError("Expected only a report read revocation")
    session.apply(host.approve(revoke, PermissionScope.SESSION))
    check_read(session.command(command).output(), marker, False)
    print("session-read-revoked=ok")


def main(source: Path) -> None:
    # Use the trusted sample profile. Make the test data outside the checkout.
    with TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        app = root / "app"
        reports = root / "reports"
        private = root / "private"
        for directory in (app, reports, private):
            directory.mkdir()
        (app / "job.log").write_bytes(b"error application marker\r\n")
        (reports / "job.log").write_bytes(b"error report marker\r\n")
        profile = root / "profile.toml"
        shutil.copyfile(source, profile)
        tool = r"C:\Windows\System32\findstr.exe" if os.name == "nt" else "/usr/bin/grep"
        limits = PolicyCeiling.from_toml_file(profile, "owner")
        # A platform overlay adds its own layer alongside the shared rules.
        layers = {layer.source.name: layer for layer in limits.layers}
        owner = layers["owner"]
        assert owner.source.filesystem and owner.source.network
        if os.name == "nt":
            assert layers["owner.platforms.windows"].source.local_ipc
        with (
            Cageforge.from_toml_file(profile, ceiling=limits) as sandbox,
            sandbox.start() as session,
        ):
            command = session.command().current_dir(app).env("LANG", "C").timeout_ms(10_000)
            command.check()
            check_read(command.output(), b"application marker", True)
            print("direct-read=ok")
            for folder, access in (("reports", Access.READ_WRITE), ("private", Access.READ)):
                try:
                    session.request().path(folder, access).build()
                except CageforgePermissionError as error:
                    assert error.diagnostic_json
                    report = json.loads(error.diagnostic_json)
                    assert report["code"] == "approval_ceiling_exceeded"
                    assert report["stage"] == "authorize" and report["field"] == "filesystem.paths"
                else:
                    raise AssertionError("Owner limit did not stop the request")
            check_read(session.command().output(), b"application marker", True)
            print("owner-ceiling=ok")
            report_access(sandbox, session, root, tool)
            assert session.wait_idle(30_000) and session.is_idle()
            session.close(30_000)

        # Reuse the same maximum with an independently declared policy.
        builder = Cageforge.builder(RuntimeContext(root)).ceiling(limits).path(app, Access.READ)
        if os.name == "nt":
            builder.windows_os_pipes()
        with builder.offline().build() as other:
            result = other.one_shot().command([tool, "error", "job.log"]).current_dir(app).output()
            check_read(result, b"application marker", True)
        print("builder-read=ok")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
