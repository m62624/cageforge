# SPDX-License-Identifier: Apache-2.0
"""Exercise the published TOML through the native CLI already built by this job."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

import manual_examples
import readme_examples
from config_evidence import EXAMPLES, PLATFORM, desktop_denial, expected_manual, manual_results, preview, record, save

WINDOWS = sys.platform == "win32"
RESULTS = []


def failure_report(action, stderr):
    """Only doctor can precede these failures with CLI installation warnings."""
    reports = [json.loads(line) for line in stderr.splitlines()]
    assert reports, (action, stderr)
    *warnings, failure = reports
    assert not warnings or action == "doctor", (action, reports)
    for warning in warnings:
        assert warning.get("severity") == "warning" and warning.get("code") in {
            "cli_scan_incomplete", "cli_stale_path", "cli_ownership_conflict", "cli_duplicate", "cli_shadowed",
        }, warning
        assert isinstance(warning.get("message"), str) and warning["message"], warning
    assert failure.get("severity") == "error", failure
    return failure


def stage(work, name):
    target = work / Path(name).name
    shutil.copyfile(EXAMPLES / name, target)
    return target


def run_example(cli, root, workspace, name, posix, windows, *, replacements=(),
                expected="verified", stderr_marker=None, approve=True, profile=None, denied=False, backend=None,
                env=None):
    source = (EXAMPLES / (name + ".toml")).read_text(encoding="utf-8")
    for original, value in replacements:
        assert original in source, (name, original)
        source = source.replace(original, value.as_posix())
    config = workspace / (name + ".toml")
    config.write_text(source, encoding="utf-8")
    store = root / (name + ".json")
    argv = [cli, "--diagnostic-format", "json", "run", "--config", config, "--permission-store", store]
    if backend is not None:
        assert WINDOWS
        argv.extend(["--windows-backend", backend])
    if approve:
        argv.append("--approve")
    if profile:
        argv.extend(["--profile", profile])
    if WINDOWS:
        program, *arguments = ["cmd.exe", "/d", "/c", windows] if isinstance(windows, str) else windows
        command = [Path(os.environ["SystemRoot"]) / "System32" / program, *arguments]
    else:
        command = ["/bin/sh", "-c", posix]
    review = preview(cli, workspace, config, command, profile, backend, denied=denied, env=env)
    env = dict(os.environ if env is None else env, EXAMPLE_TOKEN="excluded")
    if WINDOWS and name == "environment-order":
        # cmd.exe can leave a hidden current-directory entry in the host block.
        env["=C:"] = os.environ["SystemRoot"]
    result = subprocess.run([*argv, "--", *command], cwd=workspace, capture_output=True,
                            text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=90,
                            env=env)
    if denied:
        assert result.returncode == 2 and not result.stdout.strip(), (name, result)
        outcome = json.loads(result.stderr)
    else:
        assert result.returncode == 0 and result.stdout.strip() == expected, (name, result)
        if stderr_marker is not None:
            assert stderr_marker in result.stderr.splitlines(), (name, result)
        outcome = store
    record(RESULTS, name + ".toml", profile, review, outcome if denied else None)
    return outcome


def check_child_stdin(cli, root):
    # Windows can create a protected .git in a writable workspace. The metadata
    # example needs to create its own .git under a different policy.
    work = root / "stdin-workspace"
    work.mkdir()
    source = (EXAMPLES / "runnable" / PLATFORM / "smoke.toml").read_text(encoding="utf-8")
    if WINDOWS:
        binary = work / "stdin-probe.exe"
        subprocess.run(["rustc", "--edition=2024", "-Ctarget-feature=+crt-static", Path(__file__).resolve().parents[1] / "bindings/binding-process-fixture.rs",
                        "-o", binary], check=True)
        command = [binary, "stdin-probe"]
    else:
        command = ["/bin/sh", "-c",
                   'if IFS= read -r line; then echo "$line"; else echo eof; fi; echo probe-error >&2']

    # A positive control catches a test launcher that already discards stdin.
    config = work / "stdin.toml"
    args = [cli, "run", "--config", config, "--permission-store", root / "stdin.json"]
    for settings, expected in [("", "host"), ('\n[profiles.smoke.command.stdio]\nstdin = "null"\n', "eof")]:
        config.write_text(source + settings, encoding="utf-8")
        review = preview(cli, work, config, command)
        result = subprocess.run([*args, "--approve", "--", *command], cwd=work, input="host\n",
                                capture_output=True, text=True, errors="replace", timeout=90)
        assert result.returncode == 0 and result.stdout.strip() == expected, result
        assert "probe-error" in result.stderr, result
        record(RESULTS, f"runnable/{PLATFORM}/smoke.toml", None, review)
    print(f"{PLATFORM}: inherited and null child stdin verified", flush=True)


def check_workspace_access(cli, work, path):
    # Use an absolute argument in both runs. The grant must be explicit with either system set.
    reader = ([Path(os.environ["SystemRoot"]) / "System32/findstr.exe", "verified"]
              if WINDOWS else ["/bin/cat"])
    options = ["--windows-os-pipes"] if WINDOWS else []
    for system, grants in (("standard", []), ("minimal", []), ("standard", ["--read", "."]), ("minimal", ["--read", "."])):
        result = subprocess.run(
            [cli, "run", "--system", system, *grants, *options, "--", *reader, path],
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
        )
        if grants:
            assert result.returncode == 0 and result.stdout.strip() == b"verified", result
        else:
            assert result.returncode in (1, 2) and not result.stdout, result
            assert b"cageforge-cli:" not in result.stderr, result


def check_windows_glob_ceiling(cli, root, *, mxc):
    # Keep IPC, the selected reader and the policy base identical. Only the
    # second ceiling introduces a glob, and only the backend is overridden.
    base = root / "ceiling-glob"
    files = base / "app" / "nested"
    files.mkdir(parents=True)
    reader = Path(os.environ["SystemRoot"]) / "System32/findstr.exe"
    protected = files / "hidden.key"
    protected.write_text("match private\n", encoding="ascii")
    (files / "open.txt").write_text("match public\n", encoding="ascii")
    config = base / "profile.toml"
    fixture = Path(__file__).resolve().parents[2] / "crates/cageforge/tests/launch/windows_glob.toml"
    config.write_text(fixture.read_text(encoding="utf-8").replace(
        r"C:\Windows\System32\findstr.exe", str(reader)), encoding="utf-8")
    for backend in ([None, "mxc", "acl"] if mxc else [None, "acl"]):
        selected = "Mxc" if mxc and backend != "acl" else "Acl"
        options = ["--windows-backend", backend] if backend else []

        def invoke(*args, action="run"):
            return subprocess.run(
                [cli, "--color", "never", "--diagnostic-format", "json", "--acl-warning", "never",
                 action, "--config", config, *options, *args],
                cwd=root, capture_output=True, text=True, errors="replace",
                stdin=subprocess.DEVNULL, timeout=90,
            )

        control = invoke("--profile", "exact", "--", reader, "match", protected)
        assert control.returncode == 0 and control.stdout.strip() == "match private", control
        for action in ("doctor", "explain", "check", "run"):
            result = invoke(action=action)
            if action == "doctor":
                assert f"Selected backend: {selected}" in result.stdout, result
                assert "Windows setup and pinned runner resources:" in result.stdout, result
                assert "helper" in result.stdout.lower(), result
            if selected == "Mxc":
                assert result.returncode == 2, result
                assert failure_report(action, result.stderr)["code"] == "windows_mxc_glob_unsupported", result
                assert action == "doctor" or not result.stdout.strip(), result
            else:
                assert result.returncode == 0, result
                if action == "run":
                    assert result.stdout.strip() == "match public", result
                    expect_child_denial(invoke, "acl", reader, "match", protected)


def check_windows_temp(cli, work, backend):
    cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
    options = ["--temp", "private", "--windows-backend", backend, "--windows-os-pipes"]
    if backend == "mxc":
        for action in ("check", "run"):
            refused = subprocess.run(
                [cli, "--diagnostic-format", "json", action, *options,
                 "--", cmd, "/d", "/c", "echo", "unexpected"],
                cwd=work, capture_output=True, text=True, timeout=90)
            assert refused.returncode and not refused.stdout.strip(), refused
            diagnostic = json.loads(refused.stderr)
            assert diagnostic["code"] == "windows_mxc_private_temp_sockets", refused
            assert "--windows-backend acl (slower)" in diagnostic["hint"], refused
            assert "--windows-os-sockets" in diagnostic["hint"] and "Temp::" not in diagnostic["hint"], refused
        options.append("--windows-os-sockets")
    # Preparation must accept the valid combination without running the command.
    checked = subprocess.run([cli, "check", *options, "--", cmd, "/d", "/c", "echo", "unexpected"],
                             cwd=work, capture_output=True, text=True, timeout=90)
    assert checked.returncode == 0 and "unexpected" not in checked.stdout, checked
    common = [cli, "--diagnostic-format", "json", "run", *options]
    # Use three independent references to the same storage. The child must
    # create and read the marker. The parent checks cleanup after exit.
    result = subprocess.run([*common, "--", cmd, "/d", "/c", "echo", "%TMPDIR%", "&&",
                             "echo", "%TMP%", "&&", "echo", "%TEMP%", "&&",
                             "echo", "verified", r">%TEMP%\marker", "&&", "type", r"%TMP%\marker"],
                            cwd=work, capture_output=True, text=True, errors="replace", timeout=90)
    assert result.returncode == 0, result
    directory, tmp, temp, marker = result.stdout.strip().splitlines()
    path = Path(directory.strip())
    assert path == Path(tmp.strip()) == Path(temp.strip()), result
    assert marker.strip() == "verified" and path.is_absolute() and not path.exists(), result
    print(f"Windows {backend} private temp: write, read and cleanup passed", flush=True)


def expect_child_denial(invoke, backend, *command):
    # A failed launch and a denied child read can both exit with status 2.
    # Keep CLI diagnostics separate from the native program's stderr.
    with TemporaryDirectory() as directory:
        report = Path(directory) / "diagnostics.jsonl"
        result = invoke("--diagnostic-file", report, "--", *command)
        if report.exists():
            notice = json.loads(report.read_text(encoding="utf-8"))
            assert backend == "acl" and notice.get("severity") == "warning", notice
            assert notice.get("code") == "windows_legacy_acl" and notice.get("message"), notice
        assert result.returncode in (1, 2) and not result.stdout, result
        assert result.stderr.strip() and "cageforge-cli:" not in result.stderr, result


def check_policy_examples(cli, root):
    # Same names in the caller and file directories expose accidental cwd use.
    base = root / "policy space"
    caller = root / "caller"
    for directory in [base, caller]:
        for area in ["app", "app/private", "private", "reports"]:
            path = directory / area
            path.mkdir(parents=True)
            (path / "job.log").write_text(f"error {directory.name} {area}\n", encoding="ascii")
    target = "error policy space app"
    system = Path(os.environ["SystemRoot"]) / "System32" if WINDOWS else Path("/usr/bin")
    reader = system / ("findstr.exe" if WINDOWS else "grep")
    env = dict(os.environ, DEMO_PRIVATE="dummy", DEMO_OLD="dummy", DEMO_ORDINARY="dummy")

    def launch(name, profile=None):
        config = stage(base, name)
        if WINDOWS:
            config.write_text(config.read_text(encoding="utf-8").replace(
                r"C:\Windows\System32\findstr.exe", str(reader)), encoding="utf-8")
        review = preview(cli, caller, config, profile=profile)
        options = ["--config", config]
        if profile:
            options += ["--profile", profile]

        def invoke(*args, action="run"):
            return subprocess.run(
                [cli, "--diagnostic-format", "json", action, *options, *args],
                cwd=caller, env=env, capture_output=True, text=True,
                errors="replace", stdin=subprocess.DEVNULL, timeout=90,
            )

        for args in [(), ("--", reader, "error", "job.log")]:
            result = invoke(*args)
            assert result.returncode == 0 and result.stdout.strip() == target, result
        # Require a denial from the actual reader. Each file has a positive
        # host control and the exact same command just read the application log.
        private = base / ("app/private" if name == "permission-ceiling-shared.toml" else "private") / "job.log"
        control = subprocess.run([reader, "error", private], check=True, capture_output=True, timeout=10)
        assert b"error" in control.stdout
        expect_child_denial(invoke, review["backend"], reader, "error", private)
        record(RESULTS, name, profile, review)
        return invoke, review["backend"]

    agent, _ = launch("permission-ceiling.toml")
    proposal = agent("--request-read", "reports", action="explain")
    assert proposal.returncode == 0 and "Deny -> Read" in proposal.stdout, proposal
    for flag, directory in [("--request-read-write", "reports"), ("--request-read", "private")]:
        denial = agent("--approve", flag, directory)
        assert denial.returncode == 2 and not denial.stdout, denial
        assert json.loads(denial.stderr)["code"] == "approval_ceiling_exceeded", denial

    for profile in [None, "reader", "writer", "review"]:
        runner, backend = launch("permission-ceiling-shared.toml", profile)
        name = f"{profile or 'default'}.out"
        file = base / "app" / name
        write = ([system / "cmd.exe", "/d", "/c", "echo", "new", ">", name] if WINDOWS
                 else ["/bin/sh", "-c", f"echo new > {name}"])
        if profile == "writer":
            result = runner("--", *write)
            assert result.returncode == 0 and file.read_text().strip() == "new", result
        else:
            expect_child_denial(runner, backend, *write)
            assert not file.exists(), file
        assert not (caller / "app" / name).exists()

    launch("ceiling-platforms.toml")
    launch("command-options.toml")
    environment, _ = launch("environment-limits.toml")
    observe = ([system / "cmd.exe", "/d", "/c",
                "if not defined DEMO_PRIVATE if not defined DEMO_OLD if not defined DEMO_ORDINARY echo %LANG%"]
               if WINDOWS else ["/bin/sh", "-c",
                                'test -z "${DEMO_PRIVATE+x}${DEMO_OLD+x}${DEMO_ORDINARY+x}" && echo "$LANG"'])
    result = environment("--", *observe)
    assert result.returncode == 0 and result.stdout.strip() == "C", result


def stage_macos_runtime(root):
    runtime = root / "runtime-tool"
    runtime.mkdir()
    # Keep the executable mode. macOS can reject attempts to copy system file flags.
    shutil.copy("/bin/echo", runtime / "echo")
    return runtime


def check_desktop_example(cli, root, backend=None):
    # The published profile runs on Windows and macOS. Only Linux needs a display.
    work = root / f"desktop-{backend or PLATFORM}"
    work.mkdir()
    linux = PLATFORM == "linux"
    run_example(cli, root, work, "linux-desktop", "echo verified", "echo verified",
                approve=False, denied=linux, backend=backend,
                env=dict(os.environ, DISPLAY="", WAYLAND_DISPLAY="") if linux else None)
    if not WINDOWS:
        return

    # Remove only the Windows opt-in. Never count this negative control as
    # the result of running the published document.
    source = (work / "linux-desktop.toml").read_text(encoding="utf-8")
    opt_in = 'windows_named_pipe_mode = "os_policy"'
    assert source.count(opt_in) == 1
    strict = work / "strict-pipes.toml"
    strict.write_text(source.replace(opt_in, ""), encoding="utf-8")
    cmd = Path(os.environ["SystemRoot"]) / "System32/cmd.exe"
    for action in ("check", "run"):
        result = subprocess.run(
            [cli, "--diagnostic-format", "json", action, "--config", strict, "--windows-backend", backend,
             "--", cmd, "/d", "/c", "echo verified"],
            cwd=work, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=90,
        )
        assert result.returncode == 2 and not result.stdout.strip(), result
        desktop_denial(failure_report(action, result.stderr), PLATFORM)


def check_platform_examples(cli, root):
    work = root / "tools"
    work.mkdir()
    run_example(cli, root, work, "permission-on-demand", "echo verified", "echo verified", approve=False)
    check_desktop_example(cli, root, backend="acl" if WINDOWS else None)
    if WINDOWS:
        run_example(cli, root, work, "local-ipc-platforms", "", "echo verified")
    else:
        sock = root / "service.sock"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(sock))
            listener.listen()
            # Replace the longer macOS sample first to avoid a partial Linux match.
            replacements = [("/var/run/tool/service.sock", sock), ("/run/tool/service.sock", sock)]
            if PLATFORM == "linux":
                doctor = subprocess.run([cli, "--color", "never", "doctor"],
                                        capture_output=True, text=True, check=True, timeout=60)
                missing = "Offline Unix sockets (optional): unavailable" in doctor.stdout
            else:
                missing = False
            outcome = run_example(cli, root, work, "local-ipc-platforms", "echo verified", "",
                                  replacements=replacements, denied=missing)
            if missing:
                assert outcome["code"] == "linux_offline_unix_socket_unavailable", outcome
    if PLATFORM == "macos":
        runtime = stage_macos_runtime(root)
        name = "runnable/macos/runtime-executable.toml"
        config = stage(work, name)
        source = config.read_text(encoding="utf-8").replace("/tmp/cageforge-macos-runtime", str(runtime))
        config.write_text(source, encoding="utf-8")
        review = preview(cli, work, config)
        result = subprocess.run([cli, "run", "--config", config], cwd=work, check=True,
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=90)
        assert result.stdout.strip() == b"cageforge-runtime-root-smoke", result
        record(RESULTS, name, None, review)


def offline(cli, root, work):
    manual = manual_examples.check_filesystem(cli, root, expect_child_denial, backend="acl" if WINDOWS else None)
    check_child_stdin(cli, root)
    check_policy_examples(cli, root)
    check_platform_examples(cli, root)
    if WINDOWS:
        check_windows_glob_ceiling(cli, root, mxc=False)
        check_windows_temp(cli, work, "acl")
        with local_origin() as origin:
            check_windows_profiles(cli, root, work, origin, offline_only=True)
    # The introductory profile allows automatic engine selection. Keep the
    # closed-input example separate, since it explicitly selects ACL on Windows.
    log = work / "job.log"
    log.write_text(readme_examples.search_sample(), encoding="ascii")
    search = stage(work, "search.toml")
    review = preview(cli, work, search)
    result = readme_examples.invoke(cli, work, ["run", "--config", search.name])
    assert result.stdout.splitlines() == ["2:ready"], result
    record(RESULTS, "search.toml", None, review)
    log.write_text("start\nerror: missing input\nstop\n", encoding="ascii")
    profile = stage(work, "log.toml")
    review = preview(cli, work, profile)
    for action in ("check", "run"):
        result = subprocess.run([cli, action, "--config", profile], cwd=work, capture_output=True,
                                text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=90)
        assert result.returncode == 0, result
        if action == "run":
            assert result.stdout.splitlines() == ["2:error: missing input"], result

    record(RESULTS, "log.toml", None, review)
    (work / "input.txt").write_text("verified\n", encoding="ascii")
    check_workspace_access(cli, work, work / "input.txt")
    # The default working directory can be a system directory for a file-only
    # grant. Pass an absolute input. The child must write only to private temp.
    source = work / "input.txt"
    private_input = shlex.quote(str(source))
    run_example(cli, root, work, "private-temp",
                f'cat {private_input} >"$TMPDIR/out" && cat "$TMPDIR/out" && ! (echo bad >{private_input})',
                ["cmd.exe", "/d", "/c", "<", source, "set", "/p", "line=", "&&",
                 "echo", "verified", ">%TEMP%\\out", "&&", "type", "%TMP%\\out",
                 "&&", "(", "(echo bad)", ">", source, "||", "exit", "/b", "0", ")"])
    assert source.read_text().strip() == "verified"
    run_example(cli, root, work, "minimal-policy",
                "cat input.txt && ! (echo changed >input.txt)", "(echo changed)>input.txt || type input.txt")
    assert (work / "input.txt").read_text().strip() == "verified"
    run_example(cli, root, work, "environment-order",
                'test -z "${EXAMPLE_TOKEN+x}" && printf "%s\\n" "$OVERRIDE"',
                'if not defined EXAMPLE_TOKEN echo %OVERRIDE%', expected="explicit")
    (work / ".git").mkdir()
    (work / ".cargo").mkdir()
    protected = work / ".cargo/settings"
    protected.write_text("preserved\n", encoding="ascii")
    run_example(cli, root, work, "trusted-metadata-write",
                "echo ok >.git/example && ! (echo changed >.cargo/settings) && echo verified",
                "echo ok>.git\\example && ((echo changed)>.cargo\\settings || echo verified)")
    assert (work / ".git/example").read_text().strip() == "ok"
    assert protected.read_text().strip() == "preserved"
    (work / "project").mkdir()
    (work / "generated").mkdir()
    (work / "project/secrets").mkdir(parents=True, exist_ok=True)
    pinned = work / "project/secrets/config"
    pinned.write_text("original", encoding="ascii")
    run_example(cli, root, work, "workspace-development",
                "echo ok >artifact && ! (echo changed >secrets/config) && echo verified",
                r"echo ok>artifact && ((echo changed)>secrets\config || echo verified)")
    assert pinned.read_text() == "original"
    assert (work / "project/artifact").read_text().strip() == "ok"

    site = root / "runtime"
    site.mkdir()
    data = site / "tool.conf"
    data.write_text("verified\n", encoding="ascii")
    path, replacement = {"linux": ("/etc/example-tool/tool.conf", data),
                         "macos": ("/opt/example-tool/runtime", site),
                         "windows": (r"C:\Apps\ExampleTool", site)}[PLATFORM]
    read = "cat " + shlex.quote(str(data))
    read_win = ["cmd.exe", "/d", "/c", "type", data]
    run_example(cli, root, work, "additional-runtime-paths", read, read_win,
                replacements=[(path, replacement)])
    config_path = {"linux": "/etc/tool/config", "macos": "/Library/Application Support/tool/config",
                   "windows": "C:/ProgramData/tool/config"}[PLATFORM]
    # TYPE enumerates the parent directory. This profile grants only the file.
    read_file_win = ["cmd.exe", "/d", "/v:on", "/c", "<", data, "set", "/p", "line=",
                     "&&", "echo", "!line!"]
    store = run_example(cli, root, work, "permission-preflight", read, read_file_win,
                        replacements=[(config_path, data)])
    assert store.is_file(), store
    run_example(cli, root, work, "permission-preflight", read, read_file_win,
                replacements=[(config_path, data)], approve=False)
    store = run_example(cli, root, work, "permission-session",
                        "echo verified >session.txt && cat session.txt",
                        "echo verified>session.txt && type session.txt")
    assert (work / "session.txt").read_text().strip() == "verified"
    assert not store.exists(), store
    return readme_examples.offline(cli, root, PLATFORM), manual


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        if self.path != "/probe":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(b"verified")))
        self.end_headers()
        self.wfile.write(b"verified")


@contextmanager
def local_origin():
    with HTTPServer(("127.0.0.1", 0), Origin) as origin:
        origin.requests = 0
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield origin
        finally:
            origin.shutdown()
            worker.join()


def check_windows_profiles(cli, root, work, origin, *, offline_only=False, acl_only=False):
    # The published file supplies the engine, IP policy and IPC choices.
    # Only substitute the ephemeral port of this local HTTP server.
    source = (EXAMPLES / "runnable/windows/network.toml").read_text(encoding="utf-8")
    address = f"127.0.0.1:{origin.server_port}"
    assert 'pattern = "127.0.0.1:8080"' in source
    config = work / "network.toml"
    config.write_text(source.replace("127.0.0.1:8080", address), encoding="utf-8")
    curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"

    def request(profile, url, expected, backend=None):
        before = origin.requests
        selection = ["--profile", profile] if profile else []
        if backend:
            selection += ["--windows-backend", backend]
        bypass = ["--noproxy", "*"] if profile in (None, "offline", "direct") else []
        review = preview(cli, work, config, [curl, "-q", *bypass, "-sS", url], profile, backend)
        result = subprocess.run(
            [cli, "run", "--config", config, *selection, "--", curl, "-q", *bypass, "-sS",
             "--max-time", "8", "--output", "NUL", "--write-out", "%{http_code}", url],
            cwd=work, capture_output=True, text=True, errors="replace",
            stdin=subprocess.DEVNULL, timeout=90,
        )
        if expected == "000":
            assert result.returncode in (7, 28), (profile, result)
        else:
            assert result.returncode == 0, (profile, result)
        assert result.stdout.strip() == expected, (profile, result)
        assert origin.requests == before + int(expected == "200"), (profile, result)
        record(RESULTS, "runnable/windows/network.toml", profile, review)

    url = f"http://{address}/probe"
    # A missing client or an unreachable server must not pass as an offline denial.
    control = subprocess.run([curl, "-q", "--noproxy", "*", "-fsS", "--max-time", "5", url],
                             check=True, capture_output=True, timeout=10)
    assert control.stdout == b"verified"
    if offline_only:
        request(None, url, "000")
        request("offline", url, "000")
        print("network.toml: default and named offline denied localhost", flush=True)
        return
    request("direct", url, "200")
    print("network.toml: direct reached localhost", flush=True)
    profiles = ("proxy", "acl-proxy") if acl_only else ("proxy", "mxc-proxy", "acl-proxy")
    for profile in profiles:
        request(profile, url, "200")
        request(profile, f"http://localhost:{origin.server_port}/probe", "403")
        print(f"network.toml: {profile} allowed the exact IP and denied a different host", flush=True)

    if not acl_only:
        # Use an actual published offline file. Override only its engine.
        root_input = work / "input.txt"
        root_input.touch(exist_ok=True)
        for action in ("check", "run"):
            result = subprocess.run(
                [cli, "--diagnostic-format", "json", action, "--config", stage(work, "private-temp.toml"),
                 "--windows-backend", "mxc", "--", curl, "-q", "--version"],
                cwd=work, capture_output=True, text=True, timeout=90,
            )
            assert result.returncode and not result.stdout.strip(), result
            report = json.loads(result.stderr)
            assert report["code"] == "windows_mxc_private_temp_sockets", result
            assert report["profile"] == "scratch" and report["field"] == "filesystem.temp", result
            assert 'unix_socket_mode = "enabled"' in report["hint"], result
    # Add only private storage. The direct and proxy route checks must still hold.
    private = source.replace("127.0.0.1:8080", address).replace(
        "[profiles.offline.filesystem]", '[profiles.offline.filesystem]\ntemp = "private"')
    assert 'temp = "private"' in private
    config.write_text(private, encoding="utf-8")
    for backend in (["acl"] if acl_only else ["acl", "mxc"]):
        request("direct", url, "200", backend)
        request(f"{backend}-proxy", url, "200")
        request(f"{backend}-proxy", f"http://localhost:{origin.server_port}/probe", "403")
        print(f"Windows {backend} Direct and Proxy with private temp passed", flush=True)


def check_mxc_loopback(cli, work, curl, origin, url):
    # Use the same client and live origin for the positive and negative cases.
    for mode in ("direct", "offline"):
        options = (["--config", stage(work, "direct-network.toml")] if mode == "direct" else ["--windows-os-pipes"])
        before = origin.requests
        result = subprocess.run(
            [cli, "run", "--windows-backend", "mxc", *options,
             "--", curl, "-q", "--noproxy", "*", "-fsS", "--max-time", "5", url],
            cwd=work, capture_output=True, text=True, errors="replace",
            stdin=subprocess.DEVNULL, timeout=90,
        )
        if mode == "direct":
            assert result.returncode == 0 and result.stdout == "verified", result
            assert origin.requests == before + 1, (mode, before, origin.requests)
        else:
            # Require a connection failure or timeout from curl, not a CLI setup error.
            assert result.returncode in (7, 28) and not result.stdout, result
            assert origin.requests == before, (mode, before, origin.requests)
        print(f"MXC localhost ({mode}): passed", flush=True)


def check_windows_proxy(cli, work, curl, origin, url, backends):
    # Opening the gateway alone does not prove that the client can reach it.
    # Require an HTTP decision and an independent count at the real origin.
    destination = f"127.0.0.1:{origin.server_port}"
    for backend in backends:
        options = [cli, "run", "--windows-backend", backend, "--windows-os-pipes", "--windows-os-sockets"]
        for rule, status, hits in [(destination, "200", 1), ("example.invalid", "403", 0)]:
            before = origin.requests
            result = subprocess.run(
                [*options, "--net", rule, "--", curl, "-q", "-sS",
                 "--max-time", "10", "--output", "NUL", "--write-out", "%{http_code}", url],
                cwd=work, capture_output=True, text=True, errors="replace",
                stdin=subprocess.DEVNULL, timeout=90,
            )
            assert result.returncode == 0 and result.stdout.strip() == status, (backend, rule, result)
            assert origin.requests == before + hits, (backend, rule, before, origin.requests)
        print(f"Proxy allow and deny ({backend}): passed", flush=True)

        if backend == "mxc":
            # The private temp adapter starts cmd, which then starts the HTTP client.
            for temp in ("disabled", "private"):
                for direct in (False, True):
                    before = origin.requests
                    bypass = ["--noproxy", "*"] if direct else []
                    result = subprocess.run(
                        [*options, "--temp", temp, "--net", destination, "--", "cmd.exe", "/d", "/c",
                         "curl.exe", "-q", *bypass, "-fsS", "--max-time", "5", url],
                        cwd=work, capture_output=True, text=True, errors="replace",
                        stdin=subprocess.DEVNULL, timeout=90,
                    )
                    if direct:
                        assert result.returncode in (7, 28) and not result.stdout, result
                        assert origin.requests == before, result
                    else:
                        assert result.returncode == 0 and result.stdout == "verified", result
                        assert origin.requests == before + 1, result
                print(f"MXC child proxy with temp {temp} passed, direct access denied", flush=True)


def check_network_denials(cli, work):
    config = stage(work, "network-deny.toml")
    curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe" if WINDOWS else Path("/usr/bin/curl")
    source = config.read_text(encoding="utf-8").replace(r"C:\Windows\System32\curl.exe", str(curl))
    config.write_text(source, encoding="utf-8")
    review = preview(cli, work, config)
    base = [cli, "run", "--config", config]
    result = subprocess.run(base, cwd=work, capture_output=True, check=True, timeout=90)
    assert result.stdout.startswith(b"curl "), result
    with local_origin() as allowed, local_origin() as blocked:
        # Independent live controls for both ports. Keep the deny exception
        # inside the broad host grant and retain the local-address restriction.
        args = [curl, "-q", "--max-time", "8", "-sS", "-o", os.devnull, "-w", "%{http_code}"]
        endpoints = [(allowed, "200"), (blocked, "403")]
        for server, _ in endpoints:
            url = f"http://127.0.0.1:{server.server_port}/probe"
            ok = subprocess.run([*args, "--noproxy", "*", url], capture_output=True, check=True, timeout=12)
            assert ok.stdout == b"200" and server.requests == 1, ok
        source = source.replace("**.example.com", "127.0.0.1").replace(
            "private.example.com:443", f"127.0.0.1:{blocked.server_port}")
        config.write_text(source, encoding="utf-8")
        for server, expected in endpoints:
            url = f"http://127.0.0.1:{server.server_port}/probe"
            result = subprocess.run([*base, "--", *args, url], cwd=work, capture_output=True,
                                    check=True, timeout=90, text=True, stdin=subprocess.DEVNULL)
            assert result.stdout == expected, result
            assert server.requests == 1 + int(expected == "200"), (url, result)
    record(RESULTS, "network-deny.toml", None, review)


def check_network_limits(cli, work, origin):
    config = stage(work, "network-limits.toml")
    source = config.read_text(encoding="utf-8").replace("127.0.0.1:8080", f"127.0.0.1:{origin.server_port}")
    if WINDOWS:
        source = source.replace(r"C:\Windows\System32\curl.exe", str(Path(os.environ["SystemRoot"]) / "System32/curl.exe"))
    config.write_text(source, encoding="utf-8")
    review = preview(cli, work, config)
    base = [cli, "run", "--config", config]
    before = origin.requests
    result = subprocess.run(base, cwd=work, check=True, capture_output=True, timeout=90)
    assert result.stdout == b"verified" and origin.requests == before + 1, result

    # A single curl process fetches the same 8-byte body twice. Each request
    # fits on its own, but the second must not get a fresh allowance.
    assert 'bytes = 104857600' in source
    url = f"http://127.0.0.1:{origin.server_port}/probe"
    curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe" if WINDOWS else Path("/usr/bin/curl")
    config.write_text(source.replace("bytes = 104857600", "bytes = 8"), encoding="utf-8")
    result = subprocess.run([*base, "--", curl, "-q", "-fsS", "--max-time", "10", url, url],
                            cwd=work, capture_output=True, timeout=90, stdin=subprocess.DEVNULL)
    assert result.returncode != 0 and result.stdout == b"verified", result
    assert origin.requests == before + 3, (origin.requests, result)
    record(RESULTS, "network-limits.toml", None, review)


def check_manual_network(cli, work, origin, backend=None):
    """Bind the example destinations to this test's HTTP server. Never contact the example hosts."""
    curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe" if WINDOWS else Path("/usr/bin/curl")
    address = f"127.0.0.1:{origin.server_port}"
    url = f"http://{address}/probe"
    selection = ["--windows-backend", backend] if backend else []
    config = work / "manual network.toml"
    command = [curl, "-q", "-sS", "--max-time", "8", "--output", os.devnull,
               "--write-out", "%{http_code}"]
    # Check both curl's response and the origin count so a network
    # or launcher failure cannot pass.
    def probe(target, status, *, direct=False):
        before = origin.requests
        bypass = ["--noproxy", "*"] if direct else []
        result = subprocess.run(
            [cli, "run", "--config", config, *selection, "--", *command, *bypass, target],
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90,
        )
        assert result.returncode in ((7, 28) if direct else (0,)), result
        assert result.stdout.strip() == status, result
        assert origin.requests == before + int(status == "200"), (before, origin.requests, result)

    documents = {}
    for name in ("network", "gateway", "network-cidr", "read-only"):
        documents[name] = subprocess.run([cli, "manual", "examples", name], cwd=work, check=True,
                                         capture_output=True, timeout=30).stdout
        source = documents[name].decode("utf-8")
        if name == "read-only":
            config.write_text(source, encoding="utf-8")
            probe(url, "000", direct=True)
            continue
        assert 'local_network_access = "deny"' in source
        local = source.replace('local_network_access = "deny"', 'local_network_access = "allow"')
        if name == "network-cidr":
            # Keep one reachable server. Move the /32 exception onto it to test Deny.
            assert "192.168.0.0/24:443" in source and "192.168.0.42/32:443" in source
            host = "127.0.0.0/24"
            denied = f"127.0.0.42/32:{origin.server_port}"
            local = local.replace("192.168.0.42/32:443", denied).replace("192.168.0.0/24:443",
                                                                       f"{host}:{origin.server_port}")
        else:
            assert 'pattern = "example.org:443"' in source
            host = "127.0.0.1"
            local = local.replace('pattern = "example.org:443"', f'pattern = "{address}"')
        config.write_text(local, encoding="utf-8")
        preview(cli, work, config, [*command, url], backend=backend)
        probe(url, "200")
        probe(f"http://localhost:{origin.server_port}/probe", "403")
        # Keep the target reachable. Only change the permitted port.
        config.write_text(local.replace(f"{host}:{origin.server_port}",
                                        f"{host}:{origin.server_port % 65535 + 1}"), encoding="utf-8")
        probe(url, "403")
        if name == "network-cidr":
            config.write_text(local.replace(denied, f"127.0.0.1/32:{origin.server_port}"), encoding="utf-8")
            probe(url, "403")
    print(f"{backend or PLATFORM}: manual network examples enforced host, subnet, exception and port, "
          "read-only blocked direct access", flush=True)
    return manual_results(documents, backend or ("seatbelt" if PLATFORM == "macos" else PLATFORM), "network")


def network(cli, root, work):
    documentation = []
    manual = []
    engines = (None,)
    if WINDOWS:
        doctor = subprocess.run([cli, "--color", "never", "doctor"], cwd=work,
                                capture_output=True, text=True, check=True, timeout=90)
        mxc = "Selected backend: Mxc" in doctor.stdout.splitlines()
        engines = ("acl", "mxc") if mxc else ("acl",)
        if mxc:
            check_windows_glob_ceiling(cli, root, mxc=True)
            check_desktop_example(cli, root, backend="mxc")
            manual = manual_examples.check_filesystem(cli, root, expect_child_denial, backend="mxc")
    check_network_denials(cli, work)
    with local_origin() as origin:
        check_network_limits(cli, work, origin)
        for engine in engines:
            manual.extend(check_manual_network(cli, work, origin, engine))
        url = f"http://127.0.0.1:{origin.server_port}/probe"
        if WINDOWS:
            curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
            arguments = ["-q", "--noproxy", "*", "-fsS", url]
            failures = []
            # Keep the ACL absolute-path case. MXC can start an absolute
            # executable directly and use shell lookup in this empty workspace.
            for label, backend, command in [
                ("curl.exe", "auto", [curl, *arguments]),
                ("cmd.exe -> curl.exe", "auto", ["cmd.exe", "/d", "/c", "curl.exe", *arguments]),
                ("ACL cmd.exe -> absolute curl.exe", "acl", ["cmd.exe", "/d", "/c", curl, *arguments]),
            ]:
                try:
                    run_example(cli, root, work, "direct-network", "", command, backend=backend)
                    print(f"Direct localhost ({label}): passed", flush=True)
                except (AssertionError, subprocess.TimeoutExpired) as error:
                    failures.append(f"Direct localhost ({label}): {error}")
            if failures:
                raise AssertionError("\n".join(failures))
            check_windows_profiles(cli, root, work, origin, acl_only=not mxc)
            if mxc:
                documentation = readme_examples.windows(cli, root, origin)
                check_windows_temp(cli, work, "mxc")
                check_mxc_loopback(cli, work, curl, origin, url)
            backends = ("auto", "mxc", "acl") if mxc else ("auto", "acl")
            check_windows_proxy(cli, work, curl, origin, url, backends)
            fixture = work / "nested-cmd.exe"
            shutil.copyfile(cli.with_name("cageforge-windows-test-fixture.exe"), fixture)
            (work / "approved.txt").write_bytes(b"permitted")
            private = root / "ungranted.txt"
            private.write_bytes(b"private fixture")
            nested = [fixture, "--nested-cmd", "0", private, url]
            run_example(cli, root, work, "direct-network", "",
                        [*nested, "--shell-names"], backend="auto")
            run_example(cli, root, work, "direct-network", "", nested, backend="acl")
        else:
            run_example(cli, root, work, "direct-network",
                        f"/usr/bin/curl -q --noproxy '*' -fsS {url}", "")
    (work / "readonly.txt").write_text("verified\n", encoding="ascii")
    for profile in [None, "gateway-base", "restricted-network"]:
        run_example(cli, root, work, "network-gateway",
                    "cat readonly.txt && ! (echo bad >readonly.txt)",
                    "(echo bad)>readonly.txt || type readonly.txt", profile=profile)
    # local-tools intentionally grants no workspace access.
    path = work / "readonly.txt"
    run_example(cli, root, work, "network-gateway",
                f'! cat {shlex.quote(str(path))} && echo verified',
                ["cmd.exe", "/d", "/c", "type", path, "||", "echo", "verified"],
                profile="local-tools")
    assert (work / "readonly.txt").read_text().strip() == "verified"
    (work / "cache").mkdir()
    (work / "artifacts").mkdir()
    (work / "cache/closed").write_text("closed", encoding="ascii")
    run_example(cli, root, work, "profile-inheritance",
                'cat cache/closed && ! (echo bad >cache/closed)',
                r"(echo bad)>cache\closed || type cache\closed", profile="base", expected="closed")
    for profile in [None, "ci"]:
        run_example(cli, root, work, "profile-inheritance",
                    'echo "$CI_JOB" >"$TMPDIR/job" && ! (cat cache/closed) && cat "$TMPDIR/job"',
                    r"echo %CI_JOB%>%TMPDIR%\job && (type cache\closed || type %TMPDIR%\job)",
                    expected="cageforge", profile=profile)
    for profile in [None, "approval-base", "tool"]:
        run_example(cli, root, work, "permission-inheritance",
                    "echo verified >inherited && cat inherited",
                    "echo verified>inherited && type inherited", profile=profile,
                    approve=not WINDOWS or profile == "approval-base")
    assert (work / "inherited").read_text().strip() == "verified"
    # The all-fields references use host paths and a sample command. Provide
    # the sites in a disposable directory while keeping their policy fields.
    (work / "src/secrets").mkdir(parents=True)
    (work / "relative/workspace").mkdir(parents=True)
    # A read-only external dependency must not alias the writable project.
    dependency = root / "dependency"
    dependency.mkdir()
    (work / "target").mkdir()
    target = "platform-targets-windows" if WINDOWS else "platform-targets-unix"
    if WINDOWS:
        paths = [("C:/work/project", dependency), ("C:/cageforge-example", root / "site")]
        # MXC rejects filesystem globs before evaluating the local IPC rules.
        # Exercise the previous IPC failure independently on ACL.
        if mxc:
            glob = run_example(cli, root, work, target, "", "echo unexpected", denied=True,
                               replacements=paths, backend="mxc")
            assert glob["code"] == "windows_mxc_glob_unsupported", glob
        report = run_example(cli, root, work, target, "", "echo unexpected", denied=True,
                             replacements=paths, backend="acl")
        assert report["category"] == "unsupported" and report["stage"] == "prepare", report
        assert report.get("resource", {}).get("value") in {
            "network_local_ipc_isolation", "network_windows_named_pipe_rules"
        }, report
    else:
        (root / "site").mkdir()
        sock = root / "example.sock"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(sock))
            listener.listen()
            # The profile discards stdout and pipes stderr even after an argv override.
            run_example(cli, root, work, target,
                        "echo ok >artifact && ! (echo bad >secrets/blocked) && "
                        "echo discarded && echo verified >&2", "",
                        expected="", stderr_marker="verified",
                        replacements=[("/work/project", dependency), ("/var/tmp/cageforge-example", root / "site"),
                                      ("/var/run/cageforge-example.sock", sock)])
        assert (work / "src/artifact").read_text().strip() == "ok"
        assert not (work / "src/secrets/blocked").exists()
    return documentation, manual


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        work = root / "workspace"
        work.mkdir()
        if not sys.argv[2:]:
            raise SystemExit("Specify offline, network or manual")
        if "offline" in sys.argv[2:] or "manual" in sys.argv[2:]:
            manual_examples.check_standalone(cli, root)
        for suite in sys.argv[2:]:
            if suite == "manual":
                # The compact hosted job has macOS or Server (ACL). The full
                # native jobs run these same checks inside offline and network.
                backend = "acl" if WINDOWS else None
                files = manual_examples.check_filesystem(cli, root, expect_child_denial, backend=backend)
                with local_origin() as origin:
                    proxy = check_manual_network(cli, work, origin, backend)
                if files + proxy != expected_manual(PLATFORM, suite):
                    raise ValueError(f"Missing, stale or failed manual examples for {PLATFORM}")
                continue
            RESULTS.clear()
            documentation, manual = {"offline": offline, "network": network}[suite](cli, root, work)
            save(cli, suite, RESULTS, documentation, manual=manual)
