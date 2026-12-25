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

EXAMPLES = Path(__file__).resolve().parents[2] / "crates/cageforge-config/examples"
WINDOWS = sys.platform == "win32"
PLATFORM = {"linux": "linux", "darwin": "macos", "win32": "windows"}[sys.platform]
EXERCISED = set()


def check_coverage(suites):
    # These files have their own native launch tests: build-profile.py,
    # per-OS IPC tests, the session tests and the macOS runtime test.
    separate = {"build.toml", "local-ipc-platforms.toml", "permission-on-demand.toml",
                "runnable/macos/runtime-executable.toml"}
    network = {"direct-network.toml", "network-gateway.toml", "permission-inheritance.toml",
               "profile-inheritance.toml", "platform-targets-windows.toml", "platform-targets-unix.toml"}
    missing = []
    for path in EXAMPLES.rglob("*.toml"):
        name = path.relative_to(EXAMPLES).as_posix()
        if name in separate or (name.startswith("runnable/") and not name.startswith(f"runnable/{PLATFORM}/")):
            continue
        if name == ("platform-targets-unix.toml" if WINDOWS else "platform-targets-windows.toml"):
            continue
        suite = "network" if name in network else "offline"
        if (suite in suites or name == "runnable/windows/network.toml") and name not in EXERCISED:
            missing.append(name)
    assert not missing, f"No native example check for {sorted(missing)}"


def run_example(cli, root, workspace, name, posix, windows, *, replacements=(),
                expected="verified", approve=True, profile=None, denied=False, backend=None):
    source = (EXAMPLES / (name + ".toml")).read_text(encoding="utf-8")
    for original, value in replacements:
        assert original in source, (name, original)
        source = source.replace(original, value.as_posix())
    config = root / (name + ".toml")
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
    result = subprocess.run([*argv, "--", *command], cwd=workspace, capture_output=True,
                            text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=90,
                            env={**os.environ, "EXAMPLE_TOKEN": "excluded"})
    if denied:
        assert result.returncode != 0 and not result.stdout.strip(), (name, result)
        outcome = json.loads(result.stderr)
    else:
        assert result.returncode == 0 and result.stdout.strip() == expected, (name, result)
        outcome = store
    EXERCISED.add(name + ".toml")
    return outcome


def check_child_stdin(cli, root):
    # Windows can create a protected .git in a writable workspace. The metadata
    # example needs to create its own .git under a different policy.
    work = root / "stdin-workspace"
    work.mkdir()
    source = (EXAMPLES / "runnable" / PLATFORM / "smoke.toml").read_text(encoding="utf-8")
    if WINDOWS:
        binary = work / "stdin-probe.exe"
        subprocess.run(["rustc", "--edition=2024", Path(__file__).resolve().parents[1] / "bindings/binding-process-fixture.rs",
                        "-o", binary], check=True)
        command = [binary, "stdin-probe"]
    else:
        command = ["/bin/sh", "-c",
                   'if IFS= read -r line; then echo "$line"; else echo eof; fi; echo probe-error >&2']

    # A positive control catches a test launcher that already discards stdin.
    config = root / "stdin.toml"
    args = [cli, "run", "--config", config, "--permission-store", root / "stdin.json"]
    for settings, expected in [("", "host"), ('\n[profiles.smoke.command.stdio]\nstdin = "null"\n', "eof")]:
        config.write_text(source + settings, encoding="utf-8")
        result = subprocess.run([*args, "--approve", "--", *command], cwd=work, input="host\n",
                                capture_output=True, text=True, errors="replace", timeout=90)
        assert result.returncode == 0 and result.stdout.strip() == expected, result
        assert "probe-error" in result.stderr, result
    EXERCISED.add(f"runnable/{PLATFORM}/smoke.toml")
    print(f"{PLATFORM}: inherited and null child stdin verified", flush=True)


def check_workspace_access(cli, work, path):
    # Use an absolute argument in both runs. Only standard grants workspace reads.
    reader = ([Path(os.environ["SystemRoot"]) / "System32/findstr.exe", "verified"]
              if WINDOWS else ["/bin/cat"])
    options = ["--windows-os-pipes"] if WINDOWS else []
    for preset in ("standard", "minimal"):
        result = subprocess.run(
            [cli, "run", "--preset", preset, *options, "--", *reader, path],
            cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
        )
        if preset == "standard":
            assert result.returncode == 0 and result.stdout.strip() == b"verified", result
        else:
            assert result.returncode in (1, 2) and not result.stdout, result
            assert b"cageforge-cli:" not in result.stderr, result


def offline(cli, root, work):
    check_child_stdin(cli, root)
    if WINDOWS:
        with local_origin() as origin:
            check_windows_profiles(cli, root, work, origin, offline_only=True)
    log = work / "job.log"
    log.write_text("start\nerror: missing input\nstop\n", encoding="ascii")
    profile = EXAMPLES / "log.toml"
    for action in ("check", "run"):
        result = subprocess.run([cli, action, "--config", profile], cwd=work, capture_output=True,
                                text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=90)
        assert result.returncode == 0, result
        if action == "run":
            assert result.stdout.splitlines() == ["2:error: missing input"], result

    EXERCISED.add("log.toml")
    (work / "input.txt").write_text("verified\n", encoding="ascii")
    check_workspace_access(cli, work, work / "input.txt")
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
    run_example(cli, root, work, "workspace-development",
                "echo ok >artifact && echo verified", "echo ok>artifact && echo verified",
                replacements=[("/work/shared", work), ("/work/generated", work / "generated")])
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
    store = run_example(cli, root, work, "permission-session", "echo verified", "echo verified")
    assert not store.exists(), store


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        if self.path != "/probe":
            self.send_error(404)
            return
        self.send_response(200)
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
    config = root / "network.toml"
    config.write_text(source.replace("127.0.0.1:8080", address), encoding="utf-8")
    curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"

    def request(profile, url, expected):
        before = origin.requests
        selection = ["--profile", profile] if profile else []
        bypass = ["--noproxy", "*"] if profile in (None, "direct") else []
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

    url = f"http://{address}/probe"
    # A missing client or an unreachable server must not pass as an offline denial.
    control = subprocess.run([curl, "-q", "--noproxy", "*", "-fsS", "--max-time", "5", url],
                             check=True, capture_output=True, timeout=10)
    assert control.stdout == b"verified"
    request(None, url, "000")
    EXERCISED.add("runnable/windows/network.toml")
    print("network.toml: default offline denied localhost", flush=True)
    if offline_only:
        return
    request("direct", url, "200")
    print("network.toml: direct reached localhost", flush=True)
    profiles = ("proxy", "acl-proxy") if acl_only else ("proxy", "mxc-proxy", "acl-proxy")
    for profile in profiles:
        request(profile, url, "200")
        request(profile, f"http://localhost:{origin.server_port}/probe", "403")
        print(f"network.toml: {profile} allowed the exact IP and denied a different host", flush=True)


def check_mxc_loopback(cli, work, curl, origin, url):
    # Use the same client and live origin for the positive and negative cases.
    for preset in ("standard-online", "standard"):
        before = origin.requests
        result = subprocess.run(
            [cli, "run", "--windows-backend", "mxc", "--windows-os-pipes", "--preset", preset,
             "--", curl, "-q", "--noproxy", "*", "-fsS", "--max-time", "5", url],
            cwd=work, capture_output=True, text=True, errors="replace",
            stdin=subprocess.DEVNULL, timeout=90,
        )
        if preset == "standard-online":
            assert result.returncode == 0 and result.stdout == "verified", result
            assert origin.requests == before + 1, (preset, before, origin.requests)
        else:
            # Require a connection failure or timeout from curl, not a CLI setup error.
            assert result.returncode in (7, 28) and not result.stdout, result
            assert origin.requests == before, (preset, before, origin.requests)
        print(f"MXC localhost ({preset}): passed", flush=True)


def check_windows_proxy(cli, work, curl, origin, url, backends):
    # Opening the gateway alone does not prove that the client can reach it.
    # Require an HTTP decision and an independent count at the real origin.
    destination = f"127.0.0.1:{origin.server_port}"
    for backend in backends:
        for rule, status, hits in [(destination, "200", 1), ("example.invalid", "403", 0)]:
            before = origin.requests
            result = subprocess.run(
                [cli, "run", "--windows-backend", backend, "--windows-os-pipes",
                 "--windows-os-sockets", "--net", rule, "--", curl, "-q", "-sS",
                 "--max-time", "10", "--output", "NUL", "--write-out", "%{http_code}", url],
                cwd=work, capture_output=True, text=True, errors="replace",
                stdin=subprocess.DEVNULL, timeout=90,
            )
            assert result.returncode == 0 and result.stdout.strip() == status, (backend, rule, result)
            assert origin.requests == before + hits, (backend, rule, before, origin.requests)
        print(f"Proxy allow and deny ({backend}): passed", flush=True)


def network(cli, root, work):
    if WINDOWS:
        doctor = subprocess.run([cli, "--color", "never", "doctor"], cwd=work,
                                capture_output=True, text=True, check=True, timeout=90)
        mxc = "Selected backend: Mxc" in doctor.stdout.splitlines()
    with local_origin() as origin:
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
    run_example(cli, root, work, "network-gateway", "echo verified", "echo verified")
    (work / "cache").mkdir()
    (work / "artifacts").mkdir()
    run_example(cli, root, work, "profile-inheritance",
                'printf "%s\\n" "$CI_JOB"', "echo %CI_JOB%", expected="cageforge",
                replacements=[("/work/project", work), ("/work/cache", work / "cache"),
                              ("/work/artifacts", work / "artifacts")])
    run_example(cli, root, work, "permission-inheritance", "echo verified", "echo verified",
                approve=not WINDOWS)
    # The all-fields references use host paths and a sample command. Provide
    # the sites in a disposable directory while keeping their policy fields.
    (work / "src/secrets").mkdir(parents=True)
    (work / "relative/workspace").mkdir(parents=True)
    (work / "target").mkdir()
    target = "platform-targets-windows" if WINDOWS else "platform-targets-unix"
    if WINDOWS:
        paths = [("C:/work/project", work), ("C:/cageforge-example", root / "site")]
        # MXC rejects filesystem globs before evaluating the local IPC rules.
        # Exercise the previous IPC failure independently on ACL.
        if mxc:
            glob = run_example(cli, root, work, target, "", "echo unexpected", denied=True,
                               replacements=paths, backend="auto")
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
            run_example(cli, root, work, target, "echo verified", "",
                        replacements=[("/work/project", work), ("/var/tmp/cageforge-example", root / "site"),
                                      ("/var/run/cageforge-example.sock", sock)])


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        work = root / "workspace"
        work.mkdir()
        for suite in sys.argv[2:]:
            {"offline": offline, "network": network}[suite](cli, root, work)
            print(f"{PLATFORM}: {suite} configuration examples passed", flush=True)
        check_coverage(sys.argv[2:])
