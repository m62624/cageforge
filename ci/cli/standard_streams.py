# SPDX-License-Identifier: Apache-2.0
"""Run one real CLI stream suite in each provisioned native job."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import product
import json
import os
from pathlib import Path
from shutil import copy2
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic


I, N, P = "inherit", "null", "pipe"
# Keep separate check calls for the examples in spec 0008 and stdout suppression.
CHECK_CASES = {
    (I, I, I), (N, P, P), (P, P, P), (N, N, N),
    (N, I, I), (I, P, P), (P, I, N), (N, P, N), (P, N, P),
}
LIMIT = 60
BINARY = b"input:\0\xff\xfe\r\n"


def flags(modes):
    return ["--stdin", modes[0], "--stdout", modes[1], "--stderr", modes[2]]


class Suite:
    def __init__(self, cli, root, fixture, backend):
        self.root = root
        self.base = [cli, "--diagnostic-format", "json"]
        self.policy = ["--read", "."]
        self.platform = ""
        self.mxc = False
        runtime = root / "bin"
        runtime.mkdir()
        self.probe = runtime / ("probe.exe" if os.name == "nt" else "probe")
        if fixture:
            copy2(fixture, self.probe)
        else:
            source = Path(__file__).with_name("stream-probe.rs")
            static = ["-Ctarget-feature=+crt-static"] if os.name == "nt" else []
            subprocess.run(["rustc", "--edition=2024", *static, source, "-o", self.probe],
                           check=True, timeout=LIMIT)
        if os.name == "nt":
            if backend is None:
                doctor = subprocess.check_output([cli, "doctor"], timeout=LIMIT)
                if b"Selected backend: Mxc" in doctor:
                    backend = "mxc"
                else:
                    assert b"Selected backend: Acl" in doctor, doctor
                    backend = "acl"
            self.mxc = backend == "mxc"
            self.base += ["--acl-warning", "never"]
            self.policy += ["--windows-os-pipes"]
            self.platform = ("[profiles.batch.platforms.windows.local_ipc]\n"
                             'windows_named_pipe_mode = "os_policy"\n')
        self.engine = backend or sys.platform
        self.backend = ["--windows-backend", backend] if backend else []

    def command(self, modes, *args, action="run", options=()):
        streams = flags(modes) if modes else []
        return [*self.base, action, *self.backend, *self.policy, *streams,
                *options, "--", self.probe, *args]

    def run(self, argv, data=b""):
        return subprocess.run(argv, cwd=self.root, input=data, capture_output=True, timeout=LIMIT)

    @contextmanager
    def child(self, argv, *, stderr=subprocess.PIPE):
        with subprocess.Popen(argv, cwd=self.root, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=stderr) as proc:
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=LIMIT)

    def matrix(self, temp=None):
        (self.root / "out").mkdir(exist_ok=True)
        marker = self.root / "out" / "started"
        options = ["--temp", temp] if temp else []
        if self.mxc:
            writable = [*options, "--read-write", "out", "--windows-os-sockets"]
            if temp == "private":
                # A write grant or private Temp needs an explicit socket policy on MXC.
                for action in ("check", "run"):
                    result = self.run(self.command((I, I, I), "echo", "7", action=action, options=options))
                    assert result.returncode == 2 and not result.stdout, result
                    assert json.loads(result.stderr)["code"] == "windows_mxc_private_temp_sockets", result
                options.append("--windows-os-sockets")
            # A real launch with a compatible triple must be able to leave evidence.
            result = self.run(self.command((N, P, P), "mark", options=writable))
            assert result.returncode == 7 and marker.read_bytes() == b"yes", result
            marker.unlink()

        start = monotonic()
        launched = rejected = 0
        for modes in product((I, N, P), repeat=3):
            incompatible = self.mxc and modes.count(I) in (1, 2)
            if incompatible:
                for action in ["check", "run"]:
                    result = self.run(self.command(modes, "mark", action=action, options=writable))
                    assert not marker.exists(), modes
                    self.reject(result, modes)
                rejected += 1
                continue
            if modes in CHECK_CASES:
                result = self.run(self.command(modes, "echo", "7", action="check", options=options))
                assert result.returncode == 0, result
            if temp:
                # The probe must also check input and EOF when both outputs are null.
                args = ["matrix", temp, "empty" if modes[0] == N else "bytes"]
                result = self.run(self.command(modes, *args, options=options), BINARY)
                visible = b"out:\0\xff" + (b"" if modes[0] == N else BINARY)
                error = b"err:\0\xfe"
            else:
                result = self.run(self.command(modes, "echo", "7"), b"input")
                visible = b"out:" + (b"" if modes[0] == N else b"input")
                error = b"err"
            assert result.returncode == 7, result
            assert result.stdout == (b"" if modes[1] == N else visible), result
            assert result.stderr == (b"" if modes[2] == N else error), result
            launched += 1
        expected = (9, 18) if self.mxc else (27, 0)
        assert (launched, rejected) == expected, (launched, rejected)
        label = f"{self.engine} temp={temp}" if temp else self.engine
        print(f"{label} stream combinations: {launched} launched, {rejected} rejected before launch "
              f"in {monotonic() - start:.2f}s", flush=True)

    @staticmethod
    def reject(result, modes, *, profile=False):
        assert result.returncode == 2 and not result.stdout, result
        report = json.loads(result.stderr)
        assert report["code"] == "windows_mxc_streams_unsupported", report
        assert report["workload_state"] == "not_created", report
        assert report["operation"] == "prepare_stdio" and report["field"] == "command.stdio", report
        assert " / ".join(modes) in report["message"], report
        assert "--windows-backend acl" in report["hint"], report
        assert ("command.stdio" if profile else "--stdin") in report["hint"], report

    def windows_redirects(self):
        # Compare the raw Windows command line and the parsed argv to a launch
        # with three pipes. NUL + two inherited pipes takes the MXC adapter path.
        inherited = (I, I, I)
        args = ["arguments", "", "two words", 'a"b', "ends with \\", "Привет", "a\tb", "a&b"]
        control = self.run(self.command(inherited, *args))
        assert control.returncode == 7 and control.stderr == b"err" and control.stdout, control
        with TemporaryDirectory(prefix="stream temp ") as temp:
            env = dict(os.environ, TEMP=temp, TMP=temp)
            for modes, environment in [(inherited, None), (inherited, env), (None, env)]:
                result = subprocess.run(self.command(modes, *args), cwd=self.root, env=environment,
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=LIMIT)
                assert (result.returncode, result.stdout, result.stderr) == (7, control.stdout, b"err"), result
            # A literal null stream is distinct from inheriting an outer NUL.
            for outputs in product((I, P) if not self.mxc else (P,), repeat=2):
                result = subprocess.run(self.command((N, *outputs), *args), cwd=self.root, env=env,
                                        input=BINARY, capture_output=True, timeout=LIMIT)
                assert (result.returncode, result.stdout, result.stderr) == (7, control.stdout, b"err"), result
            assert not list((Path(temp) / "Cageforge-Temp").glob("run-*"))

        with TemporaryFile() as source:
            source.write(BINARY)
            source.seek(0)
            command = self.command(inherited, "matrix", "private", "bytes")
            result = subprocess.run(command, cwd=self.root, stdin=source,
                                    capture_output=True, timeout=LIMIT)
            assert (result.returncode, result.stdout, result.stderr) == (7, b"out:\0\xff" + BINARY, b"err:\0\xfe"), result
        command = self.command(None, "matrix", "private", "empty")
        result = subprocess.run(command, cwd=self.root, stdin=subprocess.DEVNULL,
                                stderr=subprocess.STDOUT, stdout=subprocess.PIPE, timeout=LIMIT)
        assert (result.returncode, result.stdout) == (7, b"out:\0\xfferr:\0\xfe"), result

    def configured(self):
        for modes in [(N, P, P), (N, I, I)]:
            profile = self.root / "streams.toml"
            profile.write_text(
                'default_profile = "batch"\n'
                '[profiles.batch.filesystem]\n'
                'paths = [{ path = ".", access = "read" }]\n'
                '[profiles.batch.command]\n'
                f'program = {json.dumps(str(self.probe))}\n'
                'args = ["echo", "7"]\n'
                '[profiles.batch.command.stdio]\n'
                f'stdin = "{modes[0]}"\nstdout = "{modes[1]}"\nstderr = "{modes[2]}"\n'
                + self.platform, encoding="utf-8")
            for code in [7, 2]:
                replacement = [] if code == 7 else ["--", self.probe, "echo", str(code)]
                result = self.run([*self.base, "run", *self.backend, "--config", profile,
                                   *replacement], b"ignored")
                if self.mxc and modes == (N, I, I):
                    self.reject(result, modes, profile=True)
                    preview = self.run([*self.base, "explain", *self.backend, "--config", profile,
                                        *replacement])
                    assert preview.returncode == 0, preview
                    lines = [line.split() for line in preview.stdout.decode().splitlines()]
                    for stream, mode in zip(("Stdin", "Stdout", "Stderr"), modes):
                        assert [stream, mode.title()] in lines, preview
                else:
                    assert (result.returncode, result.stdout, result.stderr) == (code, b"out:", b"err"), result

    def approval(self, trace):
        preflight = ["--approval-mode", "preflight"]
        for mode in [P, N]:
            result = self.run(self.command((mode, P, N), "echo", "0", options=preflight), b"yes\n")
            assert not result.stdout and result.returncode == 2, result
            assert json.loads(result.stderr)["code"] == "cli_permission_approval_unavailable", result
        cmd = self.command((N, P, N), "echo", "0", options=[
            *preflight, "--approve", "--diagnostic-trace=full", "--diagnostic-file", trace])
        result = self.run(cmd, b"payload")
        assert (result.returncode, result.stdout, result.stderr) == (0, b"out:", b""), result
        record = json.loads(trace.read_bytes())
        assert any(e["operation"] == "workload_exit" and e["exit_code"] == 0 for e in record["events"]), record
        marker = self.root / "out" / "started"
        store = trace.parent / "permissions.json"
        extra = trace.parent / "reports"
        extra.mkdir()
        review = ["--approval-mode", "preflight-and-on-demand", "--approval-persistence",
                  "persistent", "--permission-store", store, "--request-read", extra]
        writable = ["--read-write", "out"] + (["--windows-os-sockets"] if self.backend else [])
        if self.mxc:
            # The first call would need a prompt. The second can persist a
            # grant without a terminal, so also verify its positive control.
            for temp in ["disabled", "private"]:
                preflight_store = trace.parent / f"preflight-{temp}.json"
                options = [*preflight, "--approval-persistence", "persistent",
                           "--permission-store", preflight_store, "--temp", temp, *writable]
                for approval in [[], ["--approve"]]:
                    result = self.run(self.command((N, I, I), "mark", options=options + approval))
                    self.reject(result, (N, I, I))
                    assert not marker.exists() and not preflight_store.exists(), result
                control = self.run(self.command((N, P, P), "mark", options=[*options, "--approve"]))
                assert control.returncode == 7 and marker.read_bytes() == b"yes", control
                assert preflight_store.is_file(), control
                marker.unlink()
        denied = self.command((N, P, N), "mark", options=[*review, *writable, "--approve"])
        result = self.run(denied, b"yes\n")
        assert result.returncode == 2 and not result.stdout, result
        assert json.loads(result.stderr)["code"] == "cli_permission_approval_unavailable", result
        assert not marker.exists() and not store.exists()
        if os.name == "nt":
            return
        from approval_terminal import decide

        interrupted = self.command((N, P, N), "mark", options=[*review, *writable])
        status, output, prompt = decide(interrupted, self.root, signal.SIGINT)
        assert status == -signal.SIGINT and not output, (status, output, prompt)
        assert not marker.exists() and not store.exists()
        # Use a PTY for genuine EOF, timeout and refusal. A negative decision
        # must never create a grant or trigger the marker-writing command.
        for reply, code in [(b"no\n", "cli_permission_denied"),
                            (b"\x04", "cli_permission_approval_unavailable"),
                            (None, "preflight_approval_timeout")]:
            report = trace.parent / (code + ".json")
            timeout = ["--approval-timeout-ms", "1000"] if reply is None else []
            cmd = self.command((N, P, N), "mark", options=[
                *review, *writable, *timeout, "--diagnostic-file", report])
            status, output, prompt = decide(cmd, self.root, reply)
            assert status == 2 and not output, (status, output, prompt)
            assert json.loads(report.read_bytes())["code"] == code, prompt
            assert not marker.exists() and not store.exists()
        cmd = self.command((P, P, N), "echo", "0", options=review)
        status, output, prompt = decide(cmd, self.root, b"yes\npayload\n\x04")
        assert status == 0 and output == b"out:payload\n", (status, output, prompt)
        assert store.is_file()

    def duplex(self):
        data = b"i\xff\xfe\r\n\0" * 300_000
        out = b"o\xff\0\r\n" * 300_000 + b"eof"
        err = b"e\xfe\n\0" * 300_000
        with ThreadPoolExecutor(max_workers=3) as pool, self.child(self.command((P, P, P), "duplex")) as proc:
            def send():
                with proc.stdin:
                    assert proc.stdin.write(data) == len(data)

            sender = pool.submit(send)
            # Hold stdout full until stderr has made independent progress.
            first = pool.submit(proc.stderr.read, 1_100_000).result(timeout=LIMIT)
            assert first == err[:len(first)] and len(first) == 1_100_000, len(first)
            remaining = pool.submit(proc.stderr.read)
            actual = pool.submit(proc.stdout.read)
            assert proc.wait(timeout=LIMIT) == 0
            sender.result(timeout=LIMIT)
            assert actual.result(timeout=LIMIT) == out
            assert first + remaining.result(timeout=LIMIT) == err

    def lifecycle(self):
        pipes = (P, P, P)
        empty = self.run(self.command(pipes, "echo", "0"))
        assert (empty.returncode, empty.stdout, empty.stderr) == (0, b"out:", b"err"), empty
        with TemporaryFile() as stream:
            cmd = self.command(pipes, "echo", "0")
            completed = subprocess.run(cmd, cwd=self.root, input=b"\xff\r\n\0", stdout=stream,
                                       stderr=subprocess.PIPE, timeout=LIMIT)
            stream.seek(0)
            assert (completed.returncode, stream.read(), completed.stderr) == (0, b"out:\xff\r\n\0", b"err"), completed
        early = self.run(self.command(pipes, "early"), b"x" * 2_000_000)
        assert early.returncode == 0 and early.stdout == b"done", early
        for mode, marker in [("early", b"done"), ("descendant", b"held")]:
            with self.child(self.command(pipes, mode)) as proc:
                # Keep our stdin writer open even after the command has exited.
                code = proc.wait(timeout=LIMIT)
                assert (code, proc.stdout.read(), proc.stderr.read()) == (0, marker, b""), mode
        for close_reader in [True, False]:
            # With no reader the command must be cancelled immediately. With
            # a full downstream pipe the native deadline must still fire.
            options = [] if close_reader else ["--timeout-ms", "2000"]
            with ThreadPoolExecutor(max_workers=1) as pool, self.child(
                    self.command(pipes, "flood", options=options)) as proc:
                marker = pool.submit(proc.stderr.read, 5).result(timeout=LIMIT)
                assert marker == b"ready", marker
                if close_reader:
                    proc.stdout.close()
                assert proc.wait(timeout=LIMIT) == 2
                report = json.loads(proc.stderr.read())
                if close_reader:
                    assert report["code"] == "cli_stream_transfer_failed", report
                else:
                    assert report["category"] == "timeout", report

    def merged_output(self, report):
        # With 2>&1 both writers can see the same free slot. Stop consuming
        # after one chunk and require the deadline to release both writers.
        options = ["--timeout-ms", "1500", "--diagnostic-file", report]
        cmd = self.command((N, P, P), "duplex", options=options)
        with ThreadPoolExecutor(max_workers=1) as pool, self.child(
                cmd, stderr=subprocess.STDOUT) as proc:
            first = pool.submit(proc.stdout.read, 4096).result(timeout=LIMIT)
            assert len(first) == 4096, first
            assert proc.wait(timeout=LIMIT) == 2
            assert json.loads(report.read_bytes())["category"] == "timeout"


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("cli", type=Path)
    args.add_argument("--fixture", type=Path, help="use a precompiled stream-probe binary")
    args.add_argument("--backend", choices=["acl", "mxc"])
    options = args.parse_args()
    os.environ.pop("CAGEFORGE_CONFIG", None)
    cli = options.cli.resolve(strict=True)
    with TemporaryDirectory() as tmp, TemporaryDirectory() as logs:
        suite = Suite(cli, Path(tmp).resolve(), options.fixture, options.backend)
        suite.matrix("disabled" if os.name == "nt" else None)
        suite.configured()
        suite.approval(Path(logs).resolve() / "result.json")
        suite.duplex()
        suite.lifecycle()
        if os.name == "posix":
            suite.merged_output(Path(logs).resolve() / "merged.json")
        if os.name == "nt":
            suite.matrix("private")
            suite.policy += ["--temp", "private"]
            if suite.mxc:
                suite.policy.append("--windows-os-sockets")
            suite.windows_redirects()
            suite.duplex()
            suite.lifecycle()
        print(f"{suite.engine}: CLI standard stream tests passed", flush=True)


if __name__ == "__main__":
    main()
