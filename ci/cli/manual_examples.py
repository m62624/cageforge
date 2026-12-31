# SPDX-License-Identifier: Apache-2.0
"""Run the exported filesystem and approval examples on a provisioned native host."""

from functools import partial
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys


def _windows_approval(command):
    """Run only in a detached worker. Never put test input into an existing console."""
    import ctypes
    from ctypes import wintypes
    import msvcrt

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    if not api.AllocConsole():
        raise ctypes.WinError(ctypes.get_last_error())

    # INPUT_RECORD with its KEY_EVENT_RECORD member. Only this process and
    # the CLI it starts can see the test console. Send Y and Return.
    class Key(ctypes.Structure):
        _fields_ = [
            ("event", wintypes.WORD), ("down", wintypes.BOOL), ("repeat", wintypes.WORD),
            ("key", wintypes.WORD), ("scan", wintypes.WORD), ("char", wintypes.WCHAR),
            ("modifiers", wintypes.DWORD),
        ]

    keys = [Key(1, down, 1, ord(ch.upper()), 0, ch, 0) for ch in "y\r" for down in (True, False)]
    events = (Key * len(keys))(*keys)
    written = wintypes.DWORD()
    api.CreateFileW.restype = wintypes.HANDLE
    # GENERIC_READ | GENERIC_WRITE, shared read/write, OPEN_EXISTING.
    handle = api.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb") as keyboard:
        if not api.WriteConsoleInputW(wintypes.HANDLE(handle), events, len(keys), ctypes.byref(written)):
            raise ctypes.WinError(ctypes.get_last_error())
        assert written.value == len(keys), written.value
        with open("CONOUT$", "wb", buffering=0) as screen:
            result = subprocess.run(command, stdin=keyboard, stderr=screen, stdout=subprocess.PIPE, timeout=90)
    assert result.returncode == 0, result
    sys.stdout.buffer.write(result.stdout)


def _approve(command, cwd):
    if os.name != "nt":
        from approval_terminal import decide

        status, output, prompt = decide(command, cwd, b"yes\n")
        assert status == 0, (command, status, output, prompt)
        return output
    startup = subprocess.STARTUPINFO()
    startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    result = subprocess.run(
        [sys.executable, "-I", str(Path(__file__).resolve()), *command], cwd=cwd,
        startupinfo=startup, creationflags=subprocess.DETACHED_PROCESS, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=100,
    )
    assert result.returncode == 0, result
    return result.stdout


def check_standalone(cli, root):
    """Copy the executable before starting concurrent processes, outside the source tree."""
    from config_evidence import ROOT

    install = root / "standalone CLI"
    install.mkdir()
    binary = install / cli.name
    shutil.copy2(cli, binary)
    env = dict(os.environ, CAGEFORGE_CONFIG="missing.toml", CAGEFORGE_NATIVE_DIR=str(install / "missing"))

    def output(program, *args):
        result = subprocess.run([program, "manual", *args], cwd=install, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30, check=True)
        assert result.stdout and not result.stderr, result
        return result.stdout

    for args in (("--format", "text"), ("--format", "man"), ("examples",)):
        assert output(binary, *args) == output(cli, *args), args
    examples = list((ROOT / "crates/cageforge-cli/assets/examples").glob("*.toml"))
    assert len(examples) == 7
    for source in examples:
        assert output(binary, "examples", source.stem) == source.read_bytes(), source
    assert list(install.iterdir()) == [binary]


def check_filesystem(cli, root, expect_child_denial, *, backend=None):
    """Exercise actual files from a caller directory different from the policy base."""
    from config_evidence import PLATFORM, manual_results, preview

    windows = PLATFORM == "windows"
    assert backend in (("acl", "mxc") if windows else (None,))
    documents = {}
    rejected_examples = set()
    engine = backend or {"linux": "linux", "macos": "seatbelt"}[PLATFORM]
    base = root / f"manual examples {engine}"
    for name in ("src", "out", "reports"):
        (base / name).mkdir(parents=True)
    source = base / "src/input.txt"
    report = base / "reports/report file.txt"
    outside = root / f"outside {engine}.txt"
    source.write_bytes(b"verified source\n")
    report.write_bytes(b"verified report\n")
    outside.write_bytes(b"verified outside\n")
    store = root / f"approval-{engine}.json"
    if windows:
        system = Path(os.environ["SystemRoot"]) / "System32"
        reader = [system / "findstr.exe", "verified"]
    else:
        reader = ["/bin/cat"]
    cli_args = [cli, "--color", "never", "--diagnostic-format", "json"]
    if windows:
        cli_args += ["--acl-warning", "never"]
    env = os.environ.copy()
    env.pop("CAGEFORGE_CONFIG", None)

    def export(name, command, *, selected=backend):
        path = base / f"{name}.toml"
        document = subprocess.run([cli, "manual", "examples", name], cwd=root, capture_output=True,
                                  stdin=subprocess.DEVNULL, timeout=30, check=True)
        assert document.stdout and not document.stderr, document
        documents[name] = document.stdout
        path.write_bytes(document.stdout)
        checked = preview(cli, root, path, command, backend=selected)
        if windows:
            assert checked["backend"] == (selected or "acl"), checked
        args = ["--config", path]
        if selected:
            args += ["--windows-backend", selected]
        return args

    def run(options, *args, cwd=root, action="run"):
        return subprocess.run([*cli_args, action, *options, *args], cwd=cwd, env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=90)

    def allowed(options, command, expected="", *, cwd=root):
        result = run(options, "--", *command, cwd=cwd)
        assert result.returncode == 0 and result.stdout.strip() == expected, result

    def denied(options, command, *, cwd=root):
        expect_child_denial(partial(run, options, cwd=cwd), backend, *command)

    def rejected(options, command, code, *, action="run"):
        result = run(options, "--", *command, action=action)
        assert result.returncode == 2 and not result.stdout, result
        assert json.loads(result.stderr)["code"] == code, result

    def write(target):
        if windows:
            return [system / "cmd.exe", "/d", "/c", "echo", "changed", ">", str(Path(target))]
        return ["/bin/sh", "-c", 'echo changed > "$1"', "writer", target]

    read = [*reader, Path("src/input.txt")]
    write_out = write("out/result.txt")
    marker = base / "out/result.txt"
    readonly = export("read-only", read)
    allowed(readonly, read, "verified source")
    denied(readonly, write("src/input.txt"))
    denied(readonly, write_out)
    assert source.read_bytes() == b"verified source\n" and not marker.exists()
    host = subprocess.run([*reader, outside], capture_output=True, timeout=10, check=True)
    assert host.stdout.strip() == b"verified outside", host
    denied(readonly, [*reader, outside])

    # The unchanged Windows document explicitly selects ACL. Overriding it
    # with MXC must not grant OS socket access or silently fall back to ACL.
    writable = export("read-write", write_out, selected=None)
    cwd = root
    if backend == "mxc":
        for action in ("check", "run"):
            rejected([*writable, "--windows-backend", "mxc"], write_out,
                     "windows_mxc_policy", action=action)
            assert not marker.exists()
        rejected_examples.add("read-write")
        cwd = base
        writable = ["--windows-backend", "mxc", "--windows-os-pipes", "--windows-os-sockets",
                    "--read", ".", "--read-write", "out"]
    allowed(writable, write_out, cwd=cwd)
    assert marker.read_text().strip() == "changed", marker
    denied(writable, write("src/input.txt"), cwd=cwd)
    assert source.read_bytes() == b"verified source\n"

    preflight = export("preflight", read)
    rejected(preflight, read, "cli_permission_approval_unavailable")
    allowed([*preflight, "--approve"], read, "verified source")
    rejected(preflight, read, "cli_permission_approval_unavailable")
    for policy in (readonly, preflight):
        rejected([*policy, "--approve", "--request-read", outside], read, "preflight_escalation_disabled")

    extra = [*reader, report]
    for name in ("on-demand", "ceiling"):
        policy = export(name, [*reader, "input.txt"])
        allowed(policy, [*reader, "input.txt"], "verified source")
        denied(policy, extra)
        request = [*policy, "--permission-store", store, "--request-read", "reports"]
        rejected([*request, "--approve"], extra, "cli_permission_approval_unavailable")
        output = _approve([*cli_args, "run", *request, "--", *extra], root)
        assert output.strip() == b"verified report" and not store.exists(), (name, output)
        denied(policy, extra)
        rejected(request, extra, "cli_permission_approval_unavailable")
        if name == "ceiling":
            rejected([*policy, "--request-read-write", "reports"], extra, "approval_ceiling_exceeded")
            rejected([*policy, "--request-read", outside], extra, "approval_ceiling_exceeded")
    write_result = ("read-write rejected, inline write with OS sockets passed"
                    if backend == "mxc" else "read-write passed")
    print(f"{engine}: read-only, preflight, on-demand and ceiling passed "
          f"(file boundaries and launch-only grants). {write_result}.", flush=True)
    return manual_results(documents, engine, "files", denied=rejected_examples)


if __name__ == "__main__":
    _windows_approval(sys.argv[1:])
