# SPDX-License-Identifier: Apache-2.0
"""Interactive regression for a disposable Windows Sandbox, never the host.

Disable clipboard redirection and networking in the .wsb file. Copy both CLI
and fixture binaries and this script into the guest. Use an interactive console
with a local, 64-bit Python installation, ACL setup complete and MXC available.
The extra policy controls replace the guest clipboard with a test marker.

python gui.py --disposable-wsb --cli <cli.exe> --fixture <fixture.exe> --edge <msedge.exe> --report <new.jsonl>

Run from a console without redirecting the driver. It records one JSON event
per stage in the new file. Exit 77 means the desktop was not tested.
The hosted Rust checks use the same window without driving mouse or keyboard.
"""

import argparse
import ctypes as c
from ctypes import wintypes as w
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from time import monotonic

if sys.platform != "win32":
    raise SystemExit(77)


def bind(module, name, result, *args):
    function = getattr(module, name)
    function.argtypes = args
    function.restype = result
    return function


user = c.WinDLL("user32", use_last_error=True)
kernel = c.WinDLL("kernel32", use_last_error=True)
H = w.HANDLE
P = c.c_void_p
D = w.DWORD
S = w.LPCWSTR
foreground = bind(user, "GetForegroundWindow", H)
visible = bind(user, "IsWindowVisible", w.BOOL, H)
find = bind(user, "FindWindowW", H, S, S)
owner = bind(user, "GetWindowThreadProcessId", D, H, c.POINTER(D))
activate = bind(user, "SetForegroundWindow", w.BOOL, H)
child = bind(user, "GetDlgItem", H, H, c.c_int)
post = bind(user, "PostMessageW", w.BOOL, H, w.UINT, w.WPARAM, w.LPARAM)
open_process = bind(kernel, "OpenProcess", H, D, w.BOOL, D)
wait = bind(kernel, "WaitForSingleObject", D, H, D)
close = bind(kernel, "CloseHandle", w.BOOL, H)
watch = bind(kernel, "FindFirstChangeNotificationW", H, S, w.BOOL, D)
rearm = bind(kernel, "FindNextChangeNotification", w.BOOL, H)
unwatch = bind(kernel, "FindCloseChangeNotification", w.BOOL, H)
wait_any = bind(kernel, "WaitForMultipleObjects", D, D, P, w.BOOL, D)
CLASS = "CageforgeGuiFixture"
REPORT = None


def event(stage, **values):
    print(json.dumps({"stage": stage, **values}), file=REPORT, flush=True)


def require(condition, what):
    if not condition:
        raise RuntimeError(what)


def require_guest():
    username = c.create_unicode_buffer(256)
    get_name = bind(c.WinDLL("advapi32"), "GetUserNameW", w.BOOL, w.LPWSTR, c.POINTER(D))
    require(get_name(username, c.byref(D(len(username)))) and
            username.value.casefold() == "wdagutilityaccount" and c.sizeof(H) == 8,
            "requires an isolated 64-bit Windows Sandbox guest")


def desktop_available():
    desktop = bind(user, "OpenInputDesktop", H, D, w.BOOL, D)(0, False, 1)
    if not desktop:
        return False
    bind(user, "CloseDesktop", w.BOOL, H)(desktop)
    return bool(bind(kernel, "GetConsoleWindow", H)() and foreground()
                and all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)))


def pid_of(hwnd):
    pid = D()
    if hwnd:
        owner(hwnd, c.byref(pid))
    return pid.value


@contextmanager
def pin(pid):
    # Keep the exact process object alive across the exit and window checks.
    process = open_process(0x100000, False, pid)  # SYNCHRONIZE
    require(process, f"cannot pin process {pid}")
    try:
        yield process
    finally:
        close(process)


def marker(report, name, proc):
    # Arm before checking the condition. Re-arm before reading it again.
    notification = watch(str(report), False, 1)  # FILE_NOTIFY_CHANGE_FILE_NAME
    require(notification != H(-1).value, "could not observe fixture markers")
    try:
        with pin(proc.pid) as launcher:
            handles = (H * 2)(notification, launcher)
            deadline = monotonic() + 45
            file = report / name
            while not file.exists():
                remaining = int((deadline - monotonic()) * 1000)
                require(remaining > 0, f"timeout waiting for {name}")
                result = wait_any(2, handles, False, remaining)
                require(result == 0 and rearm(notification), f"fixture did not reach {name}")
            event(name)
            return file.read_text(encoding="utf-8")
    finally:
        unwatch(notification)


def command(cli, backend, work, output, temp, cancel=False):
    streams = ("null", "pipe", "pipe") if cancel else ("inherit",) * 3
    args = [cli, "--acl-warning", "never", "--diagnostic-format", "json", "run",
            "--windows-backend", backend, "--windows-os-pipes",
            "--stdin", streams[0], "--stdout", streams[1], "--stderr", streams[2],
            "--temp", temp, "--timeout-ms", "40000", "--read", work]
    if output:
        args.extend(["--read-write", output])
    if backend == "mxc" and (output or temp == "private"):
        args.append("--windows-os-sockets")
    return args


@contextmanager
def launch(argv, work, redirected):
    options = {}
    if redirected:
        options.update(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc = subprocess.Popen(argv, cwd=work, **options)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=10)


def click_and_type(hwnd, pid, nonce, report, proc):
    # Address only the two known controls of this instance. Never type into
    # whichever application happens to own focus when the driver runs.
    edit, button = child(hwnd, 101), child(hwnd, 102)
    require(edit and button and pid_of(edit) == pid_of(button) == pid, "wrong controls")
    if foreground() != hwnd:
        require(activate(hwnd), "could not activate the fixture")
        # Activation crosses input queues. Wait for this window to process the
        # change before clicking its edit control, without a fixed sleep.
        sync = bind(user, "SendMessageTimeoutW", c.c_ssize_t, H, w.UINT,
                    w.WPARAM, w.LPARAM, w.UINT, w.UINT, P)
        require(sync(hwnd, 0, 0, 0, 2, 5000, None) and foreground() == hwnd,
                "fixture did not receive focus")

    def send(target, msg, word, data):
        require(pid_of(target) == pid and foreground() == hwnd and
                post(target, msg, word, data), "lost fixture focus")

    def click(target):
        send(target, 0x201, 1, 0x50005)  # WM_LBUTTONDOWN at (5,5)
        send(target, 0x202, 0, 0x50005)

    click(edit)
    marker(report, "focused", proc)
    for digit in nonce:
        send(edit, 0x102, ord(digit), 0)  # WM_CHAR
    click(button)


def window_case(args, work, output, backend, temp, redirected, cancel=False):
    nonce = f"{secrets.randbelow(10**12):012d}"
    title = "Cageforge GUI " + nonce
    report = output / nonce
    report.mkdir()
    event("case", backend=backend, temp=temp, redirected=redirected, cancel=cancel)
    argv = [work / "fixture.exe", "--gui-window", backend, nonce, report]
    diagnostic = output / f"{nonce}.json"
    if backend != "control":
        prefix = command(args.cli, backend, work, report, temp, cancel)
        if cancel:
            argv.append("cancel")
        argv = [*prefix, "--diagnostic-file", diagnostic, "--", *argv]
    with launch(argv, work, redirected) as proc:
        pid = int(marker(report, "started", proc))
        with pin(pid) as workload:
            desktop = marker(report, "desktop", proc)
            hwnd = int(marker(report, "created", proc))
            marker(report, "painted", proc)
            require(wait(workload, 0) == 258, "fixture exited before observation")
            if backend == "acl":
                require(desktop.startswith("Cageforge-") and not find(CLASS, title),
                        "ACL window on interactive desktop")
                require(pid_of(foreground()) != pid, "ACL took foreground")
                event("private window absent from interactive desktop")
                if not cancel:
                    (report / "release").touch()
            else:
                require(find(CLASS, title) == hwnd and visible(hwnd) and pid_of(hwnd) == pid,
                        "visible fixture window not found")
                event("visible")
                if not cancel:
                    click_and_type(hwnd, pid, nonce, report, proc)
                    marker(report, "confirmed", proc)
                    require(find(CLASS, title + " confirmed") == hwnd and pid_of(hwnd) == pid,
                            "confirmation not visible")
                    require(post(hwnd, 0x10, 0, 0), "WM_CLOSE failed")
            if cancel:
                proc.stdout.close()
                proc.stdout = None
                (report / "release").touch()
            proc.communicate(timeout=50)
            if cancel:
                require(proc.returncode == 2 and
                        json.loads(diagnostic.read_bytes())["code"] == "cli_stream_transfer_failed",
                        "closing the CLI reader did not cancel the window")
            else:
                require(proc.returncode == 0, f"exit code {proc.returncode}")
            require(wait(workload, 0) == 0 and not find(CLASS, title)
                    and not find(CLASS, title + " confirmed"), "window or process survived")
            event("stopped", code=proc.returncode)
            return desktop


def edge_case(args, work, output, redirected):
    # Only the renderer of this local page can produce the final nonce. A blank
    # window or an exit code of zero alone must fail this test.
    nonce = secrets.token_hex(12)
    expected = "Cageforge form " + nonce
    page = work / f"{nonce}.html"
    page.write_text(f"""<!doctype html><meta charset=utf-8>
<form><input required><button>Confirm</button></form><canvas></canvas>
<script>
const form = document.querySelector("form");
const input = form.querySelector("input");
form.onsubmit = event => {{
    event.preventDefault();
    if (input.value !== "{nonce}") return;
    const ctx = document.querySelector("canvas").getContext("2d");
    ctx.fillStyle = "#4298ed";
    ctx.fillRect(0,0,100,100);
    requestAnimationFrame(() => requestAnimationFrame(() => {{
        if (ctx.getImageData(5,5,1,1).data[1] === 152) document.title = "{expected}";
    }}));
}};
input.value = "{nonce}";
form.requestSubmit();
</script>""", encoding="utf-8")
    profile = output / nonce
    profile.mkdir()
    cmd = command(args.cli, "mxc", work, profile, "private")
    cmd += ["--", args.edge, "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-background-mode",
            f"--user-data-dir={profile}", "--app=" + page.as_uri()]
    with launch(cmd, work, redirected) as proc:
        deadline = monotonic() + 40
        while monotonic() < deadline:
            hwnd = find("Chrome_WidgetWin_1", expected)
            if hwnd and visible(hwnd):
                break
            require(proc.poll() is None, "Edge exited without rendering the page")
            try:
                proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
        else:
            raise RuntimeError("Edge form and Canvas not visible")
        with pin(pid_of(hwnd)) as browser:
            require(find("Chrome_WidgetWin_1", expected) == hwnd and post(hwnd, 0x10, 0, 0),
                    "could not close the unique Edge window")
            proc.communicate(timeout=30)
            require(proc.returncode == 0 and wait(browser, 0) == 0, "Edge failed to exit")
        event("Edge form and Canvas", redirected=redirected)


@contextmanager
def probe_window():
    create = bind(user, "CreateWindowExW", H, D, S, S, D, c.c_int, c.c_int, c.c_int,
                  c.c_int, H, H, H, P)
    window = create(0, "STATIC", "Cageforge UI check", 0x10CF0000, 70, 75, 320, 140,
                    None, None, None, None)
    require(window and pid_of(window) == os.getpid(), "missing positive-control window")
    try:
        yield window
    finally:
        bind(user, "DestroyWindow", w.BOOL, H)(window)


def clipboard_probe(window, marker_text, *, seed=False):
    # In an isolated guest only. Inspect availability of our synthetic value,
    # never dereference the returned data or report clipboard contents.
    c.set_last_error(0)
    if not bind(user, "OpenClipboard", w.BOOL, H)(window):
        require(c.get_last_error() == 5, "inconclusive OpenClipboard")
        return False, False
    try:
        readable = False
        if not seed:
            c.set_last_error(0)
            readable = bool(bind(user, "GetClipboardData", H, w.UINT)(13))
            require(readable or c.get_last_error() in (0, 5), "inconclusive clipboard read")
        c.set_last_error(0)
        if not bind(user, "EmptyClipboard", w.BOOL)():
            require(c.get_last_error() == 5, "inconclusive EmptyClipboard")
            return readable, False
        value = c.create_unicode_buffer(marker_text)
        memory = bind(kernel, "GlobalAlloc", H, w.UINT, c.c_size_t)(2, c.sizeof(value))
        require(memory, "clipboard allocation failed")
        try:
            ptr = bind(kernel, "GlobalLock", P, H)(memory)
            require(ptr, "clipboard memory unavailable")
            c.memmove(ptr, value, c.sizeof(value))
            bind(kernel, "GlobalUnlock", w.BOOL, H)(memory)
            c.set_last_error(0)
            if bind(user, "SetClipboardData", H, w.UINT, H)(13, memory):
                memory = None  # The clipboard now owns the memory.
                return readable, True
            require(c.get_last_error() == 5, "inconclusive clipboard write")
            return readable, False
        finally:
            if memory:
                bind(kernel, "GlobalFree", H, H)(memory)
    finally:
        bind(user, "CloseClipboard", w.BOOL)()


def probe_limits(parent, expected_pid):
    # This subprocess only runs in a disposable guest. It uses its own window
    # and its parent's test handle. Never switch to another desktop.
    require_guest()
    with probe_window() as window:
        result = {}
        pid = pid_of(parent)
        require(pid in (0, expected_pid), "stale outside handle")
        result["external_handle"] = pid == expected_pid
        result["clipboard_read"], result["clipboard_write"] = clipboard_probe(
            window, "Cageforge " + secrets.token_hex(10))
        desktop = bind(user, "GetThreadDesktop", H, D)(bind(kernel, "GetCurrentThreadId", D)())
        info = bind(user, "GetUserObjectInformationW", w.BOOL, H, c.c_int, P, D, P)
        active = w.BOOL()
        require(desktop and info(desktop, 6, c.byref(active), c.sizeof(active), c.byref(D()))
                and active.value, "the current desktop must already be active")
        c.set_last_error(0)
        result["switch_current"] = bool(bind(user, "SwitchDesktop", w.BOOL, H)(desktop))
        if not result["switch_current"]:
            require(c.get_last_error() == 5, "inconclusive SwitchDesktop")
        create = bind(user, "CreateDesktopW", H, S, S, P, D, D, P)
        c.set_last_error(0)
        other = create("Cageforge-" + secrets.token_hex(12), None, None, 0, 2, None)
        result["create_desktop"] = bool(other)
        if other:
            bind(user, "CloseDesktop", w.BOOL, H)(other)
        else:
            require(c.get_last_error() == 5, "inconclusive CreateDesktopW")
        spi = bind(user, "SystemParametersInfoW", w.BOOL, w.UINT, w.UINT, P, w.UINT)
        speed = w.INT()
        require(spi(0x70, 0, c.byref(speed), 0) and 1 <= speed.value <= 20, "read speed")
        c.set_last_error(0)
        result["same_speed"] = bool(spi(0x71, 0, speed.value, 0))  # Set existing value only.
        if not result["same_speed"]:
            require(c.get_last_error() == 5, "inconclusive system parameter check")
        # CDS_TEST validates the display mode without changing it.
        status = bind(user, "ChangeDisplaySettingsW", w.LONG, P, D)(None, 2)
        require(status in (0, -1), "inconclusive display check")
        result["display_test"] = status == 0
        activate(window)
        require(foreground() == window, "input check must own foreground")

        class MouseInput(c.Structure):
            _fields_ = [("type", D), ("alignment", D), ("dx", w.LONG), ("dy", w.LONG),
                        ("data", D), ("flags", D), ("time", D), ("extra", c.c_size_t)]

        # INPUT_MOUSE with a zero-distance move, no key presses or clicks.
        sample = MouseInput(flags=1)
        require(c.sizeof(sample) == 40, "unexpected INPUT alignment")
        c.set_last_error(0)
        count = bind(user, "SendInput", w.UINT, w.UINT, P, c.c_int)(1, c.byref(sample), 40)
        require(count == 1 or c.get_last_error() == 5, "inconclusive input check")
        result["zero_motion_input"] = count == 1
        print(json.dumps(result))


def limits(args, work):
    program = work / "gui.py"
    shutil.copyfile(__file__, program)
    python = Path(sys.executable).resolve()
    with probe_window() as window:
        for backend in ("control", "mxc"):
            # The dedicated, standalone Python distribution is read-only.
            prefix = []
            if backend == "mxc":
                prefix = command(args.cli, backend, work, None, "disabled")
                prefix += ["--read", python.parent, "--"]
            require(clipboard_probe(window, "Cageforge " + secrets.token_hex(10), seed=True)[1],
                    "could not seed the isolated guest clipboard")
            result = subprocess.run(
                [*prefix, python, "-I", "-B", "-S", program, "--probe", str(window),
                 str(os.getpid())], cwd=work, stdout=subprocess.PIPE, check=True, timeout=50)
            require(pid_of(window) == os.getpid(), "the control window disappeared")
            checks = json.loads(result.stdout)
            event("limits", backend=backend, allowed=checks)
            expected = {"external_handle", "clipboard_read", "clipboard_write", "switch_current",
                        "create_desktop", "same_speed", "display_test", "zero_motion_input"}
            require(checks.keys() == expected and
                    all(ok is (backend == "control") for ok in checks.values()), "unexpected UI permissions")


def main():
    global REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-wsb", action="store_true", required=True)
    for name in ("cli", "fixture", "edge"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    require_guest()
    with args.report.open("x", encoding="utf-8") as REPORT:
        try:
            return suite(args)
        except Exception as error:
            event("failed", reason=str(error))
            raise
        finally:
            REPORT = None


def suite(args):
    if not desktop_available():
        event("untested", reason="interactive console or desktop unavailable")
        return 77
    for name in ("cli", "fixture", "edge"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    os.environ.pop("CAGEFORGE_CONFIG", None)
    with tempfile.TemporaryDirectory(prefix="GUI-") as temp:
        work, output = Path(temp) / "apps", Path(temp) / "reports"
        work.mkdir()
        output.mkdir()
        shutil.copyfile(args.fixture, work / "fixture.exe")
        window_case(args, work, output, "control", "disabled", False)
        limits(args, work)
        desktops = set()
        for backend in ("acl", "mxc"):
            for mode in ("disabled", "private"):
                for redirected in (False, True):
                    desktop = window_case(args, work, output, backend, mode, redirected)
                    if backend == "acl":
                        require(desktop not in desktops, "reused private desktop")
                        desktops.add(desktop)
            window_case(args, work, output, backend, "private", True, cancel=True)
        for redirected in (False, True):
            edge_case(args, work, output, redirected)
    event("completed")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--probe":
        probe_limits(int(sys.argv[2]), int(sys.argv[3]))
    else:
        sys.exit(main())
