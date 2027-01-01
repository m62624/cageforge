# SPDX-License-Identifier: Apache-2.0
"""Run the generated installer and installed CLI in disposable user profiles."""
from concurrent.futures import ThreadPoolExecutor
import errno
import faulthandler
import filecmp
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

APP = "cageforge-cli"
SYSTEM = "/usr/bin:/bin:/usr/sbin:/sbin"


# Attach a controlling terminal after exec, outside Python's fork window.
# The installer must still receive the piped shell script on stdin.
ATTACH_TERMINAL = """
import fcntl, os, sys, termios
fd = int(sys.argv[1])
fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
os.close(fd)
os.execvp(sys.argv[2], sys.argv[2:])
"""


def drain_terminal(master, answer):
    # Darwin can wait for pending terminal output when the session leader
    # exits. Keep consuming it through exit, even after answering the prompt.
    tail = b""
    while select.select([master], [], [], 35)[0]:
        try:
            chunk = os.read(master, 8192)
        except OSError as error:
            if error.errno == errno.EIO:  # Linux PTY hangup
                return
            raise
        if not chunk:
            return
        tail = (tail + chunk)[-6:]
        if answer is not None and tail in (b"[Y/n] ", b"[y/N] "):
            os.write(master, b"\x04" if answer == "\x04" else (answer + "\n").encode())
            answer = None
    raise TimeoutError("Installer terminal did not close")


def run_interactive(args, slave, body, options):
    child = subprocess.Popen(
        [sys.executable, "-I", "-S", "-c", ATTACH_TERMINAL, str(slave), *args],
        pass_fds=(slave,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, **options)
    try:
        stdout, stderr = child.communicate(body, timeout=30)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=5)
        raise
    return subprocess.CompletedProcess(args, child.returncode, stdout, stderr)


def run(args, home, env, *, answer=None, body=None, umask=-1):
    options = dict(cwd=home, env=env, start_new_session=True, text=True, umask=umask)
    if answer is None:
        return subprocess.run(args, input=body or "", capture_output=True, timeout=30, **options)
    master, slave = os.openpty()
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                reader = pool.submit(drain_terminal, master, answer)
                result = run_interactive(args, slave, body or "", options)
            finally:
                os.close(slave)
            reader.result()
            return result
    finally:
        os.close(master)


# Verify both published inputs before the old installer executes or unpacks
# anything. Install from the local archive under a disposable HOME.
def download_previous(directory):
    pins = {
        "aarch64-apple-darwin": "83bb51626971f8130a897b5d1add7af1ade853059029e2ef7a56728361514e95",
        "aarch64-unknown-linux-gnu": "15a09cfb7c3998da0be087eccfcfde8d1be7454bfc1960dbe683a04a7f98f357",
        "x86_64-apple-darwin": "468efe1bf43dd607531071c08b498fb9c335a5b9986607caecda83cb368319d1",
        "x86_64-unknown-linux-gnu": "967a4f14c51ffa9da7590ac68140b94e0284aeda892f7a2b6d0f202a9993090a",
    }
    files = {
        f"{APP}-{target}.tar.xz": pins[target],
        installer.name: "92a87589b05b5e42d1f2ff8f608352ce16097fe35017a1a9d83af5795ee50911",
    }
    for name, expected in files.items():
        url = f"https://github.com/m62624/cageforge/releases/download/v0.14.1/{name}"
        path = directory / name
        subprocess.run(["curl", "--disable", "--proto", "=https", "-fsSL", "--retry", "3",
                        "--connect-timeout", "15", "--max-time", "90", "-o", path, url], check=True)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Unexpected 0.14.1 checksum for {name}")


class Installer(unittest.TestCase):
    def setUp(self):
        faulthandler.dump_traceback_later(25)
        self.addCleanup(faulthandler.cancel_dump_traceback_later)
        self.new_home()

    def test_private_display_help_matches_archive_target(self):
        linux = target.endswith("-linux-gnu")
        page = self.invoke(binary, "manual", "--format", "man").stdout.replace(r"\-", "-")
        self.assertIn(".TH CAGEFORGE-CLI 1 ", page)
        self.assertEqual("PRIVATE DISPLAYS" in page, linux, target)
        self.assertEqual("--gui" in page, linux, target)
        for name in ("run", "check", "explain"):
            help_text = self.invoke(binary, name, "--help").stdout
            self.assertIn("Usage:", help_text)
            self.assertEqual("--gui" in help_text, linux, (target, name))

    def test_terminal_drains_output_before_and_after_confirmation(self):
        # Fill more than a PTY buffer in both directions of the dialogue.
        script = """
with open('/dev/tty', 'wb') as tty:
    tty.write(b'x' * 131072 + b'[Y/n] ')
    tty.flush()
    with open('/dev/tty', 'rb') as reply:
        print(reply.readline().decode().strip())
    tty.write(b'y' * 131072)
print(input())
"""
        result = self.invoke(sys.executable, "-I", "-S", "-c", script,
                             answer="yes", body="piped input\n")
        self.assertEqual(result.stdout, "yes\npiped input\n")

    def new_home(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.env = {
            "HOME": str(self.home), "PATH": SYSTEM, "SHELL": "/bin/sh",
            "CAGEFORGE_CLI_DOWNLOAD_URL": artifacts.as_uri(),
        }
        self.env["TMPDIR"] = str(self.home)
        self.local = self.home / ".local/bin" / APP
        self.cargo = self.home / ".cargo/bin" / APP
        self.receipt = self.home / ".config" / APP / f"{APP}-receipt.json"

    def invoke(self, *args, ok=True, **options):
        result = run(args, self.home, self.env, **options)
        self.assertEqual(result.returncode == 0, ok, f"{args}: {result.stdout}\n{result.stderr}")
        return result

    def install(self, *, pipe=False, shell="sh", **options):
        if pipe:
            script = self.invoke("curl", "-fsS", installer.as_uri()).stdout
            result = self.invoke(shell, body=script, **options)
        else:
            result = self.invoke(shell, installer, **options)
        self.assertFalse(list(self.home.glob("cageforge.*")))
        return result

    def path_order(self, first, second):
        self.env["PATH"] = f"{first.parent}:{second.parent}:{SYSTEM}"
        path = self.invoke("sh", "-c", "command -v cageforge-cli").stdout.strip()
        self.assertEqual(path, str(first))
        self.assertEqual(self.invoke(APP, "--version").stdout, version)

    def check_cli(self, path):
        self.assertTrue(path.is_file(), path)
        self.assertTrue(filecmp.cmp(path, binary, shallow=False), path)
        self.assertEqual(self.invoke(path, "--version").stdout, version)

    def cargo_record(self, root, *, binstall_requirement=None, manifest=None):
        installed = version.split()[-1]
        source = "Path" if manifest else "Registry"
        url = manifest.as_uri() if manifest else "https://github.com/rust-lang/crates.io-index"
        package = f"{APP} {installed} ({source.lower()}+{url})"
        (root / ".crates.toml").write_text(f'[v1]\n"{package}" = ["{APP}"]\n')
        if binstall_requirement is not None:
            # cargo install --list can create an empty second index for a
            # cargo-binstall installation with valid v1 records.
            (root / ".crates2.json").touch()
            (root / "binstall").mkdir()
            (root / "binstall/crates-v1.json").write_text(json.dumps({
                "name": APP, "version_req": binstall_requirement, "current_version": installed,
                "source": {"source_type": source, "url": url},
                "target": target, "bins": [APP],
            }))

    def test_clean_install_then_update_same_path(self):
        profile = self.home / ".profile"
        profile.write_text("export KEEP_THIS=yes\n")
        self.install(pipe=True)
        self.check_cli(self.local)
        self.assertFalse(self.cargo.exists())
        self.assertEqual(json.loads(self.receipt.read_text())["install_prefix"], str(self.home / ".local"))
        script = '. "$HOME/.profile" && test "$KEEP_THIS" = yes && command -v cageforge-cli && cageforge-cli --version'
        self.assertEqual(self.invoke("sh", "-c", script).stdout, f"{self.local}\n{version}")
        before = profile.read_bytes(), self.local.stat().st_ino, self.local.stat().st_mtime_ns
        self.install()
        self.assertEqual(before, (profile.read_bytes(), self.local.stat().st_ino, self.local.stat().st_mtime_ns))
        self.check_cli(self.local)

    def test_profile_for_login_shell_keeps_existing_priorities(self):
        shell, profile = ("zsh", ".zshrc") if sys.platform == "darwin" else ("bash", ".bashrc")
        self.env["SHELL"] = f"/bin/{shell}"
        rc = self.home / profile
        rc.write_text("# existing settings\n")
        result = self.invoke(shell, "-c", "command -v cageforge-cli", ok=False)
        self.assertEqual(result.stdout, "")
        self.install(shell=shell)
        self.assertTrue(rc.read_text().startswith("# existing settings\n"))
        command = f'. "$HOME/{profile}" && command -v cageforge-cli && echo "$PATH"'
        result = self.invoke(shell, "-c", command)
        self.assertEqual(result.stdout.splitlines(), [str(self.local), f"{SYSTEM}:{self.local.parent}"])
        alias = "shopt -s expand_aliases; " if shell == "bash" else ""
        command = f'. "$HOME/{profile}"; {alias}alias cageforge-cli=false; type -a cageforge-cli'
        paths = self.invoke(shell, "-c", command).stdout
        self.assertIn("alias", paths)
        self.assertIn(str(self.local), paths)
        self.local.write_bytes(b"changed")
        self.install(shell=shell, ok=False)
        self.assertEqual(self.local.read_bytes(), b"changed")

    def test_cargo_home_is_not_a_new_script_destination(self):
        root = self.home / "rust home"
        root.mkdir()
        (root / "env").write_text("preserve")
        self.env.update(CARGO_HOME=str(root), CAGEFORGE_CLI_NO_MODIFY_PATH="1")
        output = self.install()
        self.assertIn(str(self.local), output.stdout)
        self.assertIn("--version", output.stdout)
        self.check_cli(self.local)
        self.assertEqual(list(root.iterdir()), [root / "env"])
        self.assertEqual((root / "env").read_text(), "preserve")
        self.assertFalse((self.home / ".profile").exists())

    def test_custom_prefix_and_config_home_survive_reinstall(self):
        root = self.home / "Путь ' $(touch executed) tools"
        self.env.update(CAGEFORGE_CLI_INSTALL_DIR=str(root), XDG_CONFIG_HOME=str(self.home / "config"))
        self.install()
        del self.env["CAGEFORGE_CLI_INSTALL_DIR"]
        self.install()
        self.check_cli(root / "bin" / APP)
        result = self.invoke("sh", "-c", '. "$HOME/.profile" && command -v cageforge-cli')
        self.assertEqual(result.stdout.strip(), str(root / "bin" / APP))
        self.assertFalse((self.home / "executed").exists())
        self.assertTrue((self.home / "config" / APP / self.receipt.name).is_file())
        self.assertFalse(self.local.exists())

    def old_script(self, root):
        self.env["CAGEFORGE_CLI_DOWNLOAD_URL"] = previous.as_uri()
        self.invoke("sh", previous / installer.name)
        cli = root / "bin" / APP
        self.assertIn("0.14.1", self.invoke(cli, "--version").stdout)
        self.env["CAGEFORGE_CLI_DOWNLOAD_URL"] = artifacts.as_uri()
        self.env.pop("CAGEFORGE_CLI_INSTALL_DIR", None)
        return cli

    def upgrade_old_script(self, root):
        cli = self.old_script(root)
        self.install(answer="n", ok=False)
        self.assertIn("0.14.1", self.invoke(cli, "--version").stdout)
        result = self.install(answer="y")
        self.assertIn("0.14.1", result.stdout + result.stderr)
        self.assertIn(version.split()[-1], result.stdout + result.stderr)
        self.assertFalse(self.local.exists())
        self.check_cli(cli)

    def test_legacy_prefixes(self):
        for directory, custom in [(".cargo", False), ("custom", True)]:
            with self.subTest(directory=directory):
                self.new_home()
                root = self.home / directory
                if custom:
                    self.env.update(CAGEFORGE_CLI_INSTALL_DIR=str(root), XDG_CONFIG_HOME=str(self.home / "settings"))
                self.upgrade_old_script(root)

    def test_changed_config_home_keeps_the_original_receipt(self):
        self.old_script(self.cargo.parent.parent)
        self.assertEqual(json.loads(self.receipt.read_text())["version"], "0.14.1")
        alternate = self.home / "new settings"
        self.env["XDG_CONFIG_HOME"] = str(alternate)
        self.install(answer="yes")
        self.check_cli(self.cargo)
        self.assertFalse(self.local.exists())
        self.assertEqual(json.loads(self.receipt.read_text())["version"], version.split()[-1])
        self.assertEqual(list(self.home.rglob("*.json")), [self.receipt])

    def test_update_one_of_two_script_roots(self):
        primary = self.local.parent.parent
        self.env["CAGEFORGE_CLI_INSTALL_DIR"] = str(primary)
        self.old_script(primary)
        other = self.home / "second" / "bin" / APP
        self.env["CAGEFORGE_CLI_INSTALL_DIR"] = str(other.parent.parent)
        self.install(answer="yes")
        self.assertIn("0.14.1", self.invoke(self.local, "--version").stdout)
        self.check_cli(other)
        self.env["PATH"] = f"{self.local.parent}:{other.parent}:{SYSTEM}"
        doctor = self.invoke(other, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("cli_shadowed", doctor.stderr)
        self.assertIn("0.14.1", doctor.stderr)
        self.env["CAGEFORGE_CLI_INSTALL_DIR"] = str(primary)
        self.install(answer="yes")
        self.check_cli(self.local)
        self.check_cli(other)
        records = list(self.receipt.parent.rglob("*.json"))
        self.assertEqual({json.loads(p.read_text())["install_prefix"] for p in records},
                         {str(primary), str(other.parent.parent)})

    def test_cargo_and_binstall_own_their_files(self):
        for name, binstall in [("cargo", False), ("binstall", True)]:
            with self.subTest(manager=name):
                root = self.home / name
                cli = root / "bin" / APP
                cli.parent.mkdir(parents=True)
                shutil.copy2(binary, cli)
                self.cargo_record(root, binstall_requirement="*" if binstall else None)
                self.env.update(PATH=f"{cli.parent}:{SYSTEM}", CARGO_HOME=str(root))
                result = self.install(pipe=True, ok=False)
                output = result.stdout + result.stderr
                self.assertIn(str(cli), output)
                command = "cargo binstall" if binstall else "cargo install --locked"
                self.assertIn(f"{command} --root '{root}' {APP}", output)
                self.assertFalse(self.local.exists())
                self.assertFalse(self.receipt.exists())
                self.check_cli(cli)

    def test_pinned_binstall_requires_review_before_updating(self):
        root = self.home / "pinned tools"
        cli = root / "bin" / APP
        cli.parent.mkdir(parents=True)
        shutil.copy2(binary, cli)
        self.cargo_record(root, binstall_requirement=f"={version.split()[-1]}")
        self.env.update(PATH=f"{cli.parent}:{SYSTEM}", CARGO_HOME=str(root))
        result = self.install(pipe=True, ok=False)
        output = result.stdout + result.stderr
        self.assertIn(f"Check the requested version with cargo install --list --root '{root}'", output)
        self.assertNotIn("cargo binstall --root", output)
        self.assertNotIn("cargo install --locked", output)
        self.assertFalse(self.local.exists())
        self.assertFalse(self.receipt.exists())
        self.check_cli(cli)

    def test_binstall_manifest_uses_the_same_source_as_cargo(self):
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        root = self.cargo.parent.parent
        # Cargo stores path+file:// while binstall stores a bare file:// URL.
        self.cargo_record(root, binstall_requirement="*", manifest=self.home / "my tools/Cargo.toml")
        result = self.install(ok=False)
        self.assertIn(f"Check the original source with cargo install --list --root '{root}'", result.stderr)
        self.assertNotIn("cargo binstall --root", result.stderr)
        self.assertFalse(self.local.exists())
        self.check_cli(self.cargo)
        report = self.invoke(self.cargo, "--diagnostic-format=json", "doctor", ok=False)
        self.assertNotIn("cli_ownership_conflict", report.stderr)

    def test_path_order_and_independent_removal(self):
        for cargo_first in [True, False]:
            with self.subTest(cargo_first=cargo_first):
                self.new_home()
                self.cargo.parent.mkdir(parents=True)
                shutil.copy2(binary, self.cargo)
                self.cargo_record(self.cargo.parent.parent)
                a, b = (self.cargo, self.local) if cargo_first else (self.local, self.cargo)
                self.env.update(PATH=f"{a.parent}:{b.parent}:{SYSTEM}",
                                CAGEFORGE_CLI_INSTALL_DIR=str(self.local.parent.parent))
                result = self.install(answer="yes", pipe=True)
                self.assertIn(str(self.cargo), result.stdout + result.stderr)
                self.path_order(a, b)
                self.check_cli(a)
                self.check_cli(b)
                a.unlink()
                self.check_cli(b)
                self.path_order(b, a)

    def test_confirmation_does_not_consume_the_script_or_stdin(self):
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        self.cargo_record(self.cargo.parent.parent)
        self.env["PATH"] = f"{self.cargo.parent}:{SYSTEM}"
        self.invoke("sh", installer, body="yes\n", ok=False)
        self.assertFalse(self.local.exists())
        # No terminal, decline, empty answer and Ctrl-D all leave Cargo intact.
        for reply in [None, "n", "", "\x04"]:
            with self.subTest(reply=reply):
                self.install(answer=reply, pipe=True, ok=False)
                self.assertFalse(self.local.exists())
                self.check_cli(self.cargo)

    def test_second_copy_after_shell(self):
        self.install()
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        self.cargo_record(self.cargo.parent.parent, binstall_requirement="*")
        for a, b in [(self.cargo, self.local), (self.local, self.cargo)]:
            with self.subTest(first=a):
                self.path_order(a, b)
                status = self.invoke(self.local, "--diagnostic-format=json", "doctor", ok=False)
                self.assertIn("cli_duplicate", status.stderr)
                self.assertNotIn("cli_shadowed", status.stderr)
                self.assertNotIn("cli_ownership_conflict", status.stderr)
                self.assertIn(str(a), status.stderr)
                self.assertIn(str(b), status.stderr)

    def test_doctor_reports_both_copies_even_when_helpers_are_missing(self):
        # A common Ubuntu umask must not create a group-writable ~/.local
        # that the native helper cache would have to reject.
        self.install(umask=0o002)
        for directory in (self.local.parent, self.local.parent.parent):
            self.assertEqual(directory.stat().st_mode & 0o022, 0)
        self.check_cli(self.local)
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        self.env["PATH"] = f"{self.cargo.parent}:{self.local.parent}:{SYSTEM}"
        status = self.invoke(self.local, "--diagnostic-format=json", "helpers", "status")
        cache = Path(json.loads(status.stdout)["directory"])
        result = self.invoke(self.local, "--diagnostic-format=json", "doctor", ok=False)
        warnings = [json.loads(line) for line in result.stderr.splitlines()]
        self.assertIn("helper_not_found", result.stderr)
        self.assertTrue(any(w.get("severity") == "warning" and w["code"] == "cli_duplicate"
                            and str(self.local) in w["message"] and str(self.cargo) in w["message"]
                            for w in warnings), warnings)
        self.assertFalse(cache.exists())
        self.invoke(self.local, "helpers", "embedded")
        log = self.home / "warnings.json"
        result = self.invoke(self.local, "--diagnostic-format=json", "--diagnostic-file", log, "doctor")
        self.assertEqual(result.stderr, "")
        self.assertIn("cli_duplicate", {json.loads(line)["code"] for line in log.read_text().splitlines()})
        self.local.unlink()
        self.check_cli(self.cargo)

    def brew_link(self):
        prefix = self.home / "brew"
        cli = prefix / "bin" / APP
        keg = prefix / "Cellar" / APP / version.split()[-1]
        installed = keg / "bin" / APP
        cli.parent.mkdir(parents=True)
        installed.parent.mkdir(parents=True)
        shutil.copy2(binary, installed)
        (keg / "INSTALL_RECEIPT.json").write_text(json.dumps({
            "source": {"tap": "m62624/cageforge", "path": f"/Formula/{APP}.rb",
                       "versions": {"stable": version.split()[-1]}},
        }))
        cli.symlink_to(installed)
        self.env["PATH"] = f"{cli.parent}:{installed.parent}:{SYSTEM}"
        return cli, installed

    def test_homebrew_symlink_is_one_package(self):
        cli, installed = self.brew_link()
        result = self.install(ok=False)
        self.assertIn("brew upgrade cageforge-cli", result.stdout + result.stderr)
        self.assertTrue(cli.is_symlink())
        self.check_cli(installed)
        self.assertFalse(self.local.exists())
        doctor = self.invoke(cli, "--diagnostic-format=json", "doctor", ok=False)
        self.assertNotIn("cli_duplicate", doctor.stderr)

    def test_homebrew_after_shell(self):
        self.install()
        cli, installed = self.brew_link()
        self.env["PATH"] = f"{cli.parent}:{self.local.parent}:{SYSTEM}"
        status = self.invoke(self.local, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("brew --prefix", status.stderr)
        self.assertIn("brew uninstall", status.stderr)
        self.assertIn(str(cli), status.stderr)
        cli.unlink()
        installed.unlink()
        self.check_cli(self.local)

    def test_missing_script_file_is_not_a_second_copy(self):
        self.install()
        self.local.unlink()
        doctor = self.invoke(binary, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("cli_stale_path", doctor.stderr)
        self.assertNotIn("cli_duplicate", doctor.stderr)

        self.install(ok=False)
        self.assertFalse(self.local.exists())
        self.install(answer="yes")
        self.check_cli(self.local)
        self.assertEqual(list(self.receipt.parent.rglob("*.json")), [self.receipt])
        self.install()

    def test_reinstall_in_second_root_only_updates_its_receipt(self):
        self.install()
        primary = self.receipt.read_bytes()
        second = self.home / "another"
        self.env["CAGEFORGE_CLI_INSTALL_DIR"] = str(second)
        self.install(answer="yes")
        other = second / "bin" / APP
        other.unlink()
        self.install(answer="yes")
        self.check_cli(other)
        self.assertEqual(self.receipt.read_bytes(), primary)
        self.assertEqual(len(list(self.receipt.parent.rglob("*.json"))), 2)
        report = self.invoke(other, "--diagnostic-format=json", "doctor", ok=False)
        self.assertNotIn("cli_ownership_conflict", report.stderr)

    def test_missing_cargo_binary_still_has_a_registration(self):
        root = self.cargo.parent.parent
        root.mkdir()
        self.cargo_record(root)
        record = root / ".crates.toml"
        before = record.read_bytes()
        self.env["CAGEFORGE_CLI_INSTALL_DIR"] = str(root)
        # A missing executable must stay reserved even in an interactive install.
        result = self.install(answer="yes", ok=False)
        self.assertIn("Another installer may still manage", result.stderr)
        self.assertIn(str(self.cargo), result.stderr)
        self.assertFalse(self.cargo.exists())
        self.assertFalse(self.receipt.exists())
        self.assertEqual(record.read_bytes(), before)

    def test_conflicting_sources_do_not_suggest_cargo_uninstall(self):
        self.install()
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        root = self.cargo.parent.parent
        name = f"{APP} {version.split()[-1]}"
        (root / ".crates.toml").write_text(f'[v1]\n"{name} (path+file:///A)" = ["{APP}"]\n')
        (root / ".crates2.json").write_text(json.dumps({
            "installs": {f"{name} (path+file:///B)": {"bins": [APP]}},
        }))
        report = self.invoke(self.local, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("cli_ownership_conflict", report.stderr)
        self.assertNotIn("cargo uninstall", report.stderr)

    def test_one_file_claimed_by_two_installers(self):
        # The previous installer replaced a binary in Cargo's bin and kept
        # Cargo's record. Reuse the pinned upgrade archive for this case too.
        self.cargo.parent.mkdir(parents=True)
        shutil.copy2(binary, self.cargo)
        self.cargo_record(self.cargo.parent.parent)
        self.env["PATH"] = f"{self.cargo.parent}:{SYSTEM}"
        self.assertEqual(self.invoke(APP, "--version").stdout, version)
        self.old_script(self.cargo.parent.parent)
        before = self.cargo.read_bytes(), self.receipt.read_bytes()
        self.install(ok=False)
        self.assertEqual(before, (self.cargo.read_bytes(), self.receipt.read_bytes()))
        doctor = self.invoke(binary, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("cli_ownership_conflict", doctor.stderr)
        self.assertIn("0.14.1", doctor.stderr)
        self.assertIn(version.split()[-1], doctor.stderr)
        self.assertNotIn("cargo uninstall", doctor.stderr)

    def test_same_bytes_do_not_prove_ownership(self):
        manual = self.home / "other/bin" / APP
        manual.parent.mkdir(parents=True)
        shutil.copy2(binary, manual)
        self.env["PATH"] = f"{manual.parent}:{SYSTEM}"
        result = self.install(ok=False)
        self.assertIn(str(manual), result.stderr)
        self.env.update(PATH=SYSTEM, CAGEFORGE_CLI_INSTALL_DIR=str(manual.parent.parent))
        self.install(ok=False)
        self.check_cli(manual)
        self.assertFalse(self.receipt.exists())

    def test_never_run_or_replace_unknown_file(self):
        marker = self.home / "executed"
        program = '#!/bin/sh\ntouch "$HOME/executed"\n'
        self.local.parent.mkdir(parents=True)
        self.local.write_text(program)
        self.local.chmod(0o755)
        unavailable = self.home / "not a directory"
        unavailable.touch()
        self.env["PATH"] = f"{self.local.parent}:{unavailable}:{SYSTEM}"
        self.install(ok=False)
        status = self.invoke(binary, "--diagnostic-format=json", "doctor", ok=False)
        self.assertIn("cli_scan_incomplete", status.stderr)
        self.assertIn(str(unavailable), status.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(self.local.read_text(), program)

    def test_do_not_replace_a_link_even_if_it_points_to_the_expected_binary(self):
        self.local.parent.mkdir(parents=True)
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                original = self.home / kind
                shutil.copy2(binary, original)
                if kind == "symlink":
                    self.local.symlink_to(original)
                else:
                    self.local.hardlink_to(original)
                try:
                    self.install(ok=False)
                    self.assertTrue(self.local.samefile(original))
                    self.assertFalse(self.receipt.exists())
                finally:
                    self.local.unlink(missing_ok=True)

    def test_changed_file_or_broken_receipt_blocks_replacement(self):
        self.install()
        original = self.receipt.read_bytes()
        self.receipt.write_text("{")
        self.install(ok=False)
        self.check_cli(self.local)
        self.assertEqual(self.receipt.read_text(), "{")
        self.receipt.write_bytes(original)
        self.local.write_bytes(b"not the installed CLI")
        self.install(ok=False)
        self.assertEqual(self.local.read_bytes(), b"not the installed CLI")

    def test_concurrent_installers_leave_one_reusable_copy(self):
        # A contender may finish after the winner, or fail while it holds
        # the lock. In either case a retry must find a complete installation.
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(run, ["sh", installer], self.home, self.env) for _ in range(2)]
        results = [attempt.result() for attempt in attempts]
        self.assertIn(0, [r.returncode for r in results], [r.stderr for r in results])
        self.check_cli(self.local)
        receipt = self.receipt.read_bytes()
        self.install()
        self.assertEqual(self.receipt.read_bytes(), receipt)
        self.check_cli(self.local)

    def test_valid_archive_with_wrong_digest_cannot_run(self):
        # A fixture must remain a parsable archive so this exercises the
        # integrity boundary before executing a downloaded program.
        fixture = self.home / "payload"
        fixture.write_text('#!/bin/sh\ntouch "$HOME/executed"\n')
        fixture.chmod(0o755)
        stem = f"{APP}-{target}"
        with tarfile.open(self.home / f"{stem}.tar.xz", "w:xz") as archive:
            archive.add(fixture, f"{stem}/{APP}")
        self.env["CAGEFORGE_CLI_DOWNLOAD_URL"] = self.home.as_uri()
        result = self.install(ok=False)
        self.assertIn("SHA-256", result.stderr)
        self.assertFalse((self.home / "executed").exists())
        self.assertFalse(self.local.exists())
        self.assertFalse(self.cargo.exists())


if __name__ == "__main__":
    target, artifacts, binary = sys.argv[1:]
    artifacts = Path(artifacts).resolve()
    binary = Path(binary).resolve()
    installer = artifacts / f"{APP}-installer.sh"
    version = subprocess.check_output([binary, "--version"], text=True)
    with TemporaryDirectory() as directory:
        previous = Path(directory).resolve()
        download_previous(previous)
        unittest.main(argv=sys.argv[:1], verbosity=2)
