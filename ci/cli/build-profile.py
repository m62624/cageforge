# SPDX-License-Identifier: Apache-2.0
"""Exercise the published build profile against two disposable HTTPS origins."""

from contextlib import ExitStack, contextmanager
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from uuid import uuid4
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

import readme_examples
from config_evidence import preview, record, save

ROOT = Path(__file__).resolve().parents[2]
OS = {"linux": "linux", "win32": "windows", "darwin": "macos"}[sys.platform]


def run(*args, cwd=None, env=None):
    return subprocess.run(args, cwd=cwd, env=env, check=True, capture_output=True,
                          text=True, errors="replace", timeout=60).stdout.strip()


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@contextmanager
def origin(directory, cert, key):
    paths = []

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):
            paths.append(urlsplit(self.path).path)
            super().do_GET()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=directory)) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}", paths
        finally:
            server.shutdown()
            thread.join()


def repository(root, public, address):
    # A real sparse registry with just one dependency and no public network.
    dep = root / "build-dep-0.1.0"
    write(dep / "Cargo.toml", '[package]\nname="build-dep"\nversion="0.1.0"\nedition="2021"\n')
    write(dep / "src/lib.rs", "pub const VALUE: u8 = 42;\n")
    archive = public / "build-dep-0.1.0.crate"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(dep, arcname=dep.name)
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    write(public / "index/config.json", json.dumps({"dl": f"https://{address}/{{crate}}-{{version}}.crate"}))
    write(public / "index/bu/il/build-dep", json.dumps(dict(
        name="build-dep", vers="0.1.0", deps=[], cksum=checksum, features={}, yanked=False)) + "\n")

    repo = root / "source"
    write(repo / "Cargo.toml", '[package]\nname="build-probe"\nversion="0.1.0"\nedition="2021"\n'
          '[dependencies]\nbuild-dep="=0.1.0"\n')
    write(repo / "src/lib.rs", "pub const VALUE: u8 = build_dep::VALUE;\n")
    write(repo / "Cargo.lock", 'version = 4\n[[package]]\nname="build-probe"\nversion="0.1.0"\n'
          'dependencies=["build-dep"]\n[[package]]\nname="build-dep"\nversion="0.1.0"\n'
          f'source="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="{checksum}"\n')
    run("git", "init", "-q", cwd=repo)
    run("git", "add", ".", cwd=repo)
    run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "-qm", "fixture", cwd=repo)
    bare = public / "repo.git"
    run("git", "clone", "--bare", "--no-local", repo, bare)
    run("git", "update-server-info", cwd=bare)
    return run("git", "rev-parse", "HEAD", cwd=repo)


def toolchain(root):
    cargo = Path(run("rustup", "which", "cargo")).resolve(strict=True)
    rustc = Path(run("rustup", "which", "rustc")).resolve(strict=True)
    git = Path(shutil.which("git")).resolve(strict=True)
    if OS == "macos":
        git = Path(run("xcrun", "--find", "git")).resolve(strict=True)
    helpers = Path(run(git, "--exec-path")).resolve(strict=True)
    # Grant only installed tool directories outside the platform baseline.
    reads = [cargo.parent.parent]
    if OS == "macos":
        reads.extend([git.parent, helpers])
    if OS == "windows":
        # Stage only the runtime, keeping shared runner installations and their
        # thousands of documentation files outside Windows ACL preparation.
        git_bin = helpers.parents[1] / "bin"
        staged = root / "tools"
        git_dir = staged / "git"
        rust_dir = staged / "rust"
        git_dir.mkdir(parents=True)
        (rust_dir / "bin").mkdir(parents=True)
        for path in [git_bin / "git.exe", helpers / "git-remote-https.exe", *git_bin.glob("*.dll")]:
            shutil.copy2(path, git_dir)
        for path in [cargo, rustc, *cargo.parent.glob("*.dll")]:
            shutil.copy2(path, rust_dir / "bin")
        lib = Path(run(rustc, "--print", "target-libdir"))
        shutil.copytree(lib, rust_dir / lib.relative_to(rustc.parent.parent))
        git = git_dir / "git.exe"
        helpers = git_dir
        cargo = rust_dir / "bin/cargo.exe"
        rustc = rust_dir / "bin/rustc.exe"
        reads = [git_dir, rust_dir]
    return git, cargo, rustc, helpers, reads


def profile(root, work, address, cert):
    git, cargo, rustc, helpers, reads = toolchain(root)
    template = (ROOT / "crates/cageforge-config/examples/build.toml").read_text(encoding="utf-8")
    if work != root / "work":
        # Windows requires an independent build directory at the volume root.
        for key in ("path", "working_directory"):
            original = f'{key} = "work"'
            assert original in template
            template = template.replace(original, f"{key} = {json.dumps(str(work))}")
    # Substitute the public origins. The shipped filesystem, network and
    # platform policies stay in force. Host installation paths are site inputs.
    start = template.index("domains = [")
    end = template.index("]", start)
    template = (template[:start] + 'domains = [{ pattern = ' + json.dumps(address)
                + ', access = "allow" }' + template[end:])
    rules = [f'{{ path = {json.dumps(str(p))}, access = "read" }}' for p in reads]
    template += f'\n[profiles.build.platforms.{OS}.filesystem]\npaths = [{", ".join(rules)}]\n'
    if OS == "macos":
        template += '\n[profiles.build.platforms.macos.runtime]\nexecutable_roots = ' + json.dumps(list(map(str, reads))) + '\n'
    scratch = work / "tmp"
    scratch.mkdir()
    settings = dict(RUSTC=str(rustc), HOME=str(work), TMPDIR=str(scratch), TEMP=str(scratch),
                    TMP=str(scratch), GIT_EXEC_PATH=str(helpers), GIT_SSL_CAINFO=str(cert),
                    CARGO_HTTP_CAINFO=str(cert), GIT_CONFIG_GLOBAL=os.devnull,
                    GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.sslBackend", GIT_CONFIG_VALUE_0="openssl")
    if OS != "windows":
        for name in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
            del settings[name]
    # Use the same host overlay mechanism as a local installation.
    template += f'\n[profiles.build.platforms.{OS}.command.environment.set]\n'
    template += ''.join(f'{k} = {json.dumps(v)}\n' for k, v in settings.items())
    config = root / "build.toml"
    write(config, template)
    return config, git, cargo


@contextmanager
def build_workspace(root):
    if OS != "windows":
        work = root / "work"
        work.mkdir()
        yield work
        return

    # Git for Windows inspects ancestors when it writes remote refs.
    work = Path(root.anchor) / f"cageforge-build-{uuid4().hex}"
    work.mkdir()
    try:
        yield work
    finally:
        # A clone may leave read-only packfiles. Retry only their deletion.
        def retry_pack(operation, filename, exc_info):
            path = Path(filename)
            error = exc_info[1]
            if (not isinstance(error, PermissionError) or operation not in (os.remove, os.unlink)
                    or path.parent != work / "checkout/.git/objects/pack"
                    or path.suffix not in (".idx", ".pack", ".rev", ".bitmap")):
                raise error
            attrs = path.lstat().st_file_attributes
            if not attrs & stat.FILE_ATTRIBUTE_READONLY or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise error
            os.chmod(path, stat.S_IWRITE)
            operation(path)
        shutil.rmtree(work, onerror=retry_pack)


def inline_build(cli, root, cert, index, index_log, archive, archive_log):
    """Use the README argv with one dependency and two independent HTTPS origins."""
    script = readme_examples.discover()["cold-build"]
    write(root / "public/index/config.json", json.dumps({"dl": f"https://{archive}/{{crate}}-{{version}}.crate"}))
    sysroot = run("rustc", "--print", "sysroot")
    environment = os.environ.copy()
    environment.pop("CAGEFORGE_CONFIG", None)

    def build(work, *, deny=None, offline=False):
        args = readme_examples.build_command(script, sysroot, cert, work, index, archive)
        if not Path("/etc/alternatives").is_dir():
            position = args.index("/etc/alternatives")
            del args[position - 1:position + 1]
        for host in ((index, archive) if offline else (deny,) if deny else ()):
            position = args.index(host)
            assert args[position - 1] == "--net"
            del args[position - 1:position + 1]
        if offline:
            split = args.index("--")
            args[split:split] = ["--env", "CARGO_NET_OFFLINE=true",
                                 "--env", f"CARGO_TARGET_DIR={work}/target/offline-build"]
        index_log.clear()
        archive_log.clear()
        result = subprocess.run([cli, *args], cwd=work, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, errors="replace", timeout=120)
        assert (work / "crates/cageforge-linux/native-assets/prepared").exists(), result.stderr
        assert bool(index_log) == (not offline and deny != index), (index_log, result.stderr)
        if deny:
            assert result.returncode == 101 and "403" in result.stderr and not archive_log, result
        else:
            assert result.returncode == 0, result.stderr
            assert archive_log == ([] if offline else ["/build-dep-0.1.0.crate"]), archive_log
            target = work / ("target/offline-build" if offline else "target")
            assert (target / "debug/libbuild_probe.rlib").is_file()

    for name, blocked in (("missing-index", index), ("missing-archive", archive), ("allowed", None)):
        work = root / name
        shutil.copytree(root / "source", work, ignore=shutil.ignore_patterns(".git"))
        registry = (root / "work/.cargo/config.toml").read_text(encoding="utf-8")
        write(work / ".cargo/config.toml", registry + "\n[net]\nretry=0\n")
        # The real checkout is tested separately. Exercise the same two write grants here.
        write(work / "ci/dist/prepare-native-helpers.py",
              "from pathlib import Path\nPath('crates/cageforge-linux/native-assets/prepared').touch()\n")
        (work / "crates/cageforge-linux/native-assets").mkdir(parents=True)
        (work / "target").mkdir()
        assert not (work / "target/cargo-home").exists()
        build(work, deny=blocked)
        if blocked is None:
            assert (work / "target/cargo-home/registry/cache").is_dir()
            build(work, offline=True)


def main(cli):
    start = monotonic()
    with ExitStack() as stack:
        root = Path(stack.enter_context(TemporaryDirectory())).resolve()
        personal = Path(stack.enter_context(TemporaryDirectory(dir=Path.home()))) / "personal.txt"
        write(personal, "private fixture\n")
        work = stack.enter_context(build_workspace(root))
        public = root / "public"
        public.mkdir()
        cert, key = work / "fixture-ca.pem", root / "fixture.key"
        conf = root / "openssl.cnf"
        write(conf, "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
              "[dn]\nCN=Build fixture\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-config", conf, "-keyout", key, "-out", cert)
        good, good_log = stack.enter_context(origin(public, cert, key))
        bad, bad_log = stack.enter_context(origin(public, cert, key))
        head = repository(root, public, good)
        write(work / ".cargo/config.toml", '[source.crates-io]\nreplace-with="fixture"\n'
              f'[source.fixture]\nregistry="sparse+https://{good}/index/"\n')
        config, git, cargo = profile(root, work, good, cert)
        host = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
        with host.open(f"https://{bad}/repo.git/HEAD", timeout=5) as response:
            assert response.status == 200
        bad_log.clear()
        documentation = []
        if OS == "linux":
            readme_examples.https(cli, work, good, cert, good_log)
        # Compare file contents independently of Git attributes and core.autocrlf.
        hash_file = (git, "hash-object", "--no-filters")
        private_hash = run(*hash_file, personal, cwd=work)

        def sandbox(*args, expected=0):
            result = subprocess.run([cli, "run", "--config", config, "--", *args], cwd=work,
                                    capture_output=True, text=True, errors="replace", timeout=120)
            if result.returncode != expected:
                raise RuntimeError(f"{args[1]} exited {result.returncode}, expected {expected}\n{result.stderr}")
            return result

        url = f"https://{good}/repo.git"
        review = preview(cli, work, config, [git, "clone", "--template=", url, "checkout"])
        sandbox(git, "clone", "--template=", url, "checkout")
        assert run("git", "--git-dir", work / "checkout/.git", "rev-parse", "HEAD") == head
        assert "/repo.git/info/refs" in good_log
        assert not (work / ".cargo-home").exists()
        sandbox(cargo, "build", "--locked", "--lib", "--manifest-path", "checkout/Cargo.toml")
        assert "/build-dep-0.1.0.crate" in good_log
        assert (work / "checkout/target/debug/libbuild_probe.rlib").is_file()

        denied = sandbox(git, "ls-remote", f"https://{bad}/repo.git", expected=128)
        assert "403" in denied.stderr and not bad_log, (denied.stderr, bad_log)
        expected = run(*hash_file, cert, cwd=work)
        observed = sandbox(*hash_file, cert).stdout.strip()
        assert observed == expected, f"certificate blob: expected {expected!r}, got {observed!r}"
        denied = sandbox(*hash_file, personal, expected=128)
        assert personal.name in denied.stderr and private_hash not in denied.stdout, denied.stderr
        if OS == "linux":
            # After the profile's denial check, use its second server for crate downloads.
            inline_build(cli, root, cert, good, good_log, bad, bad_log)
            documentation = readme_examples.expected("linux", "build")
    results = []
    record(results, "build.toml", None, review)
    save(cli, "build", results, documentation)
    print(f"{OS}: HTTPS clone, cold Cargo build, denied origin and denied personal file passed in {monotonic()-start:.1f}s")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
