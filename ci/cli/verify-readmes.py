# SPDX-License-Identifier: Apache-2.0
"""Temporary checks of the published examples in a fresh workspace on each host."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

root = Path.cwd()
system = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}[platform.system()]
windows = system == "windows"
cli_readme = root / "crates/cageforge-cli/README.md"
config = root / "crates/cageforge-config/examples"
os.environ.pop("CAGEFORGE_CONFIG", None)
os.environ["PATH"] = str(root / "target/debug") + os.pathsep + os.environ["PATH"]
env = os.environ
if "GITHUB_ACTIONS" not in env:
    env["XDG_CONFIG_HOME"] = str(Path(tempfile.mkdtemp()).resolve())
    env["XDG_DATA_HOME"] = str(root.parent / "verified-data")
temp = tempfile.TemporaryDirectory(dir=env.get("RUNNER_TEMP") if windows else None)
base = Path(temp.name).resolve()
work = base / "workspace"
work.mkdir()

def run(cmd, folder=work, *, report=False):
    print("RUN", *cmd, flush=True)
    result = subprocess.run(cmd, cwd=folder, capture_output=True, text=True, errors="replace", timeout=210)
    if result.returncode:
        print(result.stdout[-2400:], result.stderr[-3900:], flush=True)
        result.check_returncode()
    if report:
        print(result.stdout[:500], flush=True)
    return result.stdout

def shell(code, folder=work):
    if windows:
        return run(["pwsh", "-NoLogo", "-NoProfile", "-Command",
                    "$ErrorActionPreference='Stop'\n$PSNativeCommandUseErrorActionPreference=$true\n"+code],folder)
    return run(["bash", "-eu", "-o", "pipefail", "-c", code],folder)

def blocks(path):
    text = Path(path).read_text(encoding="utf8")
    parts = []
    for block in re.finditer(r"^```([^\n]*)\n(.*?)^```", text, re.S | re.M):
        before = text[:block.start()]
        if before.rfind("<details>") > before.rfind("</details>"):
            host = before.split("<summary>")[-1].split()[0].lower()
            if host != system:
                continue
        lang, code = block.groups()
        if lang=="powershell" and not windows:
            continue
        parts.append((lang, code.strip()))
    return parts

def test_cli():
    run(["cageforge-cli", "--version"], report=True)
    for _,code in blocks("INSTALL.md"):
        shell(code)
    for _,code in blocks("README.md"):
        out = shell(code)
        if 'job.log' in code:
            assert out.strip()=="2:error: missing input", out
    source = config / "CONFIGURATION_GUIDE.md"
    shutil.copyfile(config / "log.toml",work/"log.toml")
    for language, code in blocks(source):
        if language == "text":
            assert (work/"job.log").read_text().strip()==code
        else:
            assert "2:error: missing input" in shell(code)
            original = (work/"log.toml").read_text()
            (work/"log.toml").write_text(original.replace('"error"', '"stop"'))
            assert shell(code.splitlines()[-1]).strip() == "3:stop"
            (work/"log.toml").write_text(original)
    cli_work = base / "cli-workspace"
    cli_work.mkdir()
    for name in ("job.log", "log.toml"):
        shutil.copyfile(work / name, cli_work / name)
    for language, code in blocks(cli_readme):
        if language=="toml":
            with (cli_work / "base.toml").open("a") as f:
                f.write("\n" + code + "\n")
            continue
        out = shell(code, cli_work)
        if '--write' in code:
            if system == 'macos':
                assert json.loads((cli_work/'out/app.json').read_text()) == {'Name':'Sample'}
            else:
                assert (cli_work/'out/list.txt').read_text().splitlines() == (["apple","banana","pear"] if windows else ["apple","pear"]), out
        if 'curl' in code:
            assert "current_user_url" in json.loads(out)
        if 'run --config log.toml' in code:
            assert '2:error: missing input' in out
        if '--saved review' in code:
            assert 'errors' in out
    shell("cageforge-cli profile save log.toml --name review --replace", cli_work)
    json.loads(run(["cageforge-cli","schema"]))
    print("CLI examples passed",system,flush=True)

def test_rust():
    crates=['cageforge','cageforge-'+system,'cageforge-config','cageforge-permissions']
    if system=='linux':
        crates+=['cageforge-bwrap']
    examples = []
    try:
        cmd=['cargo','build','--locked','--examples','--features','cageforge/config,cageforge-'+system+'/embedded-helpers']
        for name in crates:
            cmd+=['-p',name]
            path=root/'crates'/name
            for i,(lang,src) in enumerate(blocks(path/'README.md')):
                if not lang.startswith("rust"):
                    continue
                out=path/'examples'/('guide_'+name.replace('-','_')+str(i)+'.rs')
                out.parent.mkdir(exist_ok=True)
                out.write_text(src+"\n",encoding='utf8')
                examples.append(out)
        print("BUILD",cmd,flush=True)
        subprocess.run(cmd,check=True)
        exe = root/'target/debug/examples'
        for source in examples:
            output = run([str(exe/source.stem)+('.exe' if windows else '')],report=True)
            if source.stem=="guide_cageforge0":
                assert '2:error: missing input' in output
            if source.stem.startswith("guide_cageforge_config") and 'findstr' in source.read_text():
                assert 'findstr.exe' in output and 'grep' in output
        def execute(name,arg):
            return run([str(exe/name)+('.exe' if windows else ''),str(arg)],report=True)
        assert 'Network Disabled' in execute('profile',work/'log.toml')
        assert 'Extracting' in execute('helpers',base/'app-files')
        assert 'Reusing' in execute('helpers',base/'app-files')
        print('Rust examples passed',system,flush=True)
    finally:
        for path in examples:
            path.unlink()

def test_python():
    py=env.get('SAMPLE_PYTHON',sys.executable)
    if windows:
        run([py,'-c','from cageforge import WindowsSetup as S; S.install(); S.verify()'])
    for language, code in blocks('crates/bindings/cageforge-python/README.md'):
        if language=='python':
            out=run([py,'-c',code],report=True)
            if 'launch' in code:
                assert out.strip()=='2:error: missing input'
    if windows:
        run([py,'-c','from cageforge import WindowsSetup as S; S.uninstall()'])
    print('Python passed',system,flush=True)

test_cli()
test_rust()
if windows:
    try:
        shell("cageforge-cli setup uninstall")
    except subprocess.CalledProcessError:
        probe=root/"crates/cageforge/examples/guide_uninstall.rs"
        probe.write_text("""
use cageforge::{WindowsSetup, WindowsSetupConfig};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    WindowsSetup::new(WindowsSetupConfig::new()).uninstall()?;
    Ok(())
}
""")
        subprocess.run(["cargo","run","--locked","-p","cageforge","--example","guide_uninstall"])
        raise
if "GITHUB_ACTIONS" in env:
    shell("cageforge-cli helpers remove --yes")
test_python()
