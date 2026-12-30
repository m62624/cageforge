# SPDX-License-Identifier: Apache-2.0
"""Check external platform modules in the CLI before selecting native jobs."""
from pathlib import Path
import re
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[2] / "crates/cageforge-cli/src"
SYSTEMS = {name: name for name in ("linux", "macos", "windows", "unix")}
SYSTEMS.update(dict.fromkeys(("maintenance", "setup", "uninstall"), "windows"))


def guards(src, module):
    # Follow Rust's file layout to the declaration. Check only attributes
    # attached to this mod item. An enclosing platform module also suffices.
    parent = module.parent
    owner = src / "lib.rs" if parent == src else parent.with_suffix(".rs")
    if not owner.is_file():
        owner = parent / "mod.rs"
    declaration = re.compile(
        r"((?:^[ \t]*#\[[^\]]+\]\s*)*)"
        rf"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?mod\s+{re.escape(module.name)}\s*;",
        re.MULTILINE,
    )
    attributes = declaration.findall(owner.read_text(encoding="utf-8"))
    if len(attributes) != 1:
        raise ValueError(f"{owner}: expected a single mod {module.name} declaration")
    return set(re.findall(r"#\[cfg\(([^]]+)\)\]", "".join(attributes[0].split())))


def check_modules(src):
    for file in src.rglob("*.rs"):
        module = file.parent if file.name == "mod.rs" else file.with_suffix("")
        system = SYSTEMS.get(module.name)
        if not system:
            continue
        allowed = {f'target_os="{system}"'}
        if system == "unix":
            allowed = {'any(target_os="linux",target_os="macos")',
                       'any(target_os="macos",target_os="linux")'}
        while module != src:
            if guards(src, module) & allowed:
                break
            module = module.parent
        else:
            raise ValueError(f"{file}: missing platform guard, expected #[cfg({sorted(allowed)[0]})]")


class TargetModules(unittest.TestCase):
    def test_current_cli(self):
        check_modules(SRC)

    def test_outer_guard_protects_nested_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "windows").mkdir()
            (src / "windows/setup.rs").touch()
            (src / "windows.rs").write_text("mod setup;\n")
            root = src / "lib.rs"
            root.write_text('#[cfg(target_os = "windows")]\nmod windows;\n')
            check_modules(src)
            for guard in ("", '#[cfg(target_os = "macos")]', '#[cfg(any(test, target_os = "windows"))]',
                          '// #[cfg(target_os = "windows")]', '#[cfg(target_os = "windows")]\nmod other;'):
                root.write_text(f"{guard}\nmod windows;\n")
                with self.subTest(guard=guard), self.assertRaisesRegex(ValueError, "missing platform guard"):
                    check_modules(src)


if __name__ == "__main__":
    unittest.main()
