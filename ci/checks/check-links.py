# SPDX-License-Identifier: Apache-2.0
"""Check relative links and links to this repository on GitHub without network access."""
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
MAIN_PATH = re.compile(r"/m62624/cageforge/(?:blob|tree)/main/(.+)")

documents = [
    ROOT / "README.md", ROOT / "INSTALL.md", ROOT / "ci/README.md", *ROOT.glob("specs/*.md"),
    *ROOT.glob("crates/*/README.md"), *ROOT.glob("crates/bindings/*/README.md"),
    ROOT / "crates/cageforge-config/examples/README.md",
    ROOT / "crates/cageforge-config/examples/CONFIGURATION_GUIDE.md",
]

missing = []
for document in documents:
    text = document.read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^\s()]+)\)", text):
        url = urlsplit(link)
        if url.netloc == "github.com" and (match := MAIN_PATH.fullmatch(url.path)):
            path = (ROOT / unquote(match[1])).resolve()
        elif not url.scheme and not url.netloc and url.path:
            path = (document.parent / unquote(url.path)).resolve()
        else:
            continue
        if not path.is_relative_to(ROOT) or not path.exists():
            missing.append(f"{document.relative_to(ROOT)} -> {link}")
if missing:
    raise SystemExit("Broken local links\n" + "\n".join(sorted(missing)))
