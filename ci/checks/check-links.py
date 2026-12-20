# SPDX-License-Identifier: Apache-2.0
"""Check local inline Markdown links without making external requests."""
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
documents = [ROOT / "README.md", ROOT / "ci/README.md", *ROOT.glob("specs/*.md"),
             *ROOT.glob("crates/*/README.md"), *ROOT.glob("crates/bindings/*/README.md")]

missing = []
for document in documents:
    text = document.read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^\s()]+)\)", text):
        url = urlsplit(link)
        if url.scheme or url.netloc or not url.path:
            continue
        path = (document.parent / unquote(url.path)).resolve()
        if not path.is_relative_to(ROOT) or not path.exists():
            missing.append(f"{document.relative_to(ROOT)} -> {link}")
if missing:
    raise SystemExit("Broken local links\n" + "\n".join(sorted(missing)))
