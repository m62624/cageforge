# SPDX-License-Identifier: Apache-2.0
"""Validate published Markdown links against this checkout without network access."""
import argparse
from functools import cache
from pathlib import Path
import re
import runpy
import subprocess
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
REPO = "/m62624/cageforge"
LINK = re.compile(r"\]\(([^\s()]+)\)|^\[[^]]+\]:\s*<?([^\s>]+)")
CRATE_PAGE = re.compile(r"/(cageforge[\w-]*)/latest/(\w+)/((?:\w+/)*[\w.]+\.html)?")


def markdown(path):
    """Ignore fenced examples, including shell comments that look like headings."""
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if fence:
            if line.strip() == fence:
                fence = None
        elif match := re.match(r"^\s*(`{3,}|~{3,})", line):
            fence = match[1]
        else:
            yield number, line


@cache
def headings(path):
    # GitHub and rustdoc use the same slugs for the simple headings we link to.
    return {
        re.sub(r"[^\w -]", "", title[1].strip().lower()).replace(" ", "-")
        for _, line in markdown(path)
        if (title := re.match(r"^#{1,6} (.+)$", line))
    }


@cache
def rustdoc_ids(path):
    return set(re.findall(r'\bid="([^"]+)"', path.read_text(encoding="utf-8")))


def problem(source, link, rustdoc=None):
    url = urlsplit(link)
    if not url.scheme or not url.netloc:
        specs = ROOT / "specs"
        target = unquote(url.path)
        if (url.scheme or url.netloc or url.query or not source.is_relative_to(specs)
                or target.startswith("/") or "\\" in target or "\0" in target):
            return "use an absolute URL"
        # A fragment alone refers to a heading in this specification.
        path = (source.parent / target).resolve() if target else source.resolve()
        if not path.is_relative_to(specs) or path.suffix != ".md":
            return "relative links must point to Markdown files inside specs/"
        if not path.is_file():
            return "missing target"
    elif url.netloc == "github.com" and url.path.rstrip("/") == REPO:
        path = ROOT / "README.md"
    elif url.netloc == "github.com" and url.path.startswith((REPO + "/blob/", REPO + "/tree/")):
        parts = url.path[len(REPO):].split("/", 3)
        if len(parts) != 4 or not parts[3]:
            return "missing target"
        if parts[2] != "main":
            return "link to main"
        path = (ROOT / unquote(parts[3])).resolve()
    elif url.netloc == "docs.rs" and url.path.startswith("/cageforge"):
        page = CRATE_PAGE.fullmatch(url.path)
        if not page or page[2] != page[1].replace("-", "_"):
            return "use the latest rustdoc page for the crate"
        path = ROOT / "crates" / page[1] / "README.md"
        if page[3]:
            if not path.is_file():
                return "missing target"
            if rustdoc is None:
                return None
            item = (rustdoc / page[2] / page[3]).resolve()
            if not item.is_relative_to(rustdoc) or not item.is_file():
                return "missing rustdoc item"
            if url.fragment and unquote(url.fragment) not in rustdoc_ids(item):
                return "missing rustdoc anchor"
            return None
    elif url.netloc == "crates.io" and url.path.startswith("/crates/cageforge"):
        path = ROOT / "crates" / url.path.split("/")[2] / "Cargo.toml"
    else:
        return None
    if not path.is_relative_to(ROOT) or not path.exists():
        return "missing target"
    if url.fragment and path.suffix == ".md" and unquote(url.fragment) not in headings(path):
        return "missing heading"
    return None


def indexes():
    specs = ROOT / "specs"
    yield specs / "README.md", {p.name for p in specs.glob("[0-9][0-9][0-9][0-9]-*.md")}
    folder = ROOT / "crates/cageforge-config/examples"
    yield folder / "README.md", {
        f"https://github.com{REPO}/blob/main/{p.relative_to(ROOT).as_posix()}"
        for p in folder.rglob("*.toml")
    }
    folder = "crates/cageforge/examples"
    guide = ROOT / folder / "README.md"
    if guide.parent.is_dir():
        facade = runpy.run_path(str(ROOT / "ci/api/facade.py"))
        base = f"https://github.com{REPO}/blob/main/{folder}"
        yield guide, {f"{base}/{name}.rs" for name in facade["discover"]()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustdoc", type=Path, help="check item links in built HTML")
    args = parser.parse_args()
    rustdoc = args.rustdoc.resolve() if args.rustdoc else None
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "*.md", ":(exclude)**/vendor/**"], cwd=ROOT
    ).decode().split("\0")
    errors = []
    missing = dict(indexes())
    for name in filter(None, files):
        source = ROOT / name
        for number, line in markdown(source):
            for match in LINK.finditer(line):
                link = match[1] or match[2]
                if source in missing:
                    missing[source].discard(link.partition("#")[0])
                if message := problem(source, link, rustdoc):
                    errors.append(f"{name}:{number}: {message}: {link}")
    for index, targets in missing.items():
        for target in sorted(targets):
            errors.append(f"{index.relative_to(ROOT)}: missing index entry: {target}")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
