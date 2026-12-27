#!/usr/bin/env python3
"""Write the pages of the GitHub wiki from docs/.

    wiki.py DIRECTORY    replace the pages in DIRECTORY, a clone of charon.wiki.git

The wiki has no text of its own, so change docs/ and run this again. A page keeps its text. Links
to other pages lead to the wiki, and links to other files to the repository.
"""

import pathlib
import posixpath
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPOSITORY = "https://github.com/h3xc4t/charon"
QUICKSTARTS = ("rust", "c", "cpp", "python", "node", "go", "swift", "zig",
               "csharp", "java", "kotlin", "ruby")  # fmt: skip
# The groups of the sidebar, with the page and the source of each.
GROUPS = {
    "Start": {
        "Quickstarts": "docs/quickstart/README.md",
        "Concepts": "docs/concepts.md",
        "Troubleshooting": "docs/troubleshooting.md",
    },
    "Languages": {f"{name}-quickstart": f"docs/quickstart/{name}.md" for name in QUICKSTARTS},
    "Reference": {
        "Architecture": "docs/architecture.md",
        "Coverage": "docs/coverage.md",
        "Quirks-and-opt-ins": "docs/quirks.md",
        "Setup-and-options": "docs/options.md",
        "Sockets": "docs/sockets.md",
        "QUIC": "docs/quic.md",
    },
    "Project": {
        "Contributing": "CONTRIBUTING.md",
        "Security": "SECURITY.md",
        "Roadmap": "docs/roadmap/README.md",
    },
}
PAGES = {source: page for group in GROUPS.values() for page, source in group.items()}


def title(source: str) -> str:
    return (ROOT / source).read_text().split("\n", 1)[0].removeprefix("# ")


def convert(source: str) -> str:
    def link(found: re.Match[str]) -> str:
        path, mark, anchor = (found[1] or "").partition("#")
        if not path or "://" in path:  # code, an anchor of this page, or another site
            return found[0]
        target = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
        if not (ROOT / target).exists():
            sys.exit(f"{source}: no {target}")
        kind = "tree" if (ROOT / target).is_dir() else "blob"
        place = PAGES.get(target) or f"{REPOSITORY}/{kind}/main/{target}"
        return f"]({place}{mark}{anchor})"

    code_or_link = r"^```.*?^```$|\]\(([^)\s]+)\)"
    return re.sub(code_or_link, link, (ROOT / source).read_text(), flags=re.M | re.S)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    into = pathlib.Path(sys.argv[1])
    pages = {page: convert(source) for source, page in PAGES.items()}
    listed = "\n".join(
        f"\n## {group}\n\n"
        + "\n".join(f"- [{title(source)}]({page})" for page, source in entries.items())
        for group, entries in GROUPS.items()
    )
    pages["Home"] = (
        "# charon\n\nCharon carries buffers across the boundary between user code and the kernel. It "
        "runs system calls\non files, sockets, processes and devices as operations that end in a "
        f"completion.\n\nNew here? Start with a [quickstart](Quickstarts).\n{listed}\n"
    )
    pages["_Sidebar"] = f"**[Home](Home)**\n{listed}\n".replace("## ", "### ")
    pages["_Footer"] = (
        f"Generated from [`docs`]({REPOSITORY}/tree/main/docs) by `docs/wiki.py`. "
        "Propose changes there, not here.\n"
    )
    for old in into.glob("*.md"):
        old.unlink()
    for page, text in pages.items():
        _ = (into / f"{page}.md").write_text(text)
    print(len(pages), "pages")


if __name__ == "__main__":
    main()
