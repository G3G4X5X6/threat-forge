#!/usr/bin/env python3
"""Regenerate the compressed engineering specification from its source documents.

`THREAT-MODELING-PLATFORM-ENGINEERING-SPEC.md` is a verbatim concatenation of `AGENTS.md`,
`README.md` and every `docs/NN-*.md`, separated by `# SOURCE:` markers. It is not a summary and
carries no content of its own, so it must never be hand-edited: edit the source document and
regenerate.

    python3 scripts/generate_spec.py           # write the spec
    python3 scripts/generate_spec.py --check   # fail if the spec is stale (used by CI)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THREAT-MODELING-PLATFORM-ENGINEERING-SPEC.md"

HEADER = (
    "# Threat Modeling Platform — Compressed Engineering Specification\n"
    "\n"
    "> Version: v1 baseline | Backend: Rust | Database: SQLite | Deployment: Single Binary\n"
    "\n"
    "\n"
    "\n"
    "---\n"
    "\n"
)

SEPARATOR = "\n\n---\n\n"


def sources() -> list[str]:
    """The spec sources, in order: the agent rules, the README, then every numbered doc."""
    docs = sorted(path.name for path in (ROOT / "docs").glob("*.md"))
    if not docs:
        raise SystemExit("no docs/*.md sources found")
    return ["AGENTS.md", "README.md", *[f"docs/{name}" for name in docs]]


def render() -> str:
    parts = [HEADER]
    paths = sources()
    for index, relative in enumerate(paths):
        path = ROOT / relative
        if not path.is_file():
            raise SystemExit(f"missing spec source: {relative}")
        parts.append(f"# SOURCE: `{relative}`\n\n{path.read_text(encoding='utf-8')}")
        if index != len(paths) - 1:
            parts.append(SEPARATOR)
    return "".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero when the spec is out of date instead of rewriting it",
    )
    args = parser.parse_args()

    rendered = render()
    current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""

    if args.check:
        if current != rendered:
            stale = ", ".join(sources()[1:])
            print(
                f"{OUTPUT.name} is out of date. Edit the source document, then regenerate with "
                f"`python3 scripts/generate_spec.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"{OUTPUT.name} is up to date ({len(sources())} sources)")
        return 0

    if current == rendered:
        print(f"{OUTPUT.name} already up to date")
        return 0
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUTPUT.name} from {len(sources())} sources")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
