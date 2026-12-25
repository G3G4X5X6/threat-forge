#!/usr/bin/env python3
"""Check the GitHub Pages visitor site against the current README facts.

The site is a static project page. It must keep the research notice, the current
version, a link to the repository, and the README constraints on collaboration
and connectors. It must not invent a license or older version history.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
INDEX = SITE / "index.html"
NOT_FOUND = SITE / "404.html"
STYLES = SITE / "styles.css"
SCRIPT = SITE / "site.js"
FAVICON = SITE / "favicon.svg"

NOTICE = (
    "<strong>提醒：</strong>本仓库此后由 AI 智能体接管，仅用于研究和实验。"
    "使用过程中如出现问题，作者不承担责任。"
)
REPO = "https://github.com/G3G4X5X6/threat-forge"

REQUIRED = [
    NOTICE,
    "Current version: <strong>2.0.3</strong>",
    REPO,
    "A security-engineer-first threat modeling IDE.",
    "This is not CRDT co-editing.",
    "Dry-run can pick findings or remediation from the inbox and build issue payloads.",
    "Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.",
    'href="./styles.css"',
    'src="./site.js"',
    'href="./favicon.svg"',
]

FORBIDDEN = [
    "2.0.0",
    "2.0.1",
    "2.0.2",
    "builds on",
    "MIT License",
    "Apache License",
    "GNU General Public",
    "licensed under",
    "live sync",
    "two-way sync",
    "bidirectional sync",
]


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    missing = [path.name for path in (INDEX, NOT_FOUND, STYLES, SCRIPT, FAVICON) if not path.is_file()]
    if missing:
        fail("pages site is missing: " + ", ".join(missing))

    html = INDEX.read_text(encoding="utf-8")
    not_found = NOT_FOUND.read_text(encoding="utf-8")

    for needle in REQUIRED:
        if needle not in html:
            fail(f"site/index.html is missing required text: {needle}")

    lowered = html.lower()
    for needle in FORBIDDEN:
        if needle.lower() in lowered:
            fail(f"site/index.html contains forbidden text: {needle}")

    if html.count("2.0.3") < 1:
        fail("site/index.html must show the current version 2.0.3")

    if NOTICE not in not_found:
        fail("site/404.html must keep the AI-agent research notice")
    if "/threat-forge/" not in not_found:
        fail("site/404.html must use the project-site base path /threat-forge/")
    if REPO not in not_found:
        fail("site/404.html must link to the GitHub repository")

    print("pages site matches the current README visitor facts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
