#!/usr/bin/env python3
"""Check the built GitHub Pages documentation site against current repo facts.

The site is built by MkDocs with the Material theme. The published files are committed under site/. It must be a
multi-page documentation site, keep the research notice, show only the current
product version from Cargo.toml, link to the repository, and keep the README
constraints on collaboration and connectors. It must not invent a license or
publish older version history.
"""

from __future__ import annotations

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
INDEX = SITE / "index.html"
NOT_FOUND = SITE / "404.html"
SEARCH = SITE / "search" / "search_index.json"

NOTICE = (
    "提醒：</strong>本仓库此后由 AI 智能体接管，仅用于研究和实验。"
    "使用过程中如出现问题，作者不承担责任。"
)
NOTICE_PLAIN = (
    "本仓库此后由 AI 智能体接管，仅用于研究和实验。"
    "使用过程中如出现问题，作者不承担责任。"
)
REPO = "https://github.com/G3G4X5X6/threat-forge"
BASE = "/threat-forge/"

REQUIRED_PAGES = [
    "index.html",
    "404.html",
    "getting-started/index.html",
    "getting-started/quick-start/index.html",
    "getting-started/workflow/index.html",
    "guides/index.html",
    "guides/architecture-modeling/index.html",
    "guides/rules-and-analysis/index.html",
    "guides/review/index.html",
    "guides/risks-and-controls/index.html",
    "guides/attack-paths/index.html",
    "guides/import-export/index.html",
    "guides/reports/index.html",
    "guides/findings-and-release-gate/index.html",
    "guides/collaboration-and-integrations/index.html",
    "reference/index.html",
    "reference/cli/index.html",
    "reference/api/index.html",
    "reference/deployment/index.html",
    "reference/security/index.html",
    "reference/permissions/index.html",
    "concepts/index.html",
    "concepts/overview/index.html",
    "concepts/methodology/index.html",
    "concepts/domain-model/index.html",
    "concepts/system-architecture/index.html",
    "concepts/engines/index.html",
]

REQUIRED_HOME = [
    REPO,
    "A security-engineer-first threat modeling IDE.",
    "This is not CRDT co-editing.",
    "Dry-run can pick findings or remediation from the inbox and build issue payloads.",
    "Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.",
    "The local AI Agent is advisory",
    "A rule produces a threat candidate, and that candidate becomes a threat only after a person reviews it.",
]

FORBIDDEN = [
    "MIT License",
    "Apache License",
    "GNU General Public",
    "licensed under",
    "live sync",
    "two-way sync",
    "bidirectional sync",
]

VERSION_RE = re.compile(r"\b\d+\.\d+\.\d+\b")


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not match:
        fail("Cargo.toml does not declare a package version")
    return match.group(1)


def readme_version() -> str | None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"Current version:\s*\*\*([^*]+)\*\*", text)
    return match.group(1).strip() if match else None


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag in {"a", "link"} and data.get("href"):
            self.links.append(data["href"] or "")
        if tag in {"script", "img", "source"} and data.get("src"):
            self.links.append(data["src"] or "")


def visible_text(html: str) -> str:
    html = re.sub(r"(?is)<script\b[^>]*>.*?</script>", " ", html)
    html = re.sub(r"(?is)<style\b[^>]*>.*?</style>", " ", html)
    html = re.sub(r"(?is)<!--.*?-->", " ", html)
    html = re.sub(r"(?is)<svg\b[^>]*>.*?</svg>", " ", html)
    return re.sub(r"(?is)<[^>]+>", " ", html)


def resolve_internal(page: Path, href: str) -> Path | None:
    parsed = urlparse(href)
    if parsed.scheme in {"http", "https", "mailto"} or href.startswith("//"):
        return None
    if href.startswith("#") or href.startswith("mailto:"):
        return None
    path = unquote(parsed.path)
    if not path:
        return None
    if path.startswith(BASE):
        target = SITE / path[len(BASE) :]
    elif path.startswith("/"):
        fail(f"{page.relative_to(SITE)} links outside the project site: {href}")
    else:
        target = (page.parent / path).resolve()
    if str(target).endswith("/") or target.is_dir():
        target = target / "index.html"
    return target


def check_links(pages: list[Path]) -> int:
    checked = 0
    for page in pages:
        parser = LinkParser()
        parser.feed(page.read_text(encoding="utf-8"))
        for href in parser.links:
            target = resolve_internal(page, href)
            if target is None:
                continue
            checked += 1
            if not target.exists():
                fail(f"{page.relative_to(SITE)} has a broken internal link: {href}")
            try:
                target.relative_to(SITE.resolve())
            except ValueError:
                fail(f"{page.relative_to(SITE)} link escapes the site: {href}")
    return checked


def main() -> int:
    version = cargo_version()
    readme = readme_version()
    if readme and readme != version:
        fail(f"README current version {readme} does not match Cargo.toml {version}")

    missing = [name for name in REQUIRED_PAGES if not (SITE / name).is_file()]
    if missing:
        fail("built site is missing: " + ", ".join(missing))
    if not (SITE / ".nojekyll").is_file():
        fail("built site is missing .nojekyll")
    if not SEARCH.is_file():
        fail("built site is missing the search index")

    html_pages = sorted(path for path in SITE.rglob("*.html") if path.is_file())
    if len(html_pages) < len(REQUIRED_PAGES):
        fail("built site does not contain the expected documentation pages")

    index = INDEX.read_text(encoding="utf-8")
    not_found = NOT_FOUND.read_text(encoding="utf-8")

    if NOTICE not in index and NOTICE_PLAIN not in index:
        fail("site index is missing the AI-agent research notice")
    if f"Current version: <strong>{version}</strong>" not in index:
        fail(f"site index must show the current version {version}")

    for needle in REQUIRED_HOME:
        if needle not in index:
            fail(f"site index is missing required text: {needle}")

    for page in html_pages:
        html = page.read_text(encoding="utf-8")
        if NOTICE_PLAIN not in html:
            fail(f"{page.relative_to(SITE)} is missing the AI-agent research notice")
        text = visible_text(html)
        lowered = text.lower()
        for needle in FORBIDDEN:
            if needle.lower() in lowered:
                fail(f"{page.relative_to(SITE)} contains forbidden text: {needle}")
        for found in VERSION_RE.findall(text):
            if found.startswith("2.0.") and found != version:
                fail(f"{page.relative_to(SITE)} mentions another product version: {found}")
        if "mkdocs-material" not in html and "md-header" not in html:
            fail(f"{page.relative_to(SITE)} is not a Material for MkDocs page")

    if NOTICE_PLAIN not in not_found:
        fail("404.html must keep the AI-agent research notice")
    if BASE not in not_found:
        fail("404.html must use the project-site base path /threat-forge/")
    if REPO not in not_found:
        fail("404.html must link to the GitHub repository")

    search = json.loads(SEARCH.read_text(encoding="utf-8"))
    docs = search.get("docs") or []
    if len(docs) < 20:
        fail("search index is too small for a documentation site")
    search_blob = json.dumps(search, ensure_ascii=False)
    for found in set(VERSION_RE.findall(search_blob)):
        if found.startswith("2.0.") and found != version:
            fail(f"search index mentions another product version: {found}")

    checked = check_links(html_pages)
    print(
        f"pages site matches current facts: version {version}, "
        f"{len(html_pages)} html pages, {checked} internal links checked"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
