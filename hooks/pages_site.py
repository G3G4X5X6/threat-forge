"""MkDocs hooks for the Threat Forge documentation site.

The product version is read from Cargo.toml at build time so the site shows
only the version currently on the branch. The research notice is injected into
every page by the theme override, which reads the same extra values.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NOTICE = (
    "本仓库此后由 AI 智能体接管，仅用于研究和实验。"
    "使用过程中如出现问题，作者不承担责任。"
)


def product_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not match:
        raise SystemExit("Cargo.toml does not declare a package version")
    return match.group(1)


def on_config(config):
    version = product_version()
    config.extra["current_version"] = version
    config.extra["research_notice"] = NOTICE
    return config


def on_page_markdown(markdown, **kwargs):
    version = product_version()
    return markdown.replace("{{ current_version }}", version)


def on_post_build(config, **kwargs):
    site_dir = Path(config.site_dir)
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")
    favicon = ROOT / "docs-site" / "assets" / "favicon.svg"
    if favicon.is_file():
        shutil.copyfile(favicon, site_dir / "favicon.svg")
