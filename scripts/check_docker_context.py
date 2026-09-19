#!/usr/bin/env python3
"""Check that the Docker build context still holds everything the build reads at compile time.

`cargo build` embeds rules, templates, examples, the ATT&CK catalog and the Vite bundle through
`include_str!` and rust-embed. A `.dockerignore` pattern that drops one of those paths therefore
breaks the *image* build while the local build keeps working, which is exactly the failure a
developer cannot reproduce without Docker. This check needs no network and no Docker daemon.

    python3 scripts/check_docker_context.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERIGNORE = ROOT / ".dockerignore"


def dockerignore_patterns() -> list[str]:
    if not DOCKERIGNORE.is_file():
        raise SystemExit("missing .dockerignore")
    patterns = []
    for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if text and not text.startswith("#"):
            patterns.append(text)
    return patterns


def to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a .dockerignore pattern the way Docker documents it.

    A leading `/` anchors at the context root, a trailing `/` means a directory, `**` spans
    directories and `*`/`?` stay inside one path segment. A pattern with no `/` matches the basename
    at any depth, which is why a bare `node_modules` hides every nested copy.
    """
    anchored = pattern.startswith("/")
    body = pattern.lstrip("/").rstrip("/")
    if body.startswith("**/"):
        body = body[3:]

    out = []
    i = 0
    while i < len(body):
        ch = body[i]
        if body.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    tail = "".join(out)

    if anchored:
        return re.compile(rf"^{tail}(/.*)?$")
    if "/" in body:
        return re.compile(rf"^(.*/)?{tail}(/.*)?$")
    # A bare name matches that name at any depth.
    return re.compile(rf"^(.*/)?{tail}(/.*)?$")


def is_ignored(relative: str, patterns: list[str]) -> str | None:
    ignored: str | None = None
    for pattern in patterns:
        negate = pattern.startswith("!")
        body = pattern[1:] if negate else pattern
        if to_regex(body).match(relative):
            ignored = None if negate else pattern
    return ignored


def compile_time_inputs() -> set[str]:
    """Paths the compiler reads out of the repository."""
    required: set[str] = set()
    for source in sorted((ROOT / "src").rglob("*.rs")):
        text = source.read_text(encoding="utf-8")
        for raw in re.findall(r'include_str!\(\s*"([^"]+)"\s*\)', text):
            required.add(str((source.parent / raw).resolve().relative_to(ROOT)))
        for raw in re.findall(r'#\[folder\s*=\s*"([^"]+)"\s*\]', text):
            folder = (source.parent.parent.parent / raw).resolve()
            try:
                required.add(str(folder.relative_to(ROOT)))
            except ValueError:
                required.add(raw)
    # build.rs reads the same bundle when it decides whether to write a placeholder.
    required.add("web/dist")
    return required


def paths_copied_from_other_stages() -> set[str]:
    """Destinations the Dockerfile fills from an earlier stage rather than the context.

    `web/dist` is excluded from the context on purpose: the `web` stage builds it and the backend
    stage copies it in, so it is present at compile time even though it never travels as context.
    """
    dockerfile = ROOT / "Dockerfile"
    if not dockerfile.is_file():
        raise SystemExit("missing Dockerfile")
    provided: set[str] = set()
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text.upper().startswith("COPY") or "--from=" not in text:
            continue
        parts = text.split()
        sources = parts[1:-1]
        destination = parts[-1]
        for source in sources:
            if source.startswith("--"):
                continue
            name = Path(source).name
            base = destination.rstrip("/")
            provided.add(str(Path(base if base != "." else ".") / name).lstrip("./"))
            provided.add(base.lstrip("./"))
    return provided


def main() -> int:
    patterns = dockerignore_patterns()
    provided = paths_copied_from_other_stages()
    required = sorted(compile_time_inputs())

    problems = []
    for relative in required:
        if relative in provided or any(relative.startswith(f"{item}/") for item in provided):
            continue
        pattern = is_ignored(relative, patterns)
        if pattern is not None:
            problems.append(f"{relative} is excluded by the pattern `{pattern}`")

    if problems:
        print("the Docker build context would be missing compile-time inputs:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1

    print(f"docker context OK ({len(required)} compile-time inputs kept)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
