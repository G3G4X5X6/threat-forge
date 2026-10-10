#!/usr/bin/env python3
"""Derive PostgreSQL migrations from the SQLite migration set.

SQLite migrations under migrations/*.sql are the source of truth and must never be
edited for Postgres compatibility (sqlx checksums lock deployed databases). This
script writes migrations/postgres/*.sql with the same version numbers.

    python3 scripts/generate_pg_migrations.py
    python3 scripts/generate_pg_migrations.py --check
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "migrations"
DEST = ROOT / "migrations" / "postgres"

# INTEGER columns that store boolean flags in SQLite and become BOOLEAN in Postgres.
BOOL_COLUMNS = frozenset(
    {
        "architecture_locked",
        "crosses_trust_boundary",
        "immutable",
        "is_default",
        "is_system",
        "revoked",
    }
)

BOOL_COL_RE = re.compile(
    r"\b(" + "|".join(sorted(BOOL_COLUMNS, key=len, reverse=True)) + r")\b"
    r"(\s+)INTEGER(\b)",
    re.IGNORECASE,
)
DEFAULT_BOOL_RE = re.compile(
    r"\b(" + "|".join(sorted(BOOL_COLUMNS, key=len, reverse=True)) + r")\b"
    r"([^,\n]*?)\bDEFAULT\s+([01])\b",
    re.IGNORECASE,
)
PRAGMA_RE = re.compile(r"(?im)^\s*PRAGMA\b.*?;\s*\n?")
REAL_RE = re.compile(r"\bREAL\b")
INTEGER_RE = re.compile(r"\bINTEGER\b")
# Postgres reserved identifiers used as bare column names in the SQLite schema.
RESERVED_COL_RE = re.compile(
    r"(?m)^(?P<indent>\s+)(?P<col>type)(?P<rest>\s+(TEXT|BIGINT|BOOLEAN|DOUBLE PRECISION)\b)",
)


def transform(sql: str) -> str:
    text = PRAGMA_RE.sub("", sql)

    def bool_default(match: re.Match[str]) -> str:
        col, middle, value = match.group(1), match.group(2), match.group(3)
        lit = "TRUE" if value == "1" else "FALSE"
        return f"{col}{middle}DEFAULT {lit}"

    text = DEFAULT_BOOL_RE.sub(bool_default, text)
    text = BOOL_COL_RE.sub(r"\1\2BOOLEAN\3", text)
    text = REAL_RE.sub("DOUBLE PRECISION", text)
    text = INTEGER_RE.sub("BIGINT", text)
    text = RESERVED_COL_RE.sub(r'\g<indent>"\g<col>"\g<rest>', text)
    return text


def list_src() -> list[Path]:
    return sorted(p for p in SRC.glob("*.sql") if p.is_file())


def versions(paths: list[Path]) -> set[str]:
    out = set()
    for path in paths:
        version = path.name.split("_", 1)[0]
        out.add(version)
    return out


def generate() -> dict[str, str]:
    DEST.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    for path in list_src():
        body = transform(path.read_text(encoding="utf-8"))
        target = DEST / path.name
        target.write_text(body, encoding="utf-8", newline="\n")
        written[path.name] = body
    # Drop stale postgres migrations that no longer exist on the SQLite side.
    keep = set(written)
    for path in DEST.glob("*.sql"):
        if path.name not in keep:
            path.unlink()
    return written


def check() -> list[str]:
    problems: list[str] = []
    src_files = list_src()
    if not src_files:
        return ["no SQLite migrations found"]
    if not DEST.is_dir():
        return ["migrations/postgres is missing; run scripts/generate_pg_migrations.py"]

    src_versions = versions(src_files)
    dest_files = sorted(p for p in DEST.glob("*.sql") if p.is_file())
    dest_versions = versions(dest_files)
    if src_versions != dest_versions:
        missing = sorted(src_versions - dest_versions)
        extra = sorted(dest_versions - src_versions)
        if missing:
            problems.append(f"postgres migrations missing versions: {', '.join(missing)}")
        if extra:
            problems.append(f"postgres migrations have extra versions: {', '.join(extra)}")

    for path in src_files:
        expected = transform(path.read_text(encoding="utf-8"))
        target = DEST / path.name
        if not target.is_file():
            problems.append(f"missing {target.relative_to(ROOT)}")
            continue
        actual = target.read_text(encoding="utf-8")
        if actual != expected:
            problems.append(f"stale {target.relative_to(ROOT)} (regenerate)")
        if re.search(r"(?i)\bPRAGMA\b", actual):
            problems.append(f"{target.name} still contains PRAGMA")
        if re.search(r"\bREAL\b", actual):
            problems.append(f"{target.name} still contains REAL")

    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify migrations/postgres matches the SQLite set without writing",
    )
    args = parser.parse_args()
    if args.check:
        problems = check()
        if problems:
            print("postgres migrations out of date:", file=sys.stderr)
            for problem in problems:
                print(f"  {problem}", file=sys.stderr)
            return 1
        print(f"postgres migrations OK ({len(list_src())} files)")
        return 0

    written = generate()
    print(f"wrote {len(written)} postgres migrations under {DEST.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
