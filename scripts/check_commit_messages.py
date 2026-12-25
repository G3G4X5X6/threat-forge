#!/usr/bin/env python3
"""Fail when a commit message in the checked-out history contains a secret.

Gitleaks scans file contents. This covers the commit message itself, which is
also part of what gets submitted.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    gitleaks = sys.argv[1] if len(sys.argv) > 1 else "gitleaks"
    log = subprocess.run(
        ["git", "log", "--all", "--format=%B%x00"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    scan = subprocess.run(
        [gitleaks, "stdin", "--no-banner", "--redact"],
        input=log.stdout,
        text=True,
    )
    if scan.returncode != 0:
        print("commit message contains sensitive information", file=sys.stderr)
        return scan.returncode
    print("commit messages contain no detected secrets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
