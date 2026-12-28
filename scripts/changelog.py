# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Collect changelog fragments (changes/*.md) into CHANGELOG.md under "Unreleased".

Usage: python scripts/changelog.py [--dry-run]

Fragments are sorted by their leading number, highest first (newest pull request
first), then by name; files without a number come first. Only the standard library.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = re.compile(r"^### (Added|Changed|Fixed|Removed|Security|Deprecated)\b")
UNRELEASED = "## Unreleased\n"


def fragments(folder: Path) -> list[Path]:
    def key(path: Path) -> tuple[int, str]:
        found = re.match(r"(\d+)", path.name)
        return (-int(found.group(1)) if found else -(10**9), path.name)

    return sorted((p for p in folder.glob("*.md") if p.name != "README.md"), key=key)


def problems(paths: list[Path]) -> list[str]:
    out = []
    for path in paths:
        text = path.read_text(encoding="utf-8").strip()
        if not HEADING.match(text):
            out.append(f"{path.name}: must start with '### Added|Changed|Fixed|Removed — …'")
    return out


def collect(changelog: str, paths: list[Path]) -> str:
    if UNRELEASED not in changelog:
        raise SystemExit("CHANGELOG.md has no '## Unreleased' section")
    entries = "\n\n".join(p.read_text(encoding="utf-8").strip() for p in paths)
    head, tail = changelog.split(UNRELEASED, 1)
    return f"{head}{UNRELEASED}\n{entries}\n\n{tail.lstrip(chr(10))}"


def main(argv: list[str]) -> int:
    folder, changelog = ROOT / "changes", ROOT / "CHANGELOG.md"
    paths = fragments(folder)
    if errors := problems(paths):
        print("\n".join(errors), file=sys.stderr)
        return 1
    if not paths:
        print("no fragments")
        return 0
    result = collect(changelog.read_text(encoding="utf-8"), paths)
    if "--dry-run" in argv:
        print(result)
        return 0
    changelog.write_text(result, encoding="utf-8")
    for path in paths:
        path.unlink()
    print(f"collected {len(paths)} fragments")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
