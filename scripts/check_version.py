# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Check that a release tag and the package version agree, before an image is published.

Usage: python scripts/check_version.py v0.1.0-rc3   (default: $GITHUB_REF_NAME)

The tag is compared with ``project.version`` in pyproject.toml after PEP 440
normalization, so ``v0.1.0-rc3`` matches ``0.1.0rc3``. The package reads its version
from its own metadata, so pyproject.toml is the only place to change it. Only the
standard library.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_VERSION = re.compile(
    r"^v?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<n>\d*))?$",
    re.IGNORECASE,
)
_PRE = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}


def normalize(text: str) -> str | None:
    """PEP 440 form of a release or pre-release version (or tag); None if neither."""
    found = _VERSION.match(text.strip())
    if found is None:
        return None
    version = found["release"]
    if found["pre"]:
        pre = found["pre"].lower()
        version += _PRE.get(pre, pre) + (found["n"] or "0")
    return version


def package_version(root: Path = ROOT) -> str:
    with (root / "pyproject.toml").open("rb") as f:
        return str(tomllib.load(f)["project"]["version"])


def check(tag: str, root: Path = ROOT) -> str | None:
    """Why the tag does not match the package version; None when it does."""
    wanted = normalize(tag)
    if wanted is None:
        return f"{tag}: not a release tag (expected v1.2.3 or v1.2.3-rc1)"
    have = package_version(root)
    if normalize(have) != wanted:
        return (
            f"tag {tag} is version {wanted}, but pyproject.toml says {have}: "
            f'set version = "{wanted}" in pyproject.toml, then tag again'
        )
    return None


def main(argv: list[str]) -> int:
    tag = argv[1] if len(argv) > 1 else os.environ.get("GITHUB_REF_NAME", "")
    if not tag:
        print("usage: check_version.py TAG", file=sys.stderr)
        return 2
    problem = check(tag)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 1
    print(f"{tag} matches the package version")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
