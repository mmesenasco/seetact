# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What build is running: the version and, in published images, the git commit.

CI passes the commit as a build argument; the image sets ``TB_BUILD_COMMIT``.
The value is shown in the status strip and ``/api/v1/status`` so an operator can
tell which image a stack really pulled (ADR 0029).
"""

from __future__ import annotations

import os
import re
from functools import cache

from teufelsberg import __version__

_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")


@cache
def commit() -> str | None:
    """The full commit hash, or None outside a published image (or if malformed)."""
    value = os.environ.get("TB_BUILD_COMMIT", "").strip().lower()
    return value if _COMMIT.match(value) else None


def short_commit() -> str | None:
    c = commit()
    return None if c is None else c[:7]


def describe() -> dict[str, str | None]:
    return {"version": __version__, "commit": commit()}
