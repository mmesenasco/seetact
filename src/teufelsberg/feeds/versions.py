# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Does a declared version fall in an advisory's range? Yes, no, or "cannot tell".

Vendor advisories write ranges in many dialects: ``vers:intdot/>=7.80|<9.80``,
``vers:all/*``, ``<V3.0``, ``<=v4.10``, ``<R16B``, ``>=1.5-rc1|<1.5-rc2``.
Versions are split into number and letter runs (``V4.0_SP3`` -> 4, 0, sp, 3) and
compared run by run. Anything that cannot be compared with confidence answers
``None``: the caller then reports a match whose version is *not certain*, never
"not affected" (silence is not safety).
"""

from __future__ import annotations

import re
from typing import Literal

_RUN = re.compile(r"\d+|[a-z]+")
_CONSTRAINT = re.compile(r"^\s*(<=|>=|!=|<|>|=)?\s*(.+?)\s*$")
_WILDCARD = re.compile(r"^(.*?)[._-]?(?:x|\*)$", re.IGNORECASE)

Run = int | str
Answer = bool | None


def runs(version: str) -> tuple[Run, ...] | None:
    text = version.strip().lower()
    if text.startswith("v") and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    found = _RUN.findall(text)
    if not found:
        return None
    return tuple(int(r) if r.isdigit() else r for r in found)


def compare(a: tuple[Run, ...], b: tuple[Run, ...]) -> int | None:
    """-1, 0, 1; None when a number meets a letter run at the same place."""
    for x, y in zip(a, b, strict=False):
        if type(x) is not type(y):
            return None
        if x != y:
            return -1 if x < y else 1  # type: ignore[operator]
    if len(a) == len(b):
        return 0
    longer, sign = (a, 1) if len(a) > len(b) else (b, -1)
    rest = longer[min(len(a), len(b)) :]
    # 1.2 == 1.2.0; 1.2 < 1.2.1. A letter suffix is a guess either way (1.2rc1 comes
    # before 1.2, 4.0_SP3 after 4.0): cannot tell.
    if all(r == 0 for r in rest):
        return 0
    return None if isinstance(rest[0], str) else sign


Op = Literal["<", "<=", ">", ">=", "=", "!="]


def _holds(op: Op, cmp: int) -> bool:
    return {
        "<": cmp < 0,
        "<=": cmp <= 0,
        ">": cmp > 0,
        ">=": cmp >= 0,
        "=": cmp == 0,
        "!=": cmp != 0,
    }[op]


def in_range(version: str, expression: str) -> Answer:
    """Is ``version`` inside ``expression`` (a product_version_range)?"""
    text = expression.strip()
    if text.lower().startswith("vers:"):
        _, _, text = text.partition("/")
    if text.strip() in ("*", ""):
        return True  # every version
    mine = runs(version)
    if mine is None:
        return None
    equals: list[bool] = []
    bounds: list[bool] = []
    for part in text.split("|"):
        found = _CONSTRAINT.match(part)
        if found is None:
            return None
        op: Op = found[1] or "="  # type: ignore[assignment]
        theirs = runs(found[2])
        if theirs is None:
            return None
        cmp = compare(mine, theirs)
        if cmp is None:
            return None
        (equals if op == "=" else bounds).append(_holds(op, cmp))
    # vers: listed equalities are alternatives; bounds narrow a range together
    return any(equals) or (bool(bounds) and all(bounds))


def same_version(version: str, listed: str) -> Answer:
    """Is ``version`` the product_version an advisory lists (``5.x`` and ``All_5.x`` too)?"""
    text = listed.strip()
    if text.lower().startswith("all"):
        text = text[3:].lstrip("_ -")
        if not text:
            return True
    wildcard = _WILDCARD.match(text)
    mine = runs(version)
    if mine is None:
        return None
    if wildcard is not None:
        prefix = runs(wildcard[1]) if wildcard[1] else ()
        if prefix is None:
            return None
        return mine[: len(prefix)] == prefix
    theirs = runs(text)
    if theirs is None:
        return None
    cmp = compare(mine, theirs)
    return None if cmp is None else cmp == 0
