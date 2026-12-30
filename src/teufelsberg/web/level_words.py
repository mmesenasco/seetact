# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the Evidence behind a level is made of, in words (ADR 0076)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from teufelsberg.i18n import _, ngettext

SHOWN = 4


def _part(part: Mapping[str, Any]) -> str:
    tools = ", ".join(part["tools"][:5])
    if part["tools"] == ["correlation"]:
        return _("a pattern across events")
    kinds = {
        "traffic:attempt": _("attempts that have to do with this site, seen by {tools}"),
        "traffic:sign": _("signs of someone inside, or that cannot be told apart, from {tools}"),
        "traffic:advance": _("someone who moves or does damage, seen by {tools}"),
    }
    return kinds.get(part["part"], _("what {tools} reported")).format(tools=tools)


def made_of(parts: Sequence[Mapping[str, Any]], knocks: int) -> list[str]:
    said = []
    if parts:
        listed = "; ".join(_part(p) for p in parts[:SHOWN])
        said.append(_("What weighs: {parts}.").format(parts=listed))
    if knocks:
        said.append(
            ngettext(
                "{n} report of an attempt from outside in the last day: knocking, not scored.",
                "{n} reports of attempts from outside in the last day: knocking, not scored.",
                knocks,
            ).format(n=f"{knocks:,}")
        )
    return said
