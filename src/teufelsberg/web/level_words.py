# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the Evidence behind a level is made of, in words (ADR 0076)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from teufelsberg.i18n import _, ngettext
from teufelsberg.web import views

SHOWN = 4


def _points(milli: int) -> str:
    return f"{milli / 1000:g}"


def way_down(way: Mapping[str, Any] | None, now: datetime) -> str | None:
    """Why the level does not fall yet, and when it can."""
    if not way:
        return None
    to, waits_for = way["to"], way["waits_for"]
    at = views.clock(datetime.fromisoformat(way["at"]), now) if way.get("at") else None
    hours = way["wait_s"] // 3600
    wait = ngettext("{n} hour", "{n} hours", hours).format(n=hours)
    if waits_for == "acknowledgement":
        return _("Level 5 stays until a person acknowledges it.")
    if waits_for == "trigger":
        if at is None:
            return _("It cannot come down while a trigger without an end is in force.")
        if not hours:
            return _("It can come down to {to} once the trigger ends, {at}.").format(to=to, at=at)
        return _(
            "The trigger holds it until {at}. After that it comes down to {to} once the scores "
            "have been low for {wait}."
        ).format(at=at, to=to, wait=wait)
    if waits_for == "time":
        return _("It is on its way down: level {to} at {at}, if nothing new weighs.").format(
            to=to, at=at
        )
    below = way["below"]
    said = {
        ("evidence",): _("the evidence has been below {evidence} for {wait}"),
        ("risk",): _("the risk has been below {risk} for {wait}"),
    }.get(tuple(below), _("evidence is below {evidence} and risk below {risk} for {wait}"))
    return _("It comes down to {to} when {condition}.").format(
        to=to,
        condition=said.format(wait=wait, **{k: _points(v) for k, v in below.items()}),
    )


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
