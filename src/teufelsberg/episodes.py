# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Episodes (ADR 0037): events of one actor, each within 15 minutes of the previous one,
by the time they happened.

A reading of the events, never stored: the input is the events of a bounded
window, as the events API returns them, newest first; the output is the
episodes, newest first. Nothing here touches the level, dedup or correlation.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from teufelsberg.reach import furthest, only_requests

GAP = timedelta(minutes=15)
MAX_LATE = timedelta(days=1)
LATE = timedelta(minutes=5)  # from here a list says that an event arrived late
MAX_LISTED = 10  # types, targets and sources named per episode
MAX_MEMBERS = 50  # events returned inside one episode


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def happened(received: datetime, observed: datetime | None) -> datetime:
    """When an event happened, as its tool says, if that can be believed: not after it
    arrived, nor more than a day before. A clock that is wrong, or none: when it arrived.
    A tool that delivers late must not split one visit in two."""
    received = _utc(received)
    if observed is None:
        return received
    observed = _utc(observed)
    return observed if received - MAX_LATE <= observed <= received else received


def happened_at(event: Mapping[str, Any]) -> datetime:
    observed = event.get("observed_at")
    return happened(
        datetime.fromisoformat(event["received_at"]),
        datetime.fromisoformat(observed) if observed else None,
    )


_at = happened_at


def head_id(run: Sequence[Mapping[str, Any]]) -> str:
    """The event that names an episode: the first to arrive. A late one that happened
    earlier joins without changing the name, which cases and AI readings refer to."""
    first = min(run, key=lambda e: (_utc(datetime.fromisoformat(e["received_at"])), e["id"]))
    return str(first["id"])


def _distinct(values: Sequence[Any]) -> list[Any]:
    seen: list[Any] = []
    for value in values:
        if value is not None and value not in seen:
            seen.append(value)
    return seen


def combined_outcome(outcomes: Sequence[str | None]) -> str | None:
    """Of one actor's events. Not blocked wins; blocked only when every source that could
    stop it says it did. What a source only saw decides nothing by itself: it cannot know
    what another tool did next (ADR 0076)."""
    if "not_blocked" in outcomes:
        return "not_blocked"
    could = [o for o in outcomes if o != "seen"]
    if outcomes and not could:
        return "seen"
    if could and all(o == "blocked" for o in could):
        return "blocked"
    return None


def episode_id(first_event_id: str) -> str:
    return "ep-" + hashlib.sha256(first_event_id.encode()).hexdigest()[:16]


def runs_of(
    events: Sequence[Mapping[str, Any]], gap: timedelta = GAP
) -> list[list[Mapping[str, Any]]]:
    """The events of each episode, in the order they happened."""
    runs: list[list[Mapping[str, Any]]] = []
    open_runs: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for event in sorted(events, key=lambda e: (_at(e), e["id"])):
        if not event.get("actor"):
            runs.append([event])
            continue
        key = (str(event.get("site") or ""), str(event["actor"]))
        run = open_runs.get(key)
        if run is not None and _at(event) - _at(run[-1]) <= gap:
            run.append(event)
        else:
            run = [event]
            runs.append(run)
            open_runs[key] = run
    return runs


def group(
    events: Sequence[Mapping[str, Any]],
    *,
    since: datetime,
    until: datetime,
    correlations: Mapping[str, list[dict[str, Any]]] | None = None,
    gap: timedelta = GAP,
) -> list[dict[str, Any]]:
    """Episodes from ``events`` (any order), newest first.

    ``correlations`` maps an event id to the patterns it was part of. ``since``
    and ``until`` are the window: an episode near either edge may extend past it.
    """
    correlations = correlations or {}
    episodes = [_episode(r, since, until, correlations, gap) for r in runs_of(events, gap)]
    return sorted(episodes, key=lambda e: (e["last_seen_at"], e["id"]), reverse=True)


def _member(event: Mapping[str, Any]) -> dict[str, Any]:
    """An event inside its episode, with when it happened if it arrived late."""
    at = _at(event)
    late = _utc(datetime.fromisoformat(event["received_at"])) - at
    return {**event, "happened_at": at.isoformat() if late >= LATE else None}


def listed_by(attributes: Mapping[str, Any] | None) -> list[str]:
    """The indicator feeds an event's matches name (set by the core at ingest, ADR 0040)."""
    attributes = attributes or {}
    if attributes.get("ioc_match") is not True:
        return []
    feeds = attributes.get("ioc_feeds")
    if not isinstance(feeds, list):
        return []
    return [str(f)[:100] for f in feeds if isinstance(f, str) and f][:MAX_LISTED]


def _episode(
    run: list[Mapping[str, Any]],
    since: datetime,
    until: datetime,
    correlations: Mapping[str, list[dict[str, Any]]],
    gap: timedelta,
) -> dict[str, Any]:
    first, last = run[0], run[-1]
    patterns: dict[str, dict[str, Any]] = {}
    for event in run:
        for hit in correlations.get(event["id"], []):
            patterns.setdefault(hit["rule"], {"rule": hit["rule"], "title": hit["title"]})
    newest_first = list(reversed(run))
    head = head_id(run)
    counted = [e for e in run if not e.get("expected")]
    by_source: dict[str, list[Mapping[str, Any]]] = {}
    for event in run:
        by_source.setdefault(str(event.get("source") or ""), []).append(event)
    return {
        "id": episode_id(head),
        "first_event_id": head,
        "site": first.get("site"),
        "actor": first.get("actor"),
        "first_seen_at": _at(first).isoformat(),
        "last_seen_at": _at(last).isoformat(),
        "events": len(run),
        "count": sum(int(e.get("count") or 1) for e in run),
        "types": _distinct([e.get("type") for e in run])[:MAX_LISTED],
        # those whose events are all requests from outside (ADR 0076)
        "request_types": only_requests(run)[:MAX_LISTED],
        "categories": _distinct([e.get("category") for e in run])[:MAX_LISTED],
        "targets": _distinct([e.get("target") for e in run])[:MAX_LISTED],
        "sources": _distinct([e.get("source") for e in run])[:MAX_LISTED],
        "max_severity": max(int(e["severity"]) for e in run),
        # expected events (ADR 0038) never make an episode look better
        "outcome": combined_outcome([e.get("outcome") for e in counted]),
        # what each tool that saw it says, in the order they saw it
        "seen_by": [
            {
                "source": name,
                "events": len(events),
                "outcome": combined_outcome([e.get("outcome") for e in events]),
            }
            for name, events in by_source.items()
            if name
        ][:MAX_LISTED],
        # the furthest of its events; what a person dismissed or expects does not count
        "reach": furthest(
            e.get("reach") for e in run if not e.get("expected") and not e.get("dismissed")
        ),
        "dismissed": sum(1 for e in run if e.get("dismissed")),
        "expected": sum(1 for e in run if e.get("expected")),
        "correlations": list(patterns.values()),
        # the indicator feeds that list an actor or a peer of its events (ADR 0040, 0052)
        "listed_by": _distinct([f for e in run for f in listed_by(e.get("attributes"))])[
            :MAX_LISTED
        ],
        "c2": any((e.get("attributes") or {}).get("c2_connection") is True for e in run),
        # the episode may extend past the window it was read in
        "may_start_earlier": first.get("actor") is not None and _at(first) - since < gap,
        "may_continue_later": last.get("actor") is not None and until - _at(last) < gap,
        "items": [_member(e) for e in newest_first[:MAX_MEMBERS]],
        "items_truncated": len(run) > MAX_MEMBERS,
    }
