# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Correlation evaluator (ADR 0019): pure, deterministic, bounded.

Events arrive in arrival order with their engine time (``received_at``, never
``observed_at``). State per rule is a map of group key → recent matches, pruned to
the rule's timespan.

One attack is one hit (ADR 0019, amended 2026-11-26). After a hit the group stays
open for the rule's timespan: completing the pattern again within it refreshes
the hit (``Refreshed``, same id) instead of raising a new one, and extends the
window. Count rules start counting again after each hit or refresh; sequence
rules keep their earlier steps, so a second success after the same probing is
seen. A completion after the window has passed is a new hit.

Bounded state: past ``max_groups`` the least recently updated group is evicted,
past ``max_events_per_group`` the oldest matches are; either way a ``Saturated``
result is emitted (at most once per timespan per rule) so the runtime raises
``corr.state_saturated`` and degrades confidence. Nothing is dropped silently.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid5

from teufelsberg.engine.correlation.rules import HIT_RULE, Rule

MAX_EVENT_IDS = 20
SNAPSHOT_FORMAT = 1
HIT_NAMESPACE = UUID("6f1d9c52-3b8e-4c1a-9a0e-2f5b7d4e8c11")  # stable ids for hits


def hit_id(rule_id: str, event_ids: Iterable[str]) -> str:
    return str(uuid5(HIT_NAMESPACE, rule_id + ":" + ",".join(event_ids)))


@dataclass(frozen=True)
class CorrEvent:
    at: datetime
    event_id: str
    fields: Mapping[str, Any]  # flat normalized fields (catalogue names)


@dataclass(frozen=True)
class Hit:
    rule_id: str
    title: str
    at: datetime
    group: tuple[tuple[str, Any], ...]
    event_ids: tuple[str, ...]
    severity: int
    attack_tactic: str | None

    @property
    def hit_id(self) -> str:
        return hit_id(self.rule_id, self.event_ids)


@dataclass(frozen=True)
class Refreshed:
    """The pattern of an open hit completed again within its window."""

    rule_id: str
    at: datetime
    hit_id: str
    event_ids: tuple[str, ...]
    severity: int
    attack_tactic: str | None


@dataclass(frozen=True)
class Saturated:
    rule_id: str
    at: datetime


Result = Hit | Refreshed | Saturated


@dataclass
class Entry:
    at: datetime
    detection: str
    event_id: str
    value: Any = None


@dataclass
class OpenHit:
    hit_id: str
    until: datetime
    members: tuple[str, ...] = ()  # the latest events of the hit and its refreshes


@dataclass
class RuleState:
    groups: OrderedDict[str, list[Entry]] = field(default_factory=OrderedDict)
    saturated_at: datetime | None = None
    # group key -> the hit a repetition refreshes, until its window ends
    open: OrderedDict[str, OpenHit] = field(default_factory=OrderedDict)


def _prune(rule: Rule, entries: list[Entry], current: str) -> list[Entry]:
    """Keep only the entries that can still complete the pattern (ADR 0019, memory budget).

    An older entry is dropped when a newer one does everything it could: the newer one
    stays in the window longer. Counting rules need at most ``gte`` entries, which they
    never exceed. A value counted twice keeps its latest entry. In ``temporal``, each
    step keeps its latest entry. In ``temporal_ordered``, an entry of step k is dropped
    when a later entry of the same step exists with no entry of step k+1 between them:
    any pattern through the older one also goes through the newer one. The event being
    applied is always kept. Tested against the unpruned algorithm on generated
    sequences.
    """
    if rule.type == "event_count":
        return entries
    if rule.type == "value_count":
        seen: set[str] = set()
        out = []
        for e in reversed(entries):
            v = repr(e.value)
            if v not in seen or e.event_id == current:
                seen.add(v)
                out.append(e)
        return out[::-1]
    if rule.type == "temporal":
        steps: set[str] = set()
        out = []
        for e in reversed(entries):
            if e.detection not in steps or e.event_id == current:
                steps.add(e.detection)
                out.append(e)
        return out[::-1]
    kept = entries
    for k in range(len(rule.rules) - 2, -1, -1):
        step, following = rule.rules[k], rule.rules[k + 1]
        newer = False  # a newer entry of this step, with no entry of the next step since
        out = []
        for e in reversed(kept):
            if e.detection == following:
                newer = False
            elif e.detection == step:
                if newer and e.event_id != current:
                    continue
                newer = True
            out.append(e)
        kept = out[::-1]
    return kept


def _key(values: Iterable[Any]) -> str:
    return "\x1f".join("" if v is None else str(v) for v in values)


class Correlator:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = sorted(rules, key=lambda r: r.id)
        self.state: dict[str, RuleState] = {r.id: RuleState() for r in self.rules}
        self._named = frozenset(ref for r in self.rules for ref in r.chained)

    def apply(self, ev: CorrEvent) -> list[Result]:
        """What an event completes, then what those hits complete in chains (ADR 0019).

        A hit of a rule some chain names enters the chains as an event of its own, with
        the hit's group values; refreshes never do, so a long attack cannot amplify the
        chain above it. Chains are one level deep, so their own hits go no further.
        """
        out = self._apply(ev, hit=False)
        for result in list(out):
            if isinstance(result, Hit) and result.rule_id in self._named:
                fields = {HIT_RULE: result.rule_id, **dict(result.group)}
                out.extend(self._apply(CorrEvent(result.at, result.hit_id, fields), hit=True))
        return out

    def _apply(self, ev: CorrEvent, hit: bool) -> list[Result]:
        out: list[Result] = []
        for rule in self.rules:
            if hit and not rule.chained:
                continue
            matched = [
                d
                for d in rule.rules
                if (d in rule.chained) == hit and rule.detections[d](ev.fields)
            ]
            if not matched:
                continue
            values = [ev.fields.get(g) for g in rule.group_by]
            if any(v is None for v in values):
                continue  # an event without the group key cannot join a group
            out.extend(
                self._add(
                    rule, ev, matched, _key(values), tuple(zip(rule.group_by, values, strict=True))
                )
            )
        return out

    def tick(self, now: datetime) -> None:
        """Drop expired matches and empty groups (keeps the state small between events)."""
        for rule in self.rules:
            st = self.state[rule.id]
            horizon = now - timedelta(seconds=rule.timespan_s)
            for key in list(st.groups):
                kept = [e for e in st.groups[key] if e.at >= horizon]
                if kept:
                    st.groups[key] = kept
                else:
                    del st.groups[key]
            for key in [k for k, o in st.open.items() if o.until < now]:
                del st.open[key]

    # --- internals -----------------------------------------------------------------------

    def _add(
        self,
        rule: Rule,
        ev: CorrEvent,
        matched: list[str],
        key: str,
        group: tuple[tuple[str, Any], ...],
    ) -> list[Result]:
        st = self.state[rule.id]
        out: list[Result] = []
        horizon = ev.at - timedelta(seconds=rule.timespan_s)
        entries = [e for e in st.groups.pop(key, []) if e.at >= horizon]
        current = st.open.get(key)
        if any(e.event_id == ev.event_id for e in entries) or (
            current is not None and ev.event_id in current.members
        ):
            # the same event delivered again counts once (ADR 0019)
            if entries:
                st.groups[key] = entries
            return out
        value = ev.fields.get(rule.field) if rule.field else None
        if rule.field and value is None:
            if entries:
                st.groups[key] = entries  # an event without the counted field changes nothing
            return out
        for d in matched:
            entries.append(Entry(ev.at, d, ev.event_id, value))
        entries = _prune(rule, entries, ev.event_id)
        saturated = False
        if len(entries) > rule.max_events:
            entries = entries[-rule.max_events :]
            saturated = True
        st.groups[key] = entries  # most recently updated last
        while len(st.groups) > rule.max_groups:
            st.groups.popitem(last=False)
            saturated = True
        if saturated and (
            st.saturated_at is None or (ev.at - st.saturated_at).total_seconds() >= rule.timespan_s
        ):
            st.saturated_at = ev.at
            out.append(Saturated(rule.id, ev.at))
        used = self._fires(rule, entries, ev)
        if used is None and rule.type == "temporal_ordered":
            # the last step only ever completes the pattern as the event that arrives
            last = rule.rules[-1]
            entries = [e for e in entries if e.detection != last]
            if entries:
                st.groups[key] = entries
            else:
                del st.groups[key]
        if used is not None:
            if rule.type in ("event_count", "value_count"):
                del st.groups[key]  # count again from zero
            else:
                # keep the earlier steps: the same probing followed by another success
                # completes the pattern again
                left = (
                    [
                        e
                        for e in entries
                        if e.event_id != ev.event_id and e.detection != rule.rules[-1]
                    ]
                    if rule.type == "temporal_ordered"
                    else [e for e in entries if e.event_id != ev.event_id]
                )
                if left:
                    st.groups[key] = left
                else:
                    del st.groups[key]
            ids = tuple(dict.fromkeys(e.event_id for e in used))[-MAX_EVENT_IDS:]
            until = ev.at + timedelta(seconds=rule.timespan_s)
            current = st.open.pop(key, None)
            if current is not None and current.until >= ev.at:
                kept = tuple(dict.fromkeys((*current.members, *ids)))[-MAX_EVENT_IDS:]
                st.open[key] = OpenHit(current.hit_id, until, kept)
                out.append(
                    Refreshed(
                        rule.id, ev.at, current.hit_id, ids, rule.severity, rule.attack_tactic
                    )
                )
            else:
                hit = Hit(rule.id, rule.title, ev.at, group, ids, rule.severity, rule.attack_tactic)
                st.open[key] = OpenHit(hit.hit_id, until, ids)
                out.append(hit)
            while len(st.open) > rule.max_groups:
                st.open.popitem(last=False)  # bounded like the groups
        return out

    @staticmethod
    def _fires(rule: Rule, entries: list[Entry], ev: CorrEvent) -> list[Entry] | None:
        if rule.type == "event_count":
            return entries if len(entries) >= rule.gte else None
        if rule.type == "value_count":
            distinct = {repr(e.value) for e in entries}
            return entries if len(distinct) >= rule.gte else None
        if rule.type == "temporal":
            present = {e.detection for e in entries}
            return entries if present >= set(rule.rules) else None
        # temporal_ordered: the rules in order, completed by this event
        want, used = 0, []
        for e in entries:
            if e.detection == rule.rules[want]:
                used.append(e)
                want += 1
                if want == len(rule.rules):
                    break
        if want == len(rule.rules) and used[-1].event_id == ev.event_id:
            return used
        return None

    # --- persistence ---------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return {
            "format": SNAPSHOT_FORMAT,
            "rules": {
                rid: {
                    "groups": [
                        [key, [[e.at.isoformat(), e.detection, e.event_id, e.value] for e in es]]
                        for key, es in st.groups.items()
                    ],
                    "saturated_at": st.saturated_at.isoformat() if st.saturated_at else None,
                    "open": [
                        [key, o.hit_id, o.until.isoformat(), list(o.members)]
                        for key, o in st.open.items()
                    ],
                }
                for rid, st in sorted(self.state.items())
            },
        }

    @classmethod
    def restore(cls, rules: list[Rule], data: dict[str, Any]) -> Correlator:
        if data.get("format") != SNAPSHOT_FORMAT:
            raise ValueError("unknown correlation snapshot format")
        c = cls(rules)
        for rid, raw in data["rules"].items():
            if rid not in c.state:
                continue  # a rule removed since the snapshot
            st = c.state[rid]
            for key, es in raw["groups"]:
                st.groups[key] = [
                    Entry(datetime.fromisoformat(at), d, eid, value) for at, d, eid, value in es
                ]
            sat = raw.get("saturated_at")
            st.saturated_at = datetime.fromisoformat(sat) if sat else None
            for key, hid, until, *members in raw.get("open", []):  # absent in older snapshots
                st.open[key] = OpenHit(
                    hid, datetime.fromisoformat(until), tuple(members[0] if members else ())
                )
        return c
