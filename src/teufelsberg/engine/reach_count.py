# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The count of ADR 0076: the level says how far someone got, not how much is seen.

Everything ADR 0022 decides stays (triggers, bands, matrix, decay, the way down). Two
things about Evidence change:

- **Knocks do not add up.** An event ``reach`` places as a ``knock`` weighs nothing, nor
  does a pattern that only says how many knocks there were. When a pattern shows that
  someone got in, the knocks behind it were more than that, and weigh again.
- **The tools that watch traffic speak with one voice.** On one machine, and for one
  stage (an attempt, a sign inside, someone who moves on), the strongest account of each
  actor stands for all of them, under one cap. A tool that sees an account or a machine
  from inside, or a decoy, still counts on its own: what it reports is another fact.

So a tool that sees traffic another tool already reports changes nothing, and none ever
lowers the score: a part only grows with what is added to it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.engine.config import COUNT_VERSION, EngineConfig
from teufelsberg.engine.core import Engine, Scores, Signal, SourceView, saturate
from teufelsberg.engine.model import (
    Change,
    CorrelationRefreshed,
    EventDismissed,
    EventEscalated,
    EventSeen,
    Input,
    Tick,
)
from teufelsberg.reach import PERIMETER_CLASSES, RULES, reach

# Patterns that knocks alone can complete: they say how many times someone tried, where,
# in which ways, or that two tools saw it. When every event behind one is a knock, it is
# a knock too: an unusual amount is shown, not scored. A rule not listed here scores.
KNOCK_RULES = frozenset(
    {
        "corr.actor_many_assets",
        "corr.authentication_failure_burst",
        "corr.distributed_failures_on_target",
        "corr.origin_maybe_reached_around_cdn",
        "corr.tactic_progression_on_asset",
    }
)
STAGES = {"aimed": "attempt", "inside": "sign", "advancing": "advance"}
GOT_IN = ("inside", "advancing")
KNOCK_MEMORY = timedelta(hours=24)


def got_in(rule: str) -> bool:
    """Whether a pattern says that someone got in; one of the site's own rules may."""
    return RULES.get(rule, "inside") in GOT_IN


def reach_of(ev: EventSeen, klass: str) -> str | None:
    return reach(
        {
            "category": ev.category,
            "type": ev.type,
            "severity": ev.severity,
            "actor": ev.actor,
            "actor_internal": ev.actor_internal,
            "attributes": ev.attributes,
            "source_class": klass,
            "outcome": "blocked" if ev.attributes.get("blocked") is True else None,
        }
    )


class ReachEngine(Engine):
    def __init__(self, config: EngineConfig) -> None:
        super().__init__(config)
        # event id -> (stage, actor), for the signals of tools that watch traffic
        self.traffic: dict[str, tuple[str, str]] = {}
        self.knocks: dict[str, int] = {}  # hour -> how many, for the last day
        # event id -> its signal, for the knocks a pattern may still bring back
        self.aside: dict[str, Signal] = {}
        self.behind: dict[str, tuple[str, ...]] = {}  # a pattern set aside -> its events
        self._back: list[Signal] = []  # knocks that weigh again after the input in hand

    @classmethod
    def adopt(
        cls,
        old: Engine,
        events: Iterable[EventSeen],
        members: Mapping[str, tuple[str, ...]],
        machine: Callable[[str], str | None],
    ) -> ReachEngine:
        """An engine with this count that goes on from ``old``: the same level, triggers
        and time spent on the way down; the evidence in force is placed again, from the
        ``events`` it came from, in their order. ``members``: the last known events of a
        pattern. ``machine``: the one name of a target.

        An event no longer kept cannot be placed. It counts as a sign: a doubt never looks
        calmer."""
        engine = cls(old.config)
        engine.state = replace(old.state, signals={})
        left = {**old.state.signals, **getattr(old, "aside", {})}
        for ev in events:
            signal = left.pop(ev.event_id, None)
            src = old.state.sources.get(ev.source_id)
            if signal is None or src is None:
                continue
            ev = replace(ev, members=members.get(ev.event_id, ev.members))
            signal = engine._named(signal, machine)
            if engine._counts(ev, src, signal):
                engine.state.signals[ev.event_id] = signal
        for event_id, signal in sorted(left.items()):
            src = old.state.sources.get(signal.source_id)
            if signal.dimension != "risk" and src and src.klass in PERIMETER_CLASSES:
                engine.traffic[event_id] = ("sign", "")
            engine.state.signals[event_id] = engine._named(signal, machine)
        engine._back = []
        return engine

    @staticmethod
    def _named(signal: Signal, machine: Callable[[str], str | None]) -> Signal:
        if signal.entity_personal or signal.dimension == "risk":
            return signal
        return replace(signal, entity=machine(signal.entity) or signal.entity)

    def _machine(self, ev: EventSeen) -> str | None:
        return ev.machine or ev.target

    def _happened(self, ev: EventSeen, src: SourceView) -> bool:
        """A scan whose rule names a late tactic is still a scan."""
        return reach_of(ev, src.klass) != "knock"

    # --- what counts ------------------------------------------------------------------------

    def _counts(self, ev: EventSeen, src: SourceView, signal: Signal) -> bool:
        if src.dimension == "risk":
            return True
        if ev.category == "correlation":
            if ev.type in KNOCK_RULES:
                # an event that is not a knock has a signal of its own
                if any(m in self.state.signals for m in ev.members):
                    return True
                self.aside[ev.event_id] = signal
                self.behind[ev.event_id] = ev.members
                return False
            if got_in(ev.type):
                self._bring_back(ev.members)
            return True
        found = reach_of(ev, src.klass)
        if found == "knock":
            hour = ev.at.replace(minute=0, second=0, microsecond=0).isoformat()
            self.knocks[hour] = self.knocks.get(hour, 0) + 1
            self.aside[ev.event_id] = signal
            if src.klass in PERIMETER_CLASSES:
                self.traffic[ev.event_id] = ("attempt", ev.actor or "")
            return False
        if src.klass in PERIMETER_CLASSES and not src.virtual:
            # what code cannot place counts as a sign: a doubt never looks calmer
            self.traffic[ev.event_id] = (STAGES.get(found or "", "sign"), ev.actor or "")
        return True

    def apply(self, inp: Input) -> list[Change]:
        if isinstance(inp, CorrelationRefreshed):
            if inp.event_id in self.behind:
                self.behind[inp.event_id] = inp.members
                if inp.event_id in self.aside:  # as a signal that weighs restarts
                    self.aside[inp.event_id].created_at = inp.at
            elif inp.event_id in self.state.signals and got_in(inp.type):
                self._bring_back(inp.members)
        elif isinstance(inp, EventDismissed):
            for event_id in inp.event_ids:
                self.aside.pop(event_id, None)
        elif isinstance(inp, EventEscalated) and inp.event_id in self.aside:
            kept = self.aside[inp.event_id]
            kept.severity = max(kept.severity, self._severity(inp.severity, None))
        changes = super().apply(inp)
        changes.extend(self._added(s) for s in self._back)
        self._back = []
        if isinstance(inp, Tick):
            floor = self.config.floor
            self.aside = {k: s for k, s in self.aside.items() if s.decayed(inp.at) >= floor}
            self.behind = {k: v for k, v in self.behind.items() if k in self.aside}
            self.traffic = {
                k: v for k, v in self.traffic.items() if k in self.state.signals or k in self.aside
            }
        return changes

    def _bring_back(self, members: tuple[str, ...]) -> None:
        for event_id in members:
            signal = self.aside.pop(event_id, None)
            if signal is not None:
                self.state.signals[event_id] = signal
                self._back.append(signal)
                self._bring_back(self.behind.pop(event_id, ()))

    def knocks_before(self, now: datetime) -> int:
        """Knocks in about the last day: said, never scored."""
        since = now - KNOCK_MEMORY
        self.knocks = {k: n for k, n in self.knocks.items() if datetime.fromisoformat(k) > since}
        return sum(self.knocks.values())

    # --- how much ---------------------------------------------------------------------------

    def _part_of(self, s: Signal) -> tuple[str, str]:
        """The part of the Evidence a signal belongs to, and the actor within it."""
        stage = self.traffic.get(s.event_id)
        return (f"traffic:{stage[0]}", stage[1]) if stage else (f"source:{s.source_id}", "")

    def _cap(self, s: Signal) -> float:
        src = self.state.sources.get(s.source_id)
        cap = src.cap if src else self.config.classes["generic"].cap
        return cap * s.severity / 100.0

    def _parts(
        self, now: datetime
    ) -> dict[str, dict[str, tuple[float, dict[str, dict[str, float]], float]]]:
        """entity -> part -> (cap, actor -> tool -> points, points after the cap)."""
        points: dict[str, dict[str, dict[str, dict[str, float]]]] = {}
        caps: dict[tuple[str, str], float] = {}
        for s in self.state.signals.values():
            if s.dimension == "risk":
                continue
            part, actor = self._part_of(s)
            tools = points.setdefault(s.entity, {}).setdefault(part, {}).setdefault(actor, {})
            tools[s.source_id] = tools.get(s.source_id, 0.0) + s.decayed(now)
            key = (s.entity, part)
            caps[key] = max(caps.get(key, 0.0), self._cap(s))
        out: dict[str, dict[str, tuple[float, dict[str, dict[str, float]], float]]] = {}
        for entity, parts in points.items():
            out[entity] = {}
            for part, actors in sorted(parts.items()):
                total = sum(max(tools.values()) for _, tools in sorted(actors.items()))
                cap = caps[(entity, part)]
                out[entity][part] = (cap, actors, saturate(cap, total))
        return out

    def _evidence_parts(self, now: datetime) -> dict[str, dict[str, tuple[float, bool]]]:
        return {
            entity: {k: (after, self._virtual(k)) for k, (_, _, after) in parts.items()}
            for entity, parts in self._parts(now).items()
        }

    def _drivers(
        self,
        scored: list[tuple[float, str]],
        weighed: dict[str, dict[str, tuple[float, bool]]],
    ) -> list[str]:
        """The strongest machine, and every one with two different facts: a stronger
        single report elsewhere must not hide them."""
        least = self.config.corroboration.min_sources
        return [
            entity
            for i, (_, entity) in enumerate(scored)
            if i == 0 or self._corroborating(weighed[entity]) >= least
        ]

    def _virtual(self, part: str) -> bool:
        src = self.state.sources.get(part.removeprefix("source:"))
        return part.startswith("source:") and src is not None and src.virtual

    def _weights(self, now: datetime) -> dict[str, float]:
        """As in ADR 0022, for the account that stands for the others; those add nothing."""
        weights = super()._weights(now)
        parts = self._parts(now)
        for s in self.state.signals.values():
            if s.dimension == "risk":
                continue
            part, actor = self._part_of(s)
            _, actors, after = parts[s.entity][part]
            total = sum(max(tools.values()) for tools in actors.values())
            tools = actors[actor]
            stands = max(sorted(tools), key=lambda k: tools[k])
            weights[s.event_id] = (
                after * s.decayed(now) / total if total > 0 and s.source_id == stands else 0.0
            )
        return weights

    def _name(self, source_id: str) -> str:
        src = self.state.sources.get(source_id)
        return src.name if src else source_id

    def make_up(self, now: datetime) -> list[dict[str, Any]]:
        """What the Evidence is made of on the machine that drives it: counts and names of
        tools only, never an address."""
        parts = self._parts(now)
        if not parts:
            return []
        top = max(sorted(parts), key=lambda e: sum(x[2] for x in parts[e].values()))
        return [
            {
                "part": part.split(":", 1)[0] if part.startswith("source:") else part,
                "points": round(after * 1000),
                "actors": len([a for a in actors if a]),
                "tools": sorted({self._name(k) for tools in actors.values() for k in tools}),
            }
            for part, (_, actors, after) in sorted(
                parts[top].items(), key=lambda x: (-x[1][2], x[0])
            )
        ]

    def _explanation(self, now: datetime, scores: Scores) -> dict[str, Any]:
        """As in ADR 0022, with what the Evidence is made of and what was not scored."""
        return {
            **super()._explanation(now, scores),
            "parts": self.make_up(now),
            "knocks": self.knocks_before(now),
        }

    # --- persistence -------------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return {
            **super().snapshot(),
            "count": COUNT_VERSION,
            "traffic": {k: list(v) for k, v in sorted(self.traffic.items())},
            "knocks": dict(sorted(self.knocks.items())),
            "behind": {k: list(v) for k, v in sorted(self.behind.items())},
            "aside": [
                {**asdict(s), "created_at": s.created_at.isoformat()}
                for _, s in sorted(self.aside.items())
            ],
        }

    @classmethod
    def restore(cls, config: EngineConfig, data: dict[str, Any]) -> ReachEngine:
        engine = super().restore(config, data)
        assert isinstance(engine, ReachEngine)
        engine.traffic = {k: (v[0], v[1]) for k, v in data["traffic"].items()}
        engine.knocks = dict(data["knocks"])
        engine.behind = {k: tuple(v) for k, v in data["behind"].items()}
        for raw in data["aside"]:
            s = Signal(**{**raw, "created_at": datetime.fromisoformat(raw["created_at"])})
            engine.aside[s.event_id] = s
        return engine


def engine_of(config: EngineConfig) -> type[Engine]:
    """The engine for the count the configuration asks for."""
    return ReachEngine if config.count == "reach" else Engine


def engine_that_wrote(state: Mapping[str, Any]) -> type[Engine]:
    """The engine a snapshot can be restored with: one without a count is of ADR 0022."""
    return ReachEngine if state.get("count") else Engine
