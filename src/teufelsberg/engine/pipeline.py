# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Level and correlation engines together, without I/O.

The service, scenarios and replay all feed inputs the same way: an input is
applied to the level engine, a real event also goes to the correlator, and each
correlation result becomes an input of its own, applied right after the event
that produced it. Keeping this in one place is what makes replay reproduce the
service exactly.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from teufelsberg.engine.config import EngineConfig
from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.evaluator import (
    Correlator,
    CorrEvent,
    Hit,
    Refreshed,
    Saturated,
)
from teufelsberg.engine.correlation.rules import Rule
from teufelsberg.engine.correlation.zones import SITE, asset_of
from teufelsberg.engine.model import (
    CONTEXT_TYPES,
    MODEL_ATTRIBUTES,
    Change,
    CorrelationRefreshed,
    CorrelationSaturated,
    EventRepeated,
    EventSeen,
    Input,
    SourceUpdate,
    Tick,
    event_id_of,
)
from teufelsberg.engine.reach_count import engine_of

CORRELATION_SOURCE = "correlation"  # the virtual source of correlation signals


def corr_fields(engine: Engine, ev: EventSeen) -> dict[str, Any]:
    """The flat normalized fields (catalogue v1) the correlation rules read."""
    view = engine.state.sources.get(ev.source_id)
    fields: dict[str, Any] = {
        "category": ev.category,
        "type": ev.type,
        "severity": ev.severity,
        "actor": ev.actor,
        "actor_internal": ev.actor_internal,
        "target": ev.target,
        "asset": asset_of(ev.actor, ev.actor_internal, ev.target),
        "zone": ev.zone,
        "peer": ev.peer,
        "site": SITE,
        "source": view.name if view else ev.source_id,
        "source_class": view.klass if view else "generic",
    }
    for k, v in ev.attributes.items():
        if k in MODEL_ATTRIBUTES:
            fields[f"attributes.{k}"] = v
    return fields


def _members(match_ids: Iterable[str]) -> tuple[str, ...]:
    """The events behind a pattern's matches: occurrences become their event, once."""
    return tuple(dict.fromkeys(event_id_of(m) for m in match_ids))


def hit_input(hit: Hit, completing: EventSeen | None = None) -> EventSeen:
    """A correlation hit enters the level engine as an event of the virtual source.

    Like any event it weighs on its target, else its actor (ADR 0022): the group's
    values when the rule groups by them, otherwise those of the event that
    completed the pattern, so a pattern adds to the evidence of the asset it hit.
    """
    group = dict(hit.group)
    if completing is not None:
        group.setdefault("target", completing.target)
        group.setdefault("actor", completing.actor)
    attributes: dict[str, Any] = {}
    if hit.attack_tactic:
        attributes["attack_tactic"] = hit.attack_tactic
    return EventSeen(
        at=hit.at,
        event_id=hit.hit_id,
        source_id=CORRELATION_SOURCE,
        category="correlation",
        type=hit.rule_id,
        severity=hit.severity,
        actor=group.get("actor"),
        target=group.get("target"),
        attributes=attributes,
        members=_members(hit.event_ids),
        machine=completing.machine
        if completing is not None and group.get("target") == completing.target
        else None,
    )


def derived_inputs(engine: Engine, correlator: Correlator, inp: Input) -> list[Input]:
    """What the correlator makes of an input that was just applied."""
    if isinstance(inp, Tick):
        correlator.tick(inp.at)
        return []
    if isinstance(inp, EventRepeated):
        inp = inp.seen()  # one more match, with an id of its own
    if not isinstance(inp, EventSeen) or inp.source_id == CORRELATION_SOURCE:
        return []
    if engine.expected_by(inp) is not None:  # expected activity feeds no correlation (ADR 0038)
        return []
    if inp.type in CONTEXT_TYPES:  # says who knocked, not what they did
        return []
    if engine.is_scanner(inp.actor):  # an authorised scanner sweeps by design, from any source
        return []
    out: list[Input] = []
    event = CorrEvent(inp.at, inp.event_id, corr_fields(engine, inp))
    for result in correlator.apply(event):
        if isinstance(result, Hit):
            out.append(hit_input(result, inp))
        elif isinstance(result, Refreshed):
            out.append(
                CorrelationRefreshed(
                    at=result.at,
                    event_id=result.hit_id,
                    type=result.rule_id,
                    severity=result.severity,
                    members=_members(result.event_ids),
                    attack_tactic=result.attack_tactic,
                )
            )
        elif isinstance(result, Saturated):
            out.append(CorrelationSaturated(at=result.at, rule_id=result.rule_id))
    return out


@dataclass
class Applied:
    input: Input
    changes: list[Change] = field(default_factory=list)


class Pipeline:
    """One site: the level engine and the correlator, fed in arrival order."""

    def __init__(
        self, config: EngineConfig, rules: list[Rule], count: type[Engine] | None = None
    ) -> None:
        self.engine = (count or engine_of(config))(config)
        self.correlator = Correlator(rules)

    def feed(self, inp: Input) -> list[Applied]:
        """Apply ``inp`` and everything it derives, in order."""
        out: list[Applied] = []
        queue: deque[Input] = deque([inp])
        if CORRELATION_SOURCE not in self.engine.state.sources:  # as the service does
            queue.appendleft(
                SourceUpdate(
                    at=inp.at,
                    source_id=CORRELATION_SOURCE,
                    name="correlation",
                    klass="correlation",
                    virtual=True,
                )
            )
        while queue:
            current = queue.popleft()
            out.append(Applied(current, self.engine.apply(current)))
            queue.extendleft(reversed(derived_inputs(self.engine, self.correlator, current)))
        return out

    def feed_all(self, inputs: list[Input]) -> list[Applied]:
        out: list[Applied] = []
        for inp in inputs:
            out.extend(self.feed(inp))
        return out
