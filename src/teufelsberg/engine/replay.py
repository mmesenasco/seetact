# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Replay (ADR 0005, ADR 0022): re-run what the engine consumed.

Two questions, never confused:

- **verify**: with the configuration that produced it, does the recorded input
  log reproduce the stored level and confidence timeline exactly? It replays the
  log through the level engine as recorded, correlation hits included (they are
  inputs of their own), and compares change by change: time, levels, reason,
  triggers, contributions (scores within ±1 milli-point). Any difference is an
  error: either the evidence or the log was altered, or the engine is not
  deterministic.
- **what if**: with another engine configuration or another rule set, what would
  have happened? It drops the recorded correlation results, runs the real inputs
  through the full pipeline (level and correlation), and reports the outcome as a
  *different computation*, labelled with both versions, never as a mismatch.

``verify`` and ``what_if`` are pure: inputs and stored changes come in, a report
comes out. ``load`` reads them for one site from the database; replay never writes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from teufelsberg.engine.config import EngineConfig
from teufelsberg.engine.core import TOP_CONTRIBUTIONS
from teufelsberg.engine.correlation.rules import Rule
from teufelsberg.engine.model import (
    ConfidenceChanged,
    CorrelationRefreshed,
    CorrelationSaturated,
    EventSeen,
    Input,
    LevelChanged,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Pipeline
from teufelsberg.engine.reach_count import engine_of

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

SCORE_TOLERANCE = 1  # milli-points: transcendental functions may differ by one ulp


@dataclass(frozen=True)
class StoredChange:
    """A level or confidence change as kept on the evidence chain."""

    kind: str  # "level" | "confidence"
    at: datetime
    from_value: Any
    to_value: Any
    reason_template: str
    triggers: tuple[str, ...] = ()
    contributions: tuple[tuple[str, int], ...] = ()  # (signal, decayed milli)
    # Recorded before causes were kept first (no "cause" field): the 20 strongest only.
    legacy: bool = False


@dataclass
class Summary:
    """How a timeline looks over a window."""

    start: datetime
    end: datetime
    seconds_per_level: dict[int, float] = field(default_factory=dict)
    transitions: int = 0
    rises_to: dict[int, int] = field(default_factory=dict)
    correlations: dict[str, int] = field(default_factory=dict)
    confidence_changes: int = 0

    def public(self) -> dict[str, Any]:
        total = (self.end - self.start).total_seconds() or 1.0
        return {
            "window": [self.start.isoformat(), self.end.isoformat()],
            "share_per_level": {
                str(k): round(v / total, 4) for k, v in sorted(self.seconds_per_level.items())
            },
            "transitions": self.transitions,
            "rises_to": {str(k): v for k, v in sorted(self.rises_to.items())},
            "correlations": dict(sorted(self.correlations.items())),
            "confidence_changes": self.confidence_changes,
        }


@dataclass
class Report:
    mode: str  # "verify" | "what_if"
    partial: bool  # the log does not start at the first input (retention)
    config_versions: list[str]
    ok: bool
    verifiable: bool
    mismatches: list[str]
    recorded: Summary
    replayed: Summary
    label: str

    def public(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "label": self.label,
            "ok": self.ok,
            "verifiable": self.verifiable,
            "partial": self.partial,
            "config_versions": self.config_versions,
            "mismatches": self.mismatches[:50],
            "recorded": self.recorded.public(),
            "replayed": self.replayed.public(),
        }


def _stored(change: LevelChanged | ConfidenceChanged) -> StoredChange:
    if isinstance(change, LevelChanged):
        x = change.explanation
        return StoredChange(
            "level",
            change.at,
            change.from_level,
            change.to_level,
            change.reason_template,
            tuple(t["id"] for t in x.get("triggers", [])),
            tuple((c["signal"], int(c["decayed"])) for c in x.get("contributions", [])),
        )
    return StoredChange(
        "confidence", change.at, change.from_state, change.to_state, change.reason_template
    )


def _as_recorded(
    contributions: tuple[tuple[str, int], ...],
) -> tuple[tuple[str, int], ...]:
    """Replayed contributions as an older row kept them: the 20 strongest, causes or not.
    The new list (causes, then the 20 strongest of the rest) always contains them."""
    ranked = sorted(contributions, key=lambda c: (-c[1], c[0]))
    return tuple(ranked[:TOP_CONTRIBUTIONS])


def _compare(recorded: list[StoredChange], replayed: list[StoredChange]) -> list[str]:
    out: list[str] = []
    for i, (a, b) in enumerate(zip(recorded, replayed, strict=False)):
        where = f"change {i + 1} ({a.kind} at {a.at.isoformat()})"
        if (a.kind, a.at, a.from_value, a.to_value) != (b.kind, b.at, b.from_value, b.to_value):
            out.append(
                f"{where}: recorded {a.kind} {a.from_value}->{a.to_value} at {a.at.isoformat()}, "
                f"replayed {b.kind} {b.from_value}->{b.to_value} at {b.at.isoformat()}"
            )
            break  # everything after a divergence differs too
        if a.reason_template != b.reason_template or a.triggers != b.triggers:
            out.append(f"{where}: reason or triggers differ")
        mine = _as_recorded(b.contributions) if a.legacy else b.contributions
        if [s for s, _ in a.contributions] != [s for s, _ in mine] or any(
            abs(x - y) > SCORE_TOLERANCE
            for (_, x), (_, y) in zip(a.contributions, mine, strict=True)
        ):
            out.append(f"{where}: contributions differ")
    if len(recorded) != len(replayed) and not out:
        out.append(f"recorded {len(recorded)} changes, replayed {len(replayed)}")
    return out


def summarize(
    changes: list[StoredChange],
    correlations: list[tuple[datetime, str]],
    start: datetime,
    end: datetime,
) -> Summary:
    s = Summary(start, end)
    level, since = 1, start
    levels = [c for c in changes if c.kind == "level"]
    for c in levels:
        if c.at <= start:
            level = c.to_value
            continue
        if c.at > end:
            break
        s.seconds_per_level[level] = (
            s.seconds_per_level.get(level, 0.0) + (c.at - since).total_seconds()
        )
        if c.from_value is not None:
            s.transitions += 1
            if c.to_value > c.from_value:
                s.rises_to[c.to_value] = s.rises_to.get(c.to_value, 0) + 1
        level, since = c.to_value, c.at
    s.seconds_per_level[level] = s.seconds_per_level.get(level, 0.0) + max(
        0.0, (end - since).total_seconds()
    )
    s.confidence_changes = sum(1 for c in changes if c.kind == "confidence" and start < c.at <= end)
    for at, rule in correlations:
        if start <= at <= end:
            s.correlations[rule] = s.correlations.get(rule, 0) + 1
    return s


def _correlations(inputs: list[Input]) -> list[tuple[datetime, str]]:
    return [
        (i.at, i.type)
        for i in inputs
        if isinstance(i, EventSeen) and i.source_id == CORRELATION_SOURCE
    ]


def _window(
    inputs: list[Input], start: datetime | None, end: datetime | None
) -> tuple[datetime, datetime]:
    first, last = inputs[0].at, inputs[-1].at
    return (start or first, end or last)


def verify(
    inputs: list[Input],
    stored: list[StoredChange],
    config: EngineConfig,
    *,
    config_versions: list[str],
    partial: bool = False,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Report:
    """Replay the log as recorded and compare with the stored timeline."""
    engine = engine_of(config)(config)
    replayed: list[StoredChange] = []
    for inp in inputs:
        for c in engine.apply(inp):
            if isinstance(c, LevelChanged | ConfidenceChanged):
                replayed.append(_stored(c))
    w0, w1 = _window(inputs, start, end)
    corr = _correlations(inputs)
    verifiable = True
    if partial:
        verifiable = False
        mismatches = [
            "the earliest inputs are past retention: a fresh engine cannot reproduce the "
            "stored timeline exactly; use a what-if replay for a summary"
        ]
        ok = False
    elif set(config_versions) != {config.version_hash}:
        mismatches = [
            "the log was recorded with engine configuration "
            f"{', '.join(sorted(set(config_versions)))}, not {config.version_hash}: "
            "use a what-if replay to compare them"
        ]
        ok = False
    else:
        mismatches = _compare(stored, replayed)
        ok = not mismatches
    label = f"verification of configuration {config.version_hash}" + (
        " (partial log: the earliest inputs are past retention)" if partial else ""
    )
    return Report(
        "verify",
        partial,
        sorted(set(config_versions)),
        ok,
        verifiable,
        mismatches,
        summarize(stored, corr, w0, w1),
        summarize(replayed, corr, w0, w1),
        label,
    )


def what_if(
    inputs: list[Input],
    stored: list[StoredChange],
    config: EngineConfig,
    rules: list[Rule],
    *,
    config_versions: list[str],
    partial: bool = False,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Report:
    """Run the real inputs through another configuration or rule set."""
    real: list[Input] = [
        i
        for i in inputs
        if not isinstance(i, CorrelationSaturated | CorrelationRefreshed)
        and not (isinstance(i, EventSeen) and i.source_id == CORRELATION_SOURCE)
    ]
    pipeline = Pipeline(config, rules)
    applied = pipeline.feed_all(real)
    replayed = [
        _stored(c)
        for a in applied
        for c in a.changes
        if isinstance(c, LevelChanged | ConfidenceChanged)
    ]
    derived = [a.input for a in applied]
    w0, w1 = _window(inputs, start, end)
    label = (
        f"different computation: recorded with {', '.join(sorted(set(config_versions)))}, "
        f"replayed with {config.version_hash} and {len(rules)} correlation rules"
        + (" (partial log)" if partial else "")
    )
    return Report(
        "what_if",
        partial,
        sorted(set(config_versions)),
        True,
        False,
        [],
        summarize(stored, _correlations(inputs), w0, w1),
        summarize(replayed, _correlations(derived), w0, w1),
        label,
    )


@dataclass
class Recorded:
    """What the database holds for one site."""

    inputs: list[Input]
    changes: list[StoredChange]
    config_versions: list[str]
    partial: bool


def recorded(
    inputs: list[tuple[int, str, dict[str, Any], str]],
    levels: list[dict[str, Any]],
    confidences: list[dict[str, Any]],
) -> Recorded:
    """Build what was recorded from plain rows: the database (``load``) or an export file.

    ``inputs`` are ``(seq, kind, payload, config_version)`` in seq order; level and
    confidence changes are dicts with the evidence columns (``seq``, ``at``, ...).
    """
    from teufelsberg.engine.service import load_input

    loaded = [load_input(kind, payload) for _, kind, payload, _ in inputs]
    versions = sorted({v for *_, v in inputs})
    partial = bool(inputs) and inputs[0][0] != 1
    merged: list[tuple[int, StoredChange]] = []
    for lc in levels:
        x = lc["reason_params"].get("explanation", {})
        merged.append(
            (
                lc["seq"],
                StoredChange(
                    "level",
                    lc["at"],
                    lc["from_level"],
                    lc["to_level"],
                    lc["reason_template"],
                    tuple(t["id"] for t in x.get("triggers", [])),
                    tuple((c["signal"], int(c["decayed"])) for c in lc["contributions"]),
                    bool(lc["contributions"])
                    and not any("cause" in c for c in lc["contributions"]),
                ),
            )
        )
    for cc in confidences:
        merged.append(
            (
                cc["seq"],
                StoredChange(
                    "confidence", cc["at"], cc["from_state"], cc["to_state"], cc["reason_template"]
                ),
            )
        )
    merged.sort(key=lambda m: m[0])
    changes = [c for _, c in merged]
    if partial and loaded:
        # The stored timeline reaches back further than the retained log.
        changes = [c for c in changes if c.at >= loaded[0].at]
    return Recorded(loaded, changes, versions, partial)


def from_export(records: list[dict[str, Any]]) -> Recorded:
    """What an export file recorded (``teufelsberg export``), for an offline replay."""

    def at(rec: dict[str, Any]) -> dict[str, Any]:
        return {**rec, "at": datetime.fromisoformat(rec["at"])}

    inputs = sorted(
        (
            (r["seq"], r["kind"], r["payload"], r["config_version"])
            for r in records
            if r["type"] == "engine_input"
        ),
        key=lambda i: i[0],
    )
    levels = [at(r) for r in records if r["type"] == "level_change"]
    confidences = [at(r) for r in records if r["type"] == "confidence_change"]
    return recorded(inputs, levels, confidences)


def _columns(row: Any, names: tuple[str, ...]) -> dict[str, Any]:
    return {n: getattr(row, n) for n in names}


LEVEL_COLUMNS = (
    "seq",
    "at",
    "from_level",
    "to_level",
    "reason_template",
    "reason_params",
    "contributions",
)
CONFIDENCE_COLUMNS = ("seq", "at", "from_state", "to_state", "reason_template")


async def load(session: AsyncSession, site_id: str) -> Recorded:
    """Read the input log and the stored timeline of one site, in recorded order."""
    from sqlalchemy import select

    from teufelsberg.db.models import ConfidenceChange, EngineInput, LevelChange

    rows = (
        await session.scalars(
            select(EngineInput).where(EngineInput.site_id == site_id).order_by(EngineInput.seq)
        )
    ).all()
    levels = (
        await session.scalars(
            select(LevelChange).where(LevelChange.chain_id == site_id).order_by(LevelChange.seq)
        )
    ).all()
    confidences = (
        await session.scalars(
            select(ConfidenceChange)
            .where(ConfidenceChange.chain_id == site_id)
            .order_by(ConfidenceChange.seq)
        )
    ).all()
    return recorded(
        [(r.seq, r.kind, r.payload, r.config_version) for r in rows],
        [_columns(r, LEVEL_COLUMNS) for r in levels],
        [_columns(r, CONFIDENCE_COLUMNS) for r in confidences],
    )
