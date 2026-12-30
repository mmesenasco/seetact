# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The alert-level engine (ADR 0022): one site, inputs in arrival order, no I/O.

``Engine.apply(input)`` updates the state and returns what changed. It reads no
clock and no database: the same inputs with the same configuration always give
the same outputs, which is what replay relies on.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.engine.config import EngineConfig, Trigger
from teufelsberg.engine.model import (
    CONTEXT_TYPES,
    MODEL_ATTRIBUTES,
    Acknowledge,
    Change,
    Confidence,
    ConfidenceChanged,
    CorrelationRefreshed,
    CorrelationSaturated,
    Dimension,
    EventDismissed,
    EventEscalated,
    EventSeen,
    ExceptionAdded,
    ExceptionExpired,
    ExceptionRemoved,
    Freshness,
    IncidentDeclared,
    Input,
    LevelChanged,
    SignalAdded,
    SignalExpired,
    SignalRefreshed,
    SourceStatus,
    SourceUpdate,
    Tick,
)

RISK_TRIGGER_MAX = 3
INCIDENT_TRIGGER = "incident.declared"
LATE_TACTIC_TRIGGER = "attack.late_tactic"
SILENT_TRIGGER = "sensor.silent"
TOP_CONTRIBUTIONS = 20
EVIDENCE_BANDS = ("none", "low", "medium", "high")
RISK_BANDS = ("low", "medium", "high")
SCANNER_CLASSES = frozenset({"deception", "ids"})
SNAPSHOT_FORMAT = 1
SATURATION_HOLD_S = 3600  # confidence stays degraded this long after a saturation


def milli(points: float) -> int:
    return round(points * 1000)


def saturate(cap: float, total: float) -> float:
    """Points under a cap they approach and never pass."""
    return cap * (1.0 - math.exp(-total / cap)) if cap > 0 else 0.0


def _contribution_order(c: dict[str, Any]) -> tuple[int, str]:
    return (-int(c["decayed"]), str(c["signal"]))


@dataclass
class SourceView:
    name: str
    klass: str
    dimension: Dimension
    reliability: str
    critical: bool
    half_life_s: int
    cap: float
    active: bool = True
    status: SourceStatus = "pending"
    virtual: bool = False


@dataclass
class Signal:
    event_id: str
    source_id: str
    dimension: Dimension
    entity: str
    entity_personal: bool
    severity: int
    factor: float  # F·C·R
    created_at: datetime
    half_life_s: int

    def base(self) -> float:
        return self.severity * self.factor

    def decayed(self, now: datetime) -> float:
        age = max(0.0, (now - self.created_at).total_seconds())
        return self.base() * math.pow(2.0, -age / self.half_life_s)


@dataclass
class ActiveTrigger:
    id: str
    min_level: int
    dimension: Dimension
    since: datetime
    until: datetime | None  # None: until removed (silent sensor, declared incident)
    ref: str

    def effective(self) -> int:
        return min(self.min_level, RISK_TRIGGER_MAX) if self.dimension == "risk" else self.min_level


@dataclass
class ExpectedActivity:
    """A scoped exception in force (ADR 0038)."""

    source_id: str
    actor: str
    types: tuple[str, ...]
    until: datetime
    target: str | None = None

    def covers(self, actor: str) -> bool:
        if actor == self.actor:
            return True
        try:
            return ipaddress.ip_address(actor) in ipaddress.ip_network(self.actor, strict=False)
        except ValueError:
            return False


@dataclass
class State:
    sources: dict[str, SourceView] = field(default_factory=dict)
    signals: dict[str, Signal] = field(default_factory=dict)
    triggers: list[ActiveTrigger] = field(default_factory=list)
    level: int | None = None
    confidence: Confidence | None = None
    below_since: datetime | None = None
    latched: bool = False  # at 5, waiting for a person
    acknowledged: bool = False  # a person allowed the descent from 5
    acknowledged_by: str | None = None  # the user id, named in the reason (not personal data)
    started_at: datetime | None = None
    last_tick: datetime | None = None
    tick_late: bool = False
    saturated_until: datetime | None = None
    saturated_rules: list[str] = field(default_factory=list)
    exceptions: dict[str, ExpectedActivity] = field(default_factory=dict)


@dataclass(frozen=True)
class Scores:
    risk: float
    evidence: float
    corroborating: int
    risk_band: int
    evidence_band: int
    matrix_level: int
    score_level: int  # after corroboration and the population cap


class Engine:
    def __init__(self, config: EngineConfig) -> None:
        self.config = config
        self.state = State()
        self._scanners = config.scanners()

    # --- public ------------------------------------------------------------------------------

    @property
    def level(self) -> int:
        return self.state.level or 1

    @property
    def confidence(self) -> Confidence:
        return self.state.confidence or "unknown"

    @property
    def calibrating(self) -> bool:
        return self._calibrating(self.state.last_tick or self.state.started_at)

    def apply(self, inp: Input) -> list[Change]:
        now = inp.at
        st = self.state
        if st.started_at is None:
            st.started_at = now
        changes: list[Change] = []
        if isinstance(inp, SourceUpdate):
            self._source(inp)
        elif isinstance(inp, EventSeen):
            changes.extend(self._event(inp))
        elif isinstance(inp, EventEscalated):
            signal = st.signals.get(inp.event_id)
            if signal is not None and inp.severity > signal.severity:
                signal.severity = self._severity(inp.severity, None)
        elif isinstance(inp, Freshness):
            self._freshness(inp)
        elif isinstance(inp, Tick):
            if st.last_tick is not None:
                st.tick_late = (now - st.last_tick).total_seconds() > self.config.tick_late_after
            st.last_tick = now
        elif isinstance(inp, Acknowledge):
            if st.level == 5:
                st.acknowledged = True
                st.acknowledged_by = inp.by
                st.triggers = [t for t in st.triggers if t.id != INCIDENT_TRIGGER]
        elif isinstance(inp, IncidentDeclared):
            self._add_trigger(INCIDENT_TRIGGER, 5, "evidence", now, None, inp.by)
        elif isinstance(inp, EventDismissed):
            gone = set(inp.event_ids)
            for event_id in gone & set(st.signals):
                changes.append(SignalExpired(at=now, event_id=event_id))
                del st.signals[event_id]
            st.triggers = [t for t in st.triggers if t.ref not in gone]
        elif isinstance(inp, CorrelationRefreshed):
            changes.extend(self._refresh(inp))
        elif isinstance(inp, ExceptionAdded):
            st.exceptions[inp.exception_id] = ExpectedActivity(
                inp.source_id, inp.actor, tuple(inp.types), inp.until, inp.target
            )
        elif isinstance(inp, ExceptionRemoved | ExceptionExpired):
            st.exceptions.pop(inp.exception_id, None)
        elif isinstance(inp, CorrelationSaturated):
            st.saturated_until = now + timedelta(seconds=SATURATION_HOLD_S)
            if inp.rule_id not in st.saturated_rules:
                st.saturated_rules = sorted([*st.saturated_rules, inp.rule_id])
        changes.extend(self._expire(now))
        changes.extend(self._evaluate(now, inp))
        return changes

    def expected_by(self, ev: EventSeen) -> str | None:
        """The scoped exception that makes ``ev`` expected, if any (ADR 0038).

        Decoy credentials and late ATT&CK tactics are never expected.
        """
        if not ev.actor or not self.state.exceptions:
            return None
        if ev.attributes.get("decoy_credential") is True:
            return None
        if ev.attributes.get("attack_tactic") in self.config.late_tactics:
            return None
        for exception_id, x in sorted(self.state.exceptions.items()):
            if (
                x.until > ev.at
                and x.source_id == ev.source_id
                and ev.type in x.types
                and (x.target is None or x.target == ev.target)
                and x.covers(ev.actor)
            ):
                return exception_id
        return None

    def explain(self, now: datetime) -> dict[str, Any]:
        return {
            **self._explanation(now, self._scores(now, margin=False)),
            "way_down": self.way_down(now),
        }

    def way_down(self, now: datetime) -> dict[str, Any] | None:
        """What keeps the level where it is, and what has to happen before it falls. It
        reads only what ``_evaluate_level`` decides by. None at level 1.

        ``waits_for``: ``acknowledgement``, a person; ``trigger``, one in force (``at``
        when it ends, None when it has no end of its own); ``time``, the scores are low
        enough and the wait ends ``at``; ``scores``, a score that has to be ``below`` a
        value for ``wait_s``."""
        st, cfg = self.state, self.config
        level = st.level
        if level is None or level <= 1:
            return None
        wait = int(cfg.hysteresis.dwell[level]) if level < 5 else 0  # type: ignore[index]
        out: dict[str, Any] = {"to": level - 1, "wait_s": wait, "at": None}
        if level == 5 and not st.acknowledged:
            return {**out, "waits_for": "acknowledgement"}
        holding = [t for t in st.triggers if t.effective() >= level]
        if holding:
            ends = [t.until for t in holding if t.until is not None]
            last = max(ends).isoformat() if len(ends) == len(holding) else None
            return {**out, "waits_for": "trigger", "at": last}
        held = self._scores(now, margin=True)
        if held.score_level < level:
            at = (st.below_since or now) + timedelta(seconds=wait)
            return {**out, "waits_for": "time", "at": max(at, now).isoformat()}
        return {**out, "waits_for": "scores", "below": self._low_enough(held, level)}

    def _low_enough(self, held: Scores, level: int) -> dict[str, int]:
        """The one score that, below a value (in milli-points), would let the level fall
        with the other as it is; both when neither is enough alone."""
        cfg, keep = self.config, 1.0 - self.config.hysteresis.margin
        eb, rb = held.evidence_band, held.risk_band
        for band in range(eb - 1, -1, -1):
            if cfg.matrix[band][rb] < level:
                return {"evidence": milli(cfg.bands.evidence[band] * keep)}
        for band in range(rb - 1, -1, -1):
            if cfg.matrix[eb][band] < level:
                return {"risk": milli(cfg.bands.risk[band] * keep)}
        return {
            "evidence": milli(cfg.bands.evidence[0] * keep),
            "risk": milli(cfg.bands.risk[0] * keep),
        }

    # --- persistence: a restart resumes exactly where it stopped ----------------------

    def snapshot(self) -> dict[str, Any]:
        st = self.state

        def dt(value: datetime | None) -> str | None:
            return value.isoformat() if value else None

        return {
            "format": SNAPSHOT_FORMAT,
            "sources": {k: asdict(v) for k, v in sorted(st.sources.items())},
            "signals": [
                {**asdict(sig), "created_at": dt(sig.created_at)}
                for _, sig in sorted(st.signals.items())
            ],
            "triggers": [
                {**asdict(t), "since": dt(t.since), "until": dt(t.until)} for t in st.triggers
            ],
            "level": st.level,
            "confidence": st.confidence,
            "below_since": dt(st.below_since),
            "latched": st.latched,
            "acknowledged": st.acknowledged,
            "acknowledged_by": st.acknowledged_by,
            "started_at": dt(st.started_at),
            "last_tick": dt(st.last_tick),
            "tick_late": st.tick_late,
            "saturated_until": dt(st.saturated_until),
            "saturated_rules": list(st.saturated_rules),
            "exceptions": {
                k: {**asdict(x), "types": list(x.types), "until": dt(x.until)}
                for k, x in sorted(st.exceptions.items())
            },
        }

    @classmethod
    def restore(cls, config: EngineConfig, data: dict[str, Any]) -> Engine:
        if data.get("format") != SNAPSHOT_FORMAT:
            raise ValueError("unknown engine snapshot format")

        def dt(value: str | None) -> datetime | None:
            return datetime.fromisoformat(value) if value else None

        engine = cls(config)
        st = engine.state
        st.sources = {k: SourceView(**v) for k, v in data["sources"].items()}
        for raw in data["signals"]:
            sig = Signal(**{**raw, "created_at": dt(raw["created_at"])})
            st.signals[sig.event_id] = sig
        st.triggers = [
            ActiveTrigger(**{**t, "since": dt(t["since"]), "until": dt(t["until"])})
            for t in data["triggers"]
        ]
        st.level = data["level"]
        st.confidence = data["confidence"]
        st.below_since = dt(data["below_since"])
        st.latched = data["latched"]
        st.acknowledged = data["acknowledged"]
        st.acknowledged_by = data.get("acknowledged_by")
        st.started_at = dt(data["started_at"])
        st.last_tick = dt(data["last_tick"])
        st.tick_late = data["tick_late"]
        st.saturated_until = dt(data.get("saturated_until"))
        st.saturated_rules = list(data.get("saturated_rules", []))
        st.exceptions = {
            k: ExpectedActivity(
                x["source_id"],
                x["actor"],
                tuple(x["types"]),
                datetime.fromisoformat(x["until"]),
                x.get("target"),
            )
            for k, x in data.get("exceptions", {}).items()
        }
        return engine

    # --- inputs -------------------------------------------------------------------------------

    def _source(self, inp: SourceUpdate) -> None:
        cls = self.config.classes.get(inp.klass) or self.config.classes["generic"]
        previous = self.state.sources.get(inp.source_id)
        self.state.sources[inp.source_id] = SourceView(
            name=inp.name,
            klass=inp.klass if inp.klass in self.config.classes else "generic",
            dimension=inp.dimension or cls.dimension,
            reliability=inp.reliability or cls.reliability,
            critical=cls.critical if inp.critical is None else inp.critical,
            half_life_s=cls.half_life,
            cap=cls.cap,
            active=inp.active,
            status=previous.status if previous else "pending",
            virtual=inp.virtual,
        )
        if not inp.active:
            self._drop_trigger(SILENT_TRIGGER, inp.source_id)

    def _severity(self, severity: int, category: str | None) -> int:
        if category is not None and category in self.config.severity_by_category:
            return self.config.severity_by_category[category]
        return max(0, min(100, severity))

    def is_scanner(self, actor: str | None) -> bool:
        """Whether ``actor`` is in the authorised-scanner allowlist."""
        if not actor or not self._scanners:
            return False
        try:
            address = ipaddress.ip_address(actor)
        except ValueError:
            return False
        return any(address in net for net in self._scanners)

    def _event(self, ev: EventSeen) -> list[Change]:
        st, cfg = self.state, self.config
        src = st.sources.get(ev.source_id)
        if src is None:  # an unknown source still counts, at the generic class
            self._source(
                SourceUpdate(at=ev.at, source_id=ev.source_id, name=ev.source_id, klass="generic")
            )
            src = st.sources[ev.source_id]
        if self.expected_by(ev) is not None:
            return []  # stored and shown as expected; no signal, trigger or tactic
        if ev.type in CONTEXT_TYPES:
            return []  # says who knocked, not what they did
        scanner = src.klass in SCANNER_CLASSES and self.is_scanner(ev.actor)
        attributes = {k: v for k, v in ev.attributes.items() if k in MODEL_ATTRIBUTES}
        changes: list[Change] = []
        if not scanner:
            relevance = min(1.3, cfg.relevance.by_category.get(ev.category, cfg.relevance.default))
            credibility = cfg.credibility_default if ev.credibility is None else ev.credibility
            factor = cfg.reliability[src.reliability] * credibility * relevance  # type: ignore[index]
            if ev.target:
                entity, personal = self._machine(ev) or ev.target, False
            elif attributes.get("target_unverified") is True:
                # an invented host name is not an asset: it weighs on the source (ADR 0022)
                entity, personal = f"source:{src.name}", False
            elif ev.actor:
                entity, personal = ev.actor, True
            else:
                entity, personal = f"source:{src.name}", False
            signal = Signal(
                ev.event_id,
                ev.source_id,
                src.dimension,
                entity,
                personal,
                self._severity(ev.severity, ev.category),
                factor,
                ev.at,
                src.half_life_s,
            )
            if signal.base() >= cfg.floor and self._counts(ev, src, signal):
                st.signals[ev.event_id] = signal
                changes.append(self._added(signal))
        for trigger in cfg.triggers:
            if trigger.skip_scanners and scanner:
                continue
            if self._matches(trigger, ev, attributes):
                # a trigger fired by a risk source is a risk trigger: at most 3
                dimension: Dimension = "risk" if src.dimension == "risk" else trigger.dimension
                self._add_trigger(
                    trigger.id,
                    trigger.min_level,
                    dimension,
                    ev.at,
                    ev.at + timedelta(seconds=trigger.hold),
                    ev.event_id,
                )
        tactic = attributes.get("attack_tactic")
        if (
            tactic in cfg.late_tactics
            and self.level >= 4
            and src.dimension == "evidence"
            and not scanner
            and self._happened(ev, src)
        ):
            self._add_trigger(
                LATE_TACTIC_TRIGGER,
                5,
                "evidence",
                ev.at,
                ev.at + timedelta(seconds=cfg.late_tactic_hold),
                ev.event_id,
            )
        return changes

    def _happened(self, ev: EventSeen, src: SourceView) -> bool:
        """Whether a tactic an event names is one that took place: always, in this count."""
        return True

    def _added(self, signal: Signal) -> SignalAdded:
        return SignalAdded(
            at=signal.created_at,
            event_id=signal.event_id,
            source_id=signal.source_id,
            dimension=signal.dimension,
            entity=signal.entity,
            entity_personal=signal.entity_personal,
            score_milli=milli(signal.base()),
            half_life_s=signal.half_life_s,
            expires_at=signal.created_at
            + timedelta(seconds=signal.half_life_s * math.log2(signal.base() / self.config.floor)),
        )

    def _machine(self, ev: EventSeen) -> str | None:
        """The machine an event weighs on: its target as the tool named it, in this count."""
        return ev.target

    def _counts(self, ev: EventSeen, src: SourceView, signal: Signal) -> bool:
        """Whether an event's points weigh on the scores: always, in this count."""
        return True

    def _refresh(self, inp: CorrelationRefreshed) -> list[Change]:
        """A pattern repeated within its window (ADR 0019): the hit's signal restarts its
        decay and its triggers are held longer. A hit already gone (dismissed or decayed)
        is not brought back: the repetition's own events still count."""
        st, cfg = self.state, self.config
        signal = st.signals.get(inp.event_id)
        if signal is None:
            return []
        signal.created_at = inp.at
        holds = {t.id: t.hold for t in cfg.triggers}
        holds[LATE_TACTIC_TRIGGER] = cfg.late_tactic_hold
        st.triggers = [
            replace(t, until=max(t.until, inp.at + timedelta(seconds=holds[t.id])))
            if t.ref == inp.event_id and t.until is not None and t.id in holds
            else t
            for t in st.triggers
        ]
        if (
            inp.attack_tactic in cfg.late_tactics
            and self.level >= 4
            and signal.dimension == "evidence"
        ):
            self._add_trigger(
                LATE_TACTIC_TRIGGER,
                5,
                "evidence",
                inp.at,
                inp.at + timedelta(seconds=cfg.late_tactic_hold),
                inp.event_id,
            )
        return [
            SignalRefreshed(
                at=inp.at,
                event_id=inp.event_id,
                expires_at=inp.at
                + timedelta(seconds=signal.half_life_s * math.log2(signal.base() / cfg.floor)),
            )
        ]

    @staticmethod
    def _matches(trigger: Trigger, ev: EventSeen, attributes: dict[str, Any]) -> bool:
        w = trigger.when
        if w.category is not None and ev.category != w.category:
            return False
        if w.type_prefix is not None and not ev.type.startswith(w.type_prefix):
            return False
        return all(attributes.get(k) == v for k, v in w.attributes.items())

    def _freshness(self, inp: Freshness) -> None:
        src = self.state.sources.get(inp.source_id)
        if src is None:
            return
        src.status = inp.status
        if inp.status in ("stale", "error") and src.critical and src.active:
            if not any(
                t.id == SILENT_TRIGGER and t.ref == inp.source_id for t in self.state.triggers
            ):
                self._add_trigger(
                    SILENT_TRIGGER,
                    self.config.silent_sensor_level,
                    "evidence",
                    inp.at,
                    None,
                    inp.source_id,
                )
        elif inp.status == "ok":
            self._drop_trigger(SILENT_TRIGGER, inp.source_id)

    def _add_trigger(
        self, tid: str, level: int, dim: Dimension, now: datetime, until: datetime | None, ref: str
    ) -> None:
        st = self.state
        # the same trigger again extends its hold instead of stacking copies
        st.triggers = [t for t in st.triggers if not (t.id == tid and t.ref == ref)]
        same = [t for t in st.triggers if t.id == tid and t.until is not None and until is not None]
        if same and until is not None:
            until = max([until, *(t.until for t in same if t.until is not None)])
            st.triggers = [t for t in st.triggers if t not in same]
        st.triggers.append(ActiveTrigger(tid, level, dim, now, until, ref))
        if level >= 5 and dim == "evidence":
            st.acknowledged = False  # a new reason for 5 needs a new acknowledgement

    def _drop_trigger(self, tid: str, ref: str) -> None:
        self.state.triggers = [t for t in self.state.triggers if not (t.id == tid and t.ref == ref)]

    def _expire(self, now: datetime) -> list[Change]:
        st = self.state
        st.exceptions = {k: x for k, x in st.exceptions.items() if x.until > now}
        st.triggers = [t for t in st.triggers if t.until is None or t.until > now]
        gone = sorted(eid for eid, s in st.signals.items() if s.decayed(now) < self.config.floor)
        for eid in gone:
            del st.signals[eid]
        return [SignalExpired(at=now, event_id=eid) for eid in gone]

    # --- scoring --------------------------------------------------------------------------------

    def _calibrating(self, now: datetime | None) -> bool:
        st = self.state
        if st.started_at is None or now is None:
            return True
        return (now - st.started_at).total_seconds() < self.config.population.min

    def _scores(self, now: datetime, *, margin: bool) -> Scores:
        st = self.state
        # Per source: the sum of decayed points and the severity of the strongest signal.
        risk_sum: dict[str, tuple[float, int]] = {}
        for s in st.signals.values():
            if s.dimension == "risk":
                total, strongest = risk_sum.get(s.source_id, (0.0, 0))
                risk_sum[s.source_id] = (total + s.decayed(now), max(strongest, s.severity))
        risk = min(100.0, sum(self._capped(k, *v) for k, v in sorted(risk_sum.items())))
        # Evidence per entity; ties broken by entity name so the result is stable.
        weighed = self._evidence_parts(now)
        scored = sorted(
            (
                (min(100.0, sum(points for points, _ in parts.values())), entity)
                for entity, parts in weighed.items()
            ),
            key=lambda x: (-x[0], x[1]),
        )
        drivers: list[str | None] = [*self._drivers(scored, weighed)] or [None]
        # the first of the highest: the strongest entity unless another gives a higher level
        return max(
            (self._scores_of(now, risk, d, scored, weighed, margin=margin) for d in drivers),
            key=lambda found: found.score_level,
        )

    def _drivers(
        self,
        scored: list[tuple[float, str]],
        weighed: dict[str, dict[str, tuple[float, bool]]],
    ) -> list[str]:
        """The entities whose Evidence may set the level: in this count, the strongest."""
        return [entity for _, entity in scored[:1]]

    def _corroborating(self, parts: dict[str, tuple[float, bool]]) -> int:
        """The independent parts behind an entity's Evidence."""
        least = self.config.corroboration.min_points
        return sum(1 for points, virtual in parts.values() if points >= least and not virtual)

    def _scores_of(
        self,
        now: datetime,
        risk: float,
        driver: str | None,
        scored: list[tuple[float, str]],
        weighed: dict[str, dict[str, tuple[float, bool]]],
        *,
        margin: bool,
    ) -> Scores:
        cfg = self.config
        evidence = 0.0
        corroborating = 0
        if driver is not None:
            own = next(x for x, entity in scored if entity == driver)
            others = sum(
                1 for x, e in scored if e != driver and x >= cfg.entities.min_entity_points
            )
            bonus = min(cfg.entities.bonus_max, cfg.entities.bonus_per_entity * others)
            evidence = min(100.0, own + bonus)
            # "The Evidence comes from two independent sources": the sources behind the
            # entity that drives it, not any two sources anywhere on the site.
            corroborating = self._corroborating(weighed[driver])
        if margin:  # the level the scores would give if they were 20 % higher
            factor = 1.0 / (1.0 - cfg.hysteresis.margin)
            risk, evidence = min(100.0, risk * factor), min(100.0, evidence * factor)
        rb = sum(1 for edge in cfg.bands.risk if risk >= edge)
        eb = sum(1 for edge in cfg.bands.evidence if evidence >= edge)
        matrix_level = cfg.matrix[eb][rb]
        level = matrix_level
        if level >= 4 and corroborating < cfg.corroboration.min_sources:
            level = 3
        if self._calibrating(now):
            level = min(level, cfg.population.cap)
        return Scores(risk, evidence, corroborating, rb, eb, matrix_level, level)

    def _evidence_parts(self, now: datetime) -> dict[str, dict[str, tuple[float, bool]]]:
        """What makes up the Evidence of each entity: per part, its points after the cap
        and whether it is virtual (never independent). In this count a part is a source."""
        st = self.state
        sums: dict[str, dict[str, tuple[float, int]]] = {}  # entity -> source -> (pts, V)
        for s in st.signals.values():
            if s.dimension != "risk":
                per = sums.setdefault(s.entity, {})
                total, strongest = per.get(s.source_id, (0.0, 0))
                per[s.source_id] = (total + s.decayed(now), max(strongest, s.severity))
        return {
            entity: {
                k: (self._capped(k, *v), k in st.sources and st.sources[k].virtual)
                for k, v in sorted(per.items())
            }
            for entity, per in sums.items()
        }

    def _trigger_floor(self) -> int:
        return max((t.effective() for t in self.state.triggers), default=1)

    # --- evaluation -------------------------------------------------------------------------------

    def _evaluate(self, now: datetime, inp: Input) -> list[Change]:
        changes: list[Change] = []
        changes.extend(self._evaluate_level(now, inp if isinstance(inp, EventDismissed) else None))
        changes.extend(self._evaluate_confidence(now))
        return changes

    def _evaluate_level(
        self, now: datetime, dismissed: EventDismissed | None = None
    ) -> list[Change]:
        st, cfg = self.state, self.config
        scores = self._scores(now, margin=False)
        floor = self._trigger_floor()
        target = max(scores.score_level, floor)
        held = max(self._scores(now, margin=True).score_level, floor)
        current = st.level
        new: int
        template: str
        if current is None:
            new, template = target, "level.first"
        elif target > current:
            new = target
            template = "level.rise.trigger" if floor >= target else "level.rise.score"
        elif current == 5:
            if not st.acknowledged or held >= 5:
                return []
            new, template = 4, "level.fall.acknowledged"
        elif dismissed is not None and target < current:
            # a person's decision that a cause was not real: no dwell (ADR 0030)
            new, template = target, "level.fall.dismissed"
        elif held < current:
            if st.below_since is None:
                st.below_since = now
            dwell = cfg.hysteresis.dwell[current]  # type: ignore[index]
            if (now - st.below_since).total_seconds() < dwell:
                return []
            new, template = current - 1, "level.fall.dwell"
        else:
            st.below_since = None
            return []
        if new == current:
            return []
        if new > (current or 0):
            st.below_since = None
        else:
            st.below_since = now if held < new else None
        if new == 5:
            st.latched = True
        acknowledged_by = st.acknowledged_by
        if (current or 0) == 5 and new < 5:
            st.latched = False
            st.acknowledged = False
            st.acknowledged_by = None
        st.level = new
        explanation = self._explanation(now, scores)
        return [
            LevelChanged(
                at=now,
                from_level=current,
                to_level=new,
                reason_template=template,
                reason_params={
                    "from": current,
                    "to": new,
                    "triggers": [t["id"] for t in explanation["triggers"]],
                    "cell": explanation["cell"],
                    **(
                        {
                            "category": dismissed.category,
                            "dismissed": len(dismissed.event_ids),
                            "by": dismissed.by,
                        }
                        if dismissed is not None and template == "level.fall.dismissed"
                        else {}
                    ),
                    **(
                        {"by": acknowledged_by}
                        if template == "level.fall.acknowledged" and acknowledged_by
                        else {}
                    ),
                },
                explanation=explanation,
            )
        ]

    def _evaluate_confidence(self, now: datetime) -> list[Change]:
        st = self.state
        active = {sid: s for sid, s in sorted(st.sources.items()) if s.active and not s.virtual}
        # A source not heard from since it was added (``pending``) has not had its chance to
        # speak yet: it does not count as silent until freshness marks it ``stale``, when
        # its window passes without a sign of life. With no source ``ok``, nothing is fresh.
        stale = [sid for sid, s in active.items() if s.status in ("stale", "error")]
        fresh = [sid for sid, s in active.items() if s.status == "ok"]
        if not fresh:
            new: Confidence = "unknown"
            template = "confidence.no_fresh_source"
        elif st.tick_late:
            new, template = "unknown", "confidence.engine_late"
        elif st.saturated_until is not None and now < st.saturated_until:
            new, template = "degraded", "confidence.correlation_saturated"
        elif stale:
            new, template = "degraded", "confidence.sources_stale"
        else:
            new, template = "ok", "confidence.all_fresh"
        if st.saturated_until is not None and now >= st.saturated_until:
            st.saturated_until, st.saturated_rules = None, []
        if new == st.confidence:
            return []
        previous, st.confidence = st.confidence, new
        return [
            ConfidenceChanged(
                at=now,
                from_state=previous,
                to_state=new,
                stale_source_ids=stale,
                reason_template=template,
                reason_params={
                    "stale": [active[s].name for s in stale],
                    "sources": len(active),
                    "saturated_rules": list(st.saturated_rules),
                },
            )
        ]

    def _capped(self, source_id: str, total: float, strongest: int) -> float:
        """ADR 0022 as amended: the cap scales with the strongest active signal, so any
        number of weak signals never weighs as much as one strong one."""
        src = self.state.sources.get(source_id)
        k = (src.cap if src else self.config.classes["generic"].cap) * strongest / 100.0
        return saturate(k, total)

    def _weights(self, now: datetime) -> dict[str, float]:
        """Per signal, the points it adds after its source's cap: the capped total of its
        source (on its entity, for Evidence) shared in proportion to its own points."""
        groups: dict[tuple[str, str, str], list[tuple[str, float, int]]] = {}
        for s in self.state.signals.values():
            entity = s.entity if s.dimension == "evidence" else ""
            groups.setdefault((s.dimension, entity, s.source_id), []).append(
                (s.event_id, s.decayed(now), s.severity)
            )
        weights: dict[str, float] = {}
        for (_, _, source_id), members in sorted(groups.items()):
            total = sum(points for _, points, _ in members)
            capped = self._capped(source_id, total, max(v for _, _, v in members))
            for event_id, points, _ in members:
                weights[event_id] = capped * points / total if total > 0 else 0.0
        return weights

    def _explanation(self, now: datetime, scores: Scores) -> dict[str, Any]:
        st, cfg = self.state, self.config
        causes = {t.ref for t in st.triggers if t.ref}
        weights = self._weights(now)

        def role(s: Signal) -> str:
            if s.entity_personal:
                return "actor"
            src = st.sources.get(s.source_id)
            return "source" if src and s.entity == f"source:{src.name}" else "target"

        ranked = sorted(
            (
                {
                    "signal": s.event_id,
                    "source": st.sources[s.source_id].name
                    if s.source_id in st.sources
                    else s.source_id,
                    "class": st.sources[s.source_id].klass
                    if s.source_id in st.sources
                    else "generic",
                    "dimension": s.dimension,
                    "entity": s.entity,
                    "entity_personal": s.entity_personal,
                    "entity_role": role(s),
                    "decayed": milli(s.decayed(now)),
                    "weight": milli(weights.get(s.event_id, 0.0)),
                    "cause": s.event_id in causes,
                }
                for s in st.signals.values()
            ),
            key=_contribution_order,
        )
        # A trigger's own event is always kept, however weak (it is the cause).
        contributions = [c for c in ranked if c["cause"]] + [c for c in ranked if not c["cause"]][
            :TOP_CONTRIBUTIONS
        ]
        triggers = [
            {
                "id": t.id,
                "min_level": t.min_level,
                "effective": t.effective(),
                "dimension": t.dimension,
                "ref": t.ref,
                "until": t.until.isoformat() if t.until else None,
            }
            for t in sorted(st.triggers, key=lambda t: (-t.effective(), t.id, t.ref))
        ]
        neutral = [f"credibility_default={cfg.credibility_default}"]
        neutral += [f"relevance.{k}={v}" for k, v in sorted(cfg.relevance.by_category.items())]
        neutral += [f"severity.{k}={v}" for k, v in sorted(cfg.severity_by_category.items())]
        return {
            "risk": milli(scores.risk),
            "evidence": milli(scores.evidence),
            "cell": [EVIDENCE_BANDS[scores.evidence_band], RISK_BANDS[scores.risk_band]],
            "matrix_level": scores.matrix_level,
            "score_level": scores.score_level,
            "corroborating_sources": scores.corroborating,
            "triggers": triggers,
            "contributions": contributions,
            "neutral_values": neutral,
            "calibrating": self._calibrating(now),
            "acknowledgement_pending": st.latched and not st.acknowledged,
            "config_version": cfg.version_hash,
        }
