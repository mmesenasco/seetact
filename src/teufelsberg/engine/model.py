# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the engine consumes and what it produces (ADR 0022). No I/O here.

Every input carries ``at``, the engine time: ``received_at`` for events, the
moment of the transition for everything else. The runtime feeds inputs in arrival
order and records them in the engine input log, so a replay sees exactly the same
sequence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

Dimension = Literal["risk", "evidence"]
SourceStatus = Literal["ok", "pending", "stale", "error"]
Confidence = Literal["ok", "degraded", "unknown"]

# Event attributes the engines read (the normalized attributes of field catalogue v1);
# nothing else of an event reaches the engine or the correlation engine.
MODEL_ATTRIBUTES = (
    "outcome",
    "risk",
    "change",
    "sensor_state",
    "mfa",
    "user",
    "decoy_credential",
    "c2_connection",
    "ioc_match",
    "ioc_on",  # actor or peer: which side of the event an indicator feed lists
    "exposed",
    "attack_tactic",
    "cve",
    "known_exploited",  # set by the core: the CVE is known-exploited on the target's item
    "transfer_tool",  # a data-transfer tool (rclone, MEGA, WinSCP...) was started
    "target_unverified",  # the target was a host name the site does not recognise
    "kev_listed",  # the exposure check's CVE is on the KEV catalogue (ADR 0058)
    "actor_request",  # the alert is on a request of the actor, who opened the connection
    "blocked",  # set by the core from what the source said (outcome.py); absent: unknown
)


# Events that are context for the ones around them, never a reason for a level or a
# pattern: an IDS rule that matches on the sender's address alone (ADR 0022).
CONTEXT_TYPES = frozenset({"suricata.reputation"})

# --- inputs ----------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceUpdate:
    """A source exists, changed, or stopped being active (disabled or retired)."""

    at: datetime
    source_id: str
    name: str
    klass: str  # source class (``generic`` if the plugin declares none)
    active: bool = True
    dimension: Dimension | None = None  # overrides of the class defaults
    reliability: str | None = None
    critical: bool | None = None
    # A virtual source (correlation) is never a sensor: it does not count for
    # confidence nor as an independent source for corroboration.
    virtual: bool = False


@dataclass(frozen=True)
class EventSeen:
    at: datetime  # received_at
    event_id: str
    source_id: str
    category: str
    type: str
    severity: int
    actor: str | None = None
    actor_internal: bool = False
    target: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)  # only MODEL_ATTRIBUTES
    credibility: float | None = None  # declared by the source, 0-1
    # Where the asset is (ot, internal, unknown), fixed when the event was received so
    # a replay reads the zone it had (ADR 0019). None in inputs logged before zones.
    zone: str | None = None
    # The external address the event involved (ADR 0040). None in inputs logged before.
    peer: str | None = None
    # Correlation hits only: the events that formed the pattern. Never read by the
    # level engine; kept in the input log so an event can show the patterns it was in.
    members: tuple[str, ...] = ()
    # The machine the target is, by the one name it has whatever name a tool used (ADR
    # 0053), fixed when the event was received. None: the target is its own name.
    machine: str | None = None


@dataclass(frozen=True)
class EventRepeated:
    """Ingest dedup folded one more occurrence into an event already seen (its
    ``count`` grew). The level engine ignores it: dedup exists so that a repetition is
    not a new signal. The correlator counts it as one more match, so a burst folded by
    dedup still completes a count rule (ADR 0019)."""

    at: datetime  # the event's last_seen_at
    event_id: str  # the event's id
    occurrence: int  # 2 for the second occurrence, and so on
    source_id: str
    category: str
    type: str
    severity: int
    actor: str | None = None
    actor_internal: bool = False
    target: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    zone: str | None = None
    peer: str | None = None
    machine: str | None = None

    @classmethod
    def of(cls, ev: EventSeen, occurrence: int, at: datetime) -> EventRepeated:
        return cls(
            at=at,
            event_id=ev.event_id,
            occurrence=occurrence,
            source_id=ev.source_id,
            category=ev.category,
            type=ev.type,
            severity=ev.severity,
            actor=ev.actor,
            actor_internal=ev.actor_internal,
            target=ev.target,
            attributes=dict(ev.attributes),
            zone=ev.zone,
            peer=ev.peer,
            machine=ev.machine,
        )

    def seen(self) -> EventSeen:
        """The occurrence as the correlator sees it: an event with its own id."""
        return EventSeen(
            at=self.at,
            event_id=f"{self.event_id}{OCCURRENCE_MARK}{self.occurrence}",
            source_id=self.source_id,
            category=self.category,
            type=self.type,
            severity=self.severity,
            actor=self.actor,
            actor_internal=self.actor_internal,
            target=self.target,
            attributes=dict(self.attributes),
            zone=self.zone,
            peer=self.peer,
            machine=self.machine,
        )


OCCURRENCE_MARK = "#"


def event_id_of(match_id: str) -> str:
    """The event a correlation match comes from: an occurrence id without its number."""
    return match_id.split(OCCURRENCE_MARK, 1)[0]


@dataclass(frozen=True)
class CorrelationRefreshed:
    """A correlation pattern completed again within the window of its hit (ADR 0019):
    the hit's signal restarts its decay and its triggers are held longer. ``members``
    are the events of this repetition."""

    at: datetime
    event_id: str  # the hit's id
    type: str  # the rule id
    severity: int
    members: tuple[str, ...] = ()
    attack_tactic: str | None = None


@dataclass(frozen=True)
class EventEscalated:
    """Ingest dedup raised the severity of an event already seen."""

    at: datetime
    event_id: str
    severity: int


@dataclass(frozen=True)
class Freshness:
    at: datetime
    source_id: str
    status: SourceStatus


@dataclass(frozen=True)
class Tick:
    at: datetime


@dataclass(frozen=True)
class Acknowledge:
    """A person allows the descent from level 5 (scope admin, audited by the runtime)."""

    at: datetime
    by: str


DismissCategory = Literal["test", "false_positive", "authorized_activity"]


@dataclass(frozen=True)
class EventDismissed:
    """A person says events were not real (ADR 0030; scope admin, audited by the runtime).

    ``event_ids`` lists the dismissed events and the correlation hits formed with
    them; the runtime resolves the hits from the input log, so the engine only
    removes what it is given and replay stays exact.
    """

    at: datetime
    event_ids: tuple[str, ...]
    category: DismissCategory
    by: str


@dataclass(frozen=True)
class ExceptionAdded:
    """A person expects one actor's events of given types on one source (ADR 0038).

    Matching events produce no signal, trigger or correlation, except decoy
    credentials and late ATT&CK tactics. The same ``exception_id`` again is a
    renewal and replaces the previous terms. ``actor`` is an address, or a network
    for sources other than decoys (the API enforces this).
    """

    at: datetime
    exception_id: str
    source_id: str
    actor: str
    types: tuple[str, ...]
    until: datetime
    target: str | None = None


@dataclass(frozen=True)
class ExceptionRemoved:
    """A person removed an exception (ADR 0038)."""

    at: datetime
    exception_id: str


@dataclass(frozen=True)
class ExceptionExpired:
    """An exception reached its expiry (ADR 0038). The engine already ignores it from
    ``until`` on; the input records the moment the runtime noticed and audited it."""

    at: datetime
    exception_id: str


@dataclass(frozen=True)
class IncidentDeclared:
    at: datetime
    by: str


@dataclass(frozen=True)
class CorrelationSaturated:
    """A correlation rule hit its state bounds (ADR 0019): confidence degrades for a
    while, because the correlation may have missed something."""

    at: datetime
    rule_id: str


Input = (
    SourceUpdate
    | EventSeen
    | EventRepeated
    | EventEscalated
    | Freshness
    | Tick
    | Acknowledge
    | IncidentDeclared
    | CorrelationSaturated
    | EventDismissed
    | ExceptionAdded
    | ExceptionRemoved
    | ExceptionExpired
    | CorrelationRefreshed
)


# --- outputs ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignalAdded:
    at: datetime
    event_id: str
    source_id: str
    dimension: Dimension
    entity: str
    entity_personal: bool  # an actor address or name: the runtime stores a vault token
    score_milli: int  # V·F·C·R before decay
    half_life_s: int
    expires_at: datetime


@dataclass(frozen=True)
class SignalRefreshed:
    """A correlation hit repeated: same signal, decay restarted from ``at``."""

    at: datetime
    event_id: str
    expires_at: datetime


@dataclass(frozen=True)
class SignalExpired:
    at: datetime
    event_id: str


@dataclass(frozen=True)
class LevelChanged:
    at: datetime
    from_level: int | None
    to_level: int
    reason_template: str
    reason_params: dict[str, Any]
    explanation: dict[str, Any]


@dataclass(frozen=True)
class ConfidenceChanged:
    at: datetime
    from_state: Confidence | None
    to_state: Confidence
    stale_source_ids: list[str]
    reason_template: str
    reason_params: dict[str, Any]


Change = SignalAdded | SignalRefreshed | SignalExpired | LevelChanged | ConfidenceChanged
