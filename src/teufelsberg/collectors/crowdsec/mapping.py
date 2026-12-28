# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CrowdSec alert → normalized event.

One CrowdSec alert becomes one event. CrowdSec already aggregates log lines
into an alert (a scenario "bucket"); that native counter is kept in
``attributes.native_count`` and never merged into Teufelsberg's own count.

The source address appears only in ``actor``: retention pseudonymizes that
field, so no other field may carry it (CrowdSec's ``message`` is dropped and
the alert context is redacted).
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.plugins.api import EventIn, redact_ips

MAX_DECISIONS = 10
MAX_EVENTS_READ = 100  # events per alert inspected for targets
MAX_TARGETS = 10
MAX_CONTEXT_KEYS = 8
MAX_CONTEXT_VALUES = 5
MAX_CONTEXT_CHARS = 120
_CONTEXT_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
# Keys whose values are addresses by definition (e.g. source_ip); never copied.
_ADDRESS_WORDS = frozenset({"ip", "ips", "range", "source", "addr", "address"})

# (substring of the scenario name, category, severity). First match wins.
SCENARIO_TABLE: tuple[tuple[str, str, int], ...] = (
    ("-bf", "authentication", 50),
    ("bruteforce", "authentication", 50),
    ("cve", "network", 70),
    ("exploit", "network", 70),
    ("probing", "network", 30),
    ("scan", "network", 30),
    ("crawl", "network", 20),
)
DEFAULT_CATEGORY, DEFAULT_SEVERITY = "network", 40


class _Source(BaseModel):
    model_config = ConfigDict(extra="ignore")
    scope: str = Field(min_length=1, max_length=40)
    value: str = Field(min_length=1, max_length=255)
    cn: str | None = Field(default=None, max_length=8)
    as_name: str | None = Field(default=None, max_length=255)
    as_number: str | None = Field(default=None, max_length=20)
    range: str | None = Field(default=None, max_length=64)


class _Decision(BaseModel):
    model_config = ConfigDict(extra="ignore")
    type: str = Field(max_length=40)
    duration: str | None = Field(default=None, max_length=40)
    origin: str | None = Field(default=None, max_length=40)


class _Meta(BaseModel):
    model_config = ConfigDict(extra="ignore")
    key: str = Field(max_length=64)
    value: str = Field(max_length=16384)


class _Event(BaseModel):
    model_config = ConfigDict(extra="ignore")
    meta: list[_Meta] | None = Field(default=None, max_length=64)


class Alert(BaseModel):
    """The subset of CrowdSec's ``models.Alert`` that Teufelsberg reads."""

    model_config = ConfigDict(extra="ignore")
    scenario: str = Field(min_length=1, max_length=200)
    scenario_version: str | None = Field(default=None, max_length=40)
    source: _Source
    events_count: int = Field(ge=0)
    start_at: datetime
    stop_at: datetime | None = None
    simulated: bool = False
    remediation: bool = False
    machine_id: str | None = Field(default=None, max_length=255)
    uuid: str | None = Field(default=None, max_length=64)
    decisions: list[_Decision] | None = None
    meta: list[_Meta] | None = Field(default=None, max_length=64)
    events: list[_Event] | None = None


def classify(scenario: str) -> tuple[str, int]:
    lowered = scenario.lower()
    for needle, category, severity in SCENARIO_TABLE:
        if needle in lowered:
            return category, severity
    return DEFAULT_CATEGORY, DEFAULT_SEVERITY


def _values(raw: str) -> list[str]:
    """Alert-context values are JSON-encoded lists of strings; anything else is one value."""
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = raw
    items = parsed if isinstance(parsed, list) else [parsed]
    return [str(v) for v in items]


def _context(alert: Alert) -> dict[str, list[str]]:
    context: dict[str, list[str]] = {}
    for m in alert.meta or []:
        key = m.key.lower()
        if len(context) >= MAX_CONTEXT_KEYS or not _CONTEXT_KEY.match(m.key):
            continue
        if key == "target_fqdn" or _ADDRESS_WORDS & set(key.split("_")):
            continue
        context[key] = [
            redact_ips(v)[:MAX_CONTEXT_CHARS] for v in _values(m.value)[:MAX_CONTEXT_VALUES]
        ]
    return context


def _targets(alert: Alert) -> list[str]:
    """Attacked services (``target_fqdn``), from the events or else the alert context.
    Values that are, or contain, an IP address are not services and are left out."""
    found: list[str] = []
    metas = [m for e in (alert.events or [])[:MAX_EVENTS_READ] for m in e.meta or []]
    if not any(m.key == "target_fqdn" for m in metas):
        metas = list(alert.meta or [])
    for m in metas:
        if m.key != "target_fqdn":
            continue
        for value in _values(m.value):
            value = redact_ips(value.strip())[:255]
            # A request to a bare address names no service, and the address is personal
            # data: "<ip>" would merge unrelated hosts into one fake entity.
            if value and "<ip>" not in value and value not in found:
                found.append(value)
    return sorted(found)[:MAX_TARGETS]


def to_event(alert: Alert) -> EventIn:
    category, severity = classify(alert.scenario)
    attributes: dict[str, Any] = {
        "scenario": alert.scenario,
        "scenario_version": alert.scenario_version,
        "native_count": alert.events_count,
        "scope": alert.source.scope,
        "simulated": alert.simulated,
        "remediation": alert.remediation,
        "decisions": [
            {"type": d.type, "duration": d.duration, "origin": d.origin}
            for d in (alert.decisions or [])[:MAX_DECISIONS]
        ],
        "country": alert.source.cn,
        "as_name": alert.source.as_name,
        "alert_uuid": alert.uuid,
        "detector": alert.machine_id,
    }
    targets = _targets(alert)
    if len(targets) > 1:
        attributes["targets"] = targets
    context = _context(alert)
    if context:
        attributes["context"] = context
    return EventIn(
        category=category,
        type=alert.scenario[:80],
        observed_at=alert.start_at,
        severity=severity,
        actor=alert.source.value,
        target=targets[0] if targets else None,
        attributes={k: v for k, v in attributes.items() if v is not None},
    )
