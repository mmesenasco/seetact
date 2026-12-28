# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Field mappings offered to plugins (ADR 0014): JSON paths or parsed fields to events.

Used by the generic webhook and syslog collectors, and by any plugin that wants a
declarative mapping. Part of the plugin API: it imports nothing from the core
beyond ``teufelsberg.plugins.api``.

Mapping of the generic webhook collector: which JSON paths become which event fields.

Paths use a deliberately small syntax, with no JSONPath library (smaller attack
surface, no extra licence): dotted keys and list indexes, ``alerts[0].rule.name``.
The wildcard ``[*]`` is allowed only at the end of ``items``, which splits a batch
into one event per element. Keys are letters, digits, ``_`` and ``-``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from teufelsberg.i18n import N_
from teufelsberg.plugins.api import EventIn, redact_ips

_SEGMENT = r"[A-Za-z0-9_-]+(?:\[\d{1,4}\])*"
_PATH = re.compile(rf"^{_SEGMENT}(?:\.{_SEGMENT})*$")
_ITEMS = re.compile(rf"^(?:{_SEGMENT}(?:\.{_SEGMENT})*)?\[\*\]$")
_TOKEN = re.compile(r"([A-Za-z0-9_-]+)|\[(\d+)\]")
_TYPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,79}$")
_PREFIX = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,39})?$")
_ATTRIBUTE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
MAX_DEPTH = 12
MAX_ATTRIBUTES = 16
MAX_SEVERITY_MAP = 64
RESERVED_ATTRIBUTES = frozenset({"observed_at_source"})

Path = Annotated[str, Field(min_length=1, max_length=200)]
# The core categories (plugins.api.CORE_CATEGORIES); a test keeps the two in step.
Category = Literal["authentication", "network", "malware", "vulnerability", "honeypot", "system"]


def parse_path(path: str) -> list[str | int]:
    tokens: list[str | int] = []
    for key, index in _TOKEN.findall(path):
        tokens.append(int(index) if index else key)
    return tokens


def check_path(value: str) -> str:
    if not _PATH.match(value) or len(parse_path(value)) > MAX_DEPTH:
        raise ValueError("a path of dotted keys and [n] indexes, e.g. alert.rule[0].name")
    return value


class Field_(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: Path

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return check_path(value)


class TypeField(Field_):
    prefix: str = Field(default="", max_length=40)
    default: str = "unknown"

    @field_validator("prefix")
    @classmethod
    def _prefix(cls, value: str) -> str:
        if not _PREFIX.match(value):
            raise ValueError(
                "letters, digits and _ . : / @ - only, starting with a letter or digit"
            )
        return value

    @field_validator("default")
    @classmethod
    def _default(cls, value: str) -> str:
        if not _TYPE.match(value):
            raise ValueError("an event type: letters, digits and _ . : / @ - only")
        return value


class TimeField(Field_):
    format: Literal["iso8601", "epoch_s", "epoch_ms"] = "iso8601"


class SeverityField(BaseModel):
    """``map`` turns source values (``"high"``) into 0 to 100; a number without a map
    entry is used as is, clamped; anything else gets ``default``."""

    model_config = ConfigDict(extra="forbid")
    path: Path | None = None
    map: dict[str, Annotated[int, Field(ge=0, le=100)]] = Field(
        default_factory=dict, max_length=MAX_SEVERITY_MAP
    )
    default: int = Field(default=30, ge=0, le=100)

    @field_validator("path")
    @classmethod
    def _path(cls, value: str | None) -> str | None:
        return None if value is None else check_path(value)


class WebhookOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: str | None = Field(
        default=None,
        max_length=200,
        title=N_("Events path"),
        description=N_(
            "Where the events are when one message carries several, for example alerts[*]. "
            "Empty: each message is one event."
        ),
    )
    category: Category = Field(
        title=N_("Event category"),
        description=N_(
            "The kind of events this tool sends: it decides how they count towards the level."
        ),
    )
    type: TypeField
    actor: Field_ | None = None
    target: Field_ | None = None
    observed_at: TimeField | None = None
    severity: SeverityField = Field(default_factory=SeverityField)
    attributes: dict[str, Path] = Field(default_factory=dict, max_length=MAX_ATTRIBUTES)

    @field_validator("items")
    @classmethod
    def _items(cls, value: str | None) -> str | None:
        if value is not None and not _ITEMS.match(value):
            raise ValueError("a path ending in [*], e.g. alerts[*]")
        return value

    @field_validator("attributes")
    @classmethod
    def _attributes(cls, value: dict[str, str]) -> dict[str, str]:
        for name, path in value.items():
            if not _ATTRIBUTE.match(name) or name in RESERVED_ATTRIBUTES:
                raise ValueError("attribute names are snake_case (and not observed_at_source)")
            check_path(path)
        return value


def resolve(data: Any, tokens: list[str | int]) -> Any:
    """The value at ``tokens``, or None when any step is missing or of the wrong kind."""
    for token in tokens:
        if isinstance(token, int):
            if not isinstance(data, list) or token >= len(data):
                return None
            data = data[token]
        else:
            if not isinstance(data, dict):
                return None
            data = data.get(token)
    return data


def scalar(value: Any) -> str | int | float | bool | None:
    """Only plain values are mapped: objects and lists never reach an event."""
    if isinstance(value, bool | str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return None


MAX_ITEMS = 1000
MAX_TEXT = 255
MAX_ATTRIBUTE_TEXT = 256
# Unknown cadence: a day of silence makes the source stale unless configured otherwise.
DEFAULT_FRESHNESS_S = 24 * 3600
_EPOCH_MIN = datetime(1970, 1, 1, tzinfo=UTC).timestamp()
_EPOCH_MAX = datetime(2100, 1, 1, tzinfo=UTC).timestamp()
_TYPE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:/@-")


def _text(value: Any) -> str | None:
    v = scalar(value)
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _event_type(value: Any, prefix: str, default: str) -> str:
    text = _text(value) or ""
    cleaned = "".join(c if c in _TYPE_CHARS else "_" for c in text[:200]).strip("_.:/@-")
    if not cleaned:
        return default
    return (prefix + cleaned)[:80]


def _severity(value: Any, spec: Mapping[str, Any]) -> int:
    default: int = spec["default"]
    v = scalar(value)
    if v is None:
        return default
    table: Mapping[str, int] = spec["map"]
    key = _text(v) or ""
    if key in table:
        return table[key]
    lowered = {k.lower(): s for k, s in table.items()}
    if key.lower() in lowered:
        return lowered[key.lower()]
    if isinstance(v, int | float) and not isinstance(v, bool):
        return max(0, min(100, int(v)))
    return default


def _time(value: Any, fmt: str) -> datetime | None:
    v = scalar(value)
    if v is None or isinstance(v, bool):
        return None
    try:
        if fmt == "iso8601":
            if not isinstance(v, str) or len(v) > 64:
                return None
            parsed = datetime.fromisoformat(v)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        seconds = float(v) / (1000 if fmt == "epoch_ms" else 1)
    except (ValueError, OverflowError):
        return None
    if not _EPOCH_MIN <= seconds < _EPOCH_MAX:
        return None
    return datetime.fromtimestamp(seconds, tz=UTC)


def build_event(item: Mapping[str, Any], o: Mapping[str, Any], now: datetime) -> EventIn:
    """One event from one item (a JSON object or parsed fields), following a mapping."""

    def at(spec: Mapping[str, Any] | None) -> Any:
        return None if spec is None else resolve(item, parse_path(spec["path"]))

    type_spec = o["type"]
    attributes: dict[str, Any] = {}
    for name, path in o.get("attributes", {}).items():
        value = scalar(resolve(item, parse_path(path)))
        if isinstance(value, str):
            value = redact_ips(value[:MAX_ATTRIBUTE_TEXT])
        if value is not None:
            attributes[name] = value

    observed = now
    time_spec = o.get("observed_at")
    if time_spec is not None:
        raw = at(time_spec)
        parsed = _time(raw, time_spec["format"])
        if parsed is None:
            attributes["observed_at_source"] = "missing" if raw is None else "invalid"
        else:
            observed = parsed

    actor = _text(at(o.get("actor")))
    target = _text(at(o.get("target")))
    severity = o.get("severity") or {"path": None, "map": {}, "default": 30}
    return EventIn(
        category=o["category"],
        type=_event_type(at(type_spec), type_spec["prefix"], type_spec["default"]),
        observed_at=observed,
        severity=_severity(
            None if severity["path"] is None else resolve(item, parse_path(severity["path"])),
            severity,
        ),
        actor=actor.strip()[:MAX_TEXT] or None if actor else None,
        target=redact_ips(target.strip()[:MAX_TEXT]) or None if target else None,
        attributes=attributes,
    )
