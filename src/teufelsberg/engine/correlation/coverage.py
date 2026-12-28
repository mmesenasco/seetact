# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Which correlation rules the configured sources can feed.

A rule whose detections no active source can satisfy never fires. Silence is not
safety: such a rule is shown as waiting, with what it waits for, so a quiet rules
page is never read as a quiet network. The check is static and conservative: a
source "can" set a field when its source class matches and its plugin declares the
normalized attribute (``CollectorPlugin.normalized_attributes``); other fields
(category, actor, target) are assumed reachable by any source.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from teufelsberg.engine.correlation.rules import Rule, _parse_condition

ATTRIBUTE_PREFIX = "attributes."


@dataclass(frozen=True)
class Feeder:
    """What one active source can deliver."""

    source_class: str
    attributes: frozenset[str] | None  # None: any normalized attribute


@dataclass(frozen=True)
class Way:
    """One way to meet a detection: a source of one of these classes (any, when
    empty) that reports these attributes."""

    source_classes: tuple[str, ...]
    attributes: tuple[str, ...]


ANY = Way((), ())


@dataclass(frozen=True)
class Need:
    """A detection no active source can satisfy, and the ways it could be met."""

    detection: str
    ways: tuple[Way, ...]


def _values(value: Any) -> list[str]:
    return [str(v) for v in (value if isinstance(value, list) else [value])]


def _selection_feedable(selection: dict[str, Any], feeder: Feeder) -> bool:
    for key, value in selection.items():
        field, *modifiers = str(key).split("|")
        if field == "source_class" and not modifiers:
            ok = feeder.source_class in _values(value)
        elif field.startswith(ATTRIBUTE_PREFIX):
            name = field.removeprefix(ATTRIBUTE_PREFIX)
            ok = feeder.attributes is None or name in feeder.attributes
        else:
            ok = True  # category, actor, target: any source can report them
        if not ok:
            return False
    return True


def _selections(detection: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)}


def _feedable(name: str, detection: dict[str, Any], feeder: Feeder) -> bool:
    """Whether one event of this source could match: negations ask for nothing."""
    names = {
        k: (lambda ok: lambda _e: ok)(_selection_feedable(sel, feeder))
        for k, sel in _selections(detection).items()
    }
    matcher = _parse_condition(str(detection["condition"]), names, name, monotone=True)
    return matcher({})


def _ways_of(condition: str) -> list[frozenset[str]]:
    """The condition as alternatives, each the selections it needs together.

    Negated terms need nothing and drop out; the selection count per detection is
    small and bounded by the rule loader, so the expansion stays small.
    """
    tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
    pos = 0

    def take() -> str:
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def expr() -> list[frozenset[str]]:
        out = term()
        while peek() == "or":
            take()
            out = out + term()
        return out

    def term() -> list[frozenset[str]]:
        out = factor()
        while peek() == "and":
            take()
            right = factor()
            out = [a | b for a in out for b in right]
        return out

    def factor() -> list[frozenset[str]]:
        tok = take()
        if tok == "not":
            factor()
            return [frozenset()]
        if tok == "(":
            inner = expr()
            take()
            return inner
        return [frozenset({tok})]

    return expr()


def _way(selections: dict[str, dict[str, Any]], names: frozenset[str]) -> Way:
    classes: set[str] | None = None
    attributes: set[str] = set()
    for name in names:
        for key, value in selections[name].items():
            field, *modifiers = str(key).split("|")
            if field == "source_class" and not modifiers:
                allowed = set(_values(value))
                classes = allowed if classes is None else classes & allowed
            elif field.startswith(ATTRIBUTE_PREFIX):
                attributes.add(field.removeprefix(ATTRIBUTE_PREFIX))
    return Way(tuple(sorted(classes or ())), tuple(sorted(attributes)))


def _need(name: str, detection: dict[str, Any]) -> Need:
    selections = _selections(detection)
    ways: list[Way] = []
    for names in _ways_of(str(detection["condition"])):
        way = _way(selections, names)
        if way == ANY:
            return Need(name, (ANY,))  # one unconstrained way makes the others moot
        if way not in ways:
            ways.append(way)
    return Need(name, tuple(ways))


def rule_status(rule: Rule, feeders: Iterable[Feeder], library: Sequence[Rule] = ()) -> list[Need]:
    """The steps of ``rule`` no feeder can satisfy; empty when the rule can fire.

    A step that names another rule (a chain, ADR 0019) waits while that rule waits or
    is not loaded; such a need has no ways of its own.
    """
    pool = list(feeders)
    by_id = {r.id: r for r in library}
    detections: dict[str, Any] = rule.source.get("detections", {})
    out: list[Need] = []
    for name in rule.rules:
        if name in rule.chained:
            named = by_id.get(name)
            if named is None or rule_status(named, pool):
                out.append(Need(name, ()))
        elif not any(_feedable(name, detections[name], f) for f in pool):
            out.append(_need(name, detections[name]))
    return out


def requirements(rule: Rule) -> list[Need]:
    """What each step of ``rule`` asks of a source, whatever is configured."""
    detections: dict[str, Any] = rule.source.get("detections", {})
    return [
        Need(name, ()) if name in rule.chained else _need(name, detections[name])
        for name in rule.rules
    ]
