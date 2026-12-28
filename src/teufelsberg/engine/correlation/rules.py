# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Correlation rules (ADR 0019): the restricted Sigma correlation subset.

A rule file holds its base detections and one correlation:

```yaml
schema_version: 1          # normalized-field catalogue the rule is written for
id: corr.example
title: ...
severity: 70               # V of the signal a hit produces
attack_tactic: discovery   # optional, MITRE ATT&CK
detections:
  probe:
    selection: {category: network}
    condition: selection
correlation:
  type: event_count        # event_count | value_count | temporal | temporal_ordered
  rules: [probe]
  group-by: [actor]
  timespan: 10m
  condition: {gte: 20}     # value_count also needs `field`
tests:                     # examples that must, and must not, fire the rule
  - name: ...
    expect: fire           # or no_fire
    events: [{after: 0s, category: network, actor: 203.0.113.7}]
```

Only normalized fields from the catalogue, the modifiers ``contains``,
``startswith``, ``endswith``, ``cidr``, ``gt``, ``gte``, ``lt``, ``lte`` and plain
equality (case-insensitive for text). No regular expressions (ReDoS). Anything
unsupported is refused at load, never ignored.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal

import yaml

from teufelsberg import yamlload
from teufelsberg.config import ConfigError, parse_duration

CorrelationType = Literal["event_count", "value_count", "temporal", "temporal_ordered"]
TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
MODIFIERS = frozenset({"contains", "startswith", "endswith", "cidr", "gt", "gte", "lt", "lte"})
MAX_TIMESPAN_S = 30 * 86400
DEFAULT_MAX_GROUPS = 10_000
DEFAULT_MAX_EVENTS = 1_000
MAX_STEPS = 10  # keeps the entries a sequence needs small (memory budget)
_ID = re.compile(r"^corr\.[a-z0-9_.-]{1,80}$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
# The field a rule's hit carries when it feeds a chain (ADR 0019): the id of that rule.
# Not in the catalogue: only a step that names a rule reads it.
HIT_RULE = "hit.rule"
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_]*)")

Event = Mapping[str, Any]  # flat normalized fields: "category", "attributes.outcome", ...
Matcher = Callable[[Event], bool]


# --- field catalogue -----------------------------------------------------------------------


@dataclass(frozen=True)
class Catalogue:
    version: int
    fields: dict[str, dict[str, Any]]

    def check(self, name: str, where: str) -> None:
        if name not in self.fields:
            raise ConfigError(f"{where}: unknown field {name!r} in field catalogue v{self.version}")


@cache
def load_catalogue(version: int) -> Catalogue:
    """The shipped catalogue of a version, read once per process (every rule checks it)."""
    try:
        text = files("teufelsberg.engine").joinpath(f"fields/v{version}.yaml").read_text("utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"schema_version: unknown field catalogue version {version}") from exc
    data = yamlload.safe_load(text)
    return Catalogue(int(data["version"]), dict(data["fields"]))


# --- detections ----------------------------------------------------------------------------


def _text(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    return str(value).lower()


def _compile_value(field: str, modifiers: list[str], expected: Any, where: str) -> Matcher:
    if not modifiers:
        if isinstance(expected, bool) or expected is None:
            return lambda e: e.get(field) is expected or e.get(field) == expected
        if isinstance(expected, int | float):
            return lambda e: (
                isinstance(e.get(field), int | float)
                and not isinstance(e.get(field), bool)
                and e.get(field) == expected
            )
        want = str(expected).lower()
        return lambda e: _text(e.get(field)) == want
    (mod,) = modifiers
    if mod in ("contains", "startswith", "endswith"):
        if not isinstance(expected, str):
            raise ConfigError(f"{where}: |{mod} needs text")
        want = expected.lower()
        if mod == "contains":
            return lambda e: (t := _text(e.get(field))) is not None and want in t
        if mod == "startswith":
            return lambda e: (t := _text(e.get(field))) is not None and t.startswith(want)
        return lambda e: (t := _text(e.get(field))) is not None and t.endswith(want)
    if mod == "cidr":
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
        except ValueError as exc:
            raise ConfigError(f"{where}: |cidr needs a network, got {expected!r}") from exc

        def in_net(e: Event) -> bool:
            try:
                return ipaddress.ip_address(str(e.get(field))) in net
            except ValueError:
                return False

        return in_net
    if not isinstance(expected, int | float) or isinstance(expected, bool):
        raise ConfigError(f"{where}: |{mod} needs a number")
    ops: dict[str, Callable[[float, float], bool]] = {
        "gt": lambda a, b: a > b,
        "gte": lambda a, b: a >= b,
        "lt": lambda a, b: a < b,
        "lte": lambda a, b: a <= b,
    }
    op = ops[mod]
    return lambda e: (
        isinstance(v := e.get(field), int | float) and not isinstance(v, bool) and op(v, expected)
    )


def _any_of(alternatives: list[Matcher]) -> Matcher:
    return lambda e: any(a(e) for a in alternatives)


def _compile_selection(sel: Any, cat: Catalogue, where: str) -> Matcher:
    if not isinstance(sel, dict) or not sel:
        raise ConfigError(f"{where}: a selection is a non-empty map of field: value")
    parts: list[Matcher] = []
    for key, value in sel.items():
        field, *modifiers = str(key).split("|")
        cat.check(field, where)
        bad = [m for m in modifiers if m not in MODIFIERS]
        if bad:
            hint = " (regular expressions are not supported)" if "re" in bad else ""
            raise ConfigError(f"{where}: unsupported modifier |{bad[0]}{hint}")
        if len(modifiers) > 1:
            raise ConfigError(f"{where}: one modifier per field")
        values = value if isinstance(value, list) else [value]
        if not values or len(values) > 200:
            raise ConfigError(f"{where}: {field}: between 1 and 200 values")
        alternatives = [_compile_value(field, modifiers, v, f"{where}.{field}") for v in values]
        parts.append(_any_of(alternatives))
    return lambda e: all(p(e) for p in parts)


def _parse_condition(
    text: str, names: dict[str, Matcher], where: str, *, monotone: bool = False
) -> Matcher:
    """``sel and not (a or b)``: and/or/not and parentheses over selection names.

    ``monotone`` reads ``not x`` as always true: for asking whether some event could
    match at all, where a negation only excludes and never requires anything.
    """
    tokens: list[str] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            if text[pos:].strip():
                raise ConfigError(f"{where}: cannot parse condition {text!r}")
            break
        tokens.append(m.group(1))
        pos = m.end()
    i = 0

    def peek() -> str | None:
        return tokens[i] if i < len(tokens) else None

    def take() -> str:
        nonlocal i
        if i >= len(tokens):
            raise ConfigError(f"{where}: incomplete condition {text!r}")
        i += 1
        return tokens[i - 1]

    def expr() -> Matcher:
        left = term()
        while peek() == "or":
            take()
            right = term()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def term() -> Matcher:
        left = factor()
        while peek() == "and":
            take()
            right = factor()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def factor() -> Matcher:
        tok = take()
        if tok == "not":
            inner = factor()
            return (lambda e: True) if monotone else (lambda e: not inner(e))
        if tok == "(":
            inner = expr()
            if take() != ")":
                raise ConfigError(f"{where}: unbalanced parentheses in {text!r}")
            return inner
        if tok in names:
            return names[tok]
        raise ConfigError(f"{where}: unknown selection {tok!r} in condition")

    result = expr()
    if i != len(tokens):
        raise ConfigError(f"{where}: unexpected {tokens[i]!r} in condition")
    return result


def compile_detection(detection: Any, cat: Catalogue, where: str) -> Matcher:
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ConfigError(f"{where}: a detection needs selections and a condition")
    names = {
        k: _compile_selection(v, cat, f"{where}.{k}")
        for k, v in detection.items()
        if k != "condition"
    }
    for k in names:
        if not _NAME.match(k) or k in ("and", "or", "not"):
            raise ConfigError(f"{where}: invalid selection name {k!r}")
    if not isinstance(detection["condition"], str):
        raise ConfigError(f"{where}: condition must be text")
    return _parse_condition(detection["condition"], names, where)


# --- rules ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleTest:
    name: str
    expect: Literal["fire", "no_fire"]
    events: list[dict[str, Any]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    schema_version: int
    severity: int
    attack_tactic: str | None
    type: CorrelationType
    detections: dict[str, Matcher]
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    timespan_s: int
    gte: int
    field: str | None
    max_groups: int
    max_events: int
    tests: tuple[RuleTest, ...]
    source: dict[str, Any]  # the document as loaded, for export
    chained: tuple[str, ...] = ()  # steps that name another rule: its hits match them


ALLOWED_KEYS = {
    "schema_version",
    "id",
    "title",
    "description",
    "severity",
    "attack_tactic",
    "detections",
    "correlation",
    "tests",
    "author",
    "references",
    "max_groups",
    "max_events_per_group",
}
CORRELATION_KEYS = {"type", "rules", "group-by", "timespan", "condition"}


def parse_rule(doc: Any, origin: str = "rule") -> Rule:
    if not isinstance(doc, dict):
        raise ConfigError(f"{origin}: a rule is a map")
    unknown = sorted(set(doc) - ALLOWED_KEYS)
    if unknown:
        raise ConfigError(f"{origin}: unknown key {unknown[0]!r}")
    rid = doc.get("id")
    where = f"{origin} ({rid})" if rid else origin
    if not isinstance(rid, str) or not _ID.match(rid):
        raise ConfigError(f"{where}: id must look like corr.name")
    version = doc.get("schema_version")
    if not isinstance(version, int):
        raise ConfigError(f"{where}: schema_version is required (field catalogue version)")
    cat = load_catalogue(version)
    severity = doc.get("severity", 60)
    if not isinstance(severity, int) or not 0 <= severity <= 100:
        raise ConfigError(f"{where}: severity must be 0-100")
    tactic = doc.get("attack_tactic")
    if tactic is not None and not (
        isinstance(tactic, str) and _NAME.match(tactic.replace("-", "_"))
    ):
        raise ConfigError(f"{where}: attack_tactic is a kebab-case ATT&CK tactic")
    dets = doc.get("detections")
    if not isinstance(dets, dict) or not dets:
        raise ConfigError(f"{where}: detections are required")
    detections = {}
    for name, det in dets.items():
        if not _NAME.match(str(name)):
            raise ConfigError(f"{where}: invalid detection name {name!r}")
        detections[str(name)] = compile_detection(det, cat, f"{where}.detections.{name}")
    corr = doc.get("correlation")
    if not isinstance(corr, dict):
        raise ConfigError(f"{where}: correlation is required")
    unknown = sorted(set(corr) - CORRELATION_KEYS)
    if unknown:
        raise ConfigError(f"{where}: correlation: unsupported key {unknown[0]!r}")
    ctype = corr.get("type")
    if ctype not in TYPES:
        raise ConfigError(f"{where}: correlation.type must be one of {', '.join(TYPES)}")
    rules = corr.get("rules")
    if not isinstance(rules, list) or not rules or any(not isinstance(r, str) for r in rules):
        raise ConfigError(f"{where}: correlation.rules must name detections of this rule")
    chained = tuple(r for r in rules if r.startswith("corr."))
    for r in rules:
        if r in chained:
            if not _ID.match(r):
                raise ConfigError(f"{where}: correlation.rules: {r!r} is not a rule id")
            detections[r] = (lambda ref: lambda e: e.get(HIT_RULE) == ref)(r)
        elif r not in detections:
            raise ConfigError(f"{where}: correlation.rules must name detections of this rule")
    if len(set(rules)) != len(rules):
        raise ConfigError(f"{where}: correlation.rules names a step twice")
    if len(rules) > MAX_STEPS:
        raise ConfigError(f"{where}: correlation.rules: at most {MAX_STEPS} steps")
    if ctype in ("temporal", "temporal_ordered") and len(rules) < 2:
        raise ConfigError(f"{where}: {ctype} needs at least two rules")
    if ctype in ("event_count", "value_count") and len(rules) != 1:
        raise ConfigError(f"{where}: {ctype} counts one rule")
    group_by = corr.get("group-by") or []
    if not isinstance(group_by, list) or not group_by or len(group_by) > 4:
        raise ConfigError(f"{where}: group-by needs 1 to 4 fields")
    for g in group_by:
        cat.check(str(g), f"{where}.group-by")
    try:
        span = parse_duration(corr.get("timespan", ""))
    except ValueError as exc:
        raise ConfigError(f"{where}: timespan: {exc}") from exc
    if not 1 <= span <= MAX_TIMESPAN_S:
        raise ConfigError(f"{where}: timespan must be between 1 s and 30 days")
    cond = corr.get("condition") or {}
    gte, field = 1, None
    if ctype in ("event_count", "value_count"):
        if not isinstance(cond, dict) or set(cond) - {"gte", "field"} or "gte" not in cond:
            raise ConfigError(f"{where}: condition is {{gte: N}} (value_count also field)")
        gte = cond["gte"]
        if not isinstance(gte, int) or not 1 <= gte <= DEFAULT_MAX_EVENTS:
            raise ConfigError(f"{where}: condition.gte must be 1-{DEFAULT_MAX_EVENTS}")
        if ctype == "value_count":
            field = cond.get("field")
            if not isinstance(field, str):
                raise ConfigError(f"{where}: value_count needs condition.field")
            cat.check(field, f"{where}.condition")
        elif "field" in cond:
            raise ConfigError(f"{where}: event_count has no field")
    elif cond:
        raise ConfigError(f"{where}: {ctype} takes no condition")
    max_groups = doc.get("max_groups", DEFAULT_MAX_GROUPS)
    max_events = doc.get("max_events_per_group", DEFAULT_MAX_EVENTS)
    for name, v in (("max_groups", max_groups), ("max_events_per_group", max_events)):
        if not isinstance(v, int) or not 1 <= v <= 100_000:
            raise ConfigError(f"{where}: {name} must be 1-100000")
    tests = []
    for t in doc.get("tests") or []:
        if not isinstance(t, dict) or t.get("expect") not in ("fire", "no_fire"):
            raise ConfigError(f"{where}: each test needs expect: fire or no_fire")
        events = t.get("events")
        if not isinstance(events, list) or not events:
            raise ConfigError(f"{where}: test {t.get('name')!r} needs events")
        for ev in events:
            for key in ev:
                if key not in ("after", "repeat", "every"):
                    cat.check(key, f"{where}.tests")
        tests.append(RuleTest(str(t.get("name", "")), t["expect"], events))
    return Rule(
        id=rid,
        title=str(doc.get("title") or rid),
        schema_version=version,
        severity=severity,
        attack_tactic=tactic,
        type=ctype,
        detections=detections,
        rules=tuple(rules),
        group_by=tuple(str(g) for g in group_by),
        timespan_s=span,
        gte=gte,
        field=field,
        max_groups=max_groups,
        max_events=max_events,
        tests=tuple(tests),
        source=doc,
        chained=chained,
    )


def check_chains(rules: list[Rule]) -> None:
    """The guards of chains (ADR 0019): every named rule is loaded, a chain names base
    rules only (depth 1) and never itself, groups by fields the named rule groups by,
    and no rule is part of a cycle. Each failure is one line."""
    by_id = {r.id: r for r in rules}
    for rule in rules:
        for ref in rule.chained:
            if ref == rule.id:
                raise ConfigError(f"{rule.id}: names itself in correlation.rules")
            named = by_id.get(ref)
            if named is None:
                raise ConfigError(f"{rule.id}: names {ref}, which is not loaded")
            if named.chained:
                raise ConfigError(
                    f"{rule.id}: names {ref}, which is itself built on other rules "
                    "(chains are one level deep)"
                )
            for g in rule.group_by:
                if g not in named.group_by:
                    raise ConfigError(f"{rule.id}: groups by {g}, which {ref} does not group by")
    # unreachable with depth 1; kept for when the depth is raised
    state: dict[str, int] = {}

    def visit(rid: str, path: list[str]) -> None:
        if state.get(rid) == 1:
            raise ConfigError(f"{rid}: part of a cycle: {' -> '.join([*path, rid])}")
        if state.get(rid) == 2 or rid not in by_id:
            return
        state[rid] = 1
        for ref in by_id[rid].chained:
            visit(ref, [*path, rid])
        state[rid] = 2

    for r in rules:
        visit(r.id, [])


def load_rules(directory: Path | None = None) -> list[Rule]:
    """The shipped library, or every ``*.yaml`` in ``directory``. Ids are unique."""
    if directory is None:
        root = files("teufelsberg.engine").joinpath("rules")
        texts = [
            (p.name, p.read_text("utf-8"))
            for p in sorted(root.iterdir(), key=lambda p: p.name)
            if p.name.endswith(".yaml")
        ]
    else:
        texts = [(p.name, p.read_text("utf-8")) for p in sorted(directory.glob("*.yaml"))]
    rules: list[Rule] = []
    for name, text in texts:
        try:
            doc = yamlload.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError(f"{name}: not valid YAML ({type(exc).__name__})") from exc
        rules.append(parse_rule(doc, name))
    ids = [r.id for r in rules]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ConfigError(f"correlation rules: duplicate id {dupes[0]}")
    check_chains(rules)
    return rules
