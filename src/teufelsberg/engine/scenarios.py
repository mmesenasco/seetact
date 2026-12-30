# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic multi-source scenarios.

A scenario describes sources by class, background noise and a timeline of steps,
and what the level should do. It runs through the same pipeline as the service
(level engine + correlation, no I/O), so it serves three purposes: tests of the
rules and the model, examples in the documentation, and a tuning bench for shadow
mode.

```yaml
name: vpn_bruteforce_compromise
seed: 7
duration: 12h
sources: {vpn: firewall, edge: edge-detection}
background:
  - {source: edge, every: 30m, jitter: 0.5,
     event: {category: network, type: scan, severity: 20, actor: "random:external", target: web}}
steps:
  - {after: 2h, source: vpn, repeat: 30, every: 10s,
     event: {category: authentication, type: vpn.login, attributes.outcome: failure,
             actor: 198.51.100.66, target: vpn}}
  - {after: 2h10m, freshness: {source: edge, status: stale}}
expect:
  max_level: 4
  levels: [{after: 2h6m, min: 3}]
  correlations: [corr.access_after_probing]
```

Addresses come from documentation ranges only: ``random:external`` picks from
203.0.113.0/24, ``random:internal`` from 192.0.2.0/24, with the scenario's seed.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import Any

from teufelsberg import yamlload
from teufelsberg.config import ConfigError
from teufelsberg.engine.config import EngineConfig, parse_engine_config
from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.rules import Rule, load_catalogue
from teufelsberg.engine.model import (
    MODEL_ATTRIBUTES,
    Acknowledge,
    ConfidenceChanged,
    EventDismissed,
    EventSeen,
    ExceptionAdded,
    ExceptionRemoved,
    Freshness,
    IncidentDeclared,
    Input,
    LevelChanged,
    SourceUpdate,
    Tick,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Applied, Pipeline

T0 = datetime(2026, 1, 5, 8, tzinfo=UTC)  # a Monday morning
CALIBRATED_SINCE = timedelta(days=4)
MAX_DURATION_S = 31 * 86400
MAX_EVENTS = 200_000
STATUSES = ("ok", "pending", "stale", "error")
_PART = re.compile(r"(\d+)([smhd])")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: Any) -> int:
    """Seconds from 90, "15m" or a compound "2h10m" (scenario offsets)."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    parts = _PART.findall(text)
    if not parts or "".join(n + u for n, u in parts) != text:
        raise ValueError(f"invalid duration {value!r} (use e.g. 90, 15m, 2h10m)")
    return sum(int(n) * _UNIT[u] for n, u in parts)


@dataclass
class Timeline:
    """What happened when a scenario ran."""

    start: datetime
    end: datetime
    levels: list[tuple[datetime, int]] = field(default_factory=list)  # changes
    confidences: list[tuple[datetime, str]] = field(default_factory=list)
    correlations: list[tuple[datetime, str]] = field(default_factory=list)
    final_level: int = 1
    final_confidence: str = "unknown"

    def level_at(self, at: datetime) -> int:
        level = 1
        for when, value in self.levels:
            if when > at:
                break
            level = value
        return level

    def share_at_or_below(self, level: int) -> float:
        """Fraction of the scenario's duration spent at ``level`` or below."""
        total = (self.end - self.start).total_seconds()
        below, current, since = 0.0, self.level_at(self.start), self.start
        for when, value in [(w, v) for w, v in self.levels if w > self.start] + [(self.end, 0)]:
            if current <= level:
                below += (min(when, self.end) - since).total_seconds()
            current, since = value, when
        return below / total if total else 1.0


@dataclass
class Scenario:
    name: str
    description: str
    seed: int
    duration_s: int
    tick_s: int
    calibrated: bool
    sources: dict[str, str]
    background: list[dict[str, Any]]
    steps: list[dict[str, Any]]
    expect: dict[str, Any]
    config_overrides: dict[str, Any]
    # The model does not meet this scenario yet: the bench shows it until a
    # calibration fixes it (then the test asks for the marker to be removed).
    known_gap: str | None = None
    # Episodes ``seetact ai eval`` triages, each with the hypotheses it accepts (ADR 0047):
    # {actor, at (the moment, from the start), expect: [hypothesis, ...]}, and for
    # ``--role response`` (ADR 0072) ``expect_actions``: the actions that answer the
    # episode, ``[]`` when nothing should be done (harmless episodes default to ``[]``).
    triage: list[dict[str, Any]] = field(default_factory=list)
    # What the site runs, for ``seetact ai eval`` only (the engine never reads the
    # inventory): {vendor, product, cves: [the CVEs a catalogue matched to it]}.
    inventory: list[dict[str, Any]] | None = None
    # ``triage`` is present, if only as ``[]`` with the reason nothing is triaged: every
    # shipped scenario says what to expect of a triage
    labelled: bool = False
    # For ``seetact ai eval --role investigation`` only (ADR 0060, point 8), what the
    # checks read and the engine never does: older events, {days_ago (1-90), source,
    # category, type, actor, target, outcome, count, ...}, and the site's devices,
    # {ip, hostname, name, exposed, criticality}.
    history: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    # For ``seetact ai eval`` only (ADR 0070): an address's network as the triage input
    # carries it, {address: {asn, organisation, research_scanner, proxy}}.
    network: dict[str, dict[str, Any]] = field(default_factory=dict)
    # For ``seetact ai eval`` only: the site has indicator lists, and they are current
    lists: bool = False
    # For ``seetact ai eval --role verify`` only (ADR 0071, point 5): a look after an
    # action, {actor (the target), action_at, check_at, expect: fixed, still_present or
    # cannot_confirm}; the window runs from the action to the check.
    verify: list[dict[str, Any]] = field(default_factory=list)


def parse_scenario(doc: Any, origin: str = "scenario") -> Scenario:
    if not isinstance(doc, dict):
        raise ConfigError(f"{origin}: a scenario is a map")
    allowed = {
        "known_gap",
        "name",
        "description",
        "seed",
        "duration",
        "tick",
        "calibrated",
        "sources",
        "background",
        "steps",
        "expect",
        "config",
        "triage",
        "inventory",
        "history",
        "assets",
        "network",
        "lists",
        "verify",
    }
    unknown = sorted(set(doc) - allowed)
    if unknown:
        raise ConfigError(f"{origin}: unknown key {unknown[0]!r}")
    try:
        duration = parse_duration(doc.get("duration", "24h"))
        tick = parse_duration(doc.get("tick", "1m"))
    except ValueError as exc:
        raise ConfigError(f"{origin}: {exc}") from exc
    if not 60 <= duration <= MAX_DURATION_S or not 10 <= tick <= 300:
        raise ConfigError(f"{origin}: duration 1m-31d, tick 10s-5m")
    sources = doc.get("sources") or {}
    if not isinstance(sources, dict) or not sources:
        raise ConfigError(f"{origin}: sources (name: class) are required")
    catalogue = load_catalogue(1)
    for part in ("background", "steps"):
        for item in doc.get(part) or []:
            ev = item.get("event")
            if ev is not None:
                for key in ev:
                    catalogue.check(key, f"{origin}.{part}")
            src = item.get("source") or (item.get("freshness") or {}).get("source")
            if src is not None and src not in sources:
                raise ConfigError(f"{origin}.{part}: unknown source {src!r}")
    triage = _triage_cases(doc.get("triage"), origin)
    return Scenario(
        name=str(doc.get("name", origin)),
        description=" ".join(str(doc.get("description", "")).split()),
        seed=int(doc.get("seed", 1)),
        duration_s=duration,
        tick_s=tick,
        calibrated=bool(doc.get("calibrated", True)),
        sources={str(k): str(v) for k, v in sources.items()},
        background=list(doc.get("background") or []),
        steps=list(doc.get("steps") or []),
        expect=dict(doc.get("expect") or {}),
        config_overrides=dict(doc.get("config") or {}),
        known_gap=" ".join(str(doc["known_gap"]).split()) if doc.get("known_gap") else None,
        triage=triage,
        inventory=_inventory(doc.get("inventory"), origin) if "inventory" in doc else None,
        labelled="triage" in doc,
        history=_history(doc.get("history"), sources, origin),
        assets=_assets(doc.get("assets"), origin),
        network=_network(doc.get("network"), origin),
        lists=doc.get("lists") is True,
        verify=_verify_cases(doc.get("verify"), origin),
    )


NETWORK_KEYS = frozenset({"asn", "organisation", "research_scanner", "proxy"})


def _network(value: Any, origin: str) -> dict[str, dict[str, Any]]:
    """A scenario's network facts by address (ADR 0070): what the triage input says."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{origin}: network maps an address to its facts")
    out: dict[str, dict[str, Any]] = {}
    for address, facts in value.items():
        if not isinstance(facts, dict) or set(facts) - NETWORK_KEYS:
            raise ConfigError(f"{origin}: network facts are {', '.join(sorted(NETWORK_KEYS))}")
        out[str(address)] = dict(facts)
    return out


_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _inventory(value: Any, origin: str) -> list[dict[str, Any]]:
    """A scenario's products: vendor, product and the CVEs a catalogue matched."""
    if not isinstance(value, list):
        raise ConfigError(f"{origin}: inventory is a list of products")
    out = []
    for item in value:
        if (
            not isinstance(item, dict)
            or not {"vendor", "product"} <= set(item)
            or set(item) - INVENTORY_KEYS
        ):
            raise ConfigError(f"{origin}: an inventory product has vendor, product and cves")
        vendor, product = str(item["vendor"]).strip(), str(item["product"]).strip()
        cves = item.get("cves") or []
        if (
            not vendor
            or not product
            or not isinstance(cves, list)
            or not all(isinstance(c, str) and _CVE.match(c) for c in cves)
        ):
            raise ConfigError(f"{origin}: inventory vendor, product and cves (CVE ids)")
        entry: dict[str, Any] = {"vendor": vendor, "product": product, "cves": list(cves)}
        for key in ("addresses", "hostnames"):
            if key in item:
                if not isinstance(item[key], list):
                    raise ConfigError(f"{origin}: inventory {key} is a list")
                entry[key] = [str(x) for x in item[key]]
        if "version" in item:
            entry["version"] = str(item["version"])
        if "exposed" in item:
            entry["exposed"] = bool(item["exposed"])
        out.append(entry)
    return out


INVENTORY_KEYS = {"vendor", "product", "cves", "version", "addresses", "hostnames", "exposed"}
HISTORY_KEYS = {
    "days_ago",
    "source",
    "category",
    "type",
    "severity",
    "actor",
    "actor_internal",
    "target",
    "peer",
    "outcome",
    "count",
}
ASSET_KEYS = {"ip", "hostname", "name", "exposed", "criticality"}


def _history(value: Any, sources: dict[str, Any], origin: str) -> list[dict[str, Any]]:
    """Older events only the investigation's checks read, 1 to 90 days back."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{origin}: history is a list of events")
    out = []
    for item in value:
        if (
            not isinstance(item, dict)
            or not {"days_ago", "source", "category", "type"} <= set(item)
            or set(item) - HISTORY_KEYS
        ):
            raise ConfigError(f"{origin}: a history event has days_ago, source, category, type")
        days = item["days_ago"]
        if not isinstance(days, int) or not 1 <= days <= 90:
            raise ConfigError(f"{origin}: history days_ago is 1-90")
        if item["source"] not in sources:
            raise ConfigError(f"{origin}.history: unknown source {item['source']!r}")
        count = item.get("count", 1)
        if not isinstance(count, int) or not 1 <= count <= 10_000:
            raise ConfigError(f"{origin}: history count is 1-10000")
        out.append(dict(item))
    return out


def _assets(value: Any, origin: str) -> list[dict[str, Any]]:
    """The site's devices the asset check reads."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{origin}: assets is a list of devices")
    out = []
    for item in value:
        if (
            not isinstance(item, dict)
            or not ({"ip", "hostname"} & set(item))
            or set(item) - ASSET_KEYS
        ):
            raise ConfigError(
                f"{origin}: a device has ip or hostname, and name, exposed, criticality"
            )
        out.append(dict(item))
    return out


def _triage_cases(value: Any, origin: str) -> list[dict[str, Any]]:
    """The labelled episodes of a scenario for ``seetact ai eval``; the hypotheses
    themselves are checked by the evaluation, which knows them."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{origin}: triage is a list of cases")
    out = []
    for item in value:
        if (
            not isinstance(item, dict)
            or not {"actor", "at", "expect"} <= set(item)
            or set(item) - {"actor", "at", "expect", "checks", "expect_actions"}
        ):
            raise ConfigError(
                f"{origin}: a triage case has actor, at, expect (and checks, expect_actions)"
            )
        wanted = item.get("expect_actions")
        if wanted is not None and (
            not isinstance(wanted, list) or not all(isinstance(x, str) for x in wanted)
        ):
            raise ConfigError(f"{origin}: triage expect_actions is a list of action ids")
        checks = item.get("checks", [])
        if not isinstance(checks, list) or not all(isinstance(x, str) for x in checks):
            raise ConfigError(f"{origin}: triage checks is a list of check names")
        expect = item["expect"]
        if (
            not isinstance(expect, list)
            or not expect
            or not all(isinstance(x, str) for x in expect)
        ):
            raise ConfigError(f"{origin}: triage expect is a list of hypotheses")
        try:
            at = parse_duration(item["at"])
        except ValueError as exc:
            raise ConfigError(f"{origin}: triage at: {exc}") from exc
        out.append(
            {
                "actor": str(item["actor"]),
                "at_s": at,
                "expect": tuple(expect),
                # the investigation's checks that should change the reading
                "checks": tuple(checks),
                # the actions that answer it (None: not labelled)
                "expect_actions": tuple(wanted) if wanted is not None else None,
            }
        )
    return out


VERDICTS = ("fixed", "still_present", "cannot_confirm")


def _verify_cases(value: Any, origin: str) -> list[dict[str, Any]]:
    """The looks after an action that ``seetact ai eval --role verify`` scores."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{origin}: verify is a list of cases")
    out = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"actor", "action_at", "check_at", "expect"}:
            raise ConfigError(f"{origin}: a verify case has actor, action_at, check_at, expect")
        if item["expect"] not in VERDICTS:
            raise ConfigError(f"{origin}: verify expect is one of {', '.join(VERDICTS)}")
        try:
            action_at = parse_duration(item["action_at"])
            check_at = parse_duration(item["check_at"])
        except ValueError as exc:
            raise ConfigError(f"{origin}: verify: {exc}") from exc
        if check_at <= action_at:
            raise ConfigError(f"{origin}: verify check_at comes after action_at")
        out.append(
            {
                "actor": str(item["actor"]),
                "action_at_s": action_at,
                "check_at_s": check_at,
                "expect": str(item["expect"]),
            }
        )
    return out


def scenario_inputs(scenario: Scenario) -> list[Input]:
    """The engine inputs a scenario produces, in arrival order."""
    return _Builder(scenario).inputs()


def load_scenarios(directory: Path | None = None) -> list[Scenario]:
    if directory is None:
        root = files("teufelsberg.engine").joinpath("scenarios")
        texts = [
            (p.name, p.read_text("utf-8"))
            for p in sorted(root.iterdir(), key=lambda p: p.name)
            if p.name.endswith(".yaml")
        ]
    else:
        texts = [(p.name, p.read_text("utf-8")) for p in sorted(directory.glob("*.yaml"))]
    return [parse_scenario(yamlload.safe_load(text), name) for name, text in texts]


# --- building inputs -------------------------------------------------------------------------


class _Builder:
    def __init__(self, scenario: Scenario) -> None:
        self.s = scenario
        self.rng = random.Random(scenario.seed)  # noqa: S311 - synthetic data, not security
        self.n = 0

    def _value(self, value: Any) -> Any:
        if value == "random:external":
            return f"203.0.113.{self.rng.randrange(1, 255)}"
        if value == "random:internal":
            return f"192.0.2.{self.rng.randrange(1, 255)}"
        return value

    def event(self, at: datetime, source: str, raw: dict[str, Any]) -> EventSeen:
        self.n += 1
        fields = {k: self._value(v) for k, v in raw.items()}
        attributes = {
            k.removeprefix("attributes."): v
            for k, v in fields.items()
            if k.startswith("attributes.") and k.removeprefix("attributes.") in MODEL_ATTRIBUTES
        }
        return EventSeen(
            at=at,
            event_id=f"{self.s.name}-{self.n:06d}",
            source_id=source,
            category=str(fields.get("category", "network")),
            type=str(fields.get("type", "synthetic")),
            severity=int(fields.get("severity", 40)),
            actor=fields.get("actor"),
            actor_internal=bool(fields.get("actor_internal", False)),
            target=fields.get("target"),
            attributes=attributes,
            zone=fields.get("zone"),
            peer=fields.get("peer"),
        )

    def inputs(self) -> list[Input]:
        s = self.s
        start = T0 - (CALIBRATED_SINCE if s.calibrated else timedelta(0))
        end = T0 + timedelta(seconds=s.duration_s)
        timed: list[tuple[datetime, int, Input]] = []
        order = 0

        def add(at: datetime, inp: Input) -> None:
            nonlocal order
            order += 1
            timed.append((at, order, inp))

        for name, klass in sorted(s.sources.items()):
            add(start, SourceUpdate(at=start, source_id=name, name=name, klass=klass))
            add(start, Freshness(at=start, source_id=name, status="ok"))
        # ticks: calibrated runs get one tick before T0, then regular ticks
        if s.calibrated:
            add(T0 - timedelta(seconds=s.tick_s), Tick(at=T0 - timedelta(seconds=s.tick_s)))
        t = T0
        while t <= end:
            add(t, Tick(at=t))
            t += timedelta(seconds=s.tick_s)
        for bg in s.background:
            every = parse_duration(bg["every"])
            jitter = float(bg.get("jitter", 0))
            t = T0 + timedelta(seconds=parse_duration(bg.get("from", 0)))
            stop = T0 + timedelta(seconds=parse_duration(bg["until"])) if "until" in bg else end
            while t < stop:
                offset = self.rng.uniform(-jitter, jitter) * every if jitter else 0
                at = t + timedelta(seconds=offset)
                if T0 <= at < end:
                    add(at, self.event(at, bg["source"], bg["event"]))
                t += timedelta(seconds=every)
        for step in s.steps:
            at0 = T0 + timedelta(seconds=parse_duration(step.get("after", 0)))
            if "freshness" in step:
                f = step["freshness"]
                if f.get("status") not in STATUSES:
                    raise ConfigError(f"{s.name}: freshness status must be one of {STATUSES}")
                add(at0, Freshness(at=at0, source_id=f["source"], status=f["status"]))
            elif "incident" in step:
                add(at0, IncidentDeclared(at=at0, by="scenario"))
            elif "acknowledge" in step:
                add(at0, Acknowledge(at=at0, by="scenario"))
            elif "exception" in step:
                # a person expects one actor's events of given types (ADR 0038)
                x = step["exception"]
                add(
                    at0,
                    ExceptionAdded(
                        at=at0,
                        exception_id=str(x["id"]),
                        source_id=x["source"],
                        actor=str(x["actor"]),
                        types=tuple(x["types"]),
                        target=x.get("target"),
                        until=at0 + timedelta(seconds=parse_duration(x.get("for", "30d"))),
                    ),
                )
            elif "remove_exception" in step:
                add(at0, ExceptionRemoved(at=at0, exception_id=str(step["remove_exception"])))
            elif "dismiss" in step:
                # a person dismisses the events of one actor on one source within a window
                d = step["dismiss"]
                window = timedelta(seconds=parse_duration(d.get("within", "1h")))
                ids = tuple(
                    inp.event_id
                    for when, _, inp in timed
                    if isinstance(inp, EventSeen)
                    and inp.source_id == d["source"]
                    and inp.actor == d["actor"]
                    and abs(when - at0) <= window
                )
                category = d.get("category", "test")
                add(at0, EventDismissed(at=at0, event_ids=ids, category=category, by="scenario"))
            else:
                every = parse_duration(step.get("every", 1))
                for i in range(int(step.get("repeat", 1))):
                    at = at0 + timedelta(seconds=every * i)
                    add(at, self.event(at, step["source"], step["event"]))
        if order > MAX_EVENTS:
            raise ConfigError(f"{s.name}: more than {MAX_EVENTS} inputs")
        timed.sort(key=lambda x: (x[0], x[1]))
        return [inp for _, _, inp in timed]


# --- running ---------------------------------------------------------------------------------


def config_for(base: EngineConfig, scenario: Scenario) -> EngineConfig:
    if not scenario.config_overrides:
        return base
    return parse_engine_config(
        {**base.model_dump(mode="json"), **scenario.config_overrides}, f"{scenario.name}.config"
    )


def run_scenario(
    scenario: Scenario, config: EngineConfig, rules: list[Rule], count: type[Engine] | None = None
) -> Timeline:
    pipeline = Pipeline(config_for(config, scenario), rules, count)
    applied: list[Applied] = pipeline.feed_all(_Builder(scenario).inputs())
    timeline = Timeline(T0, T0 + timedelta(seconds=scenario.duration_s))
    for a in applied:
        if isinstance(a.input, EventSeen) and a.input.source_id == CORRELATION_SOURCE:
            timeline.correlations.append((a.input.at, a.input.type))
        for c in a.changes:
            if isinstance(c, LevelChanged):
                timeline.levels.append((c.at, c.to_level))
            elif isinstance(c, ConfidenceChanged):
                timeline.confidences.append((c.at, c.to_state))
    timeline.final_level = pipeline.engine.level
    timeline.final_confidence = pipeline.engine.confidence
    return timeline


def check(scenario: Scenario, timeline: Timeline) -> list[str]:
    """Failed expectations, one line each."""
    x, fails = scenario.expect, []
    inside = [v for w, v in timeline.levels if w >= timeline.start]
    peak = max([timeline.level_at(timeline.start), *inside])
    if "max_level" in x and peak > x["max_level"]:
        fails.append(f"{scenario.name}: reached level {peak}, expected at most {x['max_level']}")
    if "min_peak" in x and peak < x["min_peak"]:
        fails.append(f"{scenario.name}: peaked at {peak}, expected at least {x['min_peak']}")
    share = x.get("share_at_or_below")
    if share:
        got = timeline.share_at_or_below(share["level"])
        if got < share["min"]:
            fails.append(
                f"{scenario.name}: {got:.0%} of the time at or below level "
                f"{share['level']}, expected at least {share['min']:.0%}"
            )
    for point in x.get("levels") or []:
        at = timeline.start + timedelta(seconds=parse_duration(point["after"]))
        level = timeline.level_at(at)
        if "min" in point and level < point["min"]:
            fails.append(
                f"{scenario.name}: level {level} at +{point['after']}, "
                f"expected at least {point['min']}"
            )
        if "max" in point and level > point["max"]:
            fails.append(
                f"{scenario.name}: level {level} at +{point['after']}, "
                f"expected at most {point['max']}"
            )
    fired = {rule for _, rule in timeline.correlations}
    for rule in x.get("correlations") or []:
        if rule not in fired:
            fails.append(f"{scenario.name}: correlation {rule} did not fire")
    for rule in x.get("no_correlations") or []:
        if rule in fired:
            fails.append(f"{scenario.name}: correlation {rule} fired")
    if "final_level" in x and timeline.final_level != x["final_level"]:
        fails.append(
            f"{scenario.name}: ended at level {timeline.final_level}, expected {x['final_level']}"
        )
    if "final_confidence" in x and timeline.final_confidence != x["final_confidence"]:
        fails.append(
            f"{scenario.name}: ended with confidence {timeline.final_confidence}, "
            f"expected {x['final_confidence']}"
        )
    return fails
