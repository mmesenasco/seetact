# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A synthetic load for the correlation library: throughput, memory and state.

``teufelsberg rules bench`` feeds a seeded stream of events of every kind, from
``actors`` distinct addresses, through the rules, and reports events per second,
the peak memory of the correlator, the groups it holds and, per rule, hits and
saturations. Run it on the target hardware (a Raspberry Pi, ADR 0017) to see
where the state bounds sit before an attack that generates actors reaches them.
Addresses are documentation ranges (RFC 5737, RFC 3849).
"""

from __future__ import annotations

import random
import time
import tracemalloc
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from teufelsberg.engine.correlation.evaluator import (
    Correlator,
    CorrEvent,
    Hit,
    Refreshed,
    Saturated,
)
from teufelsberg.engine.correlation.rules import Rule

T0 = datetime(2026, 1, 1, tzinfo=UTC)
CATEGORIES = ("network", "authentication", "malware", "honeypot", "system", "vulnerability")
CLASSES = ("ids", "edr", "firewall", "edge-detection", "deception", "identity")


@dataclass
class BenchReport:
    events: int
    actors: int
    seconds: float
    events_per_s: float
    peak_memory_kib: int
    groups: int
    open_hits: int
    rules: dict[str, dict[str, int]] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {
            "events": self.events,
            "actors": self.actors,
            "seconds": round(self.seconds, 3),
            "events_per_s": round(self.events_per_s),
            "peak_memory_kib": self.peak_memory_kib,
            "groups": self.groups,
            "open_hits": self.open_hits,
            "rules": self.rules,
        }


def _address(n: int) -> str:
    # half IPv4 documentation addresses, half IPv6, so the pool can exceed 768
    if n % 2 == 0 and n // 2 < 3 * 254:
        block = ("192.0.2", "198.51.100", "203.0.113")[(n // 2) // 254]
        return f"{block}.{(n // 2) % 254 + 1}"
    return f"2001:db8::{n:x}"


def stream(events: int, actors: int, seed: int = 1) -> list[CorrEvent]:
    rng = random.Random(seed)  # noqa: S311 - synthetic data, not security
    out = []
    for i in range(events):
        n = rng.randrange(actors)
        fields: dict[str, Any] = {
            "category": rng.choice(CATEGORIES),
            "actor": _address(n),
            "target": f"host-{rng.randrange(max(actors // 10, 1))}",
            "source_class": rng.choice(CLASSES),
            "attributes.user": f"pd:user{rng.randrange(max(actors // 20, 1))}",
        }
        if rng.random() < 0.6:
            fields["attributes.outcome"] = "failure" if rng.random() < 0.8 else "success"
        if rng.random() < 0.02:
            fields["attributes.c2_connection"] = True
        out.append(CorrEvent(T0 + timedelta(seconds=i), f"b{i}", fields))
    return out


def _feed(rules: list[Rule], data: list[CorrEvent]) -> tuple[Correlator, dict[str, dict[str, int]]]:
    per_rule = {r.id: {"hits": 0, "refreshes": 0, "saturations": 0} for r in rules}
    correlator = Correlator(rules)
    for e in data:
        for r in correlator.apply(e):
            if isinstance(r, Hit):
                per_rule[r.rule_id]["hits"] += 1
            elif isinstance(r, Refreshed):
                per_rule[r.rule_id]["refreshes"] += 1
            elif isinstance(r, Saturated):
                per_rule[r.rule_id]["saturations"] += 1
    return correlator, per_rule


def run(rules: list[Rule], events: int, actors: int, seed: int = 1) -> BenchReport:
    """Two passes over the same stream: one timed, one with memory tracing (tracing
    slows Python down, so it would distort the throughput)."""
    data = stream(events, actors, seed)
    started = time.perf_counter()
    correlator, per_rule = _feed(rules, data)
    seconds = time.perf_counter() - started
    tracemalloc.start()
    _feed(rules, data)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return BenchReport(
        events=events,
        actors=actors,
        seconds=seconds,
        events_per_s=events / seconds if seconds > 0 else 0.0,
        peak_memory_kib=peak // 1024,
        groups=sum(len(s.groups) for s in correlator.state.values()),
        open_hits=sum(len(s.open) for s in correlator.state.values()),
        rules=per_rule,
    )
