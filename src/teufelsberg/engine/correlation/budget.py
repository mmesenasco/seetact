# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The correlator's memory: worst case of the loaded rules, and the budget it must fit.

ADR 0019 ("asset, zone, chains and a memory budget"). Each rule holds at most
``max_groups`` groups, each with at most the entries its pattern can still use (see
``evaluator._prune``) and one open hit with a bounded list of members. The bytes are
measured, not assumed: a sample of worst-case groups is built with the evaluator's own
structures under ``tracemalloc`` and scaled to ``max_groups``, so the figure is right
on the machine that runs it (a Raspberry Pi included).
"""

from __future__ import annotations

import functools
import gc
import tracemalloc
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from teufelsberg.config import ConfigError
from teufelsberg.engine.correlation.evaluator import (
    MAX_EVENT_IDS,
    Correlator,
    Entry,
    OpenHit,
    _key,
    hit_id,
)
from teufelsberg.engine.correlation.rules import Rule

T0 = datetime(2026, 1, 1, tzinfo=UTC)
DEFAULT_SAMPLE = 200
STARTUP_SAMPLE = 50  # enough for a stable per-group figure, fast at startup


def entries_bound(rule: Rule) -> int:
    """The most entries one group of ``rule`` can hold."""
    n = len(rule.rules)
    if rule.type in ("event_count", "value_count"):
        shape = rule.gte  # a count completes at gte and starts again
    elif rule.type == "temporal":
        shape = n  # the latest entry of each step
    else:
        shape = max(2, n * (n - 1) // 2 + 1)  # see evaluator._prune, plus the arriving event
    return min(shape, rule.max_events)


@dataclass
class RuleCost:
    entries_per_group: int
    bytes_per_group: int
    max_groups: int

    @property
    def total_bytes(self) -> int:
        return self.bytes_per_group * self.max_groups


@dataclass
class WorstCase:
    sample: int
    rules: dict[str, RuleCost] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(c.total_bytes for c in self.rules.values())

    def public(self, sites: int = 1) -> dict[str, object]:
        mib = 2**20
        return {
            "sample_groups": self.sample,
            "sites": sites,
            "total_mib": round(self.total_bytes * sites / mib, 1),
            "rules": {
                rid: {
                    "entries_per_group": c.entries_per_group,
                    "bytes_per_group": c.bytes_per_group,
                    "max_groups": c.max_groups,
                    "worst_mib": round(c.total_bytes / mib, 1),
                }
                for rid, c in sorted(self.rules.items())
            },
        }


def _fill(rule: Rule, groups: int) -> Correlator:
    """``groups`` worst-case groups of ``rule``: full entries, an open hit, realistic ids."""
    c = Correlator([rule])
    st = c.state[rule.id]
    n = entries_bound(rule)
    for g in range(groups):
        key = _key([f"2001:db8::{g:x}"] * len(rule.group_by))
        ids = [f"{g:08x}-{i:04x}-4000-8000-{i:012x}" for i in range(n)]
        st.groups[key] = [
            Entry(T0 + timedelta(seconds=i), rule.rules[i % len(rule.rules)], ids[i], f"v{i}")
            for i in range(n)
        ]
        members = tuple(f"{g:08x}-{i:04x}-4000-9000-{i:012x}" for i in range(MAX_EVENT_IDS))
        st.open[key] = OpenHit(hit_id(rule.id, members), T0, members)
    return c


def measure(rule: Rule, sample: int = DEFAULT_SAMPLE) -> RuleCost:
    per_group = _per_group(
        entries_bound(rule),
        len(rule.group_by),
        len(rule.rules),
        max(1, min(sample, rule.max_groups)),
    )
    return RuleCost(entries_bound(rule), per_group, rule.max_groups)


@functools.cache
def _per_group(entries: int, group_fields: int, steps: int, groups: int) -> int:
    """Bytes of one worst-case group of this shape; measured once per process."""
    shape = Rule(
        id="corr.measure",
        title="measure",
        schema_version=1,
        severity=0,
        attack_tactic=None,
        type="event_count",
        detections={},
        rules=tuple(f"s{i}" for i in range(steps)),
        group_by=tuple(f"g{i}" for i in range(group_fields)),
        timespan_s=1,
        gte=entries,
        field=None,
        max_groups=groups,
        max_events=entries,
        tests=(),
        source={},
    )
    started = not tracemalloc.is_tracing()
    gc.collect()
    if started:
        tracemalloc.start()
    before, _ = tracemalloc.get_traced_memory()
    filled = _fill(shape, groups)
    after, _ = tracemalloc.get_traced_memory()
    if started:
        tracemalloc.stop()
    del filled
    return max(1, (after - before) // groups)


def worst_case(rules: Sequence[Rule], sample: int = DEFAULT_SAMPLE) -> WorstCase:
    report = WorstCase(sample)
    for rule in rules:
        report.rules[rule.id] = measure(rule, sample)
    return report


def check_budget(rules: Sequence[Rule], budget_mib: int, sample: int = STARTUP_SAMPLE) -> WorstCase:
    """Stop with one line when the worst case of ``rules`` for one site exceeds the
    per-site budget. Each site has its own correlator, so the total grows with sites."""
    report = worst_case(rules, sample)
    need = report.total_bytes
    if need > budget_mib * 2**20:
        largest = sorted(report.rules.items(), key=lambda kv: -kv[1].total_bytes)[:3]
        names = ", ".join(f"{rid} ({c.total_bytes / 2**20:.0f} MiB)" for rid, c in largest)
        raise ConfigError(
            f"engine.correlation_memory_budget_mib: the correlation rules need up to "
            f"{need / 2**20:.0f} MiB per site at worst, over the {budget_mib} MiB budget; "
            f"the largest: {names}. Lower max_groups on those rules or raise the budget"
        )
    return report
