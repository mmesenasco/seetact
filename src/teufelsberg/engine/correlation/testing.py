# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the examples a rule ships with (``tests:``): fire and no-fire cases."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from teufelsberg.config import parse_duration
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit
from teufelsberg.engine.correlation.rules import Rule
from teufelsberg.engine.correlation.zones import SITE, asset_of

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _expand(events: list[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """``repeat: N`` with ``every: 10s`` stands for N events, ``every`` apart."""
    out = []
    for raw in events:
        start = parse_duration(raw.get("after", 0))
        step = parse_duration(raw.get("every", 0))
        fields = {k: v for k, v in raw.items() if k not in ("after", "repeat", "every")}
        for i in range(int(raw.get("repeat", 1))):
            out.append((start + i * step, fields))
    return out


def run_rule_tests(rule: Rule, library: Sequence[Rule] = ()) -> list[str]:
    """Failures as one line each; empty when every example behaves as declared.

    A chain runs with the rules it names, taken from ``library``.
    """
    named = [r for r in library if r.id in rule.chained]
    failures = []
    for n, test in enumerate(rule.tests, 1):
        correlator = Correlator([rule, *named])
        hits = 0
        for i, (after, raw) in enumerate(_expand(test.events)):
            fields = dict(raw)
            if "asset" not in fields:  # as the pipeline derives it
                fields["asset"] = asset_of(
                    fields.get("actor"), bool(fields.get("actor_internal")), fields.get("target")
                )
            fields.setdefault("site", SITE)  # one site, as in the pipeline
            at = T0 + timedelta(seconds=after)
            for result in correlator.apply(CorrEvent(at, f"t{n}-{i}", fields)):
                hits += isinstance(result, Hit) and result.rule_id == rule.id
        fired = hits > 0
        if fired != (test.expect == "fire"):
            label = test.name or f"test {n}"
            failures.append(f"{rule.id}: {label}: expected {test.expect}, got {hits} hit(s)")
    return failures
