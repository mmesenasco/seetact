# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Export correlation rules as Sigma (ADR 0013, ADR 0019): the customer's SIEM can
run the same patterns on its own data.

Each Teufelsberg rule becomes a multi-document YAML: one Sigma detection rule per
base detection, then the Sigma correlation rule that references them by name.
Field names are the normalized catalogue names (``attributes.outcome`` …) under
``logsource: {product: teufelsberg, category: normalized_event}``; a SIEM maps
them like any other log source. Ids are UUIDs derived from the rule ids, so an
export is stable across runs.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid5

import yaml

from teufelsberg.engine.correlation.rules import Rule

SIGMA_NAMESPACE = UUID("2a6c4f0e-7d51-4b6a-9f3e-8c1d5e2b7a94")
LOGSOURCE = {"product": "teufelsberg", "category": "normalized_event"}
_UNITS = (("d", 86400), ("h", 3600), ("m", 60), ("s", 1))


def sigma_level(severity: int) -> str:
    if severity >= 90:
        return "critical"
    if severity >= 70:
        return "high"
    if severity >= 40:
        return "medium"
    if severity >= 20:
        return "low"
    return "informational"


def sigma_timespan(seconds: int) -> str:
    for unit, size in _UNITS:
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"  # pragma: no cover - the loop always ends at seconds


def _name(rule: Rule, detection: str) -> str:
    return f"{rule.id.removeprefix('corr.').replace('.', '_')}_{detection}"


def _correlation_name(rule_id: str) -> str:
    return rule_id.removeprefix("corr.").replace(".", "_")


def _tags(rule: Rule) -> list[str]:
    return [f"attack.{rule.attack_tactic.replace('-', '_')}"] if rule.attack_tactic else []


def to_sigma(rule: Rule) -> list[dict[str, Any]]:
    src = rule.source
    common: dict[str, Any] = {"status": "experimental", "author": src.get("author", "seetact")}
    docs: list[dict[str, Any]] = []
    for name in rule.rules:
        if name in rule.chained:
            continue  # another rule: exported on its own, referenced by name below
        detection = dict(src["detections"][name])
        docs.append(
            {
                "title": f"{rule.title} ({name})",
                "id": str(uuid5(SIGMA_NAMESPACE, f"{rule.id}/{name}")),
                "name": _name(rule, name),
                **common,
                "description": f"Base detection '{name}' of correlation {rule.id}.",
                "logsource": dict(LOGSOURCE),
                "detection": detection,
                "level": sigma_level(rule.severity),
                **({"tags": _tags(rule)} if rule.attack_tactic else {}),
            }
        )
    correlation: dict[str, Any] = {
        "type": rule.type,
        "rules": [
            _correlation_name(n) if n in rule.chained else _name(rule, n) for n in rule.rules
        ],
        "group-by": list(rule.group_by),
        "timespan": sigma_timespan(rule.timespan_s),
    }
    if rule.type in ("event_count", "value_count"):
        correlation["condition"] = {"gte": rule.gte}
        if rule.field:
            correlation["condition"]["field"] = rule.field
    docs.append(
        {
            "title": rule.title,
            "id": str(uuid5(SIGMA_NAMESPACE, rule.id)),
            "name": _correlation_name(rule.id),  # what a chain refers to
            **common,
            "description": " ".join(str(src.get("description", rule.title)).split()),
            "correlation": correlation,
            "level": sigma_level(rule.severity),
            **({"tags": _tags(rule)} if rule.attack_tactic else {}),
        }
    )
    return docs


def dump(rule: Rule) -> str:
    return yaml.safe_dump_all(to_sigma(rule), sort_keys=False, allow_unicode=True)
