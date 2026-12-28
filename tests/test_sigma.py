"""Sigma export of correlation rules (ADR 0013, ADR 0019)."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from teufelsberg.__main__ import main
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.correlation.sigma import dump, sigma_level, sigma_timespan, to_sigma

LIBRARY = load_rules()
TIMESPAN = re.compile(r"^\d+[smhd]$")


@pytest.mark.parametrize("rule", LIBRARY, ids=lambda r: r.id)
def test_export_is_valid_sigma_structure(rule: Any) -> None:
    docs = list(yaml.safe_load_all(dump(rule)))
    *bases, corr = docs
    assert len(bases) == len(rule.rules) - len(rule.chained)  # a named rule exports alone
    names = []
    for b in bases:
        uuid.UUID(b["id"])
        assert b["logsource"] == {"product": "teufelsberg", "category": "normalized_event"}
        assert "condition" in b["detection"]
        assert b["level"] in ("informational", "low", "medium", "high", "critical")
        names.append(b["name"])
    uuid.UUID(corr["id"])
    c = corr["correlation"]
    assert c["type"] == rule.type
    own = iter(names)  # the correlation references its base rules by name
    expected = [r.removeprefix("corr.") if r in rule.chained else next(own) for r in rule.rules]
    assert c["rules"] == expected
    assert corr["name"] == rule.id.removeprefix("corr.").replace(".", "_")
    assert c["group-by"] == list(rule.group_by)
    assert TIMESPAN.match(c["timespan"])
    if rule.type in ("event_count", "value_count"):
        assert c["condition"]["gte"] == rule.gte
    if rule.type == "value_count":
        assert c["condition"]["field"] == rule.field
    if rule.attack_tactic:
        assert corr["tags"] == [f"attack.{rule.attack_tactic.replace('-', '_')}"]


def test_export_is_stable() -> None:
    assert [to_sigma(r) for r in LIBRARY] == [to_sigma(r) for r in load_rules()]


def test_level_and_timespan_mapping() -> None:
    assert [sigma_level(v) for v in (0, 20, 40, 70, 90)] == [
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    ]
    assert [sigma_timespan(v) for v in (30, 600, 3600, 86400, 90)] == [
        "30s",
        "10m",
        "1h",
        "1d",
        "90s",
    ]


def test_cli_export(tmp_path: Path) -> None:
    assert main(["rules", "export", "--out", str(tmp_path)]) == 0
    files = sorted(p.name for p in tmp_path.glob("*.yml"))
    assert files == sorted(f"{r.id}.yml" for r in LIBRARY)
