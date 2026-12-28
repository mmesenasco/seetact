"""docs/correlation-coverage.md stays in step with the shipped rule library."""

from __future__ import annotations

import re
from pathlib import Path

from teufelsberg.engine.correlation.rules import load_rules

PAGE = Path(__file__).parent.parent / "docs" / "correlation-coverage.md"
TACTICS = {
    "Reconnaissance": "reconnaissance",
    "Resource development": "resource-development",
    "Initial access": "initial-access",
    "Execution": "execution",
    "Persistence": "persistence",
    "Privilege escalation": "privilege-escalation",
    "Defense evasion": "defense-evasion",
    "Credential access": "credential-access",
    "Discovery": "discovery",
    "Lateral movement": "lateral-movement",
    "Collection": "collection",
    "Command and control": "command-and-control",
    "Exfiltration": "exfiltration",
    "Impact": "impact",
}


def _section(text: str, title: str) -> str:
    start = text.index(f"## {title}\n")
    end = text.find("\n## ", start + 1)
    return text[start : end if end != -1 else None]


def test_every_rule_is_in_the_tactics_table_under_its_own_tactic() -> None:
    rules = load_rules()
    table = _section(PAGE.read_text(encoding="utf-8"), "Tactics")
    rows = {}
    for line in table.splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) == 3 and cells[0] in TACTICS:
            rows[TACTICS[cells[0]]] = (
                int(cells[1]),
                set(re.findall(r"`(corr\.[a-z0-9_]+)`", cells[2])),
            )
    assert set(rows) == set(TACTICS.values())
    for tactic, (count, ids) in rows.items():
        expected = {r.id for r in rules if r.attack_tactic == tactic}
        assert ids == expected, tactic
        assert count == len(expected), tactic
    covered = sum(1 for count, _ids in rows.values() if count)
    assert f"{len(rules)} rules cover {covered} of the 14" in table


def test_every_rule_says_what_feeds_it() -> None:
    ids = {r.id for r in load_rules()}
    table = _section(PAGE.read_text(encoding="utf-8"), "Integrations")
    listed = set(re.findall(r"^\| `(corr\.[a-z0-9_]+)` \|", table, re.MULTILINE))
    assert listed == ids
