# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The product an IDS rule names, against the inventory."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from teufelsberg.named_products import named, rules_of
from teufelsberg.web.assessment import _concerns as _row_of

THINKPHP = "ET WEB_SERVER ThinkPHP RCE Exploitation Attempt"
DLINK = "ET EXPLOIT D-Link Devices Home Network Administration Protocol Command Execution"


@dataclass
class Item:
    vendor: str
    product: str
    aliases: list[Any] = field(default_factory=list)


@pytest.mark.parametrize(
    ("rule", "item", "by"),
    [
        (THINKPHP, Item("TopThink", "ThinkPHP"), "product"),
        (THINKPHP, Item("x", "y", [{"vendor": "TopThink", "product": "thinkphp"}]), "product"),
        (DLINK, Item("D-Link", "DIR-615"), "vendor"),
        (THINKPHP, Item("The PHP Group", "PHP"), None),  # whole words only
        (DLINK, Item("Acme", "Home"), None),  # a word that names no product
        (THINKPHP, Item("A", "5"), None),
        (THINKPHP, Item("", ""), None),
    ],
)
def test_a_rule_names_a_product(rule: str, item: Item, by: str | None) -> None:
    found = named([rule], [item])
    assert [p["by"] for p in found] == ([by] if by else [])


def test_rules_of_the_events_each_once_and_no_address_list() -> None:
    def seen(signature: Any, kind: str = "suricata.web_application_attack") -> dict[str, Any]:
        return {"type": kind, "attributes": {"signature": signature}}

    events = [seen(THINKPHP), seen(THINKPHP), seen(None), seen("CINS 183", "suricata.reputation")]
    assert rules_of(events) == [THINKPHP]


def _concerns(**kw: Any) -> tuple[str, str, list[str]]:
    base: dict[str, Any] = {
        "products": 2,
        "rules": [THINKPHP],
        "named": [],
        "cves": [],
        "targets": [],
        "exposure": {"exposure_check": False},
    }
    row = _row_of({**base, **kw})
    return row["text"], row["weight"], list(row["lines"])


def test_what_the_page_says() -> None:
    text, weight, lines = _concerns()
    assert text == "The rule names no known vulnerability, and none of your 2 declared products"
    assert weight == "plain"
    assert f"The rule that matched: {THINKPHP}" in lines
    text, weight, _ = _concerns(
        named=[{"vendor": "TopThink", "product": "ThinkPHP", "by": "product"}]
    )
    assert text == "The rule names TopThink ThinkPHP, which you declared"
    assert weight == "raises"
    text, weight, _ = _concerns(named=[{"vendor": "D-Link", "product": "DIR-615", "by": "vendor"}])
    assert text.startswith("The rule names the maker of D-Link DIR-615")
    assert weight == "unknown"
    # with nothing declared it is not known, and the rule is still shown
    text, weight, lines = _concerns(products=0)
    assert weight == "unknown"
    assert f"The rule that matched: {THINKPHP}" in lines
