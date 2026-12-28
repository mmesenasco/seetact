# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the triage model reads of an intrusion detection alert (ADR 0047, amendment of
2026-12-28): the matched rule without anything that names a system, what the sensor could
do, and what seetact knows of the target. Addresses are RFC 5737, names invented."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from teufelsberg.ai.episode_input import (
    MAX_RULE_NAME,
    Context,
    Exposure,
    TriageInput,
    _rule_text,
    build_input,
)
from teufelsberg.ai.investigation import SYSTEM as INVESTIGATION
from teufelsberg.ai.triage import SYSTEM

from .test_ai_episode_input import INSIDE, SCANNER, T0, e

EXPLOIT = "ET WEB_SPECIFIC_APPS Example Router admin.php Command Injection Attempt"


def alert(n: int = 1, **kw: Any) -> dict[str, Any]:
    attributes = {
        "signature": kw.pop("signature", EXPLOIT),
        "category": kw.pop("rule_class", "Web Application Attack"),
        "signature_id": kw.pop("sid", 2030001),
        "dest_port": 80,
        "action": "allowed",
        "direction": "to_server",
    }
    return e(
        n,
        T0 + timedelta(minutes=n),
        type_=kw.pop("type_", "suricata.web_application_attack"),
        target=INSIDE,
        source_class="ids",
        outcome=kw.pop("outcome", "seen"),
        attributes=attributes,
        **kw,
    )


def _first(built: TriageInput) -> dict[str, Any]:
    return dict(built.payload["events"][0])


def test_the_model_reads_the_rule_that_matched() -> None:
    assert _first(build_input([alert()]))["ids_rule"] == {
        "name": EXPLOIT,
        "id": 2030001,
        "class": "Web Application Attack",
    }


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("Local rule for 192.0.2.7 and 2001:db8::1", "Local rule for <ip> and <ip>"),
        ("Observed DNS Query to evil.example", "Observed DNS Query to <name>"),
        ("Observed Domain (evil .example in TLS SNI)", "Observed Domain (<name> in TLS SNI)"),
        ("Login to vpn.example.org by anna@example.org", "Login to <name> by <link>"),
        ("See https://example.org/x now", "See <link> now"),
        ("ET WEB wp-login.php and ASP.NET ViewState", "ET WEB wp-login.php and ASP.NET ViewState"),
        ("ET SCAN Example 2.0 User-Agent", "ET SCAN Example 2.0 User-Agent"),
        ("Touches THE-NAS share", "Touches <name> share"),
        ("line\none\x00 two", "line one two"),
    ],
)
def test_nothing_in_a_rules_name_points_at_a_system(text: str, said: str) -> None:
    assert _rule_text(text, MAX_RULE_NAME, ["the-nas"]) == said


def test_a_long_name_is_cut_and_an_odd_one_is_left_out() -> None:
    long = _rule_text("x" * 5000, MAX_RULE_NAME, [])
    assert long is not None
    assert len(long) == MAX_RULE_NAME
    for value in (None, 7, "", "\x00", ["a"]):
        assert _rule_text(value, MAX_RULE_NAME, []) is None


def test_other_text_with_the_same_name_does_not_leave() -> None:
    """Only a detection rule with an id: a signature field of another tool stays here."""
    built = build_input([alert(sid=None)])
    assert "ids_rule" not in _first(built)
    assert "Command Injection" not in built.text


def test_a_tool_that_only_watches_says_seen() -> None:
    built = build_input([alert()])
    assert _first(built)["outcome"] == "seen"
    assert built.payload["episode"]["outcome"] == "seen"
    assert any("only watches" in n for n in built.payload["episode"]["notes"])
    let_in = build_input([alert(), alert(2, outcome="not_blocked")])
    assert let_in.payload["episode"]["outcome"] == "not_blocked"


def test_a_rule_on_the_address_alone_is_said() -> None:
    listed = alert(type_="suricata.reputation", signature="ET DROP Listed Traffic Inbound")
    built = build_input([listed])
    assert _first(built)["ids_rule"]["address_only"] is True
    assert any("sender's address only" in n for n in built.payload["episode"]["notes"])
    mixed = build_input([listed, alert(2)])
    assert not any("sender's address only" in n for n in mixed.payload["episode"]["notes"])


@pytest.mark.parametrize(
    ("exposure", "public"),
    [
        (Exposure(services=("80/tcp", "443/tcp")), True),
        (Exposure(services=("443/tcp",)), False),
        (Exposure(read=False), None),  # not read yet: not said
        (None, None),
    ],
)
def test_the_port_and_whether_it_is_public(exposure: Exposure | None, public: bool | None) -> None:
    first = _first(build_input([alert()], context=Context(exposure=exposure)))
    assert first["target_port"] == 80
    assert first.get("port_is_public") is public


def test_the_reverse_proxy_is_said_without_its_sites() -> None:
    facts = {INSIDE: {"internal": True, "zone": "exposed", "serves_sites": 3}}
    built = build_input([alert()], facts=facts)
    assert built.payload["entities"][_first(built)["target"]]["proxy_for_sites"] == 3
    assert SCANNER not in built.text


def test_the_instructions_name_what_seetact_does_not_have() -> None:
    for prompt in (SYSTEM, INVESTIGATION):
        assert "keeps no packets and no payload" in prompt
        assert "only watches" in prompt
