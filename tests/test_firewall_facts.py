# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Every firewall plugin says a failed sign-in and a configuration change in the same
words, so the correlation rules cover every make (ADR 0019)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from teufelsberg.collectors.opnsense.plugin import OPNsenseCollector
from teufelsberg.collectors.sonicwall.plugin import EVENTS as SONICWALL
from teufelsberg.collectors.watchguard.plugin import EVENTS as WATCHGUARD
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn

from . import test_sonicwall, test_sophos, test_watchguard

FAILED = [
    *test_sonicwall.parse(test_sonicwall.ADMIN),
    *test_sonicwall.parse(test_sonicwall.LOCKOUT),
    *test_sonicwall.parse(test_sonicwall.SMA),
    *test_sophos.parse(test_sophos.VPN_FAIL),
    *test_sophos.parse(test_sophos.ADMIN_FAIL),
    *test_sophos.parse(test_sophos.IPSEC_FAIL),
    *test_watchguard.parse(test_watchguard.AUTH),
    *test_watchguard.parse(test_watchguard.ADMIN),
    *test_watchguard.parse(test_watchguard.LOCKED),
    *test_watchguard.parse(test_watchguard.IKE),
]
CHANGED = [
    *test_sonicwall.parse(test_sonicwall.CONFIG),
    *test_sophos.parse(test_sophos.ADMIN_CHANGE),
    *test_watchguard.parse(test_watchguard.CONFIG),
]


def opnsense(app: str, text: str) -> EventIn:
    raw = f"<13>1 2026-12-24T15:00:00Z fw.example.net {app} - - - {text}"
    [event] = OPNsenseCollector().parse_syslog(header.parse(raw.encode()))
    assert isinstance(event, EventIn)
    return event


OPN_FAILED = [
    opnsense("audit", "/index.php: Web GUI authentication error for 'root' from 203.0.113.4"),
    opnsense("sshd-session", "error: PAM: Authentication error for root from 203.0.113.4"),
    opnsense("sshd", "Failed password for root from 203.0.113.4 port 5 ssh2"),
    opnsense("lockout_handler", "lockout 203.0.113.4 [using table sshlockout] after 6 attempts"),
]
OPN_CHANGE = "changed configuration to /conf/backup/config-1.xml in /api/x/set /api/x made changes"


@pytest.mark.parametrize("event", [*FAILED, *OPN_FAILED], ids=lambda e: e.type)
def test_a_failed_sign_in_says_so_and_names_the_firewall(event: EventIn) -> None:
    assert event.category == "authentication"
    assert event.attributes["outcome"] == "failure"
    assert event.target
    assert event.target in (event.attributes.get("device"), event.attributes.get("sn"))


@pytest.mark.parametrize("event", CHANGED, ids=lambda e: e.type)
def test_a_configuration_change_says_so(event: EventIn) -> None:
    assert event.attributes["change"] == "policy_changed"
    assert "outcome" not in event.attributes


def test_the_tables_hold_only_sign_ins_that_did_not_work() -> None:
    """The outcome is set for the whole category: a success would be called a failure."""
    names = {t for c, t, _ in [*SONICWALL.values(), *WATCHGUARD.values()] if c == "authentication"}
    assert all(n.endswith(("_failed", "_lockout", "_disabled")) for n in names), names


def test_detections_have_neither() -> None:
    for [event] in (
        test_sophos.parse(test_sophos.IDP),
        test_sonicwall.parse(test_sonicwall.IPS),
    ):
        assert not {"outcome", "change"} & set(event.attributes)
        assert event.target is None


def test_opnsense_says_where_a_change_came_from() -> None:
    event = opnsense("audit", f"user root@192.0.2.5 {OPN_CHANGE}")
    assert event.actor == "192.0.2.5"
    assert event.personal == {"username": "root"}
    assert event.attributes["change"] == "policy_changed"
    assert event.target == "fw.example.net"
    acting = opnsense("audit", f"user ops@2001:db8::5 (admin) {OPN_CHANGE}")
    assert acting.actor == "2001:db8::5"
    assert acting.personal == {"username": "ops"}
    # a name that holds an @ is a name; a script has no address
    for name in ("mario@example.com", "(root)"):
        other = opnsense("audit", f"user {name} {OPN_CHANGE}")
        assert other.actor is None
        assert other.personal == {"username": name}


def test_a_refused_page_is_not_a_failed_sign_in() -> None:
    event = opnsense("audit", "uri /firewall_nat.php not accessible for user mario")
    assert event.attributes["outcome"] == "denied"


def _hits(events: list[tuple[int, EventIn]], internal: bool = False) -> set[str]:
    at = datetime(2026, 12, 24, 15, 0, tzinfo=UTC)
    pipeline = Pipeline(load_engine_config(None), load_rules(None))
    pipeline.feed(SourceUpdate(at=at, source_id="fw", name="fw", klass="firewall"))
    found: set[str] = set()
    for n, (seconds, e) in enumerate(events):
        attributes: dict[str, Any] = dict(e.attributes)
        applied = pipeline.feed(
            EventSeen(
                at=at + timedelta(seconds=seconds),
                event_id=f"e{n}",
                source_id="fw",
                category=e.category,
                type=e.type,
                severity=e.severity,
                actor=e.actor,
                target=e.target,
                actor_internal=internal,
                attributes=attributes,
            )
        )
        found |= {
            a.input.type
            for a in applied
            if isinstance(a.input, EventSeen) and a.input.type.startswith("corr.")
        }
    return found


def test_the_sign_in_rules_cover_them() -> None:
    failed = OPN_FAILED[1]
    assert "corr.authentication_failure_burst" in _hits([(10 * n, failed) for n in range(25)])
    many = [(10 * n, failed.model_copy(update={"actor": f"203.0.113.{n + 1}"})) for n in range(12)]
    assert "corr.distributed_failures_on_target" in _hits(many)
    change = opnsense("audit", f"user root@203.0.113.4 {OPN_CHANGE}")
    assert "corr.admin_failures_then_change" in _hits([(0, failed), (300, change)])
    # a person at work who mistyped once and then saved a change
    assert _hits([(0, failed), (300, change)], internal=True) == set()
