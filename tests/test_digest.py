"""The weekly digest (ADR 0044): a scheduled notification built from the period summary.

Opt-in per channel, never on syslog, at a weekday and hour of the site's time zone,
through the outbox; a missed week is sent once, marked late. Addresses are RFC 5737."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import DigestSettings, NotificationSettings, Settings
from teufelsberg.db.models import DigestRun, NotificationOutbox
from teufelsberg.notify import render
from teufelsberg.notify.digest import digest_event, last_slot

from .ingest_support import _process, call, ev, runtime_of

HMAC_KEY = "hmac-key-for-tests-0123456789"  # test-only
ROME = ZoneInfo("Europe/Rome")


# --- the schedule ---------------------------------------------------------------------------


def test_the_slot_is_the_last_weekday_and_hour_in_the_site_zone() -> None:
    cfg = DigestSettings()  # Monday 08:00
    assert (cfg.weekday, cfg.hour) == ("monday", 8)
    # Wednesday 2026-11-25 12:00 UTC -> Monday 2026-11-23 08:00 in Rome (07:00 UTC)
    now = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
    assert last_slot(now, ROME, cfg) == datetime(2026, 11, 23, 7, 0, tzinfo=UTC)
    # Monday 07:30 in Rome is before the hour: the previous Monday
    early = datetime(2026, 11, 23, 6, 30, tzinfo=UTC)
    assert last_slot(early, ROME, cfg) == datetime(2026, 11, 16, 7, 0, tzinfo=UTC)
    # exactly at the hour counts
    assert last_slot(datetime(2026, 11, 23, 7, 0, tzinfo=UTC), ROME, cfg) == datetime(
        2026, 11, 23, 7, 0, tzinfo=UTC
    )
    friday = DigestSettings(weekday="friday", hour=17)
    assert last_slot(now, UTC, friday) == datetime(2026, 11, 20, 17, 0, tzinfo=UTC)


def test_digest_settings_are_checked() -> None:
    with pytest.raises(ValidationError):
        DigestSettings(hour=24)
    with pytest.raises(ValidationError):
        DigestSettings.model_validate({"weekday": "someday"})


def test_channels_opt_in_and_syslog_never_does() -> None:
    hook = {"name": "h", "kind": "webhook", "url": "https://x.example/h", "secret_file": "/s"}
    assert NotificationSettings.model_validate(hook).digest is False
    assert NotificationSettings.model_validate({**hook, "digest": True}).digest is True
    with pytest.raises(ValidationError, match="digest"):
        NotificationSettings.model_validate(
            {
                "name": "s",
                "kind": "syslog",
                "syslog": {"host": "siem.example", "transport": "udp", "format": "cef"},
                "digest": True,
            }
        )


# --- the event and its rendering -------------------------------------------------------------


def _summary(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "site": "default",
        "timezone": "UTC",
        "from": "2026-11-16T07:00:00+00:00",
        "to": "2026-11-23T07:00:00+00:00",
        "generated_at": "2026-11-23T07:00:05+00:00",
        "headline": {
            "template": "summary.quiet_but_silent",
            "params": {},
            "text": "The level stayed at 1 or below, but fw-main was silent for 2 days.",
        },
        "silence": {
            "seconds": 172800,
            "sources": [{"id": "x", "name": "fw-main", "seconds": 172800}],
        },
        "level": {"max": 2, "seconds_at_3_or_more": 0, "seconds_unknown": 0, "days": []},
        "events": {
            "total": 12,
            "high": 1,
            "by_category": {"network": 12},
            "dismissed": 0,
            "expected": 0,
        },
        "top_findings": [
            {
                "type": "web.exploit",
                "source": "waf",
                "severity": 80,
                "target": "intranet.example.com",
                "actor": "203.0.113.9",
                "count": 1,
                "received_at": "2026-11-20T10:00:00+00:00",
                "category": "network",
                "id": "e1",
            }
        ],
        "correlations": {
            "items": [
                {
                    "rule": "r",
                    "title": "Burst then success",
                    "hits": 2,
                    "severity": 70,
                    "last_at": None,
                }
            ],
            "truncated": False,
        },
        "coverage": {
            "rules_waiting": [{"id": "w", "title": "Waiting rule"}],
            "sources_not_reporting": [],
        },
        "to_do": {
            "assets_unclassified": 3,
            "exceptions_expiring": 1,
            "exceptions_horizon_days": 14,
            "new_vulnerabilities": {"kev": 1, "euvd": 0, "csaf": 0},
        },
        "trend": {
            "events": {"now": 12, "before": 8, "direction": "up"},
            "high": {"now": 1, "before": 1, "direction": "same"},
            "max_level": {"now": 2, "before": 3, "direction": "down"},
            "seconds_at_3_or_more": {"now": 0, "before": 3600, "direction": "down"},
        },
        "previous": {"from": "2026-11-09T07:00:00+00:00", "to": "2026-11-16T07:00:00+00:00"},
        "personal_data": False,
    }
    return base | over


def test_the_event_carries_the_summary_and_a_link_to_the_report() -> None:
    e = digest_event(_summary(), late=False, public_url="https://seetact.example")
    assert e["type"] == "weekly_digest"
    assert e["late"] is False
    assert e["headline"].startswith("The level stayed")
    assert e["link"] == "https://seetact.example/reports/default?from=2026-11-16&to=2026-11-22"
    assert e["summary"]["events"]["total"] == 12


def test_actors_leave_only_with_personal_data() -> None:
    s = _summary()
    plain = digest_event(s, late=False, public_url=None)
    assert "203.0.113.9" not in json.dumps(plain)
    personal = digest_event({**s, "personal_data": True}, late=False, public_url=None)
    assert "203.0.113.9" in json.dumps(personal)


def test_every_format_leads_with_the_headline_and_says_when_it_is_late() -> None:
    e = digest_event(_summary(), late=True, public_url="https://seetact.example")
    assert "late" in render.title(e).lower()
    teams = json.loads(render.teams_body(e))
    texts = [b.get("text", "") for b in teams["attachments"][0]["content"]["body"]]
    assert "was silent for 2 days" in texts[1]  # the opening sentence comes first
    assert any("Look at this week" in t for t in texts)
    slack = json.loads(render.slack_body(e))
    assert "silent" in slack["text"]
    email = render.email_message(e, "tb@example.com", ["ops@example.com"]).get_content()
    assert "fw-main" in email
    assert "Burst then success" in email  # email carries the full digest
    assert "https://seetact.example/reports/default" in email
    assert "late" in email.lower()


def test_hostile_names_stay_text() -> None:
    hostile = "[x](https://evil.example) <!channel>"
    s = _summary()
    s["silence"]["sources"][0]["name"] = hostile
    e = digest_event(s, late=False, public_url=None)
    teams = json.dumps(json.loads(render.teams_body(e)))
    assert "](https://evil" not in teams
    slack = json.loads(render.slack_body(e))
    assert "<!channel>" not in slack["text"]


# --- scheduling through the outbox ------------------------------------------------------------


@pytest.fixture
def digest_settings(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Settings:
    key = tmp_path / "hmac.key"
    key.write_text(HMAC_KEY, encoding="utf-8")
    hook = {"kind": "webhook", "url": "https://hooks.example/tb", "secret_file": str(key)}
    return Settings.model_validate(
        {
            **ingest_settings().model_dump(),
            "digest": {"weekday": "monday", "hour": 8},
            "notifications": [
                {"name": "weekly", **hook, "digest": True},
                {"name": "alerts", **hook},
            ],
        }
    )


@pytest.fixture
def client(digest_settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(digest_settings)) as c:
        runtime = runtime_of(c)

        async def quiet() -> None:  # the test drives the schedule itself
            for task in runtime.background:
                if task.get_name() in ("notify", "digest"):
                    task.cancel()

        call(c, quiet)
        yield c


def _run(c: TestClient, now: datetime) -> int:
    n: int = call(c, lambda: runtime_of(c).digest.run_once(now))
    return n


def _digests(c: TestClient) -> list[NotificationOutbox]:
    async def go() -> list[NotificationOutbox]:
        async with runtime_of(c).sessionmaker() as s:
            return list(
                await s.scalars(
                    select(NotificationOutbox)
                    .where(NotificationOutbox.kind == "digest")
                    .order_by(NotificationOutbox.created_at)
                )
            )

    rows: list[NotificationOutbox] = call(c, go)
    return rows


def _runs(c: TestClient) -> list[DigestRun]:
    async def go() -> list[DigestRun]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(DigestRun).order_by(DigestRun.slot_at)))

    rows: list[DigestRun] = call(c, go)
    return rows


MONDAY = datetime(2026, 11, 23, 8, 0, tzinfo=UTC)  # the site has no zone: UTC


def test_the_digest_goes_to_opted_in_channels_once(client: TestClient) -> None:
    _process(
        client,
        [ev(actor="203.0.113.5", type_="web.exploit", severity=80)],
        MONDAY - timedelta(days=2),
    )
    assert _run(client, MONDAY + timedelta(minutes=2)) == 1
    rows = _digests(client)
    assert [r.channel for r in rows] == ["weekly"]
    payload = rows[0].payload
    assert payload["type"] == "weekly_digest"
    assert payload["late"] is False
    assert payload["period"] == {
        "from": "2026-11-16T08:00:00+00:00",
        "to": "2026-11-23T08:00:00+00:00",
    }
    assert payload["summary"]["events"]["total"] == 1
    assert "203.0.113.5" not in json.dumps(payload)
    assert _run(client, MONDAY + timedelta(minutes=10)) == 0  # once per week
    assert len(_digests(client)) == 1


def test_a_missed_week_is_sent_once_and_marked_late(client: TestClient) -> None:
    _run(client, MONDAY + timedelta(minutes=1))
    # seetact was down for two weeks and comes back on a Thursday
    back = MONDAY + timedelta(days=17)
    assert _run(client, back) == 1
    late = _digests(client)[-1]
    assert late.payload["late"] is True
    assert late.payload["period"]["to"] == (MONDAY + timedelta(days=14)).isoformat()
    assert _run(client, back + timedelta(hours=1)) == 0
    assert len(_digests(client)) == 2


def test_a_fresh_install_waits_for_the_next_slot(client: TestClient) -> None:
    # installed on a Wednesday: no late digest of a week it never watched
    wednesday = MONDAY + timedelta(days=2)
    assert _run(client, wednesday) == 0
    assert _digests(client) == []
    assert [r.status for r in _runs(client)] == ["skipped"]
    assert _run(client, MONDAY + timedelta(days=7, minutes=1)) == 1


def test_the_digest_follows_the_site_time_zone(client: TestClient) -> None:
    runtime = runtime_of(client)
    runtime.settings_store.runtime["sites.default.profile"] = {"timezone": "Europe/Rome"}
    # 07:30 UTC on Monday is 08:30 in Rome: due; it would not be in UTC+0 at 07:30
    assert _run(client, datetime(2026, 11, 23, 7, 30, tzinfo=UTC)) == 1
