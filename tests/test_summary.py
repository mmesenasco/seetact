"""The summary of a period (ADR 0044): one base for the weekly digest and the report.

Pure parts first (level by day, silence of sources, trend, headline), then the API over
real events. Addresses are RFC 5737."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.summary import (
    Step,
    headline,
    level_by_day,
    silence,
    trend,
)

from .conftest import login
from .ingest_support import _process, ev

T0 = datetime(2026, 11, 16, 0, 0, tzinfo=UTC)  # a Monday
WEEK = timedelta(days=7)


# --- level over the period -------------------------------------------------------------------


def test_level_by_day_takes_the_highest_and_the_time_at_3_or_more() -> None:
    steps = [
        Step(T0 - timedelta(days=3), 1),  # before the period: the level it starts with
        Step(T0 + timedelta(days=1, hours=10), 4),
        Step(T0 + timedelta(days=1, hours=12), 2),
        Step(T0 + timedelta(days=4, hours=8), 3),
        Step(T0 + timedelta(days=4, hours=9), 1),
    ]
    out = level_by_day(steps, T0, T0 + WEEK, UTC)
    assert [d["max"] for d in out["days"]] == [1, 4, 2, 2, 3, 1, 1]
    assert out["max"] == 4
    assert out["seconds_at_3_or_more"] == 3 * 3600
    assert out["start"] == 1
    assert out["end"] == 1


def test_days_follow_the_site_time_zone() -> None:
    rome = ZoneInfo("Europe/Rome")
    start = datetime(2026, 11, 16, tzinfo=rome)
    steps = [
        Step(start - timedelta(days=1), 1),
        Step(datetime(2026, 11, 16, 23, 30, tzinfo=UTC), 4),
    ]
    out = level_by_day(steps, start, start + timedelta(days=2), rome)
    # 23:30 UTC is already Tuesday in Rome
    assert [d["day"] for d in out["days"]] == ["2026-11-16", "2026-11-17"]
    assert [d["max"] for d in out["days"]] == [1, 4]


def test_no_level_known_is_not_level_1() -> None:
    out = level_by_day([], T0, T0 + WEEK, UTC)
    assert out["max"] is None
    assert all(d["max"] is None for d in out["days"])
    assert out["seconds_unknown"] == WEEK.total_seconds()


# --- silence of sources ---------------------------------------------------------------------


def test_silence_adds_up_per_source_and_overall() -> None:
    changes = [
        ("ok", [], T0 - timedelta(days=1)),
        ("degraded", ["s-fw"], T0 + timedelta(days=2)),
        ("degraded", ["s-fw", "s-canary"], T0 + timedelta(days=2, hours=6)),
        ("ok", [], T0 + timedelta(days=4)),
    ]
    out = silence(changes, T0, T0 + WEEK, {"s-fw": "fw-main", "s-canary": "canary"})
    assert out["seconds"] == 2 * 86400
    by = {s["name"]: s["seconds"] for s in out["sources"]}
    assert by == {"fw-main": 2 * 86400, "canary": 42 * 3600}
    assert [s["name"] for s in out["sources"]] == ["fw-main", "canary"]  # longest first


def test_silence_counts_a_period_that_starts_silent() -> None:
    changes = [("unknown", [], T0 - timedelta(days=2))]
    out = silence(changes, T0, T0 + WEEK, {})
    assert out["seconds"] == WEEK.total_seconds()


# --- trend and the opening sentence --------------------------------------------------------


def test_trend_compares_with_the_previous_period() -> None:
    now = {"events": 40, "high": 3, "max_level": 4, "seconds_at_3_or_more": 7200}
    before = {"events": 20, "high": 3, "max_level": 2, "seconds_at_3_or_more": 0}
    t = trend(now, before)
    assert t["events"] == {"now": 40, "before": 20, "direction": "up"}
    assert t["high"]["direction"] == "same"
    assert t["max_level"]["direction"] == "up"


def test_the_headline_says_silence_before_anything_else() -> None:
    quiet = {"max": 1, "seconds_at_3_or_more": 0}
    silent = {"seconds": 2 * 86400, "sources": [{"name": "fw-main", "seconds": 2 * 86400}]}
    h = headline(quiet, silent, high=0, period_days=7)
    assert h["template"] == "summary.quiet_but_silent"
    assert "fw-main" in h["text"]
    assert "2 days" in h["text"]
    calm = headline(quiet, {"seconds": 0, "sources": []}, high=0, period_days=7)
    assert calm["template"] == "summary.quiet"
    busy = headline(
        {"max": 4, "seconds_at_3_or_more": 7200},
        {"seconds": 0, "sources": []},
        high=2,
        period_days=7,
    )
    assert busy["template"] == "summary.raised"
    assert "4" in busy["text"]
    unknown = headline(
        {"max": None, "seconds_at_3_or_more": 0},
        {"seconds": 0, "sources": []},
        high=0,
        period_days=7,
    )
    assert unknown["template"] == "summary.no_level"


# --- the API ---------------------------------------------------------------------------------


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings())) as c:
        login(c)
        yield c


def test_the_api_summarises_events_of_the_period(client: TestClient) -> None:
    now = datetime.now(UTC).replace(microsecond=0)
    _process(
        client,
        [
            ev(actor="203.0.113.7", type_="ssh.bruteforce", severity=40),
            ev(
                actor="203.0.113.8", type_="web.exploit", severity=80, target="intranet.example.com"
            ),
            ev(actor="192.0.2.10", type_="web.exploit", severity=90, target="192.0.2.20"),
        ],
        now - timedelta(hours=2),
    )
    r = client.get(
        "/api/v1/sites/default/summary",
        params={"from": (now - timedelta(days=1)).isoformat(), "to": now.isoformat()},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["events"]["total"] == 3
    assert body["events"]["high"] == 2
    top = body["top_findings"]
    assert top[0]["severity"] == 90
    assert top[0]["target"] is None  # an address is personal data: not in the summary
    assert top[1]["target"] == "intranet.example.com"
    assert all("actor" not in f for f in top)
    for key in ("level", "silence", "correlations", "coverage", "to_do", "trend", "headline"):
        assert key in body, key
    assert body["previous"]["to"] == body["from"]


def test_the_default_period_is_the_last_seven_days(client: TestClient) -> None:
    body = client.get("/api/v1/sites/default/summary").json()
    start = datetime.fromisoformat(body["from"])
    end = datetime.fromisoformat(body["to"])
    assert end - start == WEEK


@pytest.mark.parametrize(
    "params",
    [
        {"from": "2026-11-20T00:00:00+00:00", "to": "2026-11-10T00:00:00+00:00"},  # backwards
        {"from": "2026-01-01T00:00:00+00:00", "to": "2026-11-10T00:00:00+00:00"},  # > 92 days
        {"from": "yesterday"},
    ],
)
def test_bad_periods_are_refused(client: TestClient, params: dict[str, str]) -> None:
    assert client.get("/api/v1/sites/default/summary", params=params).status_code == 422


def test_an_unknown_site_is_404(client: TestClient) -> None:
    assert client.get("/api/v1/sites/moon/summary").status_code == 404
