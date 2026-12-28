"""What came before an event ("Seen before"): one history for the AI triage and for the
person reading the event (level 0 of the local-model analysis, PR A)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Event

from .conftest import csrf_header, login
from .ingest_support import _process, call, runtime_of

T0 = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)
SCANNER = "203.0.113.53"
OTHER = "203.0.113.77"
THIRD = "198.51.100.200"


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Any) -> Iterator[TestClient]:
    settings = make_settings(
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _in(c: TestClient, at: datetime, **event: Any) -> None:
    body = {
        "category": "network",
        "type": "probe",
        "observed_at": at.isoformat(),
        "actor": SCANNER,
        "target": "192.0.2.200",
        "severity": 30,
        **event,
    }
    _process(c, [body], at)


def _event(c: TestClient, at: datetime) -> Event:
    async def go() -> Event:
        async with runtime_of(c).sessionmaker() as s:
            return (await s.scalars(select(Event).where(Event.received_at == at))).one()

    return call(c, go)  # type: ignore[no-any-return]


def _mark(c: TestClient, at: datetime, **values: Any) -> None:
    async def go() -> None:
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(update(Event).where(Event.received_at == at).values(**values))

    call(c, go)


def _history(c: TestClient) -> str:
    """Three earlier probes of the scanner, two other addresses, two dismissals, one
    expected event; then the event under test."""
    for days, actor in ((20, SCANNER), (10, SCANNER), (2, OTHER), (1, SCANNER)):
        _in(c, T0 - timedelta(days=days), actor=actor)
    _in(c, T0 - timedelta(hours=3), actor=THIRD)
    _in(c, T0 - timedelta(hours=2), actor=THIRD, type="other")  # another type: not counted
    _mark(c, T0 - timedelta(days=20), dismissed_at=T0, dismissed_category="test")
    _mark(c, T0 - timedelta(days=2), dismissed_at=T0, dismissed_category="false_positive")
    _mark(c, T0 - timedelta(days=10), expected_by="ex-1")
    _in(c, T0)
    return _event(c, T0).id


def test_the_api_counts_what_came_before(client: TestClient) -> None:
    event_id = _history(client)
    p = client.get(f"/api/v1/events/{event_id}/precedents").json()
    assert p == {
        "window_days": 30,
        "actor_events": 3,
        "actor_first_seen_days_ago": 20,
        "other_addresses": 1,  # only THIRD is within the 24 hours; OTHER was two days ago
        "dismissed": {"false_positive": 1, "test": 1},
        "expected": 1,
        "last_seen_at": (T0 - timedelta(hours=3)).isoformat(),
        "source_days": 20,
    }
    blob = json.dumps(p)
    for clear in (SCANNER, OTHER, THIRD, "192.0.2.200"):
        assert clear not in blob  # counts and dates only


def test_the_event_itself_and_other_types_are_left_out(client: TestClient) -> None:
    _in(client, T0, actor=SCANNER)
    _mark(client, T0, dismissed_at=T0, dismissed_category="test")
    p = client.get(f"/api/v1/events/{_event(client, T0).id}/precedents").json()
    assert p["actor_events"] == 0
    assert p["dismissed"] == {}
    assert p["last_seen_at"] is None
    assert client.get("/api/v1/events/nope/precedents").status_code == 404


def test_the_panel_says_it_in_words(client: TestClient) -> None:
    event_id = _history(client)
    page = client.get(f"/events/{event_id}").text
    assert f'hx-get="/events/{event_id}/seen-before"' in page  # loaded after the page
    panel = client.get(f"/events/{event_id}/seen-before").text
    assert "This address sent 3 earlier events in the last 30 days, the first 20 days ago." in panel
    assert "1 other addresses sent the same kind of event in the 24 hours before." in panel
    assert "1 as a test" in panel
    assert "1 as a false positive" in panel
    assert "1 events of this kind were expected by an exception." in panel
    assert "seetact has received events from this source for 20 days only" in panel
    assert "/events?view=all&amp;type=probe" in panel


def test_a_first_time_says_so_and_how_young_the_source_is(client: TestClient) -> None:
    _in(client, T0)
    panel = client.get(f"/events/{_event(client, T0).id}/seen-before").text
    assert "First time seen in the last 30 days." in panel
    assert "seetact has received events from this source for less than a day" in panel
    assert "Show these events" not in panel


def test_the_events_list_filters_by_type(client: TestClient) -> None:
    _in(client, T0 - timedelta(minutes=30), type="probe")
    _in(client, T0, type="other")
    found = client.get("/api/v1/events", params={"type": "other"}).json()["items"]
    assert [e["type"] for e in found] == ["other"]
    assert client.get("/api/v1/events", params={"type": "bad type!"}).status_code == 422
    page = client.get("/events", params={"view": "all", "type": "other"}).text
    assert 'name="type" value="other"' in page
    assert "/events/" + _event(client, T0).id in page
    assert "/events/" + _event(client, T0 - timedelta(minutes=30)).id not in page
