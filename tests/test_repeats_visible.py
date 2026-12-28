"""Repeats are visible: the event list orders by the last occurrence, rows show how many
times an event happened, the raw data says it is the first, and the source page counts
repeats (lab finding: a repeated FortiGate test looked like lost data)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .ingest_support import _process, ev

T0 = datetime(2026, 11, 24, 8, 0, tzinfo=UTC)


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _seed(c: TestClient) -> None:
    """``a`` at 08:00, ``b`` at 08:01, ``a`` again at 08:03 (merged into the first)."""
    for kind, minute in (("a", 0), ("b", 1), ("a", 3)):
        _process(
            c, [ev(type_=kind, actor="198.51.100.10", target="vpn")], T0 + timedelta(minutes=minute)
        )


def test_a_repeat_moves_its_event_to_the_top(client: TestClient) -> None:
    _seed(client)
    items = client.get("/api/v1/events").json()["items"]
    assert [(e["type"], e["count"]) for e in items] == [("a", 2), ("b", 1)]
    page = client.get("/api/v1/events", params={"limit": 1}).json()
    assert page["items"][0]["type"] == "a"
    rest = client.get("/api/v1/events", params={"limit": 1, "before": page["next"]}).json()
    assert [e["type"] for e in rest["items"]] == ["b"]
    assert rest["next"] is None


def test_the_window_holds_events_that_occurred_in_it(client: TestClient) -> None:
    _seed(client)
    since = (T0 + timedelta(minutes=2)).isoformat()
    assert [
        e["type"] for e in client.get("/api/v1/events", params={"since": since}).json()["items"]
    ] == ["a"]
    until = (T0 + timedelta(seconds=30)).isoformat()
    assert [
        e["type"] for e in client.get("/api/v1/events", params={"until": until}).json()["items"]
    ] == ["a"]


def test_the_row_shows_the_last_time_and_the_count(client: TestClient) -> None:
    _seed(client)
    page = client.get("/events", params={"view": "all"}).text
    assert "\u00d72, first at 08:00" in page
    assert page.index("08:03") < page.index("08:01")  # the repeat's time, at the top


def test_source_page_counts_repeats(client: TestClient) -> None:
    now = datetime.now(UTC)
    for seconds in (0, 1, 2):  # one new event and two repeats, in the current window
        _process(client, [ev(type_="a", actor="198.51.100.10")], now + timedelta(seconds=seconds))
    counts = client.get("/api/v1/sources/echo").json()["last_24h"]
    assert counts["accepted"] == 1
    assert counts["deduplicated"] == 2
    page = client.get("/settings/sources/echo").text
    assert "1 new events, 2 repeats merged into existing events" in page
    assert "moves to the top of the list" in page


def test_counts_survive_the_hourly_rollup(client: TestClient) -> None:
    from .ingest_support import call, runtime_of

    rt = runtime_of(client)
    hour_ago = datetime.now(UTC) - timedelta(hours=1)
    for seconds in (0, 1):
        _process(
            client, [ev(type_="a", actor="198.51.100.10")], hour_ago + timedelta(seconds=seconds)
        )
    later = datetime.now(UTC) + timedelta(minutes=5)
    assert call(client, lambda: rt.rollup.run_once(later)) >= 1
    assert not call(client, lambda: _open_windows(rt))
    counts = client.get("/api/v1/sources/echo").json()["last_24h"]
    assert (counts["accepted"], counts["deduplicated"]) == (1, 1)


async def _open_windows(rt: object) -> list[object]:
    from sqlalchemy import select

    from teufelsberg.db.models import IngestWindow

    async with rt.sessionmaker() as s:  # type: ignore[attr-defined]
        now = datetime.now(UTC) - timedelta(minutes=30)
        return list(await s.scalars(select(IngestWindow).where(IngestWindow.window_start < now)))


def test_event_page_says_the_raw_data_is_the_first(client: TestClient) -> None:
    from .ingest_support import push

    one = {"category": "network", "type": "a", "actor": "198.51.100.10", "severity": 30}
    body = {"events": [{**one, "observed_at": datetime.now(UTC).isoformat()}]}
    for _ in range(3):
        assert push(client, "echo", body).status_code == 202
    [event] = client.get("/api/v1/events").json()["items"]
    assert event["count"] == 3
    page = client.get(f"/events/{event['id']}").text
    assert "3 identical events, merged into this one" in page
    assert "Show what the source sent" in page  # the echo source keeps raw data
    assert "the 2 identical messages merged into this event afterwards" in page
    assert "\n  &#34;events&#34;: [" in page  # the JSON is indented to read, not one long line


def test_raw_data_is_indented_only_when_it_is_json() -> None:
    from teufelsberg.web.routes import readable_raw

    assert readable_raw('{"a":[1,2]}') == '{\n  "a": [\n    1,\n    2\n  ]\n}'
    assert readable_raw("<134>Dec  6 host msg") == "<134>Dec  6 host msg"
    assert readable_raw("42") == "42"


def test_a_long_raw_line_cannot_widen_the_event_page() -> None:
    from pathlib import Path

    css = (Path(__file__).parent.parent / "src/teufelsberg/web/static/app.css").read_text()
    assert "grid-template-columns: minmax(0, 1fr) minmax(0, 1fr)" in css
