"""Episodes (ADR 0037): events of one actor, each within 15 minutes of the previous one.

Addresses are RFC 5737; scenario names are invented."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select
from starlette.testclient import TestClient

from teufelsberg.ai.episode_source import episode_head
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput
from teufelsberg.engine.pipeline import CORRELATION_SOURCE
from teufelsberg.episodes import GAP, combined_outcome, group, happened
from teufelsberg.neighbours import groups
from teufelsberg.web.views import seen_by_text

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

T0 = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)
SCANNER = "203.0.113.53"


def e(
    n: int,
    at: datetime,
    actor: str | None = SCANNER,
    type_: str = "http-probing",
    target: str | None = "example.org",
    **kw: Any,
) -> dict[str, Any]:
    return {
        "id": f"ev-{n:03d}",
        "site": "default",
        "source": "crowdsec",
        "received_at": at.isoformat(),
        "category": "network",
        "type": type_,
        "severity": kw.get("severity", 30),
        "count": kw.get("count", 1),
        "actor": actor,
        "target": target,
        "outcome": kw.get("outcome"),
        "dismissed": kw.get("dismissed"),
    }


def _group(events: list[dict[str, Any]], **kw: Any) -> list[dict[str, Any]]:
    return group(events, since=T0 - timedelta(hours=1), until=T0 + timedelta(hours=1), **kw)


# --- grouping --------------------------------------------------------------------------------


def test_a_scanner_burst_is_one_episode() -> None:
    burst = [
        e(1, T0, type_="http-probing", outcome="blocked"),
        e(2, T0 + timedelta(seconds=20), type_="admin-interface-probing", outcome="blocked"),
        e(3, T0 + timedelta(seconds=40), type_="sensitive-files", target="ha.example.org"),
        e(4, T0 + timedelta(minutes=1), type_="cve-probing", severity=70, count=3),
    ]
    (ep,) = _group(list(reversed(burst)))
    assert ep["actor"] == SCANNER
    assert (ep["events"], ep["count"], ep["max_severity"]) == (4, 6, 70)
    assert ep["types"] == [
        "http-probing",
        "admin-interface-probing",
        "sensitive-files",
        "cve-probing",
    ]
    assert ep["targets"] == ["example.org", "ha.example.org"]
    assert (ep["first_seen_at"], ep["last_seen_at"]) == (
        T0.isoformat(),
        (T0 + timedelta(minutes=1)).isoformat(),
    )
    assert [i["id"] for i in ep["items"]] == ["ev-004", "ev-003", "ev-002", "ev-001"]
    assert ep["outcome"] is None  # two blocked, two unknown: no reassurance


def test_the_gap_decides() -> None:
    joined = _group([e(1, T0), e(2, T0 + GAP)])
    assert len(joined) == 1
    split = _group([e(1, T0), e(2, T0 + GAP + timedelta(seconds=1))])
    assert [ep["events"] for ep in split] == [1, 1]
    chain = _group([e(n, T0 + n * timedelta(minutes=14)) for n in range(5)])
    assert len(chain) == 1  # each within 15 minutes of the previous one


def test_actors_sites_and_events_without_actor() -> None:
    other = e(2, T0, actor="198.51.100.9")
    elsewhere = {**e(3, T0), "site": "branch"}
    lonely = [e(4, T0, actor=None), e(5, T0 + timedelta(seconds=5), actor=None)]
    episodes = _group([e(1, T0), other, elsewhere, *lonely])
    assert sorted(ep["events"] for ep in episodes) == [1, 1, 1, 1, 1]


def test_not_blocked_wins() -> None:
    assert combined_outcome(["blocked", "blocked"]) == "blocked"
    assert combined_outcome(["blocked", "not_blocked", None]) == "not_blocked"
    assert combined_outcome(["blocked", None]) is None
    assert combined_outcome([]) is None


def test_edges_of_the_window_and_patterns() -> None:
    since, until = T0, T0 + timedelta(hours=1)
    near_start = e(1, since + timedelta(minutes=2))
    near_end = e(2, until - timedelta(minutes=3), actor="198.51.100.9")
    hit = [{"rule": "corr.actor_many_assets", "title": "One actor touched many assets"}]
    a, b = group([near_start, near_end], since=since, until=until, correlations={"ev-001": hit * 2})
    assert (b["may_start_earlier"], b["may_continue_later"]) == (True, False)
    assert (a["may_start_earlier"], a["may_continue_later"]) == (False, True)
    assert b["correlations"] == hit
    assert a["correlations"] == []


# --- the API and the pages ---------------------------------------------------------------------


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _burst(client: TestClient, at: datetime, actor: str = SCANNER) -> None:
    for n, scenario in enumerate(("http-probing", "admin-interface-probing", "wordpress-scan")):
        _process(
            client,
            [ev(actor=actor, type_=scenario, target="example.org")],
            at + n * timedelta(seconds=30),
        )


def _rows(client: TestClient, model: Any) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(model)) or 0)

    return int(call(client, go))


def test_the_api_groups_and_filters(client: TestClient) -> None:
    now = datetime.now(UTC)
    _burst(client, now - timedelta(hours=36))  # outside the default window
    _burst(client, now - timedelta(minutes=30))
    _burst(client, now - timedelta(minutes=20), actor="198.51.100.77")
    inputs = _rows(client, EngineInput)
    body = client.get("/api/v1/episodes").json()
    assert [(ep["actor"], ep["events"]) for ep in body["items"]] == [
        ("198.51.100.77", 3),
        (SCANNER, 3),
    ]
    assert body["truncated"] is False
    assert body["correlations_complete"] is True
    only = client.get("/api/v1/episodes", params={"actor": SCANNER}).json()["items"]
    assert [ep["actor"] for ep in only] == [SCANNER]
    older = client.get("/api/v1/episodes", params={"until": body["older"]}).json()["items"]
    assert [(ep["actor"], ep["events"]) for ep in older] == [(SCANNER, 3)]
    assert (
        client.get("/api/v1/episodes", params={"since": "2026-01-01T00:00:00+00:00"}).status_code
        == 422
    )
    assert client.get("/api/v1/episodes", params={"site": "nowhere"}).status_code == 404
    assert _rows(client, EngineInput) == inputs  # reading writes nothing


def test_caps_are_reported(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("teufelsberg.events_api.MAX_EPISODE_EVENTS", 2)
    _burst(client, datetime.now(UTC) - timedelta(minutes=10))
    body = client.get("/api/v1/episodes").json()
    assert body["truncated"] is True
    assert sum(ep["events"] for ep in body["items"]) == 2
    assert "only the most recent part is shown" in client.get("/events").text


def test_correlation_patterns_show_on_the_episode(client: TestClient) -> None:
    now = datetime.now(UTC)
    _burst(client, now - timedelta(minutes=5))
    member = client.get("/api/v1/events").json()["items"][0]["id"]
    rt = runtime_of(client)

    async def hit() -> None:
        async with rt.sessionmaker.begin() as s:
            seq = int(await s.scalar(select(func.max(EngineInput.seq))) or 0) + 1
            s.add(
                EngineInput(
                    site_id=rt.site_ids["default"],
                    seq=seq,
                    at=now,
                    kind="event",
                    payload={
                        "source_id": CORRELATION_SOURCE,
                        "type": "corr.actor_many_assets",
                        "members": [member],
                    },
                    config_version="test",
                )
            )

    call(client, hit)
    (ep,) = client.get("/api/v1/episodes").json()["items"]
    assert [c["rule"] for c in ep["correlations"]] == ["corr.actor_many_assets"]


def test_pages_show_episodes_by_default(client: TestClient) -> None:
    _burst(client, datetime.now(UTC) - timedelta(minutes=10))
    page = client.get("/events").text
    assert SCANNER in page
    assert "3 events, " in page
    assert "Admin interface probing" in page  # in words; the tool's own name on hover
    assert "<details>" in page
    assert "Every event" in page
    every = client.get("/events", params={"view": "all"}).text
    assert every.count('class="grow"><a class="row-title" href="/events/') == 3
    assert "3 events, " not in every
    assert "3 events, " in client.get("/").text


# --- by when it happened, and who saw it (ADR 0037, amended 2026-12-25) ------------------


def _seen(n: int, happened: datetime, arrived: datetime, **kw: Any) -> dict[str, Any]:
    source = kw.pop("source", "crowdsec")
    return {**e(n, arrived, **kw), "observed_at": happened.isoformat(), "source": source}


def test_a_late_event_joins_its_visit_and_does_not_rename_it() -> None:
    minute = timedelta(minutes=1)
    first = _seen(1, T0 + minute, T0 + minute, source="ids")
    before = _group([first])[0]
    late = _seen(2, T0, T0 + 40 * minute, source="waf")
    (after,) = _group([first, late])
    assert after["id"] == before["id"]  # cases and AI readings refer to it
    assert after["first_event_id"] == "ev-001"
    assert after["first_seen_at"] == T0.isoformat()
    items = {i["id"]: i["happened_at"] for i in after["items"]}
    assert items == {"ev-001": None, "ev-002": T0.isoformat()}


def test_a_time_that_cannot_be_believed_is_not_used() -> None:
    at = T0
    assert happened(at, at + timedelta(minutes=10)) == at  # after it arrived
    assert happened(at, at - timedelta(days=2)) == at  # days before
    assert happened(at, None) == at
    assert happened(at, at - timedelta(hours=2)) == at - timedelta(hours=2)
    assert happened(at.replace(tzinfo=None), at) == at  # as SQLite returns it


def test_what_a_source_only_saw_decides_nothing_by_itself() -> None:
    assert combined_outcome(["blocked", "seen"]) == "blocked"
    assert combined_outcome(["blocked", "seen", "not_blocked"]) == "not_blocked"
    assert combined_outcome(["seen", "seen"]) == "seen"
    assert combined_outcome(["seen", None]) is None
    assert combined_outcome(["blocked", "seen", None]) is None


def test_an_episode_says_who_saw_it_and_what_each_says() -> None:
    (ep,) = _group(
        [
            _seen(1, T0, T0, source="ids", outcome="seen"),
            _seen(2, T0, T0, source="crowdsec", outcome="blocked"),
            _seen(3, T0, T0, source="ids", outcome="seen"),
        ]
    )
    assert ep["outcome"] == "blocked"
    assert ep["seen_by"] == [
        {"source": "ids", "events": 2, "outcome": "seen"},
        {"source": "crowdsec", "events": 1, "outcome": "blocked"},
    ]
    assert seen_by_text(ep["seen_by"]) == "Seen by 2 tools: ids saw it; crowdsec blocked it"
    silent = [{"source": "a", "outcome": None}, {"source": "b", "outcome": None}]
    assert seen_by_text(silent) == "Seen by 2 tools: a, b. None says whether it was stopped"


def test_what_stopped_one_neighbour_says_nothing_of_another() -> None:
    def member(actor: str, outcome: str) -> dict[str, Any]:
        (ep,) = _group([_seen(1, T0, T0, actor=actor, outcome=outcome)])
        return {**ep, "id": actor}

    (found,) = groups(
        [member("203.0.113.1", "blocked"), member("203.0.113.2", "seen")], lambda _ip: None
    )
    assert found["outcome"] is None


def test_the_page_of_an_episode_reads_it_like_the_list(client: TestClient) -> None:
    """The list groups a window; a page, a case and the AI walk the database from one
    event. A late event must be in both, and the episode must keep its name."""
    now = datetime.now(UTC).replace(microsecond=0)
    start = now - timedelta(minutes=50)
    _process(client, [ev(type_="first", observed=start)], start)
    _process(client, [ev(type_="late", observed=start - timedelta(minutes=2))], now)
    (ep,) = client.get("/api/v1/episodes").json()["items"]
    assert ep["events"] == 2
    ids = {i["type"]: i["id"] for i in ep["items"]}
    assert ep["first_event_id"] == ids["first"]
    rt = runtime_of(client)
    for event_id in ids.values():
        head = call(client, lambda i=event_id: episode_head(rt, i))
        assert head.first_event_id == ids["first"]
        assert [x.type for x in head.events] == ["late", "first"]
        page = client.get(f"/episodes/{event_id}")
        assert page.status_code == 200
    listed = client.get("/events").text
    assert "Arrived late" in listed
    assert "Times are when each event happened" in listed
    assert "Times are when seetact received them" in client.get("/events?view=all").text
