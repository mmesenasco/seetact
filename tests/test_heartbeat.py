"""How seetact knows a source is alive (ADR 0050): the heartbeat endpoint, the heartbeat
interval, and "liveness unknown" for push sources that only send events."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Event, Source
from teufelsberg.ingest.liveness import liveness

from .conftest import csrf_header, login
from .ingest_support import SECRET, call, ev, push, runtime_of


def _beat(c: TestClient, source: str = "echo", secret: str = SECRET, body: bytes = b"") -> Any:
    return c.post(
        f"/ingest/{source}/heartbeat",
        content=body,
        headers={"Authorization": f"Bearer {secret}"},
    )


def _row(c: TestClient, name: str) -> Source:
    rt = runtime_of(c)

    async def go() -> Source:
        async with rt.sessionmaker() as s:
            row = await s.scalar(select(Source).where(Source.config_ref == name))
            assert row is not None
            return row

    return call(c, go)  # type: ignore[no-any-return]


def _events(c: TestClient) -> int:
    rt = runtime_of(c)

    async def go() -> int:
        async with rt.sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(Event)) or 0)

    return call(c, go)  # type: ignore[no-any-return]


def _check(c: TestClient, at: datetime) -> dict[str, str]:
    rt = runtime_of(c)

    async def go() -> dict[str, str]:
        await rt.freshness.check(at)
        return await rt.freshness.statuses()

    return call(c, go)  # type: ignore[no-any-return]


@pytest.fixture
def beating(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = ingest_settings(heartbeat_interval_s="5m")
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        yield c


# --- the endpoint -------------------------------------------------------------------------


def test_a_heartbeat_is_a_sign_of_life_and_no_event(ingest_client: TestClient) -> None:
    r = _beat(ingest_client)
    assert r.status_code == 204, r.text
    row = _row(ingest_client, "echo")
    assert row.last_heartbeat_at is not None
    assert row.last_success_at is not None
    assert row.last_event_at is None
    assert row.status == "ok"
    assert _events(ingest_client) == 0


def test_a_heartbeat_needs_the_sources_secret(ingest_client: TestClient) -> None:
    assert _beat(ingest_client, secret="wrong").status_code == 401
    assert _beat(ingest_client, source="nope").status_code == 401
    assert _row(ingest_client, "echo").last_heartbeat_at is None


def test_a_heartbeat_has_no_body(ingest_client: TestClient) -> None:
    assert _beat(ingest_client, body=b"x" * 2048).status_code == 413
    assert _beat(ingest_client, body=b"ping").status_code == 204


def test_heartbeats_count_against_the_request_limit(
    ingest_settings: Callable[..., Settings],
) -> None:
    with TestClient(
        create_app(ingest_settings(hard_limit_per_min=2)), client=("198.51.100.5", 1)
    ) as c:
        assert _beat(c).status_code == 204
        assert _beat(c).status_code == 204
        assert _beat(c).status_code == 429


# --- the interval ------------------------------------------------------------------------


def test_the_interval_is_a_duration_within_bounds(make_settings: Callable[..., Settings]) -> None:
    ok = make_settings(sources=[{"name": "a", "plugin": "echo", "heartbeat_interval_s": "5m"}])
    assert ok.sources[0].heartbeat_interval_s == 300
    for bad in (30, "2d"):
        with pytest.raises(ValueError, match="heartbeat_interval_s"):
            make_settings(sources=[{"name": "a", "plugin": "echo", "heartbeat_interval_s": bad}])


def test_with_an_interval_only_heartbeats_keep_it_ok(beating: TestClient) -> None:
    rt = runtime_of(beating)
    assert rt.sources["echo"].expected_freshness_s == 900
    assert _beat(beating).status_code == 204
    beat_at = _row(beating, "echo").last_heartbeat_at
    assert beat_at is not None
    # events keep arriving, but no heartbeat for three intervals: stale
    assert push(beating, "echo", {"events": [ev()]}).status_code == 202
    assert _check(beating, beat_at + timedelta(minutes=14))["echo"] == "ok"
    assert _check(beating, beat_at + timedelta(minutes=16))["echo"] == "stale"
    # an event does not bring it back; a heartbeat does
    assert push(beating, "echo", {"events": [ev(type_="other")]}).status_code == 202
    assert _row(beating, "echo").status == "stale"
    assert _beat(beating).status_code == 204
    assert _row(beating, "echo").status == "ok"

    async def reasons() -> list[str]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry).where(AuditEntry.action == "source.status_changed")
            )
            return [str(r.details.get("reason")) for r in rows]

    assert "no heartbeat for over 900 s" in call(beating, reasons)


# --- liveness ----------------------------------------------------------------------------


def test_a_heartbeat_interval_is_the_strongest(beating: TestClient) -> None:
    assert liveness(runtime_of(beating).sources["echo"]) == "heartbeat"


def test_push_sources_with_events_only(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    assert liveness(rt.sources["echo"]) == "events"
    assert liveness(rt.sources["canary"]) == "events"


def test_crowdsec_with_its_lapi_has_a_built_in_signal(
    make_settings: Callable[..., Settings], secret_file: Any
) -> None:
    settings = make_settings(
        sources=[
            {
                "name": "crowdsec",
                "plugin": "crowdsec",
                "secret_file": secret_file,
                "options": {
                    "lapi_url": "http://192.0.2.7:8080",
                    "bouncer_key_file": str(secret_file),
                },
            }
        ]
    )
    with TestClient(create_app(settings)) as c:
        assert liveness(runtime_of(c).sources["crowdsec"]) == "signal"


def test_pages_say_how_seetact_knows(ingest_client: TestClient) -> None:
    login(ingest_client)
    ingest_client.headers.update(csrf_header(ingest_client))
    page = ingest_client.get("/settings/sources/canary").text
    assert "Liveness unknown" in page
    assert "/ingest/canary/heartbeat" in page
    overview = ingest_client.get("/").text
    assert "can only be judged by their events" in overview


def test_the_page_shows_the_last_heartbeat(beating: TestClient) -> None:
    login(beating)
    _beat(beating)
    page = beating.get("/settings/sources/echo").text
    assert "Heartbeat every 5 min" in page
    assert "Last heartbeat" in page
    assert "Liveness unknown" not in page


def test_the_setup_steps_give_the_heartbeat_command(ingest_client: TestClient) -> None:
    login(ingest_client)
    ingest_client.headers.update(csrf_header(ingest_client))
    r = ingest_client.post("/api/v1/sources/canary/tokens", json={"name": "setup"})
    assert r.status_code == 201, r.text
    last = r.json()["setup"][-1]
    assert "/ingest/canary/heartbeat" in last["content"]
    assert "curl" in last["content"]
    assert r.json()["token"] in last["content"]


# --- heartbeats without an interval -------------------------------------------------------


def test_heartbeats_without_an_interval_are_not_unknown(ingest_client: TestClient) -> None:
    login(ingest_client)
    assert _beat(ingest_client, source="canary").status_code == 204
    rt = runtime_of(ingest_client)
    row = _row(ingest_client, "canary")
    assert liveness(rt.sources["canary"], row.last_heartbeat_at) == "heartbeat_unset"
    page = ingest_client.get("/settings/sources/canary").text
    assert "Liveness unknown" not in page
    assert "Heartbeats arrive" in page
    assert "no interval is set" in page
    sources = ingest_client.get("/settings/sources").text
    assert sources.count("liveness unknown") == 2  # crowdsec and echo, no longer canary
    overview = ingest_client.get("/").text
    assert "(crowdsec, echo)" in overview
    assert ingest_client.get("/api/v1/sources/canary").json()["last_heartbeat_at"] is not None


def test_an_old_heartbeat_does_not_count(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    long_ago = datetime(2026, 1, 1, tzinfo=UTC)
    assert liveness(rt.sources["canary"], long_ago) == "events"
