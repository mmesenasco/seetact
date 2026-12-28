"""Events API: list with filters and cursor, detail with influence, raw data."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Event

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, push, runtime_of

T0 = datetime(2026, 11, 24, 8, 0, tzinfo=UTC)
CANARY = {
    "local_time_adjusted": "2026-11-24 09:41:05.000000",
    "logtype": 4002,
    "src_host": "203.0.113.7",
    "dst_host": "192.0.2.10",
    "dst_port": 22,
    "node_id": "nas-backup",
    "logdata": {"USERNAME": "root", "PASSWORD": "hunter2"},
}


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _seed(c: TestClient) -> None:
    """Five events a minute apart, of two kinds, from two actors."""
    for i in range(5):
        _process(
            c,
            [
                ev(
                    actor=f"198.51.100.{10 + i % 2}",
                    category="network" if i % 2 else "authentication",
                    type_=f"kind{i}",  # distinct, so ingest does not merge them
                    target="vpn",
                    severity=20 + 10 * i,
                )
            ],
            T0 + timedelta(minutes=i),
        )


def test_events_need_authentication(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        assert c.get("/api/v1/events").status_code == 401
        assert c.get("/api/v1/events/x").status_code == 401


def test_list_is_newest_first_and_paged(client: TestClient) -> None:
    _seed(client)
    page = client.get("/api/v1/events", params={"limit": 2}).json()
    assert [e["severity"] for e in page["items"]] == [60, 50]
    assert page["items"][0]["source"] == "echo"
    assert page["items"][0]["site"] == "default"
    seen = [e["id"] for e in page["items"]]
    while page["next"]:
        page = client.get("/api/v1/events", params={"limit": 2, "before": page["next"]}).json()
        seen += [e["id"] for e in page["items"]]
    assert len(seen) == len(set(seen)) == 5


@pytest.mark.parametrize(
    ("params", "count"),
    [
        ({"category": "network"}, 2),
        ({"actor": "198.51.100.10"}, 3),
        ({"target": "vpn"}, 5),
        ({"min_severity": 40}, 3),
        ({"source": "echo"}, 5),
        ({"source": "canary"}, 0),
        ({"since": (T0 + timedelta(minutes=3)).isoformat()}, 2),
        ({"until": (T0 + timedelta(minutes=1)).isoformat()}, 2),
        ({"site": "default", "category": "authentication", "actor": "198.51.100.10"}, 3),
    ],
)
def test_filters(client: TestClient, params: dict[str, object], count: int) -> None:
    _seed(client)
    r = client.get("/api/v1/events", params=params)
    assert r.status_code == 200, r.text
    assert len(r.json()["items"]) == count


@pytest.mark.parametrize(
    "params",
    [
        {"site": "elsewhere"},
        {"source": "nowhere"},
        {"before": "not-a-cursor"},
        {"since": "yesterday"},
        {"limit": 0},
        {"limit": 1000},
        {"min_severity": 101},
    ],
)
def test_bad_parameters_are_refused(client: TestClient, params: dict[str, object]) -> None:
    assert client.get("/api/v1/events", params=params).status_code in (404, 422)


def test_detail_shows_how_an_event_affected_the_level(client: TestClient) -> None:
    service = runtime_of(client).engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(client, lambda: service.step(now))
    assert push(client, "canary", CANARY).status_code == 202
    call(client, lambda: service.step(now + timedelta(seconds=30)))

    items = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    (item,) = items
    detail = client.get(f"/api/v1/events/{item['id']}").json()
    assert detail["category"] == "honeypot"
    assert detail["actor"] == "203.0.113.7"
    assert detail["target"] == "nas-backup"
    assert detail["source_class"] == "deception"
    influence = detail["influence"]
    assert any(t["id"].startswith("deception.") for t in influence["triggers"])
    assert influence["signal"] is not None
    assert influence["signal"]["decayed"] > 0
    (change,) = [lc for lc in influence["level_changes"] if lc["to"] == 4]
    assert change["rank"] >= 1
    retention = detail["retention"]
    assert retention["event_until"] > retention["raw_until"]
    # the decoy plugin keeps no raw body by default: it would hold the passwords tried
    assert detail["raw"] is False


def test_raw_data_is_served_as_text_only(client: TestClient) -> None:
    hostile = "<b>scan</b>"
    assert push(client, "echo", {"events": [ev(target=hostile)]}).status_code == 202
    (item,) = client.get("/api/v1/events", params={"source": "echo"}).json()["items"]
    assert client.get(f"/api/v1/events/{item['id']}").json()["raw"] is True
    r = client.get(f"/api/v1/events/{item['id']}/raw")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/json")
    body = r.json()
    assert hostile in body["content"]
    assert body["truncated"] is False

    # a stored reference can never point outside the raw directory
    outside = runtime_of(client).settings.data_dir / "outside.txt"
    outside.write_text("not raw data", encoding="utf-8")

    async def tamper() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(update(Event).values(raw_ref="../outside.txt"))

    call(client, tamper)
    assert client.get(f"/api/v1/events/{item['id']}/raw").status_code == 404


def test_unknown_event_and_missing_raw(client: TestClient) -> None:
    assert client.get("/api/v1/events/00000000-0000-0000-0000-000000000000").status_code == 404
    _seed(client)
    (item,) = client.get("/api/v1/events", params={"limit": 1}).json()["items"]
    assert client.get(f"/api/v1/events/{item['id']}").json()["raw"] is False
    assert client.get(f"/api/v1/events/{item['id']}/raw").status_code == 404


def test_hostile_values_come_back_as_data(client: TestClient) -> None:
    hostile = '<script>alert(1)</script>"\\'
    _process(client, [ev(actor="198.51.100.9", target=hostile, severity=10)], T0)
    (item,) = client.get("/api/v1/events").json()["items"]
    assert item["target"] == hostile
    assert client.get("/api/v1/events", params={"target": hostile}).json()["items"]


def test_detail_lists_the_correlations_an_event_completed(client: TestClient) -> None:
    service = runtime_of(client).engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(client, lambda: service.step(now))
    failures = [
        ev(
            actor="198.51.100.30",
            category="authentication",
            type_=f"login{i}",  # distinct, so ingest does not merge them
            target="vpn",
            attributes={"outcome": "failure"},
        )
        for i in range(20)
    ]
    assert push(client, "echo", {"events": failures}).status_code == 202
    call(client, lambda: service.step(now + timedelta(seconds=30)))
    items = client.get("/api/v1/events", params={"actor": "198.51.100.30", "limit": 50}).json()
    assert len(items["items"]) == 20
    found = []
    for item in items["items"]:
        detail = client.get(f"/api/v1/events/{item['id']}").json()
        found += detail["influence"]["correlations"]
    rules = {c["rule"] for c in found}
    assert "corr.authentication_failure_burst" in rules
    burst = next(c for c in found if c["rule"] == "corr.authentication_failure_burst")
    assert burst["title"].startswith("Many failed sign-ins")
    assert burst["events"] >= 20


# --- dismissing (ADR 0030) -------------------------------------------------------------------


def _decoy_test(client: TestClient) -> str:
    service = runtime_of(client).engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(client, lambda: service.step(now))
    assert push(client, "canary", CANARY).status_code == 202
    second = {**CANARY, "logtype": 4000, "logdata": {"SESSION": "0"}}
    assert push(client, "canary", second).status_code == 202
    call(client, lambda: service.step(now + timedelta(seconds=30)))
    assert client.get("/api/v1/level").json()[0]["level"] == 4
    items = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    assert len(items) == 2
    return str(items[0]["id"])


def test_dismissing_a_test_lowers_the_level_and_is_kept(client: TestClient) -> None:
    event_id = _decoy_test(client)
    r = client.post(
        f"/api/v1/events/{event_id}/dismiss",
        json={"category": "test", "reason": "my SSH test from 192.0.2.153", "related": True},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["dismissed"]) == 2  # the related decoy event from the same address
    assert body["level"] < 4
    detail = client.get(f"/api/v1/events/{event_id}").json()
    assert detail["dismissed"]["category"] == "test"
    assert detail["influence"]["signal"] is None
    history = client.get("/api/v1/level/history?site=default").json()
    assert any(h.get("reason_template") == "level.fall.dismissed" for h in history)
    # audited, without the clear address in the evidence
    assert client.get("/api/v1/evidence/verify").json()["ok"]

    async def audit() -> list[dict[str, Any]]:
        async with runtime_of(client).sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "event.dismissed"))
            return [r.details for r in rows]

    (details,) = call(client, audit)
    assert details["category"] == "test"
    assert "192.0.2.153" not in str(details)  # the reason is kept, its address is not
    assert (
        client.post(
            f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": "again"}
        ).status_code
        == 409
    )


def test_a_new_hit_after_a_dismissal_is_not_folded_into_it(client: TestClient) -> None:
    event_id = _decoy_test(client)
    client.post(
        f"/api/v1/events/{event_id}/dismiss",
        json={"category": "test", "reason": "test", "related": True},
    ).raise_for_status()
    assert push(client, "canary", CANARY).status_code == 202  # same content, within dedup
    service = runtime_of(client).engine_service
    assert service is not None
    call(client, lambda: service.step(datetime.now(UTC) + timedelta(minutes=1)))
    assert client.get("/api/v1/level").json()[0]["level"] == 4
    items = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    assert len(items) == 3
    assert items[0]["dismissed"] is None


def test_dismissing_needs_admin_and_a_reason(client: TestClient) -> None:
    event_id = _decoy_test(client)
    assert (
        client.post(
            f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": ""}
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/events/{event_id}/dismiss", json={"category": "oops", "reason": "test"}
        ).status_code
        == 422
    )
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    r = client.post(
        f"/api/v1/events/{event_id}/dismiss",
        json={"category": "test", "reason": "test"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403
