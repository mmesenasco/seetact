"""Scoped exceptions for known actors (ADR 0038)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, NotificationOutbox, ScopedException
from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.evaluator import Correlator
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import (
    EventSeen,
    ExceptionAdded,
    ExceptionExpired,
    ExceptionRemoved,
    SignalAdded,
)
from teufelsberg.engine.pipeline import derived_inputs

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of
from .test_engine import CONFIG, T0, at, engine, levels

ROUTER = "192.0.2.1"


def _exception(
    when: Any = None,
    *,
    xid: str = "x1",
    source: str = "s-canary",
    actor: str = ROUTER,
    types: tuple[str, ...] = ("opencanary.http.get",),
    target: str | None = "nas-backup",
    days: int = 30,
) -> ExceptionAdded:
    when = when or T0
    return ExceptionAdded(
        at=when,
        exception_id=xid,
        source_id=source,
        actor=actor,
        types=types,
        target=target,
        until=when + timedelta(days=days),
    )


def _probe(
    when: Any,
    *,
    type: str = "opencanary.http.get",
    target: str | None = "nas-backup",
    actor: str = ROUTER,
    source: str = "s-canary",
    **attributes: Any,
) -> EventSeen:
    return EventSeen(
        at=when,
        event_id=f"p-{when.isoformat()}-{type}-{target}-{source}",
        source_id=source,
        category="honeypot",
        type=type,
        severity=45,
        actor=actor,
        target=target,
        attributes=attributes,
    )


def test_an_expected_event_adds_no_signal_and_no_trigger() -> None:
    e = engine()
    e.apply(_exception())
    probe = _probe(at(hours=1))
    assert e.expected_by(probe) == "x1"
    changes = e.apply(probe)
    assert not any(isinstance(c, SignalAdded) for c in changes)
    assert levels(changes) == []
    assert e.level == 1
    assert e.state.triggers == []


def test_anything_else_from_the_same_actor_counts() -> None:
    for other in (
        _probe(at(hours=1), type="opencanary.ssh.login_attempt"),  # another type
        _probe(at(hours=1), target="web-decoy"),  # another target
        _probe(at(hours=1), actor="192.0.2.2"),  # another address
    ):
        e = engine()
        e.apply(_exception())
        assert e.expected_by(other) is None
        assert levels(e.apply(other)) == [4]


def test_another_source_counts() -> None:
    e = engine()
    e.apply(_exception())
    probe = _probe(at(hours=1), source="s-ids", type="opencanary.http.get")
    assert e.expected_by(probe) is None


def test_decoy_credentials_and_late_tactics_always_count() -> None:
    e = engine()
    e.apply(_exception())
    assert e.expected_by(_probe(at(hours=1), decoy_credential=True)) is None
    assert levels(e.apply(_probe(at(hours=1), decoy_credential=True))) == [5]
    tactic = sorted(CONFIG.late_tactics)[0]
    assert e.expected_by(_probe(at(hours=2), attack_tactic=tactic)) is None


def test_without_a_target_every_target_of_the_types_is_expected() -> None:
    e = engine()
    e.apply(_exception(target=None))
    assert e.expected_by(_probe(at(hours=1), target="web-decoy")) == "x1"


def test_a_network_covers_its_addresses() -> None:
    e = engine()
    e.apply(_exception(source="s-ids", actor="192.0.2.0/28", types=("ids.alert",), target=None))
    assert e.expected_by(_probe(at(hours=1), source="s-ids", type="ids.alert", actor="192.0.2.9"))
    assert not e.expected_by(
        _probe(at(hours=1), source="s-ids", type="ids.alert", actor="192.0.2.99")
    )


def test_expiry_removal_and_renewal() -> None:
    e = engine()
    e.apply(_exception(days=1))
    assert e.expected_by(_probe(at(hours=23)))
    assert not e.expected_by(_probe(at(hours=25)))  # past its expiry, even before the input
    e.apply(_exception(at(hours=25), days=1))  # renewed: the same id replaces it
    assert e.expected_by(_probe(at(hours=26)))
    e.apply(ExceptionRemoved(at=at(hours=27), exception_id="x1"))
    assert not e.expected_by(_probe(at(hours=28)))
    e.apply(_exception(at(hours=29), days=1))
    e.apply(ExceptionExpired(at=at(hours=30), exception_id="x1"))
    assert e.state.exceptions == {}


def test_exceptions_survive_a_restart() -> None:
    e = engine()
    e.apply(_exception())
    again = Engine.restore(CONFIG, e.snapshot())
    assert again.expected_by(_probe(at(hours=1))) == "x1"


def test_an_expected_event_feeds_no_correlation() -> None:
    rules = load_rules()
    e = engine()
    e.apply(_exception())
    probe = _probe(at(hours=1))
    e.apply(probe)
    assert derived_inputs(e, Correlator(rules), probe) == []


def test_the_scenario_holds() -> None:
    from teufelsberg.engine.scenarios import check, load_scenarios, run_scenario

    (scenario,) = [s for s in load_scenarios() if s.name == "router_probes_decoy"]
    timeline = run_scenario(scenario, CONFIG, load_rules())
    assert check(scenario, timeline) == []


# --- API, service and pages ------------------------------------------------------------------


GET = {
    "local_time_adjusted": "2026-11-24 09:41:05.000000",
    "logtype": 3000,
    "src_host": ROUTER,
    "dst_host": "192.0.2.10",
    "dst_port": 80,
    "node_id": "nas-backup",
    "logdata": {"PATH": "/index.html"},
}
BASE = "/api/v1/sites/default/exceptions"


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _step(c: TestClient, when: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(when))


def _level(c: TestClient) -> int:
    return int(c.get("/api/v1/level").json()[0]["level"])


def _add(c: TestClient, **overrides: Any) -> Any:
    body = {
        "source": "canary",
        "actor": ROUTER,
        "types": ["opencanary.http.get"],
        "target": "nas-backup",
        "reason": "router identifies devices after a reconnection",
        "days": 90,
        **overrides,
    }
    return c.post(BASE, json=body)


def _audit(c: TestClient, action: str) -> list[dict[str, Any]]:
    async def go() -> list[dict[str, Any]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == action))
            return [r.details for r in rows]

    return call(c, go)


def test_expected_probe_end_to_end(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    r = _add(client)
    assert r.status_code == 201, r.text
    xid = r.json()["id"]
    assert push(client, "canary", GET).status_code == 202
    _step(client, now + timedelta(seconds=30))
    assert _level(client) == 1
    (item,) = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    assert item["expected"] == {"exception": xid}
    (listed,) = client.get(BASE).json()["items"]
    assert listed["matches"] == 1
    assert listed["last_matched_at"]
    # anything else from the router still counts
    ssh = {**GET, "logtype": 4002, "logdata": {"USERNAME": "admin"}}
    assert push(client, "canary", ssh).status_code == 202
    _step(client, now + timedelta(seconds=60))
    assert _level(client) == 4
    # audited without the clear address or reason
    (details,) = _audit(client, "exception.added")
    assert ROUTER not in str(details)
    assert "router identifies" not in str(details)
    assert details["types"] == ["opencanary.http.get"]
    assert client.get("/api/v1/evidence/verify").json()["ok"]


def test_terms_are_validated(client: TestClient) -> None:
    assert _add(client, actor="192.0.2.0/24").status_code == 422  # a network on a decoy
    assert _add(client, actor="not-an-address").status_code == 422
    assert _add(client, days=181).status_code == 422
    assert _add(client, days=0).status_code == 422
    assert _add(client, types=[]).status_code == 422
    assert _add(client, types=["opencanary.http.*"]).status_code == 422
    assert _add(client, reason="").status_code == 422
    assert _add(client, source="nope").status_code == 404
    assert client.post("/api/v1/sites/nope/exceptions", json={}).status_code in (404, 422)
    # a network is fine on a source that is not a decoy
    assert _add(client, source="echo", actor="192.0.2.0/28", types=["probe"]).status_code == 201


def test_only_admins_change_exceptions(client: TestClient) -> None:
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get(BASE, headers=auth).status_code == 200
    assert client.post(BASE, json={}, headers=auth).status_code == 403


def test_renew_and_remove_are_audited_and_take_effect(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    xid = _add(client, days=10).json()["id"]
    r = client.post(f"{BASE}/{xid}/renew", json={"days": 120})
    assert r.status_code == 200, r.text
    assert r.json()["renewed_at"]
    assert client.post(f"{BASE}/{xid}/renew", json={"days": 200}).status_code == 422
    assert client.delete(f"{BASE}/{xid}").status_code == 204
    assert client.get(BASE).json()["items"] == []
    assert client.delete(f"{BASE}/{xid}").status_code == 404
    assert len(_audit(client, "exception.renewed")) == 1
    assert len(_audit(client, "exception.removed")) == 1
    # removed: the probe counts again
    assert push(client, "canary", GET).status_code == 202
    _step(client, now + timedelta(seconds=30))
    assert _level(client) == 4


def test_an_expired_exception_is_deleted_audited_and_notified(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    hook = {
        "name": "team",
        "kind": "webhook",
        "url": "https://hooks.example.com/teufelsberg",
        "secret_file": secret_file,
    }
    canary = {"name": "canary", "plugin": "opencanary", "secret_file": secret_file}
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[canary],
        notifications=[hook],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        now = datetime.now(UTC)
        _step(c, now)
        xid = _add(c, days=1).json()["id"]
        _step(c, now + timedelta(days=1, minutes=1))

        async def state() -> tuple[int, list[str]]:
            async with runtime_of(c).sessionmaker() as s:
                left = len((await s.scalars(select(ScopedException))).all())
                kinds = [
                    r.payload["exception"]["action"]
                    for r in await s.scalars(
                        select(NotificationOutbox).where(NotificationOutbox.kind == "exception")
                    )
                ]
                return left, sorted(kinds)

        left, kinds = call(c, state)
        assert left == 0
        assert kinds == ["added", "expired"]
        (details,) = _audit(c, "exception.expired")
        assert details["types"] == ["opencanary.http.get"]
        assert c.get(f"{BASE}").json()["items"] == []
        assert xid


def test_expected_events_never_improve_an_episode() -> None:
    from teufelsberg.episodes import group

    base = {"site": "default", "actor": ROUTER, "severity": 45, "count": 1, "source": "canary"}
    now = datetime(2026, 11, 26, 10, tzinfo=UTC)
    only = [
        {
            **base,
            "id": "a",
            "received_at": now.isoformat(),
            "outcome": "blocked",
            "expected": {"exception": "x"},
        },
    ]
    (ep,) = group(only, since=now - timedelta(hours=1), until=now + timedelta(hours=1))
    assert ep["outcome"] is None
    assert ep["expected"] == 1
    mixed = [
        *only,
        {
            **base,
            "id": "b",
            "received_at": (now + timedelta(minutes=1)).isoformat(),
            "outcome": "blocked",
            "expected": None,
        },
    ]
    (ep,) = group(mixed, since=now - timedelta(hours=1), until=now + timedelta(hours=1))
    assert ep["outcome"] == "blocked"


def test_pages_expect_an_event_and_manage_exceptions(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    assert push(client, "canary", GET).status_code == 202
    _step(client, now + timedelta(seconds=30))
    (item,) = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    page = client.get(f"/events/{item['id']}").text
    assert "Expect this from this address" in page
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        f"/events/{item['id']}/expect",
        data={
            "csrf_token": token,
            "reason": "router identifies devices",
            "days": "30",
            "only_target": "on",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    (x,) = client.get(BASE).json()["items"]
    assert x["types"] == ["opencanary.http.get"]
    assert x["target"] == "nas-backup"
    assert x["actor"] == ROUTER
    listing = client.get("/settings/exceptions").text
    assert "opencanary.http.get" in listing
    assert "router identifies devices" in listing
    index = client.get("/settings").text
    assert index[index.index("<main") :].count("/settings/exceptions") == 1
    # the first probe still counts (exceptions act forward): dismiss it, as the page says
    client.post(
        f"/api/v1/events/{item['id']}/dismiss",
        json={"category": "authorized_activity", "reason": "router identifies devices"},
    ).raise_for_status()
    assert _level(client) == 1
    # a second probe is expected and badged in the lists
    assert push(client, "canary", {**GET, "logdata": {"PATH": "/x"}}).status_code == 202
    _step(client, now + timedelta(seconds=60))
    assert _level(client) == 1
    events = client.get("/events?view=all").text
    assert ">expected<" in events
    r = client.post(
        f"/settings/exceptions/default/{x['id']}/renew",
        data={"csrf_token": token, "days": "5"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    # expiring within 7 days: the Overview warns
    assert "expires" in client.get("/").text
    r = client.post(
        f"/settings/exceptions/default/{x['id']}/remove",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert client.get(BASE).json()["items"] == []


def test_exception_notifications_render_and_hide_the_address() -> None:
    from teufelsberg.notify import render, syslog
    from teufelsberg.notify.event import exception_event

    at_ = datetime(2026, 11, 26, 10, tzinfo=UTC)
    kwargs: dict[str, Any] = {
        "source": "canary",
        "actor": ROUTER,
        "types": ["opencanary.http.get"],
        "target": "nas-backup",
        "expires_at": at_ + timedelta(days=90),
        "public_url": "https://seetact.example.com",
    }
    hidden = exception_event("added", "default", at_, personal=False, **kwargs)
    assert ROUTER not in str(hidden)
    assert hidden["link"] == "https://seetact.example.com/settings/exceptions"
    shown = exception_event("expired", "default", at_, personal=True, **kwargs)
    assert ROUTER in shown["reason"]["text"]
    assert "exception" in render.title(shown)
    assert ("Level", "1") not in render.facts(shown)
    line = syslog.cef(shown)
    assert "|exception_changed|Exception expired|3|" in line
    assert "cs4=opencanary.http.get" in line


def test_expecting_from_an_event_can_dismiss_it_in_the_same_click(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    assert push(client, "canary", GET).status_code == 202
    _step(client, now + timedelta(seconds=30))
    assert _level(client) > 1
    (item,) = client.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    page = client.get(f"/events/{item['id']}").text
    assert 'name="dismiss_too" checked' in page
    assert "without it, the current level does not change" in page
    r = client.post(
        f"/events/{item['id']}/expect",
        data={
            "csrf_token": client.headers["X-CSRF-Token"],
            "reason": "router identifies devices",
            "days": "30",
            "dismiss_too": "on",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert len(client.get(BASE).json()["items"]) == 1
    detail = client.get(f"/api/v1/events/{item['id']}").json()
    assert detail["dismissed"]["category"] == "false_positive"
    assert detail["dismissed"]["reason"] == "router identifies devices"
    assert _level(client) == 1
    # a dismissed event no longer offers the box
    assert 'name="dismiss_too"' not in client.get(f"/events/{item['id']}").text
