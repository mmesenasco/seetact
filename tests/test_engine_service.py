"""The level engine in the running service: input log, evidence, restart, API."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.models import EngineInput, Signal, Source
from teufelsberg.engine.service import CORRELATION_SOURCE
from teufelsberg.evidence.verify import verify_all

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import call, ev, push, runtime_of


@pytest.fixture
def settings_(ingest_settings: Callable[..., Settings]) -> Settings:
    return ingest_settings()


@pytest.fixture
def client(settings_: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings_), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def step(client: TestClient, minutes: float = 0) -> None:
    service = runtime_of(client).engine_service
    assert service is not None
    now = datetime.now(UTC) + timedelta(minutes=minutes)
    call(client, lambda: service.step(now))


def site_id(client: TestClient) -> str:
    return runtime_of(client).site_ids["default"]


def level_of(client: TestClient) -> dict[str, Any]:
    (data,) = client.get("/api/v1/level?site=default").json()
    result: dict[str, Any] = data
    return result


def evidence(settings: Settings, table: str) -> list[Any]:
    return run_sql(settings, text(f"SELECT * FROM {table} ORDER BY seq"))  # noqa: S608 - test


def canary_hit(client: TestClient) -> None:
    body = {
        "local_time_adjusted": "2026-11-20 10:00:00.000000",
        "logtype": 4002,
        "src_host": "203.0.113.7",
        "dst_host": "192.0.2.10",
        "dst_port": 22,
        "node_id": "nas-backup",
        "logdata": {"USERNAME": "root", "PASSWORD": "x"},
    }
    assert push(client, "canary", body).status_code == 202


# --- starting ---


def test_startup_registers_sources_and_writes_state(client: TestClient) -> None:
    step(client)
    data = level_of(client)
    assert data["level"] == 1
    assert data["calibrating"] is True  # first start
    assert data["confidence"] == "unknown"  # no source has reported yet
    x = data["explanation"]
    assert x["config_version"]
    assert x["triggers"] == []
    engine = runtime_of(client).engine_service.sites[site_id(client)].engine  # type: ignore[union-attr]
    assert engine.state.sources[CORRELATION_SOURCE].virtual
    classes = {v.name: v.klass for v in engine.state.sources.values()}
    assert classes["canary"] == "deception"
    assert classes["crowdsec"] == "edge-detection"
    assert classes["echo"] == "generic"


# --- events to levels, on the evidence chain -------------------------------------------------


def test_a_deception_hit_is_level_four_on_the_chain(
    client: TestClient, settings_: Settings
) -> None:
    canary_hit(client)
    step(client)
    data = level_of(client)
    assert data["level"] == 4
    assert [t["id"] for t in data["explanation"]["triggers"]] == ["deception.interaction"]
    rows = evidence(settings_, "level_change")
    assert [r.to_level for r in rows][-1] == 4
    history = client.get("/api/v1/level/history?site=default").json()
    assert history[0]["kind"] in ("level", "confidence")
    assert any(h["kind"] == "level" and h["to"] == 4 for h in history)

    async def verify() -> Any:
        return await verify_all(runtime_of(client).sessionmaker)

    report = call(client, verify)
    assert all(r.ok for r in report), report


def test_personal_entities_reach_the_chain_only_as_tokens(
    client: TestClient, settings_: Settings
) -> None:
    body = {"events": [ev(actor="203.0.113.77", target=None, severity=90) for _ in range(1)]}
    assert push(client, "echo", body).status_code == 202
    canary_hit(client)  # makes a level change that lists the contributions
    step(client)

    async def signals() -> list[Signal]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(Signal))).scalars())

    entities = {sig.entity for sig in call(client, signals)}
    assert any(e and e.startswith("pd:") for e in entities)
    assert "203.0.113.77" not in str(entities)
    dump = str([tuple(r) for r in evidence(settings_, "level_change")])
    assert "203.0.113.77" not in dump
    history = client.get("/api/v1/level/history?site=default").json()
    shown = [c for h in history if h["kind"] == "level" for c in h["contributions"]]
    assert any(c.get("entity_value") == "203.0.113.77" for c in shown)  # resolved for display


def test_events_are_consumed_once_and_logged_in_order(client: TestClient) -> None:
    assert push(client, "echo", {"events": [ev(), ev(actor="203.0.113.10")]}).status_code == 202
    step(client)
    step(client, minutes=1)
    step(client, minutes=2)

    async def inputs() -> list[EngineInput]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(EngineInput).order_by(EngineInput.seq))).scalars())

    rows = call(client, inputs)
    assert [r.seq for r in rows] == list(range(1, len(rows) + 1))
    assert sum(1 for r in rows if r.kind == "event") == 2  # never twice
    assert rows[-1].kind == "tick"


# --- confidence follows the sources ---


def _status(client: TestClient, name: str, status: str) -> None:
    async def go() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(update(Source).where(Source.config_ref == name).values(status=status))

    call(client, go)


def test_confidence_follows_source_freshness(client: TestClient) -> None:
    for name in ("echo", "crowdsec", "canary"):
        _status(client, name, "ok")
    step(client)
    assert level_of(client)["confidence"] == "ok"
    _status(client, "crowdsec", "stale")
    step(client, minutes=1)
    assert level_of(client)["confidence"] == "degraded"
    _status(client, "canary", "stale")  # a critical sensor: also raises the level
    step(client, minutes=2)
    data = level_of(client)
    assert data["level"] >= 2
    _status(client, "crowdsec", "ok")
    _status(client, "canary", "ok")
    step(client, minutes=3)
    assert level_of(client)["confidence"] == "ok"


# --- restart ---


def test_restart_resumes_without_a_blind_window(settings_: Settings) -> None:
    with TestClient(create_app(settings_), client=("198.51.100.5", 1)) as c:
        canary_hit(c)
        step(c)
        before = runtime_of(c).engine_service.sites[site_id(c)].engine  # type: ignore[union-attr]
        level, signals = before.level, set(before.state.signals)
        assert level == 4
    with TestClient(create_app(settings_), client=("198.51.100.5", 1)) as c:
        after = runtime_of(c).engine_service.sites[site_id(c)].engine  # type: ignore[union-attr]
        assert after.level == level
        assert set(after.state.signals) == signals

        async def events_logged() -> int:
            async with runtime_of(c).sessionmaker() as s:
                rows = await s.execute(select(EngineInput).where(EngineInput.kind == "event"))
                return len(rows.scalars().all())

        n = call(c, events_logged)
        step(c, minutes=1)
        assert call(c, events_logged) == n  # nothing consumed twice after the restart


# --- people: incident and acknowledgement ---


def test_declared_incident_then_acknowledgement(client: TestClient, settings_: Settings) -> None:
    assert (
        client.post(
            "/api/v1/sites/default/level/acknowledge", json={"reason": "nothing to ack"}
        ).status_code
        == 409
    )
    r = client.post("/api/v1/sites/default/incident", json={"reason": "ransom note on NAS"})
    assert r.status_code == 200
    assert r.json()["level"] == 5
    assert r.json()["acknowledgement_pending"] is True
    step(client, minutes=60 * 24)
    assert level_of(client)["level"] == 5  # a day later, still waiting for a person
    r = client.post("/api/v1/sites/default/level/acknowledge", json={"reason": "contained"})
    assert r.status_code == 200
    assert r.json()["level"] == 4
    actions = [
        row.action
        for row in run_sql(settings_, text("SELECT action FROM audit_entry ORDER BY seq"))
    ]
    assert "incident.declared" in actions
    assert "level.acknowledged" in actions


def test_human_decisions_need_admin_and_a_reason(client: TestClient) -> None:
    assert client.post("/api/v1/sites/default/incident", json={"reason": ""}).status_code == 422
    assert client.post("/api/v1/sites/nope/incident", json={"reason": "x"}).status_code == 404
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()  # the bearer token alone, as a script would use it
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/level", headers=headers).status_code == 200
    assert (
        client.post(
            "/api/v1/sites/default/incident", json={"reason": "x"}, headers=headers
        ).status_code
        == 403
    )


# --- configuration ---


def test_runtime_source_scoring_override(client: TestClient) -> None:
    r = client.post(
        "/api/v1/sources",
        json={
            "name": "idp",
            "plugin": "echo",
            "issue_token": "t",
            "scoring": {"source_class": "identity", "critical": True},
        },
    )
    assert r.status_code == 201, r.text
    step(client)
    engine = runtime_of(client).engine_service.sites[site_id(client)].engine  # type: ignore[union-attr]
    view = next(v for v in engine.state.sources.values() if v.name == "idp")
    assert (view.klass, view.critical, view.dimension) == ("identity", True, "evidence")
    r = client.patch("/api/v1/sources/idp", json={"scoring": {"dimension": "risk"}})
    assert r.status_code == 200, r.text
    step(client, minutes=1)
    view = next(v for v in engine.state.sources.values() if v.name == "idp")
    assert view.dimension == "risk"


def test_engine_can_be_disabled(ingest_settings: Callable[..., Settings]) -> None:
    settings = Settings.model_validate(
        {**ingest_settings().model_dump(), "engine": {"enabled": False}}
    )
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert c.get("/api/v1/level").json()[0]["explanation"] is None
        assert c.post("/api/v1/sites/default/incident", json={"reason": "x"}).status_code == 503


def test_a_bad_rules_file_stops_startup(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    bad = tmp_path / "rules.yaml"
    bad.write_text("version: 1\nfloor: -1\n", encoding="utf-8")
    base = ingest_settings().model_dump()
    settings = Settings.model_validate({**base, "engine": {"rules_file": str(bad)}})
    with pytest.raises(ConfigError), TestClient(create_app(settings)):
        pass


# --- correlation in the service ---


def _auth(actor: str, outcome: str) -> dict[str, Any]:
    return ev(
        actor=actor,
        category="authentication",
        type_="login",
        attributes={"outcome": outcome},
        target="vpn",
    )


def _inputs(client: TestClient) -> list[EngineInput]:
    async def go() -> list[EngineInput]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(EngineInput).order_by(EngineInput.seq))).scalars())

    rows: list[EngineInput] = call(client, go)
    return rows


@pytest.fixture
def firewall_client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    """The echo source as a firewall, so its network events count as probing."""
    with TestClient(
        create_app(ingest_settings(scoring={"source_class": "firewall"})),
        client=("198.51.100.5", 1),
    ) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_a_correlation_hit_becomes_a_weighted_signal(firewall_client: TestClient) -> None:
    client = firewall_client
    assert push(client, "echo", {"events": [ev(actor="198.51.100.40")]}).status_code == 202
    step(client)
    assert push(client, "echo", {"events": [_auth("198.51.100.40", "success")]}).status_code == 202
    step(client, minutes=1)
    rows = _inputs(client)
    hits = [r for r in rows if r.kind == "event" and r.payload["source_id"] == CORRELATION_SOURCE]
    assert [h.payload["type"] for h in hits] == ["corr.access_after_probing"]
    trigger = next(
        i
        for i, r in enumerate(rows)
        if r.kind == "event"
        and r.payload["source_id"] != CORRELATION_SOURCE
        and r.payload["attributes"].get("outcome") == "success"
    )
    assert rows[trigger + 1].payload["source_id"] == CORRELATION_SOURCE  # logged right after
    x = level_of(client)["explanation"]
    assert any(c["source"] == "correlation" for c in x["contributions"])
    assert x["corroborating_sources"] <= 1  # derived signals never corroborate


@pytest.mark.parametrize("snapshot_after_events", [False, True])
def test_correlation_state_survives_a_restart(
    ingest_settings: Callable[..., Settings], snapshot_after_events: bool
) -> None:
    """Both restart paths: state from the snapshot, and state rebuilt by re-applying
    the inputs recorded after it."""
    engine = {"snapshot_every_s": 60} if snapshot_after_events else {}
    base = ingest_settings(scoring={"source_class": "firewall"}).model_dump()
    settings = Settings.model_validate({**base, "engine": engine})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        push(c, "echo", {"events": [ev(actor="198.51.100.41")]})  # a probe
        step(c, minutes=2)  # with a 60 s period, this step writes a new snapshot
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        if snapshot_after_events:
            service = runtime_of(c).engine_service
            assert service is not None
            assert service.sites[site_id(c)].seq > 0

        push(c, "echo", {"events": [_auth("198.51.100.41", "success")]})
        step(c, minutes=3)
        types = [r.payload.get("type") for r in _inputs(c) if r.kind == "event"]
        assert "corr.access_after_probing" in types


def _rules_dir(tmp_path: Path, max_groups: int = 1, broken: bool = False) -> Path:
    d = tmp_path / "rules"
    d.mkdir(exist_ok=True)
    (d / "burst.yaml").write_text(
        f"""
schema_version: 1
id: corr.tiny
title: tiny
max_groups: {max_groups}
detections:
  hit: {{selection: {{category: network}}, condition: selection}}
correlation: {{type: event_count, rules: [hit], group-by: [actor], timespan: 1h,
              condition: {{gte: 5}}}}
tests:
  - {{name: five, expect: {"no_fire" if broken else "fire"}, events: [
      {{after: 0s, category: network, actor: 192.0.2.1}},
      {{after: 1s, category: network, actor: 192.0.2.1}},
      {{after: 2s, category: network, actor: 192.0.2.1}},
      {{after: 3s, category: network, actor: 192.0.2.1}},
      {{after: 4s, category: network, actor: 192.0.2.1}}]}}
  - {{name: one, expect: no_fire, events: [{{after: 0s, category: network, actor: 192.0.2.1}}]}}
""",
        encoding="utf-8",
    )
    return d


def test_saturated_correlation_degrades_confidence(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    base = ingest_settings().model_dump()
    settings = Settings.model_validate(
        {**base, "engine": {"correlation_rules": str(_rules_dir(tmp_path))}}
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        for name in ("echo", "crowdsec", "canary"):
            _status(c, name, "ok")
        step(c)
        assert level_of(c)["confidence"] == "ok"
        push(c, "echo", {"events": [ev(actor=f"203.0.113.{i}") for i in range(3)]})
        step(c, minutes=1)
        assert level_of(c)["confidence"] == "degraded"
        history = c.get("/api/v1/level/history?site=default").json()
        latest = next(h for h in history if h["kind"] == "confidence")
        assert latest["reason_template"] == "confidence.correlation_saturated"
        assert latest["reason_params"]["saturated_rules"] == ["corr.tiny"]


def test_user_rules_that_fail_their_examples_stop_startup(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    base = ingest_settings().model_dump()
    settings = Settings.model_validate(
        {**base, "engine": {"correlation_rules": str(_rules_dir(tmp_path, broken=True))}}
    )
    with pytest.raises(ConfigError, match="expected no_fire"), TestClient(create_app(settings)):
        pass


def test_a_backlog_is_applied_in_its_own_time_at_first_start(
    ingest_settings: Callable[..., Settings],
) -> None:
    """Events received before the engine first ran keep their time. A decoy hit
    from six hours ago fires a trigger that ends 24 h after the hit, not after start-up."""
    from .ingest_support import _process

    doc = ingest_settings().model_dump()
    doc["engine"]["enabled"] = False
    hit_at = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=6)
    off = Settings.model_validate(doc)
    with TestClient(create_app(off), client=("198.51.100.5", 1)) as c:
        _process(
            c,
            [ev(actor="192.0.2.153", category="honeypot", target="nas-backup", severity=70)],
            hit_at,
            source="canary",
        )
    doc["engine"]["enabled"] = True
    with TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1)) as c:
        login(c)
        step(c)
        data = level_of(c)
        assert data["level"] == 4
        (trigger,) = [t for t in data["explanation"]["triggers"] if t["id"].startswith("deception")]
        until = datetime.fromisoformat(trigger["until"])
        assert abs(until - (hit_at + timedelta(hours=24))) < timedelta(minutes=1)
        history = c.get("/api/v1/level/history?site=default").json()
        rise = next(h for h in history if h.get("to") == 4 or h.get("to_level") == 4)
        at = datetime.fromisoformat(rise["at"])
        assert abs(at - hit_at) < timedelta(minutes=1)


def _event_inputs(client: TestClient) -> list[str]:
    return [str(r.payload["event_id"]) for r in _inputs(client) if r.kind == "event"]


def _signal_times(client: TestClient) -> list[datetime]:
    """When each signal the running engine holds began to decay."""
    service = runtime_of(client).engine_service
    assert service is not None
    return [s.created_at for s in service.sites[site_id(client)].engine.state.signals.values()]


def test_a_quiet_day_does_not_bring_back_the_last_event(client: TestClient) -> None:
    """More than a day without events: the last one is still inside the look-back of the
    query. Taken for a new one, it failed the step and started its decay again."""
    canary_hit(client)
    step(client)
    seen, times = _event_inputs(client), _signal_times(client)
    assert seen
    for hours in (24, 25.1, 25.2, 26, 48):
        step(client, minutes=60 * hours)
    assert _event_inputs(client) == seen
    assert _signal_times(client) == times


def test_nor_does_a_restart_after_a_quiet_day(settings_: Settings) -> None:
    with TestClient(create_app(settings_), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        canary_hit(c)
        step(c)
        seen, times = _event_inputs(c), _signal_times(c)
        # inside the look-back, outside what a restart used to remember
        step(c, minutes=25 * 60 + 1)
    with TestClient(create_app(settings_), client=("198.51.100.5", 1)) as c:
        login(c)
        step(c, minutes=25 * 60 + 1.5)
        assert _event_inputs(c) == seen
        assert _signal_times(c) == times
