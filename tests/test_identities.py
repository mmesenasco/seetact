"""Resolvable identities (ADR 0034): vault tokens, the identity scope, audit, erasure."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Event
from teufelsberg.plugins.api import EventIn

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, runtime_of

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)
UPN = "alice@contoso.example"


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _signin(client: TestClient, upn: str = UPN, **attrs: Any) -> str:
    _process(
        client,
        [
            ev(
                category="authentication",
                type_="risky_signin",
                identity={"upn": upn},
                attributes=attrs,
            )
        ],
        T0,
    )
    rt = runtime_of(client)

    async def newest() -> str:
        async with rt.sessionmaker() as s:
            rows = (await s.scalars(select(Event).order_by(Event.received_at))).all()
        return rows[-1].id

    event_id: str = call(client, newest)
    return event_id


def _token(client: TestClient, scopes: list[str]) -> str:
    resp = client.post("/api/v1/tokens", json={"name": "t", "scopes": scopes})
    assert resp.status_code == 201, resp.text
    token: str = resp.json()["token"]
    return token


def test_the_value_never_reaches_events_or_evidence(
    client: TestClient, ingest_settings: Callable[..., Settings]
) -> None:
    event_id = _signin(client)
    detail = client.get(f"/api/v1/events/{event_id}").json()
    ref = detail["attributes"]["upn_ref"]
    assert ref.startswith("pd:")
    assert UPN not in str(detail)
    rt = runtime_of(client)
    settings = rt.settings
    for table in ("event", "audit_entry"):
        rows = run_sql(settings, text(f"SELECT * FROM {table}"))  # noqa: S608 - fixed names
        assert UPN not in str(rows)


def test_resolving_needs_the_scope_and_is_audited(client: TestClient) -> None:
    event_id = _signin(client)
    found = client.get(f"/api/v1/events/{event_id}/identities").json()  # admin session
    assert found == {"identities": {"upn": UPN}, "erased": []}

    read_only = _token(client, ["read"])
    resolver = _token(client, ["identity"])
    client.cookies.clear()  # from here on, bearer tokens only (same app loop)
    auth = {"Authorization": f"Bearer {read_only}"}
    assert client.get(f"/api/v1/events/{event_id}", headers=auth).status_code == 200
    assert client.get(f"/api/v1/events/{event_id}/identities", headers=auth).status_code == 403
    page = client.get(f"/events/{event_id}", headers=auth).text
    assert "Hidden (upn)" in page
    assert UPN not in page

    resp = client.get(
        f"/api/v1/events/{event_id}/identities", headers={"Authorization": f"Bearer {resolver}"}
    )
    assert resp.json()["identities"] == {"upn": UPN}

    rt = runtime_of(client)

    async def audits() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "identity.resolved")
            return list((await s.scalars(q)).all())

    rows = call(client, audits)
    assert len(rows) == 2
    assert rows[0].subject == f"event:{event_id}"
    assert UPN not in str(rows[0].details)


def test_two_accounts_are_two_events(client: TestClient) -> None:
    _signin(client)
    _signin(client, upn="bob@contoso.example")
    _signin(client)  # same account, same finding: merged
    rt = runtime_of(client)

    async def counts() -> list[int]:
        async with rt.sessionmaker() as s:
            return sorted(e.count for e in (await s.scalars(select(Event))).all())

    assert call(client, counts) == [1, 2]


def test_a_planted_token_is_dropped(client: TestClient) -> None:
    victim = _signin(client)
    ref = client.get(f"/api/v1/events/{victim}").json()["attributes"]["upn_ref"]
    planted = _signin(client, upn="mallory@contoso.example", other_ref=ref, x_pseudonym="y")
    attrs = client.get(f"/api/v1/events/{planted}").json()["attributes"]
    assert "other_ref" not in attrs
    assert "x_pseudonym" not in attrs


def test_an_erased_value_reads_as_erased(client: TestClient) -> None:
    event_id = _signin(client)
    ref = client.get(f"/api/v1/events/{event_id}").json()["attributes"]["upn_ref"]
    rt = runtime_of(client)

    async def erase() -> None:
        async with rt.sessionmaker.begin() as s:
            await rt.vault.erase(s, ref)

    call(client, erase)
    found = client.get(f"/api/v1/events/{event_id}/identities").json()
    assert found == {"identities": {"upn": None}, "erased": ["upn"]}
    fragment = client.get(f"/events/{event_id}/identities").text
    assert "erased by retention" in fragment


def test_events_without_accounts(client: TestClient) -> None:
    _process(client, [ev()], T0)
    rt = runtime_of(client)

    async def first() -> str:
        async with rt.sessionmaker() as s:
            row = (await s.scalars(select(Event))).first()
        assert row is not None
        return row.id

    event_id = call(client, first)
    assert client.get(f"/api/v1/events/{event_id}/identities").status_code == 404


@pytest.mark.parametrize("identity", [{"Bad-Name": "x"}, {"upn": ""}, {"upn": "x" * 257}])
def test_plugins_get_the_same_limits_as_personal(identity: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        EventIn.model_validate({**ev(), "identity": identity})


@pytest.mark.parametrize("personal_data", [False, True])
def test_export_resolves_accounts_only_with_personal_data(
    client: TestClient, personal_data: bool
) -> None:
    from teufelsberg.export import Exporter

    _signin(client)
    rt = runtime_of(client)
    site_id = rt.site_ids["default"]

    async def go() -> list[dict[str, Any]]:
        exporter = Exporter(rt.vault, site_id, personal_data=personal_data)
        async with rt.sessionmaker() as s:
            return await exporter.records(s, None, None)

    events = [r for r in call(client, go) if r["type"] == "event"]
    ref = events[0]["attributes"]["upn_ref"]
    assert ref.startswith("pd:")
    if personal_data:
        assert events[0]["resolved"][ref] == UPN
    else:
        assert "resolved" not in events[0]
        assert UPN not in str(events)
