"""Roles (ADR 0062): viewer reads, analyst works on what happened, admin does the rest;
identity is a grant per person; a token never holds more than its owner."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth.scopes import api_routes, effective_scopes, route_scope
from teufelsberg.bootstrap import UserError, create_user, set_user
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Event

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

PASSWORD = "a long enough password 1"


@pytest.fixture
def app_client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        yield c


def person(c: TestClient, login_: str, role: str, identity: bool = False) -> None:
    rt = runtime_of(c)
    call(c, lambda: create_user(rt.writer, login_, PASSWORD, role, identity, actor="test"))


def as_(c: TestClient, login_: str) -> TestClient:
    c.cookies.clear()
    assert login(c, login_, PASSWORD) == 303
    c.headers.update(csrf_header(c))
    return c


def an_event(c: TestClient) -> str:
    _process(c, [ev()], datetime.now(UTC))

    async def first() -> str:
        async with runtime_of(c).sessionmaker() as s:
            return str((await s.scalars(select(Event.id))).first())

    return call(c, first)  # type: ignore[no-any-return]


def test_scopes_imply_down_never_identity() -> None:
    assert effective_scopes(["admin"]) == {"admin", "operate", "read", "display"}
    assert effective_scopes(["operate"]) == {"operate", "read", "display"}
    assert effective_scopes(["read"]) == {"read", "display"}
    assert "identity" not in effective_scopes(["admin"])


OPERATE = {
    ("POST", "/api/v1/events/{event_id}/dismiss"),
    ("POST", "/events/{event_id}/dismiss"),
    ("POST", "/events/{event_id}/expect"),
    ("POST", "/sites/{site}/acknowledge"),
    ("POST", "/api/v1/sites/{site}/level/acknowledge"),
    ("POST", "/api/v1/sites/{site}/incident"),
    ("POST", "/api/v1/sites/{site}/exceptions"),
    ("POST", "/api/v1/sites/{site}/exceptions/{exception_id}/renew"),
    ("DELETE", "/api/v1/sites/{site}/exceptions/{exception_id}"),
    ("POST", "/api/v1/episodes/{event_id}/triage"),
    ("POST", "/episodes/{event_id}/triage"),
    ("POST", "/api/v1/triages/{triage_id}/investigation"),
    ("POST", "/episodes/{event_id}/investigate"),
    ("PUT", "/api/v1/assets/{asset_id}/criticality"),
    ("POST", "/settings/inventory/assets/{asset_id}/criticality"),
    # cases (ADR 0071)
    ("POST", "/api/v1/cases"),
    ("POST", "/api/v1/cases/{case_id}/state"),
    ("PATCH", "/api/v1/cases/{case_id}"),
    ("POST", "/api/v1/cases/{case_id}/notes"),
    ("POST", "/api/v1/cases/{case_id}/episodes"),
    ("DELETE", "/api/v1/cases/{case_id}/episodes/{event_id}"),
    ("POST", "/cases"),
    ("POST", "/cases/{case_id}/state"),
    ("POST", "/cases/{case_id}/manager"),
    ("POST", "/cases/{case_id}/notes"),
    ("POST", "/cases/{case_id}/expected"),
    ("POST", "/cases/{case_id}/look"),
    ("POST", "/cases/{case_id}/episodes"),
    ("POST", "/cases/{case_id}/episodes/{event_id}/remove"),
    # what belongs together (ADR 0077)
    ("POST", "/api/v1/episodes/{event_id}/relations"),
    ("DELETE", "/api/v1/campaigns/{campaign_id}/episodes/{event_id}"),
    ("POST", "/episodes/{event_id}/relations"),
    ("POST", "/campaigns/{campaign_id}/episodes/{event_id}/remove"),
    ("POST", "/campaigns/{campaign_id}/case"),
    ("POST", "/api/v1/proposals/{proposal_id}/decision"),
    ("POST", "/cases/{case_id}/proposals/{proposal_id}/decide"),
    # undo an action in place (ADR 0072)
    ("POST", "/api/v1/executions/{execution_id}/undo"),
    ("POST", "/cases/{case_id}/executions/{execution_id}/undo"),
    # declare a fix (ADR 0071, point 5)
    ("POST", "/api/v1/cases/{case_id}/fix"),
    ("POST", "/api/v1/cases/{case_id}/look"),
    ("POST", "/cases/{case_id}/fix"),
    # the case report (ADR 0008, 0071)
    ("PUT", "/api/v1/cases/{case_id}/report"),
    ("POST", "/api/v1/cases/{case_id}/report/finalise"),
    ("POST", "/api/v1/cases/{case_id}/report/reopen"),
    ("POST", "/api/v1/cases/{case_id}/report/draft"),
    ("POST", "/cases/{case_id}/report"),
    ("POST", "/cases/{case_id}/report/finalise"),
    ("POST", "/cases/{case_id}/report/reopen"),
    ("POST", "/cases/{case_id}/report/draft"),
    # the regulatory workflow (module compliance, ADR 0073)
    ("POST", "/api/v1/cases/{case_id}/regulatory/significance"),
    ("PUT", "/api/v1/cases/{case_id}/regulatory/drafts/{kind}"),
    ("POST", "/api/v1/cases/{case_id}/regulatory/drafts/{kind}/submitted"),
    ("POST", "/cases/{case_id}/regulatory/significance"),
    ("POST", "/cases/{case_id}/regulatory/drafts/{kind}"),
    ("POST", "/cases/{case_id}/regulatory/drafts/{kind}/submitted"),
}


def test_an_analysts_work_needs_operate_and_nothing_else_does(settings: Settings) -> None:
    found = set()
    for path, route in api_routes(create_app(settings)):
        if route_scope(route) == "operate":
            found |= {(m, path) for m in route.methods}
    assert found >= OPERATE
    assert {p for m, p in found} - {p for m, p in OPERATE} <= {
        "/settings/exceptions/{site}/{exception_id}/remove",
        "/settings/exceptions/{site}/{exception_id}/renew",
        "/settings/exceptions/new",
        "/settings/exceptions",
        # Audit, AI: the record of an analyst's own requests (docs/audit.md)
        "/audit/ai",
        "/api/v1/audit/ai",
    }


def test_a_viewer_reads_and_cannot_work(app_client: TestClient) -> None:
    login(app_client)
    event_id = an_event(app_client)
    person(app_client, "vera", "viewer")
    c = as_(app_client, "vera")
    assert c.get("/events").status_code == 200
    assert c.get(f"/api/v1/events/{event_id}").status_code == 200
    r = c.post(f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": "a test"})
    assert r.status_code == 403
    page = c.get(f"/events/{event_id}").text
    assert f'action="/events/{event_id}/dismiss"' not in page


def test_an_analyst_works_on_events_and_cannot_configure(app_client: TestClient) -> None:
    login(app_client)
    event_id = an_event(app_client)
    person(app_client, "ana", "analyst")
    c = as_(app_client, "ana")
    page = c.get(f"/events/{event_id}").text
    assert f'action="/events/{event_id}/dismiss"' in page
    r = c.post(f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": "a test"})
    assert r.status_code == 200, r.text
    # their own tokens, within what they hold (the profile); never an admin token
    assert c.post("/api/v1/tokens", json={"name": "t", "scopes": ["read"]}).status_code == 201
    assert c.post("/api/v1/tokens", json={"name": "t", "scopes": ["admin"]}).status_code == 403
    assert c.get("/api/v1/tokens?all=1").status_code == 403
    assert c.get("/settings/retention").status_code == 403
    assert c.get(f"/api/v1/events/{event_id}/identities").status_code == 403


def test_identity_is_granted_apart_from_the_role(app_client: TestClient) -> None:
    login(app_client)
    event_id = an_event(app_client)
    person(app_client, "ida", "analyst", identity=True)
    c = as_(app_client, "ida")
    # past the scope check: the event names no account, so there is nothing to show
    assert c.get(f"/api/v1/events/{event_id}/identities").status_code == 404


def test_a_token_follows_its_owner_down(app_client: TestClient) -> None:
    person(app_client, "tom", "admin")
    c = as_(app_client, "tom")
    raw = c.post("/api/v1/tokens", json={"name": "t", "scopes": ["admin"]}).json()["token"]
    # a token never holds more than its owner: tom has no identity
    r = c.post("/api/v1/tokens", json={"name": "t2", "scopes": ["identity"]})
    assert r.status_code == 403
    rt = runtime_of(c)
    call(c, lambda: set_user(rt.writer, "tom", "test", role="viewer"))
    c.cookies.clear()
    bearer = {"Authorization": f"Bearer {raw}"}
    assert c.get("/api/v1/status", headers=bearer).status_code == 200
    assert c.get("/api/v1/tokens?all=1", headers=bearer).status_code == 403


def test_the_last_admin_keeps_the_role_and_changes_are_audited(app_client: TestClient) -> None:
    rt = runtime_of(app_client)
    with pytest.raises(UserError, match="last active admin"):
        call(app_client, lambda: set_user(rt.writer, ADMIN_LOGIN, "test", role="analyst"))
    person(app_client, "bo", "viewer")
    call(app_client, lambda: set_user(rt.writer, "bo", "test", role="analyst", identity=True))

    async def entries() -> list[dict[str, Any]]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "user.changed"))
            return [dict(r.details or {}) for r in rows]

    [changed] = call(app_client, entries)
    assert changed["from"] == {
        "role": "viewer",
        "sites": {},
        "identity": False,
        "disabled": False,
        "break_glass": False,
    }
    assert changed["to"] == {
        "role": "analyst",
        "sites": {},
        "identity": True,
        "disabled": False,
        "break_glass": False,
    }


def test_roles_are_checked(app_client: TestClient) -> None:
    rt = runtime_of(app_client)
    with pytest.raises(UserError, match="role must be"):
        call(app_client, lambda: create_user(rt.writer, "x", PASSWORD, "root", False, "test"))


@pytest.mark.fresh_db
def test_the_migration_keeps_what_people_and_tokens_could_do(db_url: str) -> None:
    """Existing people were admins who could resolve personal data, and their admin
    tokens could too: after the migration they still can."""
    import asyncio
    import json

    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    from teufelsberg.db.migrate import alembic_config

    def to(conn: Any, revision: str) -> None:
        cfg = alembic_config()
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, revision)

    async def go() -> tuple[Any, ...]:
        engine = create_async_engine(db_url)
        async with engine.begin() as conn:
            await conn.run_sync(to, "0047")
            await conn.execute(
                text(
                    'INSERT INTO "user" (id, login, password_hash, role, disabled, created_at)'
                    " VALUES ('u1', 'old', '!', 'admin', false, CURRENT_TIMESTAMP)"
                )
            )
            for tid, scopes in (("t1", ["admin"]), ("t2", ["read"])):
                await conn.execute(
                    text(
                        "INSERT INTO api_token (id, name, token_hash, user_id, scopes, created_at)"
                        " VALUES (:id, :id, :id, 'u1', :scopes, CURRENT_TIMESTAMP)"
                    ),
                    {"id": tid, "scopes": json.dumps(scopes)},
                )
            await conn.run_sync(to, "head")
            identity = (await conn.execute(text('SELECT identity FROM "user"'))).scalar()
            rows = (await conn.execute(text("SELECT id, scopes FROM api_token ORDER BY id"))).all()
        await engine.dispose()
        return identity, rows

    identity, rows = asyncio.run(go())
    assert bool(identity) is True
    scopes = {tid: json.loads(s) if isinstance(s, str) else s for tid, s in rows}
    assert scopes == {"t1": ["admin", "identity"], "t2": ["read"]}
