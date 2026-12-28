"""Staff identity and free text in the evidence (ADR 0012, 0030).

Who dismissed an event and why are personal data of the customer's staff: the
evidence holds a user ID and a vault token, and a person who leaves can be
erased without breaking the chain.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.bootstrap import UserError, create_admin, erase_user
from teufelsberg.config import Settings
from teufelsberg.db.models import ApiToken, AuditEntry, Event, PersonalData, User, UserSession
from teufelsberg.vault import TOKEN_PREFIX

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import call, runtime_of
from .test_pages import _raise_to_4

MARIO_PASSWORD = "mario's long test passphrase"  # test-only credential
REASON = "Mario Rossi tested SSH from his laptop"


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        yield c


def _as(c: TestClient, who: str, password: str) -> None:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c, who, password) == 303
    c.headers.update(csrf_header(c))


def _add_mario(c: TestClient) -> str:
    writer = runtime_of(c).writer
    return str(call(c, lambda: create_admin(writer, "mario", MARIO_PASSWORD, actor="test")))


def _dismiss_first_canary_event(c: TestClient) -> str:
    _raise_to_4(c)
    items = c.get("/api/v1/events", params={"source": "canary"}).json()["items"]
    event_id = str(items[0]["id"])
    r = c.post(f"/api/v1/events/{event_id}/dismiss", json={"category": "test", "reason": REASON})
    assert r.status_code == 200, r.text
    return event_id


def _rows(c: TestClient, model: Any, *where: Any) -> list[Any]:
    async def go() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list((await s.scalars(select(model).where(*where))).all())

    return list(call(c, go))


def test_the_reason_enters_the_evidence_as_a_vault_token(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    _dismiss_first_canary_event(client)
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "event.dismissed")
    assert "Mario" not in str(entry.details)
    ref = entry.details["reason"]
    assert ref.startswith(TOKEN_PREFIX)
    (note,) = _rows(client, PersonalData, PersonalData.kind == "note")
    assert note.value != REASON  # sealed at rest (ADR 0068)
    assert runtime_of(client).vault.value_of(note) == REASON
    # The event row keeps the text as operational data: it goes with the event's retention.
    (event,) = _rows(client, Event, Event.dismissed_at.is_not(None))
    assert event.dismissed_reason == REASON

    async def erase() -> None:
        rt = runtime_of(client)
        async with rt.sessionmaker.begin() as s:
            await rt.writer.vault.erase(s, ref)

    call(client, erase)
    assert client.get("/api/v1/evidence/verify").json()["ok"]


def test_history_marks_an_event_dismissed_after_the_change(client: TestClient) -> None:
    """A dismissal acts from its time on: the rise to 4 still names the event, marked."""
    login(client)
    client.headers.update(csrf_header(client))
    _dismiss_first_canary_event(client)
    page = client.get("/history").text
    assert re.search(r'<span class="pill"[^>]*>dismissed \d{4}-\d\d-\d\d', page)


def test_erasing_a_person_who_left(client: TestClient) -> None:
    mario_id = _add_mario(client)
    _as(client, "mario", MARIO_PASSWORD)
    token = client.post("/api/v1/tokens", json={"name": "m", "scopes": ["read"]}).json()["token"]
    _dismiss_first_canary_event(client)
    assert "after user mario dismissed" in client.get("/history").text
    # a failed sign-in under mario's login puts it in the vault
    client.cookies.clear()
    login(client, "mario", "wrong password")
    assert _rows(client, PersonalData, PersonalData.kind == "username")

    _as(client, ADMIN_LOGIN, "correct horse battery staple")
    writer = runtime_of(client).writer
    assert call(client, lambda: erase_user(writer, "mario", actor="test")) == mario_id

    (user,) = _rows(client, User, User.id == mario_id)
    assert user.erased_at is not None
    assert user.disabled
    assert "mario" not in user.login
    assert all(t.revoked_at for t in _rows(client, ApiToken, ApiToken.user_id == mario_id))
    assert not _rows(client, UserSession, UserSession.user_id == mario_id)
    usernames = _rows(client, PersonalData, PersonalData.kind == "username")
    assert all(runtime_of(client).vault.value_of(p) != "mario" for p in usernames)
    # pages and API: no login any more, the evidence still verifies
    history = client.get("/history").text
    assert "mario" not in history
    assert "after a person dismissed" in history
    assert client.get("/api/v1/evidence/verify").json()["ok"]
    (erased,) = _rows(client, AuditEntry, AuditEntry.action == "user.erased")
    assert erased.subject == f"user:{mario_id}"
    # the token and the password no longer work
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    assert (
        client.get("/api/v1/level", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    )
    assert login(client, "mario", MARIO_PASSWORD) != 303


def test_the_last_active_admin_cannot_be_erased(client: TestClient) -> None:
    writer = runtime_of(client).writer
    with pytest.raises(UserError, match="last active admin"):
        call(client, lambda: erase_user(writer, ADMIN_LOGIN, actor="test"))
    with pytest.raises(UserError, match="no such user"):
        call(client, lambda: erase_user(writer, "nobody", actor="test"))


def test_a_disabled_users_token_stops_working(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    token = client.post("/api/v1/tokens", json={"name": "t", "scopes": ["read"]}).json()["token"]
    bearer = {"Authorization": f"Bearer {token}"}
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    assert client.get("/api/v1/level", headers=bearer).status_code == 200

    async def disable() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            user = (await s.scalars(select(User).where(User.login == ADMIN_LOGIN))).one()
            user.disabled = True

    call(client, disable)
    assert client.get("/api/v1/level", headers=bearer).status_code == 401
