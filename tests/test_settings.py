"""Runtime settings and the Settings section (ADR 0031)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import RetentionSettings, Settings
from teufelsberg.db.models import AuditEntry, Event
from teufelsberg.evidence.verify import verify_all

from .conftest import csrf_header, login
from .ingest_support import call, ev, push, runtime_of


def _client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    yield from _client(ingest_settings())


@pytest.fixture
def locked(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    """``events_days`` is set in the configuration; the others are not."""
    yield from _client(make_settings(retention={"events_days": 30}))


def _by_key(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["key"]: r for r in rows}


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


# --- API ---------------------------------------------------------------------------------------


def test_list_shows_values_and_origins(locked: TestClient) -> None:
    rows = _by_key(locked.get("/api/v1/settings").json())
    assert rows["retention.events_days"]["origin"] == "config"
    assert rows["retention.events_days"]["value"] == 30
    assert rows["retention.raw_days"]["origin"] == "default"
    assert rows["retention.raw_days"]["value"] == RetentionSettings().raw_days
    assert "law" not in rows["retention.evidence_days"]["effect"].lower()


def test_patch_applies_persists_and_audits(client: TestClient) -> None:
    r = client.patch("/api/v1/settings", json={"retention.raw_days": 3})
    assert r.status_code == 200, r.text
    row = _by_key(r.json())["retention.raw_days"]
    assert (row["value"], row["origin"], row["revision"]) == (3, "runtime", 1)
    rt = runtime_of(client)
    assert rt.settings_store.retention().raw_days == 3

    async def audit() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "setting.changed")
            return list((await s.scalars(q)).all())

    entries = call(client, audit)
    assert len(entries) == 1
    old = RetentionSettings().raw_days
    assert entries[0].details["changes"] == [{"key": "retention.raw_days", "old": old, "new": 3}]
    assert all(r.ok for r in call(client, lambda: verify_all(rt.sessionmaker)))

    # A second store over the same database sees the value: it survives a restart.
    async def reload() -> int:
        from teufelsberg.settings_store import SettingsStore

        store = SettingsStore(rt.sessionmaker, rt.settings)
        await store.load()
        return store.retention().raw_days

    assert call(client, reload) == 3
    # The same value again changes nothing and is not audited again.
    client.patch("/api/v1/settings", json={"retention.raw_days": 3})
    assert len(call(client, audit)) == 1


def test_events_window_reaches_the_rollup(client: TestClient) -> None:
    client.patch("/api/v1/settings", json={"retention.events_days": 45})
    assert runtime_of(client).rollup.events_days == 45


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({"retention.raw_days": -1}, 422),
        ({"retention.evidence_days": 5}, 422),  # below the key's lower bound
        ({"retention.raw_days": "7"}, 422),
        ({"retention.raw_days": True}, 422),
        ({"server.public_url": "https://x.example"}, 422),  # not a runtime setting
        ({"retention.pseudonymize_after_days": 3000, "retention.evidence_days": 60}, 422),
    ],
)
def test_patch_refuses_invalid_values(
    client: TestClient, body: dict[str, Any], status: int
) -> None:
    assert client.patch("/api/v1/settings", json=body).status_code == status
    assert all(r["origin"] == "default" for r in client.get("/api/v1/settings").json())


def test_config_keys_cannot_be_changed(locked: TestClient) -> None:
    r = locked.patch("/api/v1/settings", json={"retention.events_days": 10})
    assert r.status_code == 409
    assert "configuration file" in r.json()["detail"]
    assert runtime_of(locked).settings_store.retention().events_days == 30


def test_read_scope_cannot_see_or_change(client: TestClient) -> None:
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/settings", headers=ro).status_code == 403
    assert client.patch("/api/v1/settings", json={}, headers=ro).status_code == 403
    assert client.get("/settings/retention", headers=ro).status_code == 403
    assert client.get("/settings", headers=ro).status_code == 200


def _old_events(client: TestClient, n: int, age_days: int) -> None:
    for i in range(n):
        assert (
            push(
                client, "echo", {"events": [ev(actor=f"203.0.113.{i + 1}", type_=f"t{i}")]}
            ).status_code
            == 202
        )
    rt = runtime_of(client)

    async def age() -> None:
        old = datetime.now(UTC) - timedelta(days=age_days)
        async with rt.sessionmaker.begin() as s:
            await s.execute(update(Event).values(last_seen_at=old, received_at=old))

    call(client, age)


def _events(client: TestClient) -> int:
    rt = runtime_of(client)

    async def count() -> int:
        async with rt.sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(Event)) or 0)

    return int(call(client, count))


def test_preview_counts_what_a_shorter_window_deletes(client: TestClient) -> None:
    _old_events(client, 3, age_days=20)
    r = client.post("/api/v1/settings/retention/preview", json={"retention.events_days": 10})
    assert r.status_code == 200, r.text
    assert r.json()["current"]["events"] == 0
    assert r.json()["proposed"]["events"] == 3
    # Nothing was changed or deleted.
    assert runtime_of(client).settings_store.origin("retention.events_days") == "default"
    assert _events(client) == 3
    bad = client.post("/api/v1/settings/retention/preview", json={"retention.events_days": 0})
    assert bad.status_code == 422


# --- pages -------------------------------------------------------------------------------------


def test_settings_index_and_gear(client: TestClient) -> None:
    page = client.get("/settings").text
    assert 'href="/settings/sources"' in page
    assert 'href="/settings/retention"' in page
    home = client.get("/").text
    assert 'href="/settings/sources"' in home  # the Settings group in the sidebar
    assert 'href="/sources"' not in home


def test_retention_page_saves_a_longer_window_directly(client: TestClient) -> None:
    form = {k: str(v) for k, v in RetentionSettings().model_dump().items()}
    data = {f"retention.{k}": v for k, v in form.items()}
    data["retention.events_days"] = str(int(form["events_days"]) + 10)
    r = client.post(
        "/settings/retention", data={"csrf_token": _token(client), **data}, follow_redirects=False
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/settings/retention?saved=1"
    assert (
        runtime_of(client).settings_store.retention().events_days == int(form["events_days"]) + 10
    )
    assert "Settings saved" in client.get("/settings/retention?saved=1").text


def test_retention_page_asks_before_shortening(client: TestClient) -> None:
    _old_events(client, 2, age_days=20)
    data = {f"retention.{k}": str(v) for k, v in RetentionSettings().model_dump().items()} | {
        "retention.events_days": "10",
        "csrf_token": _token(client),
    }
    page = client.post("/settings/retention", data=data)
    assert page.status_code == 200
    assert "Confirm and save" in page.text
    assert re.search(r"<th scope=\"row\">Events</th><td>0</td><td>2</td>", page.text)
    assert runtime_of(client).settings_store.origin("retention.events_days") == "default"
    confirmed = re.search(r'name="confirmed" value="([^"]+)"', page.text)
    assert confirmed
    # A confirmation for other values does not count.
    other = data | {"retention.events_days": "5", "confirmed": confirmed.group(1)}
    assert "Confirm and save" in client.post("/settings/retention", data=other).text
    assert runtime_of(client).settings_store.origin("retention.events_days") == "default"
    done = client.post(
        "/settings/retention", data=data | {"confirmed": confirmed.group(1)}, follow_redirects=False
    )
    assert done.status_code == 303
    assert runtime_of(client).settings_store.retention().events_days == 10
    assert _events(client) == 2  # the page never deletes; the nightly run does


def test_retention_page_shows_errors_and_locks_config_keys(locked: TestClient) -> None:
    page = locked.get("/settings/retention").text
    assert 'name="retention.events_days"' not in page
    assert "Set in the configuration file" in page
    bad = locked.post(
        "/settings/retention",
        data={"csrf_token": _token(locked), "retention.raw_days": "abc"},
    )
    assert bad.status_code == 422
    assert "whole number" in bad.text
    out = locked.post(
        "/settings/retention",
        data={"csrf_token": _token(locked), "retention.raw_days": "999"},
    )
    assert out.status_code == 422
    assert "between 0 and 365" in out.text


def test_retention_change_needs_csrf(client: TestClient) -> None:
    r = client.post(
        "/settings/retention",
        data={"retention.raw_days": "3"},
        headers={"X-CSRF-Token": ""},
    )
    assert r.status_code == 403


def test_old_sources_urls_redirect(client: TestClient) -> None:
    for old, new in (
        ("/sources", "/settings/sources"),
        ("/sources?retired=true", "/settings/sources?retired=true"),
        ("/sources/new", "/settings/sources/new"),
        ("/sources/crowdsec", "/settings/sources/crowdsec"),
    ):
        r = client.get(old, follow_redirects=False)
        assert r.status_code == 308, old
        assert r.headers["location"] == new
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    assert client.get("/sources", follow_redirects=False).status_code in (303, 401)


def test_settings_pages_use_no_inline_styles(client: TestClient) -> None:
    for path in ("/settings", "/settings/retention"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert ' style="' not in page.text, path
