"""Incident contacts in the site profile (ADR 0043): who to call, by role, per site.

They are personal data of staff and partners: stored in the runtime settings only, never
in evidence, exports or logs; the audit says that they changed, not what they are."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.export import Exporter, lines

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "/api/v1/sites/default/contacts"
IT = {
    "role": "internal_it",
    "name": "Anna Bianchi",
    "phone": "+39 0131 000 001",
    "email": "anna@example.com",
    "hours": "office hours",
}
MSP = {"role": "msp", "name": "Example MSP desk", "phone": "+39 0131 000 002", "hours": "24/7"}


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(sites=[{"name": "default"}, {"name": "branch"}])
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _put(c: TestClient, contacts: list[dict[str, Any]], site: str = "default") -> Any:
    revision = c.get(f"/api/v1/sites/{site}/contacts").json()["revision"]
    return c.put(
        f"/api/v1/sites/{site}/contacts", json={"contacts": contacts, "revision": revision}
    )


def test_no_contacts_by_default(client: TestClient) -> None:
    body = client.get(URL).json()
    assert body == {"contacts": [], "revision": 0, "roles": body["roles"]}
    assert [r["key"] for r in body["roles"]] == [
        "internal_it",
        "msp",
        "csirt",
        "insurer",
        "management",
        "legal",
        "other",
    ]


def test_saved_and_read_back_per_site(client: TestClient) -> None:
    r = _put(client, [IT, MSP])
    assert r.status_code == 200, r.text
    saved = r.json()
    assert saved["revision"] == 1
    assert [c["name"] for c in saved["contacts"]] == ["Anna Bianchi", "Example MSP desk"]
    assert saved["contacts"][1]["email"] == ""
    assert client.get("/api/v1/sites/branch/contacts").json()["contacts"] == []


@pytest.mark.parametrize(
    "bad",
    [
        {**IT, "role": "friend"},
        {**IT, "phone": "", "email": ""},  # no way to reach them
        {**IT, "email": "not an address"},
        {**IT, "phone": "call me <b>"},
        {**IT, "name": ""},
        {**IT, "name": "x" * 101},
        {**IT, "surprise": 1},
    ],
)
def test_bad_contacts_are_refused(client: TestClient, bad: dict[str, Any]) -> None:
    assert _put(client, [bad]).status_code == 422


def test_at_most_ten(client: TestClient) -> None:
    assert _put(client, [IT] * 10).status_code == 200
    assert _put(client, [IT] * 11).status_code == 422


def test_a_stale_revision_is_refused(client: TestClient) -> None:
    _put(client, [IT]).raise_for_status()
    r = client.put(URL, json={"contacts": [MSP], "revision": 0})
    assert r.status_code == 409


def test_the_audit_says_that_they_changed_never_what(client: TestClient) -> None:
    _put(client, [IT, MSP]).raise_for_status()
    _put(client, [MSP]).raise_for_status()
    rt = runtime_of(client)

    async def entries() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "setting.changed")
            return list(await s.scalars(q))

    found = call(client, entries)
    assert len(found) == 2
    blob = json.dumps([e.details for e in found])
    for secret in ("Anna", "Bianchi", "0131 000 00", "anna@example.com", "MSP desk"):
        assert secret not in blob
    assert found[-1].details["changes"][0] == {
        "key": "sites.default.contacts",
        "before": 2,
        "after": 1,
    }


def test_readers_see_but_cannot_change(client: TestClient) -> None:
    _put(client, [IT]).raise_for_status()
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get(URL, headers=ro).json()["contacts"][0]["name"] == "Anna Bianchi"
    assert client.put(URL, json={"contacts": [], "revision": 1}, headers=ro).status_code == 403
    page = client.get("/settings/site?site=default", headers=ro).text
    assert "Anna Bianchi" in page
    assert 'action="/settings/site/contacts/add"' not in page


def test_never_in_the_export(client: TestClient) -> None:
    _put(client, [IT]).raise_for_status()
    rt = runtime_of(client)
    site_id = rt.site_ids["default"]

    async def export() -> str:
        exporter = Exporter(rt.vault, site_id, personal_data=True)
        async with rt.sessionmaker() as s:
            records = await exporter.records(s, None, None)
            header = await exporter.header(s, None, None, datetime.now(UTC))
        return "".join(lines(header, records))

    out = call(client, export)
    assert "Anna" not in out
    # the whole number: four digits alone turn up by chance in hashes and timestamps
    assert "0131 000 001" not in out
    assert "+390131000001" not in out


def test_the_site_page_adds_and_removes_contacts(client: TestClient) -> None:
    csrf = client.headers["X-CSRF-Token"]
    page = client.get("/settings/site?site=default").text
    assert 'id="contacts"' in page
    assert "No incident contacts yet." in page
    r = client.post(
        "/settings/site/contacts/add",
        data={"csrf_token": csrf, "site": "default", "revision": "0", **IT},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    page = client.get("/settings/site?site=default").text
    block = page.split('id="contacts"', 1)[1].split("</section>", 1)[0]
    assert "Anna Bianchi" in block
    assert 'href="tel:+390131000001"' in block
    assert 'href="mailto:anna@example.com"' in block
    assert "Internal IT" in block
    bad = client.post(
        "/settings/site/contacts/add",
        data={
            "csrf_token": csrf,
            "site": "default",
            "revision": "1",
            "role": "msp",
            "name": "Desk",
        },
    )
    assert bad.status_code == 422
    assert "Desk" in bad.text  # what was typed comes back, with the error
    r = client.post(
        "/settings/site/contacts/remove",
        data={"csrf_token": csrf, "site": "default", "revision": "1", "index": "0"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert client.get(URL).json()["contacts"] == []


def test_contacts_survive_a_restart(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        _put(c, [MSP]).raise_for_status()
    with TestClient(create_app(settings)) as c:
        login(c)
        assert c.get(URL).json()["contacts"][0]["hours"] == "24/7"
