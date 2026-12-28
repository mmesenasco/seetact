"""The printable report (ADR 0044): the period summary as a page made for printing.

No personal data by default; an admin can ask for it, which is audited and marks every
printed page. Addresses are RFC 5737."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, ev

ACTOR = "203.0.113.77"


@pytest.fixture
def settings(ingest_settings: Callable[..., Settings]) -> Settings:
    return ingest_settings()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as c:
        login(c)
        _process(
            c,
            [ev(actor=ACTOR, type_="web.exploit", severity=85, target="192.0.2.30")],
            datetime.now(UTC) - timedelta(hours=1),
        )
        yield c


def _reader(client: TestClient) -> dict[str, str]:
    token = client.post(
        "/api/v1/tokens",
        json={"name": "ro", "scopes": ["read"]},
        headers=csrf_header(client),
    ).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_the_report_shows_the_summary_without_personal_data(client: TestClient) -> None:
    page = client.get("/reports/default")
    assert page.status_code == 200
    body = page.text
    assert "<svg" in body  # the level chart
    assert "web.exploit" in body
    assert ACTOR not in body
    assert "192.0.2.30" not in body
    assert "contains personal data" not in body.lower()
    assert "does not certify" in body  # ADR 0016
    assert "seetact" in body


def test_the_default_period_is_the_last_seven_days(client: TestClient) -> None:
    body = client.get("/reports/default").text
    today = datetime.now(UTC).date()
    assert f'value="{(today - timedelta(days=6)).isoformat()}"' in body
    assert f'value="{today.isoformat()}"' in body


def test_a_chosen_period(client: TestClient) -> None:
    page = client.get("/reports/default", params={"from": "2026-11-01", "to": "2026-11-07"})
    assert page.status_code == 200
    assert 'value="2026-11-01"' in page.text


@pytest.mark.parametrize(
    "params",
    [
        {"from": "2026-11-07", "to": "2026-11-01"},
        {"from": "2026-01-01", "to": "2026-11-07"},
        {"from": "last week"},
    ],
)
def test_bad_periods_are_refused(client: TestClient, params: dict[str, str]) -> None:
    assert client.get("/reports/default", params=params).status_code == 422


def test_an_unknown_site_is_404(client: TestClient) -> None:
    assert client.get("/reports/moon").status_code == 404


def test_readers_see_the_report_but_cannot_ask_for_personal_data(client: TestClient) -> None:
    ro = _reader(client)
    page = client.get("/reports/default", headers=ro)
    assert page.status_code == 200
    assert "personal data" not in page.text.lower().replace("no personal data", "")
    r = client.post("/reports/default", headers=ro, data={"from": "2026-11-01", "to": "2026-11-07"})
    assert r.status_code == 403


def test_asking_for_personal_data_needs_the_csrf_token(client: TestClient) -> None:
    today = datetime.now(UTC).date().isoformat()
    r = client.post("/reports/default", data={"from": today, "to": today})
    assert r.status_code == 403


def test_an_admin_report_with_personal_data_is_audited_and_marked(
    client: TestClient, settings: Settings
) -> None:
    page = client.get("/reports/default")
    assert 'action="/reports/default"' in page.text  # the admin's option
    # From yesterday: the event is an hour old, so just after midnight it is yesterday's
    now = datetime.now(UTC)
    today = now.date().isoformat()
    since = (now - timedelta(days=1)).date().isoformat()
    csrf = csrf_header(client)["X-CSRF-Token"]
    r = client.post("/reports/default", data={"from": since, "to": today, "csrf_token": csrf})
    assert r.status_code == 200
    assert ACTOR in r.text
    assert "192.0.2.30" in r.text
    assert "Contains personal data" in r.text
    rows = run_sql(
        settings,
        text("SELECT actor_type, details FROM audit_entry WHERE action = 'report.personal_data'"),
    )
    assert len(rows) == 1
    actor_type, details = rows[0]
    details = json.loads(details) if isinstance(details, str) else details
    assert actor_type == "user"
    assert details["site"] == "default"
    assert details["from"].startswith(since)
    assert ACTOR not in json.dumps(details)


def test_the_history_page_links_the_report(client: TestClient) -> None:
    assert 'href="/reports/default"' in client.get("/history").text
