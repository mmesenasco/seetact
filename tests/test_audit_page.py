"""Audit → Actions: the audit log, read, limited to a person's sites (ADR 0012, 0062)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.audit_view import ACTION_TEXT, GROUPS, actor_text, group_of
from teufelsberg.bootstrap import create_user
from teufelsberg.config import Settings
from teufelsberg.db.models import AiTriage, User

from .conftest import ADMIN_LOGIN, login
from .ingest_support import call, runtime_of

PASSWORD = "a long enough password 1"
SRC = Path(__file__).resolve().parents[1] / "src" / "teufelsberg"


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _person(c: TestClient, name: str, role: str, site: str | None) -> None:
    rt = runtime_of(c)
    call(c, lambda: create_user(rt.writer, name, PASSWORD, role, False, "test", site=site))


def _audit(c: TestClient, site: str | None, action: str, actor: str = "test") -> None:
    rt = runtime_of(c)
    site_id = rt.site_ids[site] if site else None
    call(
        c,
        lambda: rt.writer.append_audit(
            chain_id=site_id or "global",
            site_id=site_id,
            actor_type="user",
            actor_id=actor,
            action=action,
            subject="x",
            details={"why": "a test"},
        ),
    )


def test_an_admin_of_all_sites_reads_the_log(c: TestClient) -> None:
    assert login(c) == 303
    _audit(c, "south", "exception.added")
    body = c.get("/api/v1/audit/actions").json()
    actions = [a["action"] for a in body["actions"]]
    assert "auth.login" in actions
    assert "exception.added" in actions
    login_row = next(a for a in body["actions"] if a["action"] == "auth.login")
    assert login_row["actor"] == ADMIN_LOGIN
    assert login_row["action_text"] == "Signed in"
    assert login_row["site"] is None
    page = c.get("/audit").text
    assert "Signed in" in page
    assert "Exception added" in page
    assert 'href="/audit"' in page  # the main menu has the section


def test_filters(c: TestClient) -> None:
    assert login(c) == 303
    _audit(c, "north", "source.restored")
    auth = c.get("/api/v1/audit/actions?group=auth").json()["actions"]
    assert auth
    assert all(a["action"].startswith("auth.") for a in auth)
    sources = c.get("/api/v1/audit/actions?group=sources&site=north").json()["actions"]
    assert "source.restored" in [a["action"] for a in sources]
    assert all(a["action"].startswith("source.") and a["site"] == "north" for a in sources)
    mine = c.get(f"/api/v1/audit/actions?actor={ADMIN_LOGIN}").json()["actions"]
    assert mine
    assert all(a["actor"] == ADMIN_LOGIN for a in mine)
    assert c.get("/api/v1/audit/actions?actor=nobody").json()["actions"] == []
    assert c.get("/api/v1/audit/actions?group=bogus").status_code == 422
    assert c.get("/api/v1/audit/actions?since=2000-01-01&until=2000-01-02").json() == {
        "actions": [],
        "offset": 0,
        "more": False,
    }


def test_what_is_worth_a_look(c: TestClient) -> None:
    assert login(c, password="wrong password here") == 401
    assert login(c) == 303
    notable = c.get("/api/v1/audit/actions?notable=true").json()["actions"]
    assert [a["action"] for a in notable] == ["auth.login_failed"]
    assert notable[0]["notable"] is True
    assert "worth a look" in c.get("/audit?notable=true").text


def test_paging(c: TestClient) -> None:
    assert login(c) == 303
    for _ in range(3):
        _audit(c, "north", "display.revoked")
    first = c.get("/api/v1/audit/actions?group=settings&limit=2").json()
    assert len(first["actions"]) == 2
    assert first["more"] is True
    rest = c.get("/api/v1/audit/actions?group=settings&limit=2&offset=2").json()
    assert len(rest["actions"]) == 1
    assert rest["more"] is False


def test_an_admin_of_one_site_sees_only_that_site(c: TestClient) -> None:
    _audit(c, "north", "source.restored")
    _audit(c, "south", "source.retired")
    _person(c, "nora", "admin", "north")
    assert login(c, "nora", PASSWORD) == 303
    rows = c.get("/api/v1/audit/actions").json()["actions"]
    assert "source.restored" in [a["action"] for a in rows]
    # no south record, no instance record (sign-ins)
    assert rows
    assert all(a["site"] == "north" for a in rows)
    assert c.get("/api/v1/audit/actions?site=south").status_code == 404
    page = c.get("/audit").text
    assert "Source restored" in page
    assert "Source retired" not in page
    assert "Check the records" not in page  # chains are an instance matter


def test_people_without_admin_do_not_see_it(c: TestClient) -> None:
    _person(c, "vic", "analyst", None)
    assert login(c, "vic", PASSWORD) == 303
    assert c.get("/api/v1/audit/actions").status_code == 403
    assert c.get("/audit").status_code == 403
    assert 'href="/audit"' not in c.get("/").text


def test_check_the_records(c: TestClient) -> None:
    assert login(c) == 303
    page = c.get("/audit?verify=true").text
    assert "chains match" in page


def test_actor_text() -> None:
    logins = {"u1": "alice"}
    assert actor_text("user", "u1", logins) == "alice"
    assert actor_text("user", "gone", logins) == "a person no longer in seetact"
    assert actor_text("user", "cli", logins) == "command line"
    assert actor_text("system", "display:7", logins) == "a display"
    assert actor_text("system", "ai_triage", logins) == "seetact"


def test_every_recorded_action_has_words_and_a_group() -> None:
    # literal actions written to the audit log; dynamic ones are listed in ACTION_TEXT by hand
    found: set[str] = set()
    for path in SRC.rglob("*.py"):
        found |= set(re.findall(r'action="([a-z_]+\.[a-z_]+)"', path.read_text()))
    assert found - set(ACTION_TEXT) == set()
    assert [a for a in ACTION_TEXT if group_of(a) is None] == []
    assert len(GROUPS) == len({label for label, _x in GROUPS.values()})


# --- AI ------------------------------------------------------------------------------------


def _ai(c: TestClient, site: str, **kw: Any) -> str:
    rt = runtime_of(c)
    row = AiTriage(
        site_id=rt.site_ids[site],
        first_event_id=kw.pop("first_event_id", "e-" + site),
        event_ids=["e-" + site],
        trigger=kw.pop("trigger", "auto"),
        role=kw.pop("role", "triage"),
        status=kw.pop("status", "ok"),
        fingerprint={},
        created_at=datetime.now(UTC),
        **kw,
    )

    async def go() -> str:
        async with rt.sessionmaker.begin() as s:
            s.add(row)
            await s.flush()
            return row.id

    return call(c, go)  # type: ignore[no-any-return]


def _user_id(c: TestClient, name: str) -> str:
    rt = runtime_of(c)

    async def go() -> str:
        async with rt.sessionmaker() as s:
            return str(await s.scalar(select(User.id).where(User.login == name)))

    return call(c, go)  # type: ignore[no-any-return]


def test_the_ai_tab_lists_every_request_with_totals(c: TestClient) -> None:
    _person(c, "ana", "analyst", None)
    _ai(
        c,
        "north",
        trigger="manual",
        requested_by=_user_id(c, "ana"),
        answer={"hypothesis": "benign_scan", "confidence": "high"},
        connection="mistral-eu",
        model="large",
        input_tokens=1000,
        output_tokens=200,
        cost_micros=1500,
    )
    _ai(c, "north", role="validator", verdict="disagrees", input_tokens=10)
    _ai(c, "south", role="investigation", status="failed", reason="interrupted")
    assert login(c, "ana", PASSWORD) == 303
    body = c.get("/api/v1/audit/ai").json()
    assert body["totals"] == {
        "requests": 3,
        "failed": 1,
        "tokens": 1210,
        "estimated_cost": 0.0015,
    }
    manual = next(r for r in body["requests"] if r["trigger"] == "manual")
    assert manual["requested_by"] == "ana"
    assert manual["hypothesis"] == "benign_scan"
    page = c.get("/audit/ai").text
    assert "asked by ana" in page
    assert "a harmless scan (confidence high)" in page
    assert "disagrees with the triage" in page
    assert "Stopped: seetact was restarted while it ran." in page
    assert 'href="/audit/ai"' in page  # an analyst's menu leads here
    assert 'href="/audit"' not in page  # and has no Actions tab
    failed = c.get("/api/v1/audit/ai?status=failed&site=south").json()["requests"]
    assert [r["role"] for r in failed] == ["investigation"]
    assert c.get("/api/v1/audit/ai?role=bogus").status_code == 422


def test_the_ai_tab_is_limited_to_a_persons_sites(c: TestClient) -> None:
    _ai(c, "north")
    _ai(c, "south", first_event_id="south-episode")
    _person(c, "nic", "analyst", "north")
    assert login(c, "nic", PASSWORD) == 303
    rows = c.get("/api/v1/audit/ai").json()["requests"]
    assert [r["site"] for r in rows] == ["north"]
    assert c.get("/api/v1/audit/ai?site=south").status_code == 404
    assert "south-episode" not in c.get("/audit/ai").text


def test_a_viewer_does_not_see_the_ai_tab(c: TestClient) -> None:
    _person(c, "val", "viewer", None)
    assert login(c, "val", PASSWORD) == 303
    assert c.get("/api/v1/audit/ai").status_code == 403
    assert c.get("/audit/ai").status_code == 403
    assert "/audit" not in c.get("/").text


def test_hourly_counts_are_hidden_unless_asked(c: TestClient) -> None:
    """One `ingest.rollup` an hour buried what people did; the page shows them on request,
    the API as before."""
    assert login(c) == 303
    _audit(c, "south", "ingest.rollup")
    _audit(c, "south", "exception.added")
    page = c.get("/audit").text
    assert "Hourly count of received events" not in page
    assert "Exception added" in page
    assert "Hourly count of received events" in c.get("/audit?routine=true").text
    api = [a["action"] for a in c.get("/api/v1/audit/actions").json()["actions"]]
    assert "ingest.rollup" in api
