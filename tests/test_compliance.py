"""The regulatory workflow (module compliance, ADR 0016 point 1, ADR 0073).

The core never imports it; it is off until a site's admin turns it on; a person marks a
case potentially significant, which starts the 24 h, 72 h and one-month clocks; reminders
go once each, never after a person recorded the submission; three drafts are prefilled
from the case report and never sent; nothing says "compliant"; the module's rows leave
with their case.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import delete, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.compliance import nis2, service
from teufelsberg.compliance.models import ComplianceCase, ComplianceDraft, ComplianceReminder
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Case, CaseLink, NotificationOutbox

from .conftest import csrf_header, login
from .ingest_support import call, quiet, runtime_of
from .test_actions import _rows
from .test_cases import ACTOR, _events, _open
from .test_roles import as_, person

SRC = Path(__file__).parents[1] / "src" / "teufelsberg"
MODULE = SRC / "compliance"


@pytest.fixture
def c(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
        notifications=[
            {
                "name": "team",
                "kind": "webhook",
                "url": "https://hooks.example.com/seetact",
                "secret_file": secret_file,
            }
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as client:
        quiet(client, "notify")  # nothing is delivered: the tests read the outbox
        login(client)
        client.headers.update(csrf_header(client))
        yield client


def _case(c: TestClient) -> dict[str, Any]:
    ids = _events(c)
    return _open(c, episode=ids[-1])


def _enable(c: TestClient, on: bool = True) -> None:
    rev = c.get("/api/v1/sites/default/regulatory").json()["revision"]
    r = c.put("/api/v1/sites/default/regulatory", json={"enabled": on, "revision": rev})
    assert r.status_code == 200, r.text


def _mark(c: TestClient, case_id: str, significant: bool = True) -> dict[str, Any]:
    rev = c.get(f"/api/v1/cases/{case_id}/regulatory").json()["revision"]
    r = c.post(
        f"/api/v1/cases/{case_id}/regulatory/significance",
        json={"significant": significant, "revision": rev},
    )
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def _save(c: TestClient, case_id: str, kind: str, **fields: str) -> dict[str, Any]:
    url = f"/api/v1/cases/{case_id}/regulatory/drafts/{kind}"
    rev = c.get(url).json()["revision"]
    r = c.put(url, json={"fields": fields, "revision": rev})
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def _run(c: TestClient, now: datetime) -> int:
    return call(c, lambda: service.run_once(runtime_of(c), now))  # type: ignore[no-any-return]


# --- the boundary and the words -------------------------------------------------------------


def test_the_core_never_imports_the_module() -> None:
    pattern = re.compile(r"teufelsberg\.compliance|from teufelsberg import[^\n]*\bcompliance\b")
    for path in SRC.rglob("*.py"):
        if MODULE in path.parents:
            continue
        assert not pattern.search(path.read_text(encoding="utf-8")), path


def test_nothing_promises_an_outcome() -> None:
    files = [*MODULE.rglob("*.py"), *MODULE.rglob("*.html"), *MODULE.rglob("*.yaml")]
    files.append(Path(__file__).parents[1] / "docs" / "compliance.md")
    for path in files:
        text = path.read_text(encoding="utf-8").lower()
        assert "compliant" not in text, path
        assert "makes you" not in text, path


def test_deadlines_follow_article_23() -> None:
    aware = datetime(2026, 1, 31, 10, 0, tzinfo=UTC)
    due = nis2.deadlines(aware, None)
    assert due["early_warning"] == aware + timedelta(hours=24)
    assert due["notification"] == aware + timedelta(hours=72)
    # one month after the notification's deadline: 3 Feb -> 3 Mar
    assert due["final_report"] == datetime(2026, 3, 3, 10, 0, tzinfo=UTC)
    sent = datetime(2026, 2, 1, 9, 0, tzinfo=UTC)
    assert nis2.deadlines(aware, sent)["final_report"] == datetime(2026, 3, 1, 9, 0, tzinfo=UTC)
    assert nis2.add_month(datetime(2026, 1, 31, tzinfo=UTC)).day == 28


# --- off by default, per site -------------------------------------------------------------------


def test_off_until_an_admin_of_the_site_turns_it_on(c: TestClient) -> None:
    case = _case(c)
    site = c.get("/api/v1/sites/default/regulatory").json()
    assert site["enabled"] is False
    assert "does not guarantee it" in site["disclaimer"]
    assert "Regulatory reporting" not in c.get(f"/cases/{case['id']}").text
    assert c.get(f"/cases/{case['id']}/regulatory").status_code == 404
    r = c.post(
        f"/api/v1/cases/{case['id']}/regulatory/significance",
        json={"significant": True, "revision": 0},
    )
    assert r.status_code == 409
    person(c, "ana", "analyst")
    as_(c, "ana")
    assert (
        c.put("/api/v1/sites/default/regulatory", json={"enabled": True, "revision": 0}).status_code
        == 403
    )


def test_an_analyst_marks_and_the_clocks_run_from_awareness(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    page = c.get(f"/cases/{case['id']}").text
    assert "Regulatory reporting" in page
    assert "Not marked potentially significant" in page
    person(c, "ana", "analyst")
    as_(c, "ana")
    state = _mark(c, case["id"])
    assert state["significant"] is True
    assert state["clock_basis"] == "became_aware"
    assert state["clock_from"] == case["became_aware_at"]
    stages = {s["kind"]: s for s in state["stages"]}
    aware = datetime.fromisoformat(case["became_aware_at"])
    assert datetime.fromisoformat(stages["early_warning"]["due_at"]) == aware + timedelta(hours=24)
    assert stages["early_warning"]["state"] == "open"
    (entry,) = _rows(c, AuditEntry, AuditEntry.action == "compliance.significance_marked")
    assert entry.details["clock_basis"] == "became_aware"
    cleared = _mark(c, case["id"], False)
    assert cleared["significant"] is False
    assert {s["state"] for s in cleared["stages"]} == {"not_running"}


def test_without_awareness_the_clocks_run_from_the_mark(c: TestClient) -> None:
    case = _case(c)
    _enable(c)

    async def forget() -> None:
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(update(Case).where(Case.id == case["id"]).values(became_aware_at=None))

    call(c, forget)
    state = _mark(c, case["id"])
    assert state["clock_basis"] == "marked"
    assert state["clock_from"] == state["marked_at"]


# --- drafts ---------------------------------------------------------------------------------------


def test_drafts_are_prefilled_saved_and_never_sent(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    c.put(
        f"/api/v1/cases/{case['id']}/report",
        json={"revision": 0, "sections": {"what_happened": "A scanner probed the web server."}},
    )
    c.put("/api/v1/sites/default/branding", json={"revision": 0, "organisation": "Example Ltd"})
    url = f"/api/v1/cases/{case['id']}/regulatory/drafts/notification"
    draft = c.get(url).json()
    assert draft["saved"] is False
    assert draft["fields"]["organisation"] == "Example Ltd"
    assert draft["fields"]["summary"] == "A scanner probed the web server."
    assert ACTOR in draft["fields"]["indicators"]
    assert draft["fields"]["suspected_malicious"] == "unknown"
    sub = f"{url}/submitted"
    assert c.post(sub, json={}).status_code == 409  # save it first
    saved = _save(c, case["id"], "notification", **{**draft["fields"], "contact": "SOC on call"})
    assert (saved["saved"], saved["revision"]) == (True, 1)
    assert c.put(url, json={"fields": {"contact": "x"}, "revision": 0}).status_code == 409
    long = {"fields": {"contact": "x" * 300}, "revision": 1}
    assert c.put(url, json=long).status_code == 422
    assert c.get(f"{url.rsplit('/', 1)[0]}/other").status_code == 404
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert c.post(sub, json={"at": future}).status_code == 422
    r = c.post(sub, json={})
    assert r.status_code == 200, r.text
    stage = next(s for s in r.json()["stages"] if s["kind"] == "notification")
    assert stage["submitted_at"] is not None
    (entry,) = _rows(c, AuditEntry, AuditEntry.action == "compliance.draft_saved")
    assert entry.details["draft"] == "notification"
    assert "contact" in entry.details["fields"]
    assert ACTOR not in str(entry.details)
    assert "SOC on call" not in str(entry.details)


def test_the_pages_print_and_markdown(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    cid = case["id"]
    r = c.post(
        f"/cases/{cid}/regulatory/significance",
        data={"revision": "0", "significant": "yes"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    page = c.get(f"/cases/{cid}/regulatory").text
    assert "does not guarantee it" in page
    assert "Early warning" in page
    r = c.post(
        f"/cases/{cid}/regulatory/drafts/early_warning",
        data={"revision": "0", "contact": "SOC on call", "cross_border": "no"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "saved=1" in r.headers["location"]
    page = c.get(f"/cases/{cid}/regulatory/drafts/early_warning").text
    assert "SOC on call" in page
    # the first save keeps the prefill for what the form did not send
    saved = c.get(f"/api/v1/cases/{cid}/regulatory/drafts/early_warning").json()
    assert saved["fields"]["reference"] == "Probes from outside"
    assert "Record the submission" in page
    stale = c.post(
        f"/cases/{cid}/regulatory/drafts/early_warning",
        data={"revision": "0", "contact": "x"},
        follow_redirects=False,
    )
    assert "error=stale" in stale.headers["location"]
    shown = c.get(stale.headers["location"]).text
    assert "It was changed meanwhile" in shown
    assert "<b>x</b>" not in c.get(f"/cases/{cid}/regulatory?error=<b>x</b>").text
    printed = c.get(f"/cases/{cid}/regulatory/drafts/early_warning/print").text
    assert "Draft, not submitted" in printed
    md = c.get(f"/cases/{cid}/regulatory/drafts/early_warning/markdown").text
    assert md.startswith("# Early warning")
    assert "not submitted" in md
    assert "does not guarantee it" in md
    settings = c.get("/settings/site?site=default").text
    assert "Regulatory workflow" in settings
    assert "D.Lgs. 4 settembre 2024, n. 138" in settings


# --- reminders and housekeeping -------------------------------------------------------------------


def test_reminders_go_once_and_stop_when_submitted(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    state = _mark(c, case["id"])
    start = datetime.fromisoformat(state["clock_from"])
    assert _run(c, start + timedelta(hours=1)) == 0
    assert _run(c, start + timedelta(hours=19)) == 1  # early warning due in 5 h
    assert _run(c, start + timedelta(hours=20)) == 0  # once
    (row,) = _rows(c, NotificationOutbox, NotificationOutbox.kind == "reminder")
    assert row.payload["type"] == "case_reminder"
    assert row.payload["reminder"]["key"] == "compliance.early_warning.due_soon"
    assert "does not submit it" in row.payload["reason"]["text"]
    assert ACTOR not in str(row.payload)
    assert _run(c, start + timedelta(hours=25)) == 1  # passed
    _save(c, case["id"], "notification", contact="SOC")
    c.post(f"/api/v1/cases/{case['id']}/regulatory/drafts/notification/submitted", json={})
    assert _run(c, start + timedelta(hours=70)) == 0  # notification recorded: nothing
    keys = sorted(r.key for r in _rows(c, ComplianceReminder))
    assert keys == ["early_warning.due_soon", "early_warning.overdue"]


def test_a_late_mark_sends_only_that_the_deadline_passed(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    state = _mark(c, case["id"])
    start = datetime.fromisoformat(state["clock_from"])
    assert _run(c, start + timedelta(hours=30)) == 1
    keys = sorted(r.key for r in _rows(c, ComplianceReminder))
    assert keys == ["early_warning.due_soon", "early_warning.overdue"]
    (row,) = _rows(c, NotificationOutbox, NotificationOutbox.kind == "reminder")
    assert row.payload["reminder"]["key"] == "compliance.early_warning.overdue"


def test_rows_leave_with_their_case(c: TestClient) -> None:
    case = _case(c)
    _enable(c)
    _mark(c, case["id"])
    _save(c, case["id"], "early_warning", contact="SOC")

    async def drop() -> None:
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(delete(CaseLink).where(CaseLink.case_id == case["id"]))
            await s.execute(delete(Case).where(Case.id == case["id"]))

    call(c, drop)
    call(c, lambda: service.purge(runtime_of(c)))
    assert _rows(c, ComplianceCase) == []
    assert _rows(c, ComplianceDraft) == []
