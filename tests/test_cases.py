"""Cases (ADR 0071): the incident register's records, their states, episodes and notes.

A draft is not an incident until a person opens it; an episode sits in at most one case
that is not closed; notes are never edited; the audit chain holds a person's words only
as vault tokens; another site's case answers 404 (ADR 0062).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import cases
from teufelsberg.app import create_app
from teufelsberg.db.models import AuditEntry, Case, CaseLink, CaseNote, CaseReport, Event

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

ACTOR = "203.0.113.9"
OTHER = "203.0.113.77"


@pytest.fixture
def c(ingest_settings: Any) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as client:
        login(client)
        client.headers.update(csrf_header(client))
        yield client


def _events(c: TestClient, actor: str = ACTOR, n: int = 2) -> list[str]:
    now = datetime.now(UTC)
    _process(c, [ev(actor=actor, type_=f"probe{i}") for i in range(n)], now)

    async def go() -> list[str]:
        async with runtime_of(c).sessionmaker() as s:
            q = select(Event.id).where(Event.actor == actor).order_by(Event.received_at, Event.id)
            return [str(x) for x in await s.scalars(q)]

    return call(c, go)  # type: ignore[no-any-return]


def _open(c: TestClient, **body: Any) -> dict[str, Any]:
    r = c.post("/api/v1/cases", json={"title": "Probes from outside", **body})
    assert r.status_code == 201, r.text
    return dict(r.json())


def _audit(c: TestClient) -> list[AuditEntry]:
    async def go() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action.like("case.%")).order_by(AuditEntry.seq)
            return list(await s.scalars(q))

    return call(c, go)  # type: ignore[no-any-return]


def test_a_case_opened_from_an_episode(c: TestClient) -> None:
    ids = _events(c)
    case = _open(c, episode=ids[-1], question="Is the web server being probed?")
    assert case["state"] == "open"
    assert case["became_aware_at"] is not None
    assert case["manager"] is None
    assert case["origin"] == "person"
    # any event names the episode; the case keeps its first one
    assert [e["first_event_id"] for e in case["episodes"]] == [ids[0]]
    assert case["episodes"][0]["actor"] == ACTOR
    listed = c.get("/api/v1/cases").json()["items"]
    assert [(x["id"], x["episodes"]) for x in listed] == [(case["id"], 1)]


def test_a_draft_becomes_an_incident_only_when_opened(c: TestClient) -> None:
    case = _open(c, state="draft")
    assert case["became_aware_at"] is None
    assert case["next"] == ["discarded", "open"]
    aware = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
    r = c.post(
        f"/api/v1/cases/{case['id']}/state", json={"state": "open", "became_aware_at": aware}
    )
    assert r.status_code == 200, r.text
    assert datetime.fromisoformat(r.json()["became_aware_at"]) == datetime.fromisoformat(aware)


@pytest.mark.parametrize(
    "aware",
    [
        lambda: (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        lambda: (datetime.now(UTC) - timedelta(days=31)).isoformat(),
    ],
)
def test_awareness_is_neither_future_nor_far_past(c: TestClient, aware: Any) -> None:
    r = c.post("/api/v1/cases", json={"title": "x", "became_aware_at": aware()})
    assert r.status_code == 422


@pytest.mark.parametrize(
    ("path", "ok"),
    [
        (["contained", "closed"], True),
        (["contained", "open", "closed", "open"], True),
        (["discarded"], False),  # an open case is not a draft
        (["closed", "contained"], False),
    ],
)
def test_transitions(c: TestClient, path: list[str], ok: bool) -> None:
    case = _open(c)
    codes = []
    for state in path:
        ends = {"outcome": "duplicate"} if state in ("closed", "discarded") else {}
        r = c.post(f"/api/v1/cases/{case['id']}/state", json={"state": state, **ends})
        codes.append(r.status_code)
    assert all(code == 200 for code in codes) is ok
    if not ok:
        assert 409 in codes


def _end(c: TestClient, case: dict[str, Any], state: str, **body: Any) -> Any:
    return c.post(f"/api/v1/cases/{case['id']}/state", json={"state": state, **body})


def test_ending_a_case_needs_an_outcome_of_the_list(c: TestClient) -> None:
    case = _open(c)
    assert _end(c, case, "closed").status_code == 422
    assert _end(c, case, "closed", reason="in words only").status_code == 422
    assert _end(c, case, "closed", outcome="whatever").status_code == 422
    r = _end(c, case, "closed", outcome="attempt_blocked")  # the words are optional
    assert r.status_code == 200
    assert (r.json()["outcome"], r.json()["reason"]) == ("attempt_blocked", None)


def test_a_draft_was_never_an_incident(c: TestClient) -> None:
    draft = _open(c, state="draft")
    assert _end(c, draft, "discarded", outcome="incident_resolved").status_code == 422
    r = _end(c, draft, "discarded", outcome="harmless_activity", reason="a known scanner")
    assert r.status_code == 200
    assert r.json()["outcome"] == "harmless_activity"
    assert r.json()["reason"] == "a known scanner"
    assert r.json()["next"] == ["draft"]  # taken back, it is a draft again


def test_only_a_case_that_ends_has_an_outcome(c: TestClient) -> None:
    case = _open(c)
    assert _end(c, case, "contained", outcome="duplicate").status_code == 422
    assert _end(c, case, "closed", outcome="duplicate", reason="see the other").status_code == 200
    again = _end(c, case, "open").json()
    assert (again["outcome"], again["reason"], again["closed_at"]) == (None, None, None)


def test_the_api_and_the_rules_name_the_same_outcomes() -> None:
    from typing import get_args

    from teufelsberg.cases_api import StateChange

    named = get_args(get_args(StateChange.model_fields["outcome"].annotation)[0])
    assert named == tuple(cases.OUTCOMES)


def test_the_pages_ask_for_the_outcome_and_show_it(c: TestClient) -> None:
    draft = _open(c, state="draft")
    page = c.get(f"/cases/{draft['id']}").text
    assert '<input type="radio" name="outcome" value="harmless_activity" required>' in page
    assert 'value="incident_resolved"' not in page  # a draft cannot end as one
    data = {"csrf_token": _token(c), "state": "discarded"}
    r = c.post(f"/cases/{draft['id']}/state", data=data, follow_redirects=False)
    assert "error=form" in r.headers["location"]
    r = c.post(
        f"/cases/{draft['id']}/state",
        data={**data, "outcome": "attempt_blocked"},
        follow_redirects=False,
    )
    assert r.headers["location"] == f"/cases/{draft['id']}"
    for path in ("/cases", f"/cases/{draft['id']}"):
        assert '<span class="tag">Attempt blocked</span>' in c.get(path).text


def test_an_episode_is_in_one_case_at_a_time(c: TestClient) -> None:
    ids = _events(c)
    first = _open(c, episode=ids[0])
    r = c.post("/api/v1/cases", json={"title": "again", "episode": ids[1]})
    assert r.status_code == 409
    second = _open(c)
    r = c.post(f"/api/v1/cases/{second['id']}/episodes", json={"event_id": ids[1]})
    assert r.status_code == 409
    # once the first case is closed, the episode can go into another one
    c.post(
        f"/api/v1/cases/{first['id']}/state",
        json={"state": "closed", "outcome": "false_alarm", "reason": "done"},
    )
    r = c.post(f"/api/v1/cases/{second['id']}/episodes", json={"event_id": ids[1]})
    assert r.status_code == 201, r.text
    # adding it twice is harmless
    r = c.post(f"/api/v1/cases/{second['id']}/episodes", json={"event_id": ids[0]})
    assert len(r.json()["episodes"]) == 1


def test_a_closed_case_takes_no_episode(c: TestClient) -> None:
    ids = _events(c)
    case = _open(c)
    c.post(
        f"/api/v1/cases/{case['id']}/state",
        json={"state": "closed", "outcome": "false_alarm", "reason": "done"},
    )
    r = c.post(f"/api/v1/cases/{case['id']}/episodes", json={"event_id": ids[0]})
    assert r.status_code == 409


def test_taking_an_episode_out(c: TestClient) -> None:
    ids = _events(c)
    case = _open(c, episode=ids[0])
    r = c.delete(f"/api/v1/cases/{case['id']}/episodes/{ids[0]}")
    assert r.status_code == 204
    assert c.get(f"/api/v1/cases/{case['id']}").json()["episodes"] == []
    assert c.delete(f"/api/v1/cases/{case['id']}/episodes/{ids[0]}").status_code == 404


def test_unknown_events_are_not_found(c: TestClient) -> None:
    case = _open(c)
    assert (
        c.post(f"/api/v1/cases/{case['id']}/episodes", json={"event_id": "nope"}).status_code == 404
    )
    assert c.post("/api/v1/cases", json={"title": "x", "episode": "nope"}).status_code == 404
    assert c.get("/api/v1/cases/nope").status_code == 404


def test_notes_are_added_never_edited(c: TestClient) -> None:
    case = _open(c)
    for text in ("Called the hosting provider.", "Blocked at the firewall\nby hand."):
        r = c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": text})
        assert r.status_code == 201, r.text
    notes = c.get(f"/api/v1/cases/{case['id']}").json()["notes"]
    assert [n["text"] for n in notes] == [
        "Called the hosting provider.",
        "Blocked at the firewall\nby hand.",
    ]
    assert notes[0]["author"] == "admin"
    from teufelsberg.auth.scopes import api_routes

    paths = {path for path, _route in api_routes(c.app)}
    assert not any("notes/{" in p for p in paths)  # no route edits or removes a note


def test_taking_and_leaving_a_case(c: TestClient) -> None:
    case = _open(c)
    r = c.patch(f"/api/v1/cases/{case['id']}", json={"manager": "me"})
    assert r.json()["manager"] == "admin"
    assert r.json()["managed_by_me"] is True
    r = c.patch(f"/api/v1/cases/{case['id']}", json={"manager": "nobody", "title": "New"})
    assert r.json()["manager"] is None
    assert r.json()["title"] == "New"


def test_the_audit_holds_words_only_as_tokens(c: TestClient) -> None:
    ids = _events(c)
    secret = "Mario Rossi said the password was taped to the screen"
    case = _open(c, title=secret, episode=ids[0])
    c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": secret})
    c.post(
        f"/api/v1/cases/{case['id']}/state",
        json={"state": "closed", "outcome": "false_alarm", "reason": secret},
    )
    entries = _audit(c)
    assert [e.action for e in entries] == [
        "case.created",
        "case.episode_added",
        "case.note_added",
        "case.state_changed",
    ]
    text = json.dumps([e.details for e in entries])
    assert "Mario" not in text
    assert all(e.subject == f"case:{case['id']}" for e in entries)
    assert entries[1].details["episode"] == ids[0]
    assert entries[3].details["before"] == "open"
    assert entries[3].details["after"] == "closed"
    assert entries[3].details["outcome"] == "false_alarm"


def test_limits(c: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cases, "MAX_NOTES", 2)
    case = _open(c)
    codes = [
        c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": f"n{i}"}).status_code
        for i in range(3)
    ]
    assert codes == [201, 201, 409]
    assert c.post("/api/v1/cases", json={"title": "x" * 201}).status_code == 422


def test_a_viewer_reads_but_cannot_change(c: TestClient) -> None:
    from teufelsberg.bootstrap import create_user

    case = _open(c)
    rt = runtime_of(c)
    call(
        c, lambda: create_user(rt.writer, "vera", "a long enough password 1", "viewer", False, "t")
    )
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c, "vera", "a long enough password 1") == 303
    c.headers.update(csrf_header(c))
    assert c.get(f"/api/v1/cases/{case['id']}").json()["can_operate"] is False
    assert c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": "x"}).status_code == 403
    assert c.post("/api/v1/cases", json={"title": "x"}).status_code == 403
    page = c.get(f"/cases/{case['id']}").text
    assert "Add note" not in page
    assert "Take the case" not in page


# --- pages -------------------------------------------------------------------------------


def _token(c: TestClient) -> str:
    return c.headers["X-CSRF-Token"]


def test_opening_a_case_from_the_episode_page(c: TestClient) -> None:
    ids = _events(c)
    page = c.get(f"/episodes/{ids[0]}").text
    assert "Start a case" in page
    r = c.post(
        "/cases",
        data={"csrf_token": _token(c), "event_id": ids[0], "title": "Probes"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    case_page = c.get(r.headers["location"])
    assert case_page.status_code == 200
    assert "Probes" in case_page.text
    assert "End the case" in case_page.text  # a draft: the first step decides
    assert f'href="/episodes/{ids[0]}"' in case_page.text
    again = c.get(f"/episodes/{ids[1]}").text
    assert "In the case:" in again
    assert "Start a case" not in again


def test_adding_an_episode_to_a_case_from_its_page(c: TestClient) -> None:
    case = _open(c)
    ids = _events(c, actor=OTHER)
    page = c.get(f"/episodes/{ids[0]}").text
    assert f'formaction="/cases/{case["id"]}/episodes"' in page
    r = c.post(
        f"/cases/{case['id']}/episodes",
        data={"csrf_token": _token(c), "event_id": ids[0]},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert len(c.get(f"/api/v1/cases/{case['id']}").json()["episodes"]) == 1


def test_the_case_page_and_its_forms(c: TestClient) -> None:
    case = _open(c, state="draft")
    page = c.get(f"/cases/{case['id']}").text
    assert "It is an incident" in page
    assert "End the case" in page
    tok = _token(c)
    r = c.post(
        f"/cases/{case['id']}/state",
        data={"csrf_token": tok, "state": "closed", "outcome": "false_alarm", "reason": "x"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "error=state" in r.headers["location"]
    assert "That change is not possible" in c.get(r.headers["location"]).text
    for data in (
        {"state": "open"},
        {"state": "contained"},
    ):
        r = c.post(f"/cases/{case['id']}/state", data={"csrf_token": tok, **data})
        assert r.status_code == 200
    c.post(f"/cases/{case['id']}/manager", data={"csrf_token": tok, "manager": "me"})
    c.post(f"/cases/{case['id']}/notes", data={"csrf_token": tok, "text": "<b>bold</b>"})
    page = c.get(f"/cases/{case['id']}").text
    assert "Leave the case" in page
    assert "&lt;b&gt;bold&lt;/b&gt;" in page
    listing = c.get("/cases").text
    assert case["title"] in listing
    assert 'href="/cases"' in listing  # in the main menu


def test_forms_need_csrf(c: TestClient) -> None:
    case = _open(c)
    r = c.post(f"/cases/{case['id']}/notes", data={"text": "x"}, headers={"X-CSRF-Token": ""})
    assert r.status_code == 403


# --- retention ---------------------------------------------------------------------------


def test_retention_keeps_incidents_longer_than_drafts(c: TestClient) -> None:
    rt = runtime_of(c)
    draft = _open(c, state="draft")
    c.post(
        f"/api/v1/cases/{draft['id']}/state",
        json={"state": "discarded", "outcome": "false_alarm", "reason": "noise"},
    )
    closed = _open(c)
    c.post(f"/api/v1/cases/{closed['id']}/notes", json={"text": "a note"})
    report = {"revision": 0, "sections": {"impact": "none"}}
    assert c.put(f"/api/v1/cases/{closed['id']}/report", json=report).status_code == 200
    c.post(
        f"/api/v1/cases/{closed['id']}/state",
        json={"state": "closed", "outcome": "false_alarm", "reason": "done"},
    )
    kept = _open(c)

    async def age(case_id: str, days: int) -> None:
        async with rt.sessionmaker.begin() as s:
            row = await s.get(Case, case_id)
            assert row is not None
            row.closed_at = datetime.now(UTC) - timedelta(days=days)

    call(c, lambda: age(draft["id"], 40))  # past the 30 days of events
    call(c, lambda: age(closed["id"], 40))  # an incident record: kept 730 days
    job = rt.retention
    assert job is not None
    report = call(c, lambda: job.run_once(datetime.now(UTC)))
    assert report.cases == 1

    async def left() -> tuple[set[str], int, int]:
        async with rt.sessionmaker() as s:
            ids = {str(x) for x in await s.scalars(select(Case.id))}
            notes = len(list(await s.scalars(select(CaseNote.id))))
            links = len(list(await s.scalars(select(CaseLink.id))))
            return ids, notes, links

    ids, notes, _links = call(c, left)
    assert ids == {closed["id"], kept["id"]}
    assert notes == 1
    call(c, lambda: age(closed["id"], 731))
    assert call(c, lambda: job.run_once(datetime.now(UTC))).cases == 1

    async def reports() -> int:
        async with rt.sessionmaker() as s:
            return len(list(await s.scalars(select(CaseReport.id))))

    assert call(c, reports) == 0  # the report goes with its case

    async def purges() -> int:
        async with rt.sessionmaker() as s:
            q = select(AuditEntry.id).where(AuditEntry.action == "cases.purged")
            return len(list(await s.scalars(q)))

    assert call(c, purges) == 2
