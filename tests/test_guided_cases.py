# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The guided case page (ADR 0075): four steps worked out from the case, an assessment in
one place, what a person adds to it, and what the case keeps of it."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg import cases
from teufelsberg.db.models import ActionProposal, AuditEntry, CaseVerification

from .ingest_support import _process, ev
from .test_ai_response import Models, _go, _rows, proposal
from .test_ai_triage import client, make_triage_client  # noqa: F401
from .test_cases import ACTOR, OTHER, _end, _events, _open, _token, c  # noqa: F401


def _now(page: str) -> str:
    """The step marked as the current one."""
    found = re.findall(r'case-step-now" name="case-step" id="(\w+)"', page)
    assert len(found) <= 1
    return found[0] if found else ""


def _opened(page: str) -> list[str]:
    return re.findall(r'name="case-step" id="(\w+)" open', page)


@pytest.mark.parametrize(
    ("state", "verdicts", "step"),
    [
        ("draft", [], "assess"),
        ("draft", ["fixed"], "assess"),
        ("open", [], "contain"),
        ("open", ["fixed"], "contain"),
        ("contained", [], "verify"),
        ("contained", [None], "verify"),
        ("contained", ["still_present", "fixed"], "verify"),
        ("contained", ["cannot_confirm"], "verify"),
        ("contained", ["fixed", "still_present"], "close"),
        ("closed", ["fixed"], None),
        ("discarded", [], None),
    ],
)
def test_the_step_comes_from_the_case(state: str, verdicts: list[Any], step: str | None) -> None:
    assert cases.step_of(state, [{"verdict": v} for v in verdicts]) == step


def test_a_blocked_scan_ends_on_one_page(c: TestClient) -> None:  # noqa: F811
    ids = _events(c)
    r = c.post("/cases", data={"csrf_token": _token(c), "event_id": ids[0], "title": "A scan"})
    page = r.text
    url = str(r.url.path)
    assert _now(page) == "assess"
    assert _opened(page) == ["assess"]
    assert f'hx-get="/episodes/{ids[0]}/assess?case=' in page
    part = c.get(f"/episodes/{ids[0]}/assess?case={url.rsplit('/', 1)[1]}").text
    assert "<html" not in part
    for question in ("What happened", "Who is it", "What the AI says"):
        assert question in part
    assert f'hx-get="/episodes/{ids[0]}/assessment"' in part  # the rest, from the database
    # one form holds both answers; the outcome is read only when the case ends
    r = c.post(
        f"{url}/state",
        data={"csrf_token": _token(c), "state": "discarded", "outcome": "attempt_blocked"},
    )
    assert "Not an incident: Attempt blocked" in r.text
    assert _opened(r.text) == []
    assert "Open again" in r.text


def test_the_episodes_of_a_case_have_plain_names(c: TestClient) -> None:  # noqa: F811
    at = datetime.now(UTC)
    kind = "fortigate.vpn_login_failed"
    _process(c, [ev(actor=a, type_=kind) for a in (ACTOR, OTHER)], at)
    rows = c.get("/api/v1/episodes?limit=10").json()["items"]
    first, second = (r["first_event_id"] for r in rows)
    case = _open(c, episode=first)
    c.post(f"/api/v1/cases/{case['id']}/episodes", json={"event_id": second})
    page = c.get(f"/cases/{case['id']}").text
    names = re.findall(r"<(?:h3|summary)>([^<]*) from \d", page)
    assert names == ["VPN sign-in failed"] * 2
    assert "fortigate.vpn_login_failed" not in page


def test_an_incident_goes_through_the_steps(c: TestClient) -> None:  # noqa: F811
    case = _open(c, state="draft")
    url = f"/cases/{case['id']}"

    def go(**data: str) -> str:
        return c.post(f"{url}/state", data={"csrf_token": _token(c), **data}).text

    # an outcome picked and then not used does not refuse the incident
    page = go(state="open", outcome="false_alarm")
    assert _now(page) == "contain"
    assert "It is an incident. admin" in page
    page = go(state="contained", nothing_to_contain="yes")
    assert _now(page) == "verify"
    assert "Nothing to contain. admin" in page
    page = c.get(f"{url}?step=close").text
    assert (_now(page), _opened(page)) == ("verify", ["close"])
    assert _opened(c.get(f"{url}?step=<b>").text) == ["verify"]
    page = go(state="closed", outcome="incident_resolved")
    assert "Incident resolved. admin" in page
    detail = c.get(f"/api/v1/cases/{case['id']}").json()
    assert (detail["step"], detail["containment"]) == (None, "nothing")
    report = c.get(f"{url}/report").text
    assert "There was nothing to contain." in report
    assert "marked contained" not in report


def test_nothing_to_contain_goes_with_contained_only(c: TestClient) -> None:  # noqa: F811
    case = _open(c)
    r = _end(c, case, "closed", outcome="duplicate", nothing_to_contain=True)
    assert r.status_code == 422


def test_the_answer_only_a_person_has(c: TestClient) -> None:  # noqa: F811
    case = _open(c, state="draft")
    url = f"/cases/{case['id']}"
    r = c.post(f"{url}/expected", data={"csrf_token": _token(c), "expected": "no"})
    assert re.search(r'value="no" aria-pressed="true"', r.text)
    assert "Activity expected: No" in r.text
    r = c.post(
        f"{url}/expected",
        data={"csrf_token": _token(c), "expected": "maybe"},
        follow_redirects=False,
    )
    assert "error=form" in r.headers["location"]
    _end(c, case, "discarded", outcome="false_alarm")
    r = c.patch(f"/api/v1/cases/{case['id']}", json={"expected": "yes"})
    assert r.status_code == 409


def test_the_answers_are_kept_without_addresses(c: TestClient) -> None:  # noqa: F811
    _events(c, actor=OTHER)
    ids = _events(c)
    case = _open(c, state="draft", episode=ids[0])
    c.patch(f"/api/v1/cases/{case['id']}", json={"expected": "unknown"})
    _end(c, case, "discarded", outcome="harmless_activity")
    kept = c.get(f"/api/v1/cases/{case['id']}").json()["assessed"]
    assert kept["expected"] == "unknown"
    (episode,) = kept["episodes"]
    assert episode["first_event_id"] == ids[0]
    assert [a["question"] for a in episode["answers"]] == [
        "Seen before",
        "On indicator lists",
        "Alone or in a group",
        "Does it concern you",
    ]
    assert "1 other address did the same" in json.dumps(kept)
    assert ACTOR not in json.dumps(kept)
    assert OTHER not in json.dumps(kept)
    assert "What seetact knew when it was decided" in c.get(f"/cases/{case['id']}").text


def test_a_decision_does_not_wait_for_the_answers(
    c: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = _events(c)
    case = _open(c, state="draft", episode=ids[0])

    async def broken(*_a: Any) -> None:
        raise RuntimeError("no database")

    monkeypatch.setattr("teufelsberg.cases_api.assessment.assess", broken)
    assert _end(c, case, "open").status_code == 200


def test_a_discarded_case_can_be_taken_back(c: TestClient) -> None:  # noqa: F811
    ids = _events(c)
    case = _open(c, state="draft", episode=ids[0])
    _end(c, case, "discarded", outcome="false_alarm", reason="too fast")
    back = _end(c, case, "draft")
    assert back.status_code == 200
    assert (back.json()["state"], back.json()["outcome"]) == ("draft", None)
    # another case took the episode meanwhile: it is in one case at a time
    _end(c, case, "discarded", outcome="false_alarm")
    _open(c, episode=ids[0])
    assert _end(c, case, "draft").status_code == 409


def test_the_history_names_who_did_what(c: TestClient) -> None:  # noqa: F811
    case = _open(c, state="draft")
    c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": "Called <b>the</b> provider."})
    _end(c, case, "open")
    history = c.get(f"/api/v1/cases/{case['id']}").json()["history"]
    assert [h["action"] for h in history] == [
        "case.state_changed",
        "case.note_added",
        "case.created",
    ]
    assert {h["by"] for h in history} == {"admin"}
    assert "vault" not in json.dumps(history)  # no token of a person's words either
    page = c.get(f"/cases/{case['id']}").text
    assert "Opened as an incident" in page
    assert "Called &lt;b&gt;the&lt;/b&gt; provider." in page


def test_a_later_look_can_be_asked_for(c: TestClient) -> None:  # noqa: F811
    case = _open(c)
    r = c.post(f"/cases/{case['id']}/look", data={"csrf_token": _token(c), "window_hours": "24"})
    assert "seetact looks at" in r.text
    assert c.post(f"/api/v1/cases/{case['id']}/look", json={"window_hours": 5}).status_code == 422
    _end(c, case, "closed", outcome="duplicate")
    assert c.post(f"/api/v1/cases/{case['id']}/look", json={}).status_code == 409


def test_an_action_done_by_hand_is_recorded_and_looked_at(client: TestClient) -> None:  # noqa: F811
    case = _go(client, Models(proposal("block_address")))
    page = client.get(f"/cases/{case.id}").text
    assert 'name="decision" value="done"' in page
    assert 'name="decision" value="approve"' not in page
    assert "1 action waits for your decision." in page  # also while the case is a draft
    (p,) = _rows(client, ActionProposal)
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "done"})
    assert r.status_code == 200, r.text
    (p,) = _rows(client, ActionProposal)
    assert p.state == "done"
    (v,) = _rows(client, CaseVerification)
    assert (v.kind, v.due_at - v.window_start) == ("scheduled", timedelta(hours=1))
    assert len(_rows(client, AuditEntry, AuditEntry.action == "proposal.done")) == 1
    assert "carried out by hand" in client.get(f"/cases/{case.id}").text


def test_a_triage_asked_from_the_case_comes_back_to_it(c: TestClient) -> None:  # noqa: F811
    ids = _events(c)
    case = _open(c, state="draft", episode=ids[0])

    def ask(ref: str) -> str:
        r = c.post(
            f"/episodes/{ids[0]}/triage",
            data={"csrf_token": _token(c), "case": ref},
            follow_redirects=False,
        )
        return str(r.headers["location"])

    assert ask(case["id"]) == f"/cases/{case['id']}?step=assess"
    assert ask("//evil.example/x") == f"/episodes/{ids[0]}"
    assert "evil" not in c.get(f"/episodes/{ids[0]}/ai?case=//evil.example").text
