"""The AI role reporting (ADR 0071, step 6): a first draft of the case report.

It reads the report's facts with aliases, never a clear address, a name, the case's
title or question, a note or a section a person wrote; it fills only the sections
nobody wrote; it leaves a final report alone; the sections it wrote are marked until a
person edits them; its role budget applies; a refused answer is retried with the reason.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.ai import reporting
from teufelsberg.config import Settings
from teufelsberg.db.models import AiTriage, AuditEntry, Case, CaseTask

from .ingest_support import call, runtime_of
from .test_actions import _quiet, _rows, client_factory, install_fake
from .test_ai_response import Models, proposal
from .test_ai_triage import SCANNER
from .test_ai_verify import _role
from .test_verification import _banned

NOTE = "Called the hosting company about it."
QUESTION = "Is the scanner still coming back?"
DRAFT = {
    "what_happened": "ip-1 probed the decoy; seetact proposed a ban (p1).",
    "impact": "Not known: the data shows no access.",
    "what_was_done": "A person approved a ban of ip-1 for one hour (p1).",
    "open_points": "Check whether ip-1 comes back after the ban.",
    "relies_on": ["e1", "p1", "ip-1"],
}


class Reporting(Models):
    """The fake endpoint, with the role reporting's answers in turn."""

    def __init__(self, *answers: dict[str, Any] | str) -> None:
        super().__init__(proposal("block_address"))
        self.answers = list(answers) or [DRAFT]
        self.report_inputs: list[str] = []
        self.report_messages: list[list[dict[str, Any]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/models":
            body = json.loads(request.content)
            if body["messages"][0]["content"].startswith("You draft the report"):
                self.report_inputs.append(body["messages"][1]["content"])
                self.report_messages.append(body["messages"])
                content = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
                return httpx.Response(
                    200,
                    json={
                        "id": "c",
                        "model": "mistral-large-2512",
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": content
                                    if isinstance(content, str)
                                    else json.dumps(content),
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                    },
                )
        return super().__call__(request)


@pytest.fixture(autouse=True)
def fake_actuator() -> Iterator[None]:
    yield from install_fake()


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    with client_factory(ingest_settings, tmp_path)() as c:
        _quiet(c)
        yield c


def _case(c: TestClient, models: Reporting) -> Case:
    case = _banned(c, models)
    r = c.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
    assert r.status_code == 200, r.text
    c.post(f"/api/v1/cases/{case.id}/notes", json={"text": NOTE})
    _role(c, "reporting")
    return case  # type: ignore[no-any-return]


def _drain(c: TestClient) -> None:
    rt = runtime_of(c)
    assert rt.reporter is not None
    call(c, rt.reporter.drain)


def _report(c: TestClient, case: Case) -> dict[str, Any]:
    r = c.get(f"/api/v1/cases/{case.id}/report")
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def test_closing_sends_the_outcome_and_never_the_reason(client: TestClient) -> None:
    models = Reporting()
    case = _case(client, models)
    why = "Mario Rossi said it was his scan"
    body = {"state": "closed", "outcome": "harmless_activity", "reason": why}
    r = client.post(f"/api/v1/cases/{case.id}/state", json=body)
    assert r.status_code == 200, r.text
    _drain(client)
    (sent,) = models.report_inputs
    assert json.loads(sent[sent.index("{") :])["case"]["outcome"] == "harmless_activity"
    assert "Rossi" not in sent
    page = client.get(f"/cases/{case.id}/report").text
    assert "The case was closed: Harmless activity." in page


def test_contained_drafts_the_report_with_aliases_only(client: TestClient) -> None:
    models = Reporting()
    case = _case(client, models)
    r = client.post(f"/api/v1/cases/{case.id}/state", json={"state": "contained"})
    assert r.status_code == 200, r.text
    _drain(client)
    (sent,) = models.report_inputs
    assert SCANNER not in sent
    assert NOTE not in sent
    assert QUESTION not in sent
    assert "admin" not in sent
    data = json.loads(sent[sent.index("{") :])
    assert data["schema"] == reporting.SCHEMA
    episode = data["episodes"][0]
    assert episode["actor"] == "ip-1"
    # the tool that saw it, by product: a model wrote "blocked by seetact" without it
    assert episode["reported_by"] == ["OpenCanary"]
    assert episode["blocked_by"] == []
    # the activity's time and the case's are told apart by name
    assert episode["activity_first_at"] < data["case"]["case_opened_at"]
    assert "opened_at" not in data["case"]
    assert data["proposals"][0]["decided_by"] == "a person"
    report = _report(client, case)
    # the aliases are replaced with the values for who reads the case
    assert report["sections"]["what_happened"].startswith(f"{SCANNER} probed the decoy")
    assert report["ai_sections"] == list(reporting.SECTIONS)
    assert report["revision"] == 1
    (task,) = _rows(client, CaseTask, CaseTask.kind == "reporting")
    assert (task.state, task.wake) == ("done", "contained")
    (drafted,) = _rows(client, AuditEntry, AuditEntry.action == "case.report_drafted")
    assert drafted.details["sections"] == list(reporting.SECTIONS)
    assert SCANNER not in json.dumps(drafted.details)
    page = client.get(f"/cases/{case.id}/report").text
    assert "AI-generated, may be wrong" in page


def test_it_fills_only_what_nobody_wrote(client: TestClient) -> None:
    models = Reporting()
    case = _case(client, models)
    mine = "We saw it in the morning."
    r = client.put(
        f"/api/v1/cases/{case.id}/report",
        json={"revision": 0, "sections": {"what_happened": mine}},
    )
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/cases/{case.id}/report/draft")
    assert r.status_code == 202, r.text
    _drain(client)
    sent = models.report_inputs[0]
    assert mine not in sent
    report = _report(client, case)
    assert report["sections"]["what_happened"] == mine
    assert "what_happened" not in report["ai_sections"]
    assert report["sections"]["impact"] == DRAFT["impact"]
    # a person editing a drafted section makes it theirs
    r = client.put(
        f"/api/v1/cases/{case.id}/report",
        json={"revision": report["revision"], "sections": {"impact": "None seen."}},
    )
    assert r.status_code == 200, r.text
    assert "impact" not in _report(client, case)["ai_sections"]


def test_a_final_report_is_left_alone(client: TestClient) -> None:
    models = Reporting()
    case = _case(client, models)
    r = client.post(f"/api/v1/cases/{case.id}/report/finalise", json={"revision": 0})
    assert r.status_code == 200, r.text
    assert client.post(f"/api/v1/cases/{case.id}/report/draft").status_code == 409
    r = client.post(f"/api/v1/cases/{case.id}/state", json={"state": "contained"})
    _drain(client)
    assert all(not v for v in _report(client, case)["sections"].values())


def test_a_refused_answer_is_retried_with_the_reason(client: TestClient) -> None:
    linked = {**DRAFT, "impact": "See https://example.com for details."}
    models = Reporting(linked, DRAFT)
    case = _case(client, models)
    client.post(f"/api/v1/cases/{case.id}/report/draft")
    _drain(client)
    assert len(models.report_messages) == 2
    retry = models.report_messages[1][-1]["content"]
    assert "link" in retry
    assert "https://example.com" not in retry
    assert _report(client, case)["sections"]["impact"] == DRAFT["impact"]


def test_an_unknown_reference_fails_without_filling(client: TestClient) -> None:
    bad = {**DRAFT, "relies_on": ["e9"]}
    models = Reporting(bad)
    case = _case(client, models)
    client.post(f"/api/v1/cases/{case.id}/report/draft")
    _drain(client)
    (row,) = _rows(client, AiTriage, AiTriage.role == "reporting")
    assert (row.status, row.reason) == ("failed", "unknown_reference")
    assert _report(client, case)["ai_sections"] == []


def test_the_role_budget_applies(client: TestClient) -> None:
    from .test_ai_response import _spent

    models = Reporting()
    case = _case(client, models)
    client.put("/api/v1/ai/roles/reporting/budget", json={"monthly_tokens": 1_000})
    _spent(client, "reporting", 1_000)
    client.post(f"/api/v1/cases/{case.id}/report/draft")
    _drain(client)
    assert models.report_inputs == []
    rows = _rows(
        client, AiTriage, AiTriage.role == "reporting", AiTriage.first_event_id != "earlier"
    )
    assert [(r.status, r.reason) for r in rows] == [("over_budget", "role_budget_exhausted")]


def test_without_a_model_nothing_is_asked(client: TestClient) -> None:
    case = _banned(client, Reporting())
    client.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
    assert client.post(f"/api/v1/cases/{case.id}/report/draft").status_code == 409
    client.post(f"/api/v1/cases/{case.id}/state", json={"state": "contained"})
    assert _rows(client, CaseTask, CaseTask.kind == "reporting") == []
    assert "Draft with AI" not in client.get(f"/cases/{case.id}/report").text


def test_the_prompt_says_who_blocked_and_when_it_happened() -> None:
    assert "never give it as when the activity happened or was detected" in reporting.SYSTEM
    assert "those in blocked_by blocked it" in reporting.SYSTEM


def test_aliases_resolve_longest_first() -> None:
    book = reporting.Book()
    for i in range(1, 12):
        book.alias(f"192.0.2.{i}")
    assert book.resolve("ip-1 and ip-11, not ip-1x") == "192.0.2.1 and 192.0.2.11, not ip-1x"
    assert book.alias("account-3") == "account-3"
    assert book.alias("web01") == "host-1"
