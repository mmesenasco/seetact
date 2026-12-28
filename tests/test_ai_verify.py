"""The AI role verify (ADR 0071, point 5): the summary of a verification.

It reads counts and rule ids only; it can only make a ``fixed`` more cautious; a
validator reads the same input blind; its role budget applies; without a model the
code's verdict stands.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.ai import verify
from teufelsberg.config import Settings
from teufelsberg.db.models import AiTriage, AuditEntry, CaseTask, CaseVerification

from .ingest_support import call, runtime_of
from .test_actions import _quiet, _rows, client_factory, install_fake
from .test_ai_response import SECOND_MODEL, Models, proposal
from .test_ai_triage import SCANNER
from .test_verification import NEIGHBOUR, _alive, _banned, _look


@pytest.fixture(autouse=True)
def fake_actuator() -> Iterator[None]:
    yield from install_fake()


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    with client_factory(ingest_settings, tmp_path)() as c:
        _quiet(c)
        yield c


def _role(c: TestClient, role: str, model: str = "mistral-large-2512") -> None:
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    r = c.put(
        f"/api/v1/ai/roles/{role}",
        json={"models": [{"connection": "mistral", "model": model}], "revision": rev},
    )
    assert r.status_code == 200, r.text


def _summarised(
    c: TestClient,
    models: Models,
    *,
    validator: bool = False,
    before: Callable[[TestClient], None] | None = None,
) -> CaseVerification:
    case = _banned(c, models)
    _role(c, "verify")
    if validator:
        _role(c, "validator", SECOND_MODEL)
    if before is not None:
        before(c)
    _alive(c)
    r = c.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
    assert r.status_code == 200
    _look(c)
    rt = runtime_of(c)
    assert rt.verifier is not None
    call(c, rt.verifier.drain)
    (v,) = _rows(c, CaseVerification)
    return v  # type: ignore[no-any-return]


def test_the_summary_and_an_agreeing_verdict(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    v = _summarised(client, models)
    assert (v.verdict, v.verdict_by) == ("fixed", "evidence")
    (row,) = _rows(client, AiTriage, AiTriage.role == "verify")
    assert row.id == v.ai_id
    assert row.status == "ok"
    (sent,) = models.verify_inputs
    assert sent["schema"] == "teufelsberg.verify-input/1"
    assert sent["sources_alive"] is True
    assert SCANNER not in json.dumps(sent)
    page = client.get(f"/cases/{v.case_id}").text
    assert "Nothing came back after the ban." in page
    (task,) = _rows(client, CaseTask, CaseTask.kind == "verify")
    assert task.state == "done"


def test_a_model_that_doubts_makes_it_cannot_confirm(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    models.verify = {"verdict": "cannot_confirm", "summary": "Too short to tell."}
    v = _summarised(client, models)
    assert (v.verdict, v.verdict_by) == ("cannot_confirm", "model")
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "verification.doubted")
    assert (entry.details["from"], entry.details["to"]) == ("fixed", "cannot_confirm")
    page = client.get(f"/cases/{v.case_id}").text
    assert "An AI model doubted that it was fixed" in page
    assert "the case can be closed when you agree" not in page


def test_a_model_never_makes_quiet_still_present(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    models.verify = {"verdict": "still_present", "summary": "It is surely back."}
    v = _summarised(client, models)
    assert v.verdict == "cannot_confirm"  # more cautious than fixed, never still present
    assert (
        _rows(client, CaseTask, CaseTask.wake == "verification", CaseTask.kind == "response") == []
    )


def test_a_model_never_clears_still_present(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    case = _banned(client, models)
    _role(client, "verify")
    _alive(client)
    from .test_ai_triage import canary_hit, drain, step

    canary_hit(client, NEIGHBOUR)
    step(client)
    drain(client)
    models.verify = {"verdict": "fixed", "summary": "All quiet."}
    _look(client)
    rt = runtime_of(client)
    assert rt.verifier is not None
    call(client, rt.verifier.drain)
    (v,) = _rows(client, CaseVerification)
    assert (v.verdict, v.verdict_by) == ("still_present", "evidence")
    assert case.id == v.case_id


def test_the_validator_reads_blind_and_its_doubt_counts(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    models.verify_second = {"verdict": "cannot_confirm", "summary": "Not sure."}
    v = _summarised(client, models, validator=True)
    assert (v.verdict, v.verdict_by) == ("cannot_confirm", "model")
    second = _rows(client, AiTriage, AiTriage.role == "validator", AiTriage.validates_id == v.ai_id)
    assert [s.verdict for s in second] == ["disagrees"]
    first, blind = models.verify_inputs
    assert first == blind  # the same input; never the role's answer


def test_an_invalid_answer_leaves_the_code_verdict(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    models.verify = {"verdict": "fixed", "summary": "See https://example.org"}
    v = _summarised(client, models)
    assert (v.verdict, v.verdict_by) == ("fixed", "evidence")
    (row,) = _rows(client, AiTriage, AiTriage.role == "verify")
    assert (row.status, row.reason) == ("failed", "link")


def test_without_a_model_the_evidence_stands(client: TestClient) -> None:
    case = _banned(client, Models(proposal("block_address")))
    _alive(client)
    _look(client)
    (v,) = _rows(client, CaseVerification)
    assert (v.verdict, v.verdict_by, v.ai_id) == ("fixed", "evidence", None)
    assert _rows(client, CaseTask, CaseTask.kind == "verify") == []
    assert case.id == v.case_id


def test_the_role_budget_applies(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    from .test_ai_response import _spent

    def spent(c: TestClient) -> None:
        c.put("/api/v1/ai/roles/verify/budget", json={"monthly_tokens": 1_000})
        _spent(c, "verify", 1_000)

    v = _summarised(client, models, before=spent)
    assert models.verify_inputs == []
    rows = _rows(client, AiTriage, AiTriage.role == "verify", AiTriage.first_event_id != "earlier")
    assert [(r.status, r.reason) for r in rows] == [("over_budget", "role_budget_exhausted")]
    assert v.verdict == "fixed"


@pytest.mark.parametrize(
    ("evidence", "others", "expected"),
    [
        ("fixed", (None, None), ("fixed", "evidence")),
        ("fixed", ("fixed", "fixed"), ("fixed", "evidence")),
        ("fixed", ("fixed", "cannot_confirm"), ("cannot_confirm", "model")),
        ("fixed", ("still_present", None), ("cannot_confirm", "model")),
        ("still_present", ("fixed", "fixed"), ("still_present", "evidence")),
        ("cannot_confirm", ("fixed", None), ("cannot_confirm", "evidence")),
    ],
)
def test_final(evidence: str, others: tuple[Any, Any], expected: tuple[str, str]) -> None:
    assert verify.final(evidence, *others) == expected
