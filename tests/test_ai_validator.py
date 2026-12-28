"""The validator: a blind second opinion on each triage (ADR 0009, 0048 point 3).

It reads the same input as the triage, never the triage's answer, and answers on its
own. Code compares the two: the same group of hypotheses and the same proposed action
make an agreement. It runs only when the role has a model, only after a triage that
succeeded; it never changes the level. No test reaches a provider.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.ai.triage import agreement
from teufelsberg.db.models import AiTriage, AuditEntry

from .conftest import login
from .ingest_support import call, runtime_of
from .test_ai_triage import (  # noqa: F401  (fixtures)
    Provider,
    _ready,
    answer,
    canary_hit,
    first_event,
    make_triage_client,
    run,
)


class TwoModels:
    """One fake endpoint for both roles: answers by the model asked for."""

    def __init__(self, triage: Any, validator: Any) -> None:
        self.by_model = {
            "mistral-large-2512": Provider(triage),
            "mistral-small-2603": Provider(validator),
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(
                200, json={"data": [{"id": "mistral-large-2512"}, {"id": "mistral-small-2603"}]}
            )
        model = json.loads(request.content)["model"]
        return self.by_model[model](request)

    def calls(self, model: str) -> list[dict[str, Any]]:
        return self.by_model[model].calls


def with_validator(c: TestClient, fake: TwoModels) -> None:
    _ready(c)
    runtime_of(c).ai_store.transport = httpx.MockTransport(fake)
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    r = c.put(
        "/api/v1/ai/roles/validator",
        json={
            "models": [{"connection": "mistral", "model": "mistral-small-2603"}],
            "revision": rev,
        },
    )
    assert r.status_code == 200, r.text


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        yield c


def rows(c: TestClient) -> list[AiTriage]:
    async def go() -> list[AiTriage]:
        async with runtime_of(c).sessionmaker() as s:
            return list(
                await s.scalars(select(AiTriage).order_by(AiTriage.created_at, AiTriage.role))
            )

    return call(c, go)  # type: ignore[no-any-return]


# --- the comparison -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "b", "verdict"),
    [
        (answer(), answer(hypothesis="intrusion_likely", confidence="high"), "agrees"),
        (answer(), answer(hypothesis="benign_scan", would_propose="none"), "disagrees"),
        (answer(), answer(would_propose="collect_more_data"), "partly"),
        (
            answer(hypothesis="test_or_admin", would_propose="none"),
            answer(hypothesis="misconfiguration", would_propose="none"),
            "agrees",
        ),
        (answer(hypothesis="unknown"), answer(hypothesis="intrusion_attempt"), "disagrees"),
    ],
)
def test_agreement_is_computed_by_code(a: Any, b: Any, verdict: str) -> None:
    assert agreement(a, b) == verdict


# --- when it runs -------------------------------------------------------------------------


def test_no_validator_role_no_second_call(client: TestClient) -> None:
    fake = _ready(client)
    canary_hit(client)
    run(client, first_event(client))
    assert len(fake.calls) == 1
    assert [r.role for r in rows(client)] == ["triage"]


def test_a_blind_second_opinion_after_each_triage(client: TestClient) -> None:
    fake = TwoModels(
        answer(), answer(hypothesis="intrusion_likely", relies_on=["e1"], summary="other words")
    )
    with_validator(client, fake)
    canary_hit(client)
    triage = run(client, first_event(client))
    assert triage is not None
    assert triage.status == "ok"
    triage_row, validation = rows(client)
    assert (triage_row.role, validation.role) == ("triage", "validator")
    assert validation.validates_id == triage_row.id
    assert (validation.status, validation.verdict) == ("ok", "agrees")
    assert len(fake.calls("mistral-small-2603")) == 1  # the validator's own model
    # it read the same input, and never the triage's answer
    asked = json.dumps(fake.calls("mistral-small-2603")[0])
    assert triage_row.answer is not None
    assert triage_row.answer["summary"] not in asked
    assert validation.input_sha256 == triage_row.input_sha256


def test_a_disagreement_is_kept(client: TestClient) -> None:
    fake = TwoModels(
        answer(), answer(hypothesis="benign_scan", would_propose="none", relies_on=["e1"])
    )
    with_validator(client, fake)
    canary_hit(client)
    run(client, first_event(client))
    _triage, validation = rows(client)
    assert validation.verdict == "disagrees"


def test_no_validation_after_a_failed_triage(client: TestClient) -> None:
    fake = TwoModels("not json", answer())
    with_validator(client, fake)
    canary_hit(client)
    run(client, first_event(client))
    assert [r.role for r in rows(client)] == ["triage"]
    assert fake.calls("mistral-small-2603") == []


def test_a_failed_validation_is_recorded(client: TestClient) -> None:
    fake = TwoModels(answer(), "not json")
    with_validator(client, fake)
    canary_hit(client)
    run(client, first_event(client))
    _triage, validation = rows(client)
    assert (validation.status, validation.reason, validation.verdict) == (
        "failed",
        "invalid_answer",
        None,
    )


def test_validations_do_not_count_against_the_hourly_cap(client: TestClient) -> None:
    fake = TwoModels(answer(), answer(relies_on=["e1"]))
    with_validator(client, fake)
    canary_hit(client)
    event_id = first_event(client)
    rt = runtime_of(client)
    from datetime import UTC, datetime

    assert (
        call(
            client, lambda: rt.triager._auto_in_last_hour(rt.site_ids["default"], datetime.now(UTC))
        )
        == 0
    )
    assert run(client, event_id, trigger="auto") is not None
    assert (
        call(
            client, lambda: rt.triager._auto_in_last_hour(rt.site_ids["default"], datetime.now(UTC))
        )
        == 1
    )


def test_the_audit_names_the_role(client: TestClient) -> None:
    with_validator(client, TwoModels(answer(), answer(relies_on=["e1"])))
    canary_hit(client)
    run(client, first_event(client))

    async def go() -> list[dict[str, Any]]:
        async with runtime_of(client).sessionmaker() as s:
            return [
                e.details
                for e in await s.scalars(select(AuditEntry).where(AuditEntry.action == "ai.triage"))
            ]

    details = call(client, go)
    assert sorted(d["role"] for d in details) == ["triage", "validator"]
    assert next(d for d in details if d["role"] == "validator")["verdict"] == "agrees"


# --- where it shows -----------------------------------------------------------------------


def test_the_api_and_the_page_show_the_second_opinion(client: TestClient) -> None:
    with_validator(
        client,
        TwoModels(
            answer(), answer(hypothesis="benign_scan", would_propose="none", relies_on=["e1"])
        ),
    )
    canary_hit(client)
    event_id = first_event(client)
    run(client, event_id)
    listed = client.get(f"/api/v1/episodes/{event_id}/triages").json()
    assert len(listed) == 1  # the validation is inside its triage, not beside it
    assert listed[0]["validation"]["verdict"] == "disagrees"
    assert listed[0]["validation"]["answer"]["hypothesis"] == "benign_scan"
    page = client.get(f"/episodes/{event_id}").text
    assert "Second opinion" in page
    assert "disagrees" in page
    assert "a harmless scan" in page
    # a disagreement weighs as much as the first answer: its own block, with its summary
    # and checks, and the facts that seetact knows without a model
    assert 'class="second disagrees"' in page
    assert "The two models disagree on what happened." in page
    assert "Someone tried a password on the decoy NAS from outside." in page
    assert "Action it would propose: none needed." in page


def test_an_agreement_stays_one_line(client: TestClient) -> None:
    with_validator(client, TwoModels(answer(), answer(confidence="high")))
    canary_hit(client)
    event_id = first_event(client)
    run(client, event_id)
    page = client.get(f"/episodes/{event_id}").text
    assert "agrees" in page
    assert 'class="second disagrees"' not in page


def test_settings_warn_when_both_roles_use_the_same_model(client: TestClient) -> None:
    _ready(client)
    rev = client.get("/api/v1/ai/roles").json()["revision"]
    client.put(
        "/api/v1/ai/roles/validator",
        json={"models": [{"connection": "mistral"}], "revision": rev},
    )
    page = client.get("/settings/ai").text
    assert "The second opinion uses the same model as the triage" in page


def test_settings_list_the_validator_role(client: TestClient) -> None:
    login(client)
    page = client.get("/settings/ai").text
    assert 'action="/settings/ai/roles/validator"' in page
