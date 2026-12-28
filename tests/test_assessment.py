"""The Assess panel (ADR 0060, 0071): the questions of a triage, answered by code on the
episode's page, with no model and nothing sent out."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import assessment
from teufelsberg.db.models import Event
from teufelsberg.web.assessment import rows

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_ai_triage import SCANNER, canary_hit, first_event, make_triage_client  # noqa: F401


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client(connections=False) as c:  # no AI at all
        yield c


def _api(c: TestClient, event: str) -> dict[str, Any]:
    r = c.get(f"/api/v1/episodes/{event}/assessment")
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def _copy(c: TestClient, *, actor: str, ago: timedelta) -> str:
    """The first event again, from another address or another time."""

    async def go() -> str:
        async with runtime_of(c).sessionmaker.begin() as s:
            e = (await s.scalars(select(Event).order_by(Event.received_at))).first()
            assert e is not None
            at = e.received_at - ago
            values = {
                k.key: getattr(e, k.key)
                for k in Event.__mapper__.column_attrs
                if k.key not in ("id", "raw_ref")
            }
            new = Event(
                **{
                    **values,
                    "actor": actor,
                    "received_at": at,
                    "last_seen_at": at,
                    "dedup_key": f"{actor}{ago}"[:64],
                }
            )
            s.add(new)
            await s.flush()
            return str(new.id)

    return str(call(c, go))


def _text(found: dict[str, Any], question: str) -> tuple[str, str]:
    row = next(r for r in rows(found) if r["question"] == question)
    return row["text"], row["weight"]


def test_a_first_visit_is_answered_without_ai(client: TestClient) -> None:
    login(client)
    canary_hit(client)
    event = first_event(client)
    found = _api(client, event)
    assert found["schema"] == assessment.SCHEMA
    assert found["actor"] == SCANNER
    assert set(found["answers"]) == set(assessment.QUESTIONS)
    assert found["answers"]["seen_before"]["events"] == 0  # its own events do not count
    text, weight = _text(found, "Seen before")
    assert text.endswith("days, in no earlier case")
    assert weight == "plain"
    # what is missing says so: neither is an all-clear
    assert _text(found, "On indicator lists") == (
        "Not known: no indicator list is connected",
        "unknown",
    )
    text, weight = _text(found, "Does it concern you")
    assert text.startswith("Not known: no product is declared")
    assert weight == "unknown"
    assert not [q for q, a in found["answers"].items() if a.get("failed")]
    assert _text(found, "Alone or in a group")[0].startswith("No other address did the same")


def test_the_page_holds_the_questions_and_loads_the_answers(client: TestClient) -> None:
    login(client)
    canary_hit(client)
    event = first_event(client)
    page = client.get(f"/episodes/{event}").text
    assert "Is it a real problem?" in page
    assert "What happened" in page
    assert "Who is it" in page
    assert f'hx-get="/episodes/{event}/assessment"' in page
    part = client.get(f"/episodes/{event}/assessment").text
    for question in ("Seen before", "On indicator lists", "Alone or in a group"):
        assert question in part
    assert "<html" not in part
    assert " style=" not in part


def test_an_address_seen_before_and_its_earlier_case(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    canary_hit(client)
    event = first_event(client)
    old = _copy(client, actor=SCANNER, ago=timedelta(days=3))
    r = client.post("/api/v1/cases", json={"title": "The first visit", "episode": old})
    assert r.status_code == 201, r.text
    found = _api(client, event)
    seen = found["answers"]["seen_before"]
    assert seen["events"] == 1
    assert [c["title"] for c in seen["cases"]] == ["The first visit"]
    text, weight = _text(found, "Seen before")
    assert text.startswith("1 earlier event of this address")
    assert text.endswith("in 1 earlier case")
    assert weight == "raises"
    assert "The first visit" in client.get(f"/episodes/{event}/assessment").text


def test_an_earlier_case_says_how_it_ended(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    canary_hit(client)
    event = first_event(client)
    old = _copy(client, actor=SCANNER, ago=timedelta(days=3))
    case = client.post("/api/v1/cases", json={"title": "The first visit", "episode": old}).json()
    r = client.post(
        f"/api/v1/cases/{case['id']}/state", json={"state": "closed", "outcome": "attempt_blocked"}
    )
    assert r.status_code == 200, r.text
    (earlier,) = _api(client, event)["answers"]["seen_before"]["cases"]
    assert (earlier["outcome"], earlier["reason"]) == ("attempt_blocked", None)
    assert "Closed, Attempt blocked" in client.get(f"/episodes/{event}/assessment").text


def test_others_that_did_the_same_say_their_network(client: TestClient) -> None:
    login(client)
    canary_hit(client)
    event = first_event(client)
    near = SCANNER.rsplit(".", 1)[0] + ".250"
    _copy(client, actor=near, ago=timedelta(hours=1))
    _copy(client, actor="192.0.2.77", ago=timedelta(hours=2))
    _copy(client, actor="192.0.2.99", ago=timedelta(days=3))  # too long before
    found = _api(client, event)
    group = found["answers"]["group"]
    assert (group["same_kind"], group["same_network"]) == (2, 1)
    assert {a["address"]: a["same_network"] for a in group["addresses"]} == {
        near: True,
        "192.0.2.77": False,
    }
    assert _text(found, "Alone or in a group")[0] == (
        "2 other addresses did the same within 24 hours, 1 of its own network"
    )


def test_a_question_that_fails_hides_no_other(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(self: Any) -> dict[str, Any]:
        raise RuntimeError("no")

    monkeypatch.setattr(assessment._Reader, "lists", broken)
    login(client)
    canary_hit(client)
    found = _api(client, first_event(client))
    assert found["answers"]["lists"] == {"failed": True}
    text, weight = _text(found, "On indicator lists")
    assert text.startswith("seetact could not work this out")
    assert weight == "unknown"
    assert "events" in found["answers"]["seen_before"]


def test_lists_words() -> None:
    def say(**kw: Any) -> tuple[str, str]:
        base = {"checked": [], "not_current": [], "actor": True, "listed": [], "c2": False}
        quiet = {"failed": True}
        found = {
            "actor": "203.0.113.9",
            "answers": {
                "seen_before": quiet,
                "group": quiet,
                "concerns": quiet,
                "lists": {**base, **kw},
            },
        }
        return _text(found, "On indicator lists")

    assert say(checked=["a", "b"]) == ("On none of 2 lists, all up to date", "plain")
    assert say(checked=["a"], not_current=["b"]) == (
        "On none of 1 list, but 1 is not up to date",
        "unknown",
    )
    assert say(checked=["a"], listed=[{"feed": "a", "since": "2026-12-01"}]) == (
        "Listed by a",
        "raises",
    )
    assert say(checked=["a"], listed=[{"feed": "a"}], c2=True)[0].startswith(
        "Listed as a command-and-control server"
    )


def test_it_is_not_found_for_another_or_no_event(client: TestClient) -> None:
    login(client)
    assert client.get("/api/v1/episodes/no-such-event/assessment").status_code == 404
    assert client.get("/episodes/no-such-event/assessment").status_code == 404
    client.cookies.clear()
    assert client.get("/api/v1/episodes/x/assessment").status_code == 401
