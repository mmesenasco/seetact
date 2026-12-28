# ruff: noqa: F811  (fixtures imported from test_ai_triage)
"""The case coordinator (ADR 0071): drafts on a rise, and what runs next, chosen by code.

A rise to 4 or 5 puts its episodes in a draft (with or without AI). A case's episodes
get a triage; an intrusion hypothesis at level 4 or more gets an investigation. One task
per case at a time, at most 12 an hour, and nothing a model says changes the level.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import case_coordinator as cc
from teufelsberg.db.models import AiTriage, Case, CaseLink, CaseTask

from .conftest import login
from .ingest_support import call, push, runtime_of
from .test_ai_triage import (  # noqa: F401 (client and make_triage_client are fixtures)
    SCANNER,
    Provider,
    _ready,
    answer,
    canary_hit,
    client,
    drain,
    first_event,
    make_triage_client,
    step,
    triages,
)


def _cases(c: TestClient) -> list[Case]:
    async def go() -> list[Case]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(Case).order_by(Case.created_at)))

    return call(c, go)  # type: ignore[no-any-return]


def _tasks(c: TestClient) -> list[CaseTask]:
    async def go() -> list[CaseTask]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(CaseTask).order_by(CaseTask.created_at)))

    return call(c, go)  # type: ignore[no-any-return]


def _links(c: TestClient, case_id: str) -> list[str]:
    async def go() -> list[str]:
        async with runtime_of(c).sessionmaker() as s:
            q = select(CaseLink.ref).where(CaseLink.case_id == case_id).order_by(CaseLink.added_at)
            return [str(x) for x in await s.scalars(q)]

    return call(c, go)  # type: ignore[no-any-return]


def _wake(c: TestClient, case_id: str, why: str = "test") -> CaseTask | None:
    co = runtime_of(c).coordinator
    assert co is not None
    return call(c, lambda: co.wake(case_id, why))  # type: ignore[no-any-return]


def _sweep(c: TestClient) -> int:
    co = runtime_of(c).coordinator
    assert co is not None
    return call(c, co.sweep)  # type: ignore[no-any-return]


def another_port(c: TestClient, port: int = 2222, logtype: int = 4002) -> None:
    """Another event of the scanner's episode: of another kind it is a new event, of the
    same kind a repeat of the first."""
    body = {
        "local_time_adjusted": "2026-11-20 10:00:00.000000",
        "logtype": logtype,
        "src_host": SCANNER,
        "dst_host": "192.0.2.10",
        "dst_port": port,
        "node_id": "nas-backup",
        "logdata": {"USERNAME": "admin", "PASSWORD": "y"},
    }
    assert push(c, "canary", body).status_code == 202


def _level(c: TestClient) -> int:
    return int(c.get("/api/v1/level?site=default").json()[0]["level"])


# --- drafts ----------------------------------------------------------------------------


def test_a_rise_opens_a_draft_and_triages_its_episode(client: TestClient) -> None:
    fake = _ready(client)
    canary_hit(client)
    step(client)
    assert _level(client) == 4
    (case,) = _cases(client)
    assert (case.state, case.origin, case.created_by) == ("draft", "level", None)
    assert case.title == "The level rose to 4"
    assert _links(client, case.id) == [first_event(client)]
    (task,) = _tasks(client)
    assert (task.kind, task.state, task.wake) == ("triage", "queued", "level_rise")
    drain(client)
    triage, investigation = _tasks(client)
    assert triage.state == "done"
    assert triage.ai_triage_id == triages(client)[0].id
    # an intrusion hypothesis at level 4: the investigation is asked for
    assert investigation.kind == "investigation"
    assert investigation.based_on == triage.ai_triage_id
    assert investigation.state == "queued"
    assert len(fake.calls) == 1


def test_drafts_open_without_ai(make_triage_client: Callable[..., TestClient]) -> None:
    with make_triage_client(connections=False) as c:
        login(c)
        canary_hit(c)
        step(c)
        (case,) = _cases(c)
        assert case.state == "draft"
        assert _tasks(c) == []
        page = c.get(f"/cases/{case.id}").text
        assert "No AI model is set up" in page


def test_a_harmless_hypothesis_is_not_investigated(client: TestClient) -> None:
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    step(client)
    drain(client)
    assert [t.kind for t in _tasks(client)] == ["triage"]


def test_a_new_rise_joins_the_recent_draft(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    step(client)
    co = runtime_of(client).coordinator
    assert co is not None
    canary_hit(client, actor="203.0.113.55")

    async def second() -> str:
        async with runtime_of(client).sessionmaker() as s:
            from teufelsberg.db.models import Event

            q = select(Event.id).where(Event.actor == "203.0.113.55")
            return str(await s.scalar(q))

    other = call(client, second)
    call(client, lambda: co.on_rise(runtime_of(client).site_ids["default"], [other]))
    (case,) = _cases(client)
    assert _links(client, case.id) == [first_event(client), other]


def test_an_episode_already_in_a_case_wakes_that_case(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    r = client.post("/api/v1/cases", json={"title": "Mine", "episode": first_event(client)})
    assert r.status_code == 201
    mine = r.json()["id"]
    step(client)
    assert [c.id for c in _cases(client)] == [mine]  # no draft beside it


def test_opening_a_case_triages_its_episode(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    r = client.post("/api/v1/cases", json={"title": "Mine", "episode": first_event(client)})
    (task,) = _tasks(client)
    assert (task.case_id, task.kind, task.wake) == (r.json()["id"], "triage", "opened")


# --- limits ----------------------------------------------------------------------------


def test_one_task_per_case_at_a_time(client: TestClient) -> None:
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    canary_hit(client, actor="203.0.113.66")
    case = client.post("/api/v1/cases", json={"title": "Two", "episode": first_event(client)})
    case_id = case.json()["id"]

    async def second() -> str:
        async with runtime_of(client).sessionmaker() as s:
            from teufelsberg.db.models import Event

            return str(await s.scalar(select(Event.id).where(Event.actor == "203.0.113.66")))

    client.post(f"/api/v1/cases/{case_id}/episodes", json={"event_id": call(client, second)})
    assert [t.state for t in _tasks(client)] == ["queued"]  # the second waits
    drain(client)  # the first one's end wakes the case, which queues the second
    assert [t.state for t in _tasks(client)] == ["done", "done"]
    assert _wake(client, case_id) is None  # nothing left: idle


def test_at_most_so_many_tasks_an_hour(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cc, "MAX_TASKS_PER_HOUR", 1)
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    canary_hit(client, actor="203.0.113.66")
    case_id = client.post("/api/v1/cases", json={"title": "x"}).json()["id"]
    for actor in (SCANNER, "203.0.113.66"):

        async def ev_of(actor: str = actor) -> str:
            async with runtime_of(client).sessionmaker() as s:
                from teufelsberg.db.models import Event

                return str(await s.scalar(select(Event.id).where(Event.actor == actor)))

        client.post(f"/api/v1/cases/{case_id}/episodes", json={"event_id": call(client, ev_of)})
    drain(client)
    assert len(_tasks(client)) == 1
    assert "as much on this case as an hour allows" in client.get(f"/cases/{case_id}").text


def test_a_triage_that_did_not_run_waits_an_hour(client: TestClient) -> None:
    _ready(client, role=False)  # a connection, but no model for the triage role
    canary_hit(client)
    case_id = client.post(
        "/api/v1/cases", json={"title": "x", "episode": first_event(client)}
    ).json()["id"]
    drain(client)
    (task,) = _tasks(client)
    assert (task.state, task.reason) == ("skipped", "no_model")
    assert _wake(client, case_id) is None
    assert _sweep(client) == 0


def test_new_events_bring_a_new_triage_after_an_hour(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    client.post("/api/v1/cases", json={"title": "x", "episode": first_event(client)})
    drain(client)
    another_port(client, 445, logtype=5000)  # same actor and episode, a stronger kind
    assert _sweep(client) == 0  # within the hour
    monkeypatch.setattr(cc, "RETRY_AFTER", timedelta(seconds=0))
    assert _sweep(client) == 1
    drain(client)
    assert [t.kind for t in _tasks(client)] == ["triage", "triage"]
    assert len([t for t in triages(client) if t.role == "triage"]) == 2


def test_events_that_add_nothing_bring_no_loop(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A triage that the role declines (nothing stronger than what it read) is recorded
    and does not wake the case again: no loop, whatever the limits."""
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    client.post("/api/v1/cases", json={"title": "x", "episode": first_event(client)})
    drain(client)
    another_port(client, 21, logtype=2000)  # a new kind, but not stronger
    monkeypatch.setattr(cc, "RETRY_AFTER", timedelta(seconds=0))
    assert _sweep(client) == 1
    drain(client)
    assert [(t.state, t.reason) for t in _tasks(client)] == [
        ("done", None),
        ("skipped", "not_needed"),
    ]
    assert len([t for t in triages(client) if t.role == "triage"]) == 1


def test_a_flood_of_events_stays_within_the_limits(client: TestClient) -> None:
    _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    case_id = client.post(
        "/api/v1/cases", json={"title": "x", "episode": first_event(client)}
    ).json()["id"]
    for n in range(40):
        another_port(client, 1000 + n)
        _sweep(client)
        drain(client)
    assert len(_tasks(client)) <= cc.MAX_TASKS_PER_HOUR
    assert len([t for t in triages(client) if t.role == "triage"]) == 1
    assert _wake(client, case_id) is None


def test_tasks_left_waiting_by_a_stop_fail(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    client.post("/api/v1/cases", json={"title": "x", "episode": first_event(client)})
    co = runtime_of(client).coordinator
    assert co is not None
    assert call(client, co.recover) == 1
    (task,) = _tasks(client)
    assert (task.state, task.reason) == ("failed", "interrupted")


# --- what the model reads, and what it cannot change ----------------------------------------


def test_the_input_carries_the_case_without_peoples_words(client: TestClient) -> None:
    fake = _ready(client, Provider(answer(hypothesis="benign_scan", would_propose="none")))
    canary_hit(client)
    canary_hit(client, actor="203.0.113.66")
    case_id = client.post(
        "/api/v1/cases",
        json={"title": "Mario Rossi's NAS", "question": "Did Mario leak the password?"},
    ).json()["id"]

    async def ids() -> list[str]:
        async with runtime_of(client).sessionmaker() as s:
            from teufelsberg.db.models import Event

            return [str(x) for x in await s.scalars(select(Event.id).order_by(Event.received_at))]

    for event_id in call(client, ids):
        client.post(f"/api/v1/cases/{case_id}/episodes", json={"event_id": event_id})
    client.post(f"/api/v1/cases/{case_id}/notes", json={"text": "Mario says it was him"})
    drain(client)
    sent = json.dumps(fake.calls[0])
    assert "Mario" not in sent
    text = fake.calls[0]["messages"][-1]["content"]
    payload = json.loads(text[text.index("{") :])
    case = payload["episode"]["case"]
    assert case["state"] == "open"
    assert case["opened_by"] == "a person"
    assert len(case["other_episodes"]) == 1
    assert case["other_episodes"][0]["types"]
    assert "203.0.113.66" not in sent
    assert any("other episode" in n for n in payload["episode"]["notes"])


def test_the_level_is_the_same_with_and_without_ai(
    make_triage_client: Callable[..., TestClient],
) -> None:
    levels = []
    for connections in (True, False):
        with make_triage_client(connections=connections) as c:
            if connections:
                _ready(c)
            else:
                login(c)
            canary_hit(c)
            step(c)
            drain(c)
            step(c)
            levels.append(_level(c))
    assert levels[0] == levels[1] == 4


# --- declaring an incident, and the page ----------------------------------------------------


def test_declaring_an_incident_opens_the_draft(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    step(client)
    (draft,) = _cases(client)
    r = client.post("/api/v1/sites/default/incident", json={"reason": "the NAS was touched"})
    assert r.status_code == 200, r.text
    assert r.json()["case"] == draft.id
    (case,) = _cases(client)
    assert case.state == "open"
    assert case.became_aware_at is not None


def test_declaring_an_incident_with_no_case_opens_one(client: TestClient) -> None:
    _ready(client)
    r = client.post("/api/v1/sites/default/incident", json={"reason": "a call from the bank"})
    (case,) = _cases(client)
    assert r.json()["case"] == case.id
    assert (case.state, case.title, case.origin) == ("open", "Incident declared", "person")


def test_the_case_page_shows_who_is_working(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    step(client)
    drain(client)
    (case,) = _cases(client)
    page = client.get(f"/cases/{case.id}").text
    assert "Who is working" in page
    assert "mistral-large-2512 via mistral" in page
    assert "intrusion_attempt" in page
    assert "waiting" in page  # the investigation, queued


def test_the_ai_record_and_the_task_agree(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    step(client)
    drain(client)
    task = _tasks(client)[0]

    async def row() -> AiTriage | None:
        async with runtime_of(client).sessionmaker() as s:
            return await s.get(AiTriage, task.ai_triage_id)

    found = call(client, row)
    assert found is not None
    assert found.first_event_id == task.episode
    assert task.finished_at is not None
    assert task.finished_at >= task.created_at.replace(tzinfo=task.finished_at.tzinfo)


def test_ending_a_case_cancels_its_waiting_tasks(client: TestClient) -> None:
    """A discarded draft spends nothing more: the investigation it queued is skipped and
    does not run."""
    fake = _ready(client)
    canary_hit(client)
    step(client)
    (case,) = _cases(client)
    drain(client)
    triage, investigation = _tasks(client)
    assert (triage.state, investigation.state) == ("done", "queued")
    r = client.post(
        f"/api/v1/cases/{case.id}/state",
        json={"state": "discarded", "outcome": "false_alarm", "reason": "A test."},
    )
    assert r.status_code == 200, r.text
    _, investigation = _tasks(client)
    assert (investigation.state, investigation.reason) == ("skipped", "case_ended")
    rt = runtime_of(client)
    call(client, lambda: rt.investigator.drain())
    assert len(fake.calls) == 1  # the triage only: no investigation was asked
    _, investigation = _tasks(client)
    assert (investigation.state, investigation.reason) == ("skipped", "case_ended")
    assert _wake(client, case.id) is None
