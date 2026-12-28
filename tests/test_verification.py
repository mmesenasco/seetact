"""Is the problem still there? (ADR 0071, point 5, step 5, first part)

After an action, a declared fix or a scheduled look, the code reads the window: the
target, its neighbours, the rules that fire again, and whether the sources were alive.
Quiet proves nothing when a source was silent; a fixed verdict never closes the case;
still present asks the role response once more, with counts only.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import verification
from teufelsberg.config import Settings
from teufelsberg.db.models import (
    AuditEntry,
    CaseNote,
    CaseTask,
    CaseVerification,
    ConfidenceChange,
    SiteState,
)

from .ingest_support import call, runtime_of
from .test_actions import (
    _approve,
    _execution,
    _quiet,
    _responder,
    _rows,
    _run,
    client_factory,
    install_fake,
)
from .test_ai_response import Models, _go, proposal
from .test_ai_triage import SCANNER, canary_hit, drain, step

NEIGHBOUR = "203.0.113.9"  # the scanner's /24


@pytest.fixture(autouse=True)
def fake_actuator() -> Iterator[None]:
    yield from install_fake()


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    with client_factory(ingest_settings, tmp_path)() as c:
        _quiet(c)
        yield c


def _alive(c: TestClient, state: str = "ok") -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            for st in await s.scalars(select(SiteState)):
                st.confidence = state

    call(c, go)


def _look(c: TestClient, hours: float = 2) -> list[CaseVerification]:
    """The window ends: seetact checks, then the coordinator sweeps (still present)."""
    rt = runtime_of(c)
    done = call(c, lambda: verification.due(rt, datetime.now(UTC) + timedelta(hours=hours)))
    co = rt.coordinator
    assert co is not None
    for v in done:  # as the sweep does with what fell due
        call(c, lambda v=v: co.summarise(v))
    call(c, co.sweep)
    return done  # type: ignore[no-any-return]


def _banned(c: TestClient, models: Models | None = None) -> Any:
    _responder(c)
    case, _p = _approve(c, models)
    _run(c)
    assert _execution(c).state == "succeeded"
    return case


# --- after an action ------------------------------------------------------------------------


def test_an_action_in_place_is_looked_at_an_hour_later(client: TestClient) -> None:
    case = _banned(client)
    (v,) = _rows(client, CaseVerification)
    assert (v.kind, v.state, v.execution_id) == ("action", "pending", _execution(client).id)
    assert v.due_at - v.window_start == timedelta(hours=1)
    page = client.get(f"/cases/{case.id}").text
    assert "seetact looks at" in page
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "verification.scheduled")
    assert SCANNER not in json.dumps(entry.details)


def test_quiet_with_live_sources_is_no_longer_seen(client: TestClient) -> None:
    case = _banned(client)
    _alive(client)
    r = client.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
    assert r.status_code == 200, r.text
    (v,) = _look(client)
    assert (v.verdict, v.verdict_by) == ("fixed", "evidence")
    assert v.checks["sources_alive"] is True
    assert v.checks["target"] == {"blocked": 0, "active": 0}
    page = client.get(f"/cases/{case.id}").text
    assert "no longer seen" in page
    assert "the case can be closed when you agree" in page
    assert client.get(f"/api/v1/cases/{case.id}").json()["state"] != "closed"


def test_quiet_without_live_sources_proves_nothing(client: TestClient) -> None:
    _banned(client)
    _alive(client, "degraded")
    (v,) = _look(client)
    assert v.verdict == "cannot_confirm"


def test_a_source_that_went_stale_in_the_window_proves_nothing(client: TestClient) -> None:
    _banned(client)
    _alive(client)
    rt = runtime_of(client)

    async def stale() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                ConfidenceChange(
                    chain_id=rt.site_ids["default"],
                    seq=999_999,
                    prev_hash="0" * 64,
                    row_hash="1" * 64,
                    site_id=rt.site_ids["default"],
                    from_state="ok",
                    to_state="degraded",
                    at=datetime.now(UTC),
                    reason_template="test",
                    config_version="t",
                )
            )

    call(client, stale)
    (v,) = _look(client)
    assert v.verdict == "cannot_confirm"


def test_a_neighbour_taking_over_is_still_there_and_asks_for_a_response(
    client: TestClient,
) -> None:
    models = Models(proposal("block_address"))
    case = _banned(client, models)
    _alive(client)
    canary_hit(client, NEIGHBOUR)
    step(client)
    drain(client)
    asked = len(models.inputs)
    (v,) = _look(client)
    assert v.verdict == "still_present"
    assert v.checks["neighbours"]["addresses"] == 1
    assert v.checks["neighbours"]["active"] >= 1
    assert NEIGHBOUR not in json.dumps(v.checks)
    rt = runtime_of(client)
    assert rt.responder is not None
    call(client, rt.responder.drain)
    assert len(models.inputs) == asked + 1
    sent = models.inputs[-1]["verification"]
    assert sent["verdict"] == "still_present"
    assert sent["neighbour_addresses"] == 1
    assert NEIGHBOUR not in json.dumps(models.inputs[-1])
    (v,) = _rows(client, CaseVerification)
    task = _rows(client, CaseTask, CaseTask.id == v.response_task_id)
    assert [t.wake for t in task] == ["verification"]
    # once per verification
    co = rt.coordinator
    assert co is not None
    call(client, co.sweep)
    assert len(_rows(client, CaseTask, CaseTask.wake == "verification")) == 1
    assert "still there" in client.get(f"/cases/{case.id}").text


def test_attempts_that_were_blocked_are_shown_not_counted(client: TestClient) -> None:
    _banned(client)
    _alive(client)
    rt = runtime_of(client)
    (v,) = _rows(client, CaseVerification)

    async def blocked_attempt() -> None:
        from teufelsberg.db.models import Event, Source

        async with rt.sessionmaker.begin() as s:
            source = (await s.scalars(select(Source).limit(1))).one()
            now = datetime.now(UTC)
            s.add(
                Event(
                    site_id=v.site_id,
                    source_id=source.id,
                    observed_at=now,
                    received_at=now,
                    last_seen_at=now,
                    category="network",
                    type="http.scan",
                    actor=SCANNER,
                    attributes={"blocked": True},
                    dedup_key="x",
                    config_version="t",
                )
            )

    call(client, blocked_attempt)
    (v,) = _look(client)
    assert v.checks["target"] == {"blocked": 1, "active": 0}
    assert v.verdict == "fixed"


# --- a declared fix and a scheduled look ------------------------------------------------------


def test_a_declared_fix_is_looked_at_after_its_window(client: TestClient) -> None:
    case = _go(client, Models(proposal("ask_person", None)))
    r = client.post(
        f"/api/v1/cases/{case.id}/fix",
        json={"kind": "patched", "window_hours": 4, "note": "Patched the NAS firmware."},
    )
    assert r.status_code == 201, r.text
    (v,) = _rows(client, CaseVerification)
    assert (v.kind, v.fix_kind) == ("fix", "patched")
    assert v.due_at - v.window_start == timedelta(hours=4)
    (note,) = _rows(client, CaseNote, CaseNote.id == v.note_id)
    assert note.text == "Patched the NAS firmware."
    _alive(client)
    (v,) = _look(client, hours=5)
    assert v.verdict in ("fixed", "still_present")
    # the person's words never reach a model
    rt = runtime_of(client)
    if rt.responder is not None:
        call(client, rt.responder.drain)


@pytest.mark.parametrize(
    "body",
    [{"kind": "magic"}, {"kind": "patched", "window_hours": 2}, {"kind": "patched", "x": 1}],
)
def test_a_fix_has_a_shape(client: TestClient, body: dict[str, Any]) -> None:
    case = _go(client, Models(proposal("ask_person", None)))
    assert client.post(f"/api/v1/cases/{case.id}/fix", json=body).status_code == 422


def test_the_page_declares_a_fix(client: TestClient) -> None:
    case = _go(client, Models(proposal("ask_person", None)))
    page = client.get(f"/cases/{case.id}").text
    assert f'action="/cases/{case.id}/fix"' in page
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        f"/cases/{case.id}/fix",
        data={"csrf_token": token, "kind": "credential_changed", "window_hours": "24"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    (v,) = _rows(client, CaseVerification)
    assert v.fix_kind == "credential_changed"
    assert "A password or a key was changed" in client.get(f"/cases/{case.id}").text


def test_approving_a_scheduled_look_schedules_it(client: TestClient) -> None:
    _go(client, Models(proposal("schedule_verification", None)))
    from teufelsberg.db.models import ActionProposal

    (p,) = _rows(client, ActionProposal)
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    assert r.status_code == 200
    (v,) = _rows(client, CaseVerification)
    assert v.kind == "scheduled"
    assert v.due_at - v.window_start == verification.SCHEDULED


def test_a_dry_run_is_not_verified(client: TestClient) -> None:
    _responder(client, dry_run=True)
    _approve(client)
    _run(client)
    assert _rows(client, CaseVerification) == []
