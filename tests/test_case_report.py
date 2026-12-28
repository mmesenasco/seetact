"""The report of a case (ADR 0008, 0071, step 6): facts assembled by code,
sections a person writes, finalised with the facts as they were, exported."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.db.models import AuditEntry, Event

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_cases import ACTOR, _events, _open


@pytest.fixture
def c(ingest_settings: Any) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as client:
        login(client)
        client.headers.update(csrf_header(client))
        yield client


def _case(c: TestClient) -> dict[str, Any]:
    ids = _events(c)
    return _open(c, episode=ids[-1], question="Is the web server being probed?")


def _audit(c: TestClient) -> list[AuditEntry]:
    async def go() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action.like("case.report%"))
            return list(await s.scalars(q.order_by(AuditEntry.seq)))

    return call(c, go)  # type: ignore[no-any-return]


def test_the_facts_come_from_the_case(c: TestClient) -> None:
    case = _case(c)
    c.post(f"/api/v1/cases/{case['id']}/notes", json={"text": "Called the web host."})
    r = c.get(f"/api/v1/cases/{case['id']}/report")
    assert r.status_code == 200, r.text
    report = r.json()
    assert (report["state"], report["revision"]) == ("draft", 0)
    facts = report["facts"]
    assert facts["schema"] == "teufelsberg.case-report/1"
    assert facts["case"]["question"] == "Is the web server being probed?"
    (ep,) = facts["episodes"]
    assert (ep["actor"], ep["events"], ep["types"]) == (ACTOR, 2, ["probe0", "probe1"])
    assert [n["text"] for n in facts["notes"]] == ["Called the web host."]
    assert facts["ai_readings"] == []


def test_sections_are_saved_with_a_revision_and_audited_without_words(c: TestClient) -> None:
    case = _case(c)
    url = f"/api/v1/cases/{case['id']}/report"
    secret_words = "The intern clicked the link from mario.rossi@example.com"
    r = c.put(url, json={"revision": 0, "sections": {"what_happened": secret_words}})
    assert r.status_code == 200, r.text
    assert r.json()["sections"]["what_happened"] == secret_words
    stale = c.put(url, json={"revision": 0, "sections": {"impact": "None."}})
    assert stale.status_code == 409
    assert c.put(url, json={"revision": 1, "sections": {"nope": "x"}}).status_code == 422
    too_long = {"impact": "x" * 4001}
    assert c.put(url, json={"revision": 1, "sections": too_long}).status_code == 422
    (entry,) = _audit(c)
    assert entry.action == "case.report_saved"
    assert entry.details == {"revision": 1, "sections": ["what_happened"]}
    assert "intern" not in str(entry.details)


def test_finalise_keeps_the_facts_and_reopen_reads_them_again(c: TestClient) -> None:
    case = _case(c)
    url = f"/api/v1/cases/{case['id']}/report"
    c.put(url, json={"revision": 0, "sections": {"impact": "No service was reached."}})
    r = c.post(f"{url}/finalise", json={"revision": 1})
    assert r.status_code == 200, r.text
    final = r.json()
    assert final["state"] == "final"
    assert final["finalised_by"] == "admin"

    async def forget_events() -> None:  # as retention would
        async with runtime_of(c).sessionmaker.begin() as s:
            for e in await s.scalars(select(Event)):
                await s.delete(e)

    call(c, forget_events)
    kept = c.get(url).json()
    assert kept["facts"]["episodes"][0]["actor"] == ACTOR  # the snapshot, not live
    assert c.put(url, json={"revision": 2, "sections": {"impact": "x"}}).status_code == 409
    assert c.post(f"{url}/reopen", json={"revision": 2}).status_code == 200
    live = c.get(url).json()
    assert live["state"] == "draft"
    assert live["facts"]["episodes"][0]["kept"] is False  # its events left
    assert [e.action for e in _audit(c)] == [
        "case.report_saved",
        "case.report_finalised",
        "case.report_reopened",
    ]


def test_the_pages_and_the_exports(c: TestClient) -> None:
    case = _case(c)
    token = c.headers["X-CSRF-Token"]
    assert f'href="/cases/{case["id"]}/report"' in c.get(f"/cases/{case['id']}").text
    page = c.get(f"/cases/{case['id']}/report").text
    assert "Case report" in page
    assert "Activity began from 203.0.113.9." in page
    r = c.post(
        f"/cases/{case['id']}/report",
        data={
            "csrf_token": token,
            "revision": "0",
            "what_happened": "Probes on the web server.",
            "open_points": "Check the firewall rule.",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "saved=1" in r.headers["location"]
    stale = c.post(
        f"/cases/{case['id']}/report",
        data={"csrf_token": token, "revision": "0", "impact": "x"},
        follow_redirects=False,
    )
    assert "error=stale" in stale.headers["location"]
    md = c.get(f"/cases/{case['id']}/report.md")
    assert md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"]
    text = md.text
    assert text.startswith("# Probes from outside")
    assert "## What happened\n\nProbes on the web server." in text
    assert "It holds personal data" in text
    assert ACTOR in text
    printed = c.get(f"/cases/{case['id']}/report/print").text
    assert "Print or save as PDF" in printed
    assert "Contains personal data" in printed
    assert "Check the firewall rule." in printed
    r = c.post(
        f"/cases/{case['id']}/report/finalise",
        data={"csrf_token": token, "revision": "1"},
        follow_redirects=False,
    )
    assert "saved=final" in r.headers["location"]
    assert "Reopen as a draft" in c.get(f"/cases/{case['id']}/report").text


def test_a_reader_reads_and_cannot_write(c: TestClient) -> None:
    from .test_roles import as_, person

    case = _case(c)
    person(c, "vera", "viewer")
    v = as_(c, "vera")
    assert v.get(f"/api/v1/cases/{case['id']}/report").status_code == 200
    r = v.put(f"/api/v1/cases/{case['id']}/report", json={"revision": 0, "sections": {}})
    assert r.status_code == 403
    assert "Save the report" not in v.get(f"/cases/{case['id']}/report").text
