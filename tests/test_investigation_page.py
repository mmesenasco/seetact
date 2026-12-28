"""Asking for an AI investigation and reading it (ADR 0060): the API, the episode page."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.ai.audit import audit
from teufelsberg.db.models import AiCheck

from .ingest_support import _process, call, runtime_of
from .test_ai_investigation import HISTORY, INTEL, _triaged, asks, concludes
from .test_ai_triage import SCANNER, make_triage_client  # noqa: F401  (fixtures)


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        yield c


def drain(c: TestClient) -> None:
    rt = runtime_of(c)
    call(c, lambda: rt.investigator.drain())


def test_the_api_queues_runs_and_lists_an_investigation(client: TestClient) -> None:
    _fake, triage = _triaged(
        client, asks(HISTORY, INTEL), concludes(evidence=[{"ref": "c1", "says": "seen once"}])
    )
    url = f"/api/v1/triages/{triage.id}/investigation"
    r = client.post(url)
    assert r.status_code == 202, r.text
    assert client.post(url).status_code == 409  # already queued
    drain(client)
    listed = client.get(f"/api/v1/episodes/{triage.first_event_id}/investigations").json()
    assert len(listed) == 1
    one = listed[0]
    assert (one["role"], one["status"], one["based_on"]) == ("investigation", "ok", triage.id)
    assert [c["ref"] for c in one["checks"]] == ["c1", "c2"]
    assert one["checks"][0]["check"] == "actor_history"
    assert one["answer"]["evidence"][0]["ref"] == "c1"
    assert "input" not in one
    assert SCANNER not in r.text + str(listed)  # aliases only, on the API too
    again = client.post(url)
    assert again.status_code == 409
    assert "new events" in again.json()["detail"]
    assert client.post("/api/v1/triages/nope/investigation").status_code == 404


def test_asking_needs_admin(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    url = f"/api/v1/triages/{triage.id}/investigation"
    assert client.post(url, headers=auth).status_code == 403
    listed = client.get(f"/api/v1/episodes/{triage.first_event_id}/investigations", headers=auth)
    assert listed.status_code == 200


def test_the_page_offers_runs_and_shows_an_investigation(client: TestClient) -> None:
    _fake, triage = _triaged(
        client,
        asks(HISTORY),
        concludes(
            summary="<script>alert(1)</script> nothing more",
            evidence=[{"ref": "c1", "says": "first time"}, {"ref": "e1", "says": "the login"}],
            unknowns=["Whether the decoy is reachable from outside"],
        ),
    )
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert 'action="/episodes/' in page
    assert "Investigate" in page
    # Styled like the other actions, not as a bare browser button.
    assert '<button class="primary" type="submit">Investigate</button>' in page
    r = client.post(
        f"/episodes/{triage.first_event_id}/investigate",
        data={"triage_id": triage.id},
        follow_redirects=False,
    )
    assert r.status_code == 303
    waiting = client.get(f"/episodes/{triage.first_event_id}").text
    assert 'http-equiv="refresh"' in waiting
    drain(client)
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert 'http-equiv="refresh"' not in page
    assert "Investigation of" in page
    assert "Events from ip-1 over 30 days" in page
    assert "<script>alert(1)</script>" not in page  # escaped
    assert "&lt;script&gt;" in page
    assert 'href="#check-' in page  # c1 points to its check
    assert 'href="/events/' in page  # e1 to its event
    assert "Still unknown" in page
    assert "Already investigated" in page  # no second button without new events


def test_new_aliases_are_shown_to_the_person_and_never_sent(client: TestClient) -> None:
    """A check met a value the triage did not have: the page resolves its alias, the
    stored request and results do not hold it."""
    earlier = datetime.now(UTC) - timedelta(days=3)  # another episode, another target
    _process(
        client,
        [
            {
                "category": "network",
                "type": "probe",
                "observed_at": earlier.isoformat(),
                "actor": SCANNER,
                "target": "192.0.2.77",
                "severity": 30,
            }
        ],
        earlier,
    )
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    client.post(f"/api/v1/triages/{triage.id}/investigation")
    drain(client)
    rt = runtime_of(client)

    async def kept() -> dict[str, str]:
        async with rt.sessionmaker() as s:
            row = (await s.scalars(select(AiCheck))).one()
            return dict(row.aliases)

    new = call(client, kept)
    assert new  # a target the triage did not alias came back with an alias of its own
    page = client.get(f"/episodes/{triage.first_event_id}").text
    for alias, value in new.items():
        assert f'<span class="data">{alias}</span> = <span class="data">{value}</span>' in page
    report = call(client, lambda: audit(rt.sessionmaker, None))
    assert report.findings == []
    listed = client.get(f"/api/v1/episodes/{triage.first_event_id}/investigations").text
    for value in new.values():
        assert value not in listed  # the API shows what was sent, not the clear values


def test_a_read_only_user_sees_no_button(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    page = client.get(
        f"/episodes/{triage.first_event_id}", headers={"Authorization": f"Bearer {token}"}
    )
    if page.status_code == 200:
        assert "/investigate" not in page.text


def test_the_page_notes_what_code_finds_and_says_where_it_ran(client: TestClient) -> None:
    _fake, triage = _triaged(
        client, concludes(timeline=["2026-12-13: host-1 probed 194 times by 93 distinct IPs"])
    )
    client.post(f"/api/v1/triages/{triage.id}/investigation")
    drain(client)
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert "A line of the timeline cites no event and gives no range" in page
    start = page.index("Investigation of")
    section = page[start : page.index("</section>", start)]
    assert "Inference:" in section  # the investigation's own provenance line


def test_check_labels_count_in_words() -> None:
    from teufelsberg.web.episodes import check_label, error_label

    assert check_label("correlations", {"alias": "ip-1", "days": 1}) == (
        "Correlations involving ip-1 over 1 day"
    )
    assert check_label("actor_history", {"alias": "ip-1", "days": 30}) == (
        "Events from ip-1 over 30 days"
    )
    assert check_label("related_actors", {"alias": "ip-1", "hours": 1}) == (
        "Other addresses like ip-1 over 1 hour"
    )
    assert check_label("site_exposure", {}) == "What the exposure check saw on the site"
    assert "does not fit" in error_label("not_applicable")


def test_investigating_a_harmless_triage_warns_of_the_cost(client: TestClient) -> None:
    from .test_ai_triage import answer

    _fake, triage = _triaged(client, concludes())
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert "The triage found nothing to investigate" not in page  # an intrusion attempt

    harmless = answer(hypothesis="benign_scan", confidence="high", would_propose="none")
    rt = runtime_of(client)

    async def make_harmless() -> None:
        from sqlalchemy import update

        from teufelsberg.db.models import AiTriage

        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(AiTriage).where(AiTriage.id == triage.id).values(answer=harmless)
            )

    call(client, make_harmless)
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert "The triage found nothing to investigate" in page
    assert "Investigate" in page  # still offered: a person decides


def test_another_model_investigates_again_and_both_are_compared(client: TestClient) -> None:
    """ADR 0060, amended 2026-12-13: the same events again after a change of connection,
    model or location, said with the reason and the cost; the investigations side by side."""
    _fake, triage = _triaged(client, concludes(), concludes(hypothesis="benign_scan"))
    page_url = f"/episodes/{triage.first_event_id}"
    client.post(f"/api/v1/triages/{triage.id}/investigation")
    drain(client)
    page = client.get(page_url).text
    assert "Investigate again" not in page
    assert "Already investigated" in page
    assert "Investigations of this episode" not in page  # only one: nothing to compare

    rev = client.get("/api/v1/ai/roles").json()["revision"]
    client.put(
        "/api/v1/ai/roles/investigation",
        json={
            "revision": rev,
            "models": [{"connection": "mistral", "model": "mistral-small-2603"}],
        },
    )
    page = client.get(page_url).text
    assert '<button class="primary" type="submit">Investigate again</button>' in page
    assert "The model changed: mistral-large-2512 → mistral-small-2603." in page
    assert "The last investigation cost" in page
    url = f"/api/v1/triages/{triage.id}/investigation"
    assert client.post(url).status_code == 202
    drain(client)
    page = client.get(page_url).text
    assert "Investigations of this episode" in page
    assert page.count('class="investigation-older"') == 1  # the newest stays open
    assert "a harmless scan" in page
    assert "an intrusion attempt" in page
    assert client.post(url).status_code == 409  # nothing changed since
