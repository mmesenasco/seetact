"""The episode page (ADR 0037, 0047): its events, and the AI triage beside them.

The triage is shown as what it is (AI-generated, may be wrong), escaped, with the model,
where it ran and what it cost; the aliases it used are resolved again from the events.
Asking for one is for admins and needs CSRF. No test reaches a provider.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_ai_triage import (  # noqa: F401  (fixtures)
    SCANNER,
    Provider,
    _ready,
    answer,
    canary_hit,
    drain,
    first_event,
    make_triage_client,
    run,
)


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        yield c


def test_the_page_shows_the_episode(client: TestClient) -> None:
    login(client)
    canary_hit(client)
    page = client.get(f"/episodes/{first_event(client)}")
    assert page.status_code == 200, page.text
    assert SCANNER in page.text
    assert "1 event" in page.text
    assert f'href="/events/{first_event(client)}"' in page.text
    assert " style=" not in page.text
    assert client.get("/episodes/no-such-event").status_code == 404


def test_episode_lists_link_to_it(client: TestClient) -> None:
    login(client)
    canary_hit(client)
    assert f'href="/episodes/{first_event(client)}"' in client.get("/events").text
    assert (
        f'href="/episodes/{first_event(client)}"'
        in client.get(f"/events/{first_event(client)}").text
    )


def test_without_ai_there_is_no_triage_section(
    make_triage_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    with make_triage_client(connections=False) as c:
        login(c)
        canary_hit(c)
        page = c.get(f"/episodes/{first_event(c)}").text
        assert "Ask for a triage" not in page
        assert "AI triage" not in page


def test_a_triage_is_shown_escaped_and_labelled(client: TestClient) -> None:
    _ready(
        client,
        Provider(answer(summary="<script>alert(1)</script> ip-1 tried root on the decoy.")),
    )
    canary_hit(client)
    run(client, first_event(client))
    page = client.get(f"/episodes/{first_event(client)}").text
    assert "AI-generated, may be wrong" in page
    assert "&lt;script&gt;" in page
    assert "<script>alert(1)" not in page
    assert "intrusion attempt" in page.lower()
    assert "mistral-large-2512" in page
    assert "Europe (EU/EFTA)" in page
    assert (
        "follows from the address chosen; the provider does not report where inference ran" in page
    )
    assert "1,500 tokens" in page
    assert 'class="pill ai-pill"' in page  # labelled in the AI's colour
    assert 'class="ai-hyp"' in page
    # what the model was sent, with aliases only, folded under the answer
    assert "What the model saw" in page
    seen = page[page.index("What the model saw") :]
    assert "teufelsberg.triage-input/10" in seen
    assert "ip-1" in seen
    assert "Action it would propose: block the address." in page
    # an event it relied on links to the event
    assert f'<a class="data" href="/events/{first_event(client)}">e1</a>' in page
    # the aliases it used, resolved again from the events
    assert "ip-1" in page
    assert f'ip-1</span> = <span class="data">{SCANNER}' in page
    # the proposed action is recorded, not shown (ADR 0047)
    assert "block_address" not in page


def test_an_event_reference_stays_text_when_the_events_changed(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    row = run(client, first_event(client))

    async def tamper() -> None:
        from teufelsberg.db.models import AiTriage

        async with runtime_of(client).sessionmaker() as s, s.begin():
            stored = await s.get(AiTriage, row.id)
            assert stored is not None
            stored.input = {**(stored.input or {}), "events": []}

    call(client, tamper)
    page = client.get(f"/episodes/{first_event(client)}").text
    assert '<span class="data">e1</span>' in page
    assert 'href="/events/' + first_event(client) + '">e1' not in page


def test_a_triage_that_did_not_run_says_why(client: TestClient) -> None:
    _ready(client, Provider(401))
    canary_hit(client)
    run(client, first_event(client))
    page = client.get(f"/episodes/{first_event(client)}").text
    assert "The provider refused the key." in page


def test_asking_for_a_triage(client: TestClient) -> None:
    fake = _ready(client)
    canary_hit(client)
    event_id = first_event(client)
    page = client.get(f"/episodes/{event_id}").text
    assert "Ask for a triage" in page
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        f"/episodes/{event_id}/triage", data={"csrf_token": token}, follow_redirects=False
    )
    assert r.status_code == 303
    queued = client.get(r.headers["location"]).text
    assert "A triage is running" in queued
    assert 'http-equiv="refresh"' in queued
    drain(client)
    done = client.get(f"/episodes/{event_id}").text
    assert "A triage is running" not in done
    assert "AI-generated, may be wrong" in done
    assert len(fake.calls) == 1


def test_asking_needs_csrf_and_admin(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    event_id = first_event(client)
    client.headers.pop("X-CSRF-Token")
    assert client.post(f"/episodes/{event_id}/triage", data={}).status_code == 403
    client.headers.update(csrf_header(client))
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    page = client.get(f"/episodes/{event_id}", headers=auth)
    assert page.status_code == 200
    assert "Ask for a triage" not in page.text


def test_the_input_is_never_on_the_page(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.input is not None
    page = client.get(f"/episodes/{first_event(client)}").text
    assert json.dumps(row.input)[:40] not in page
    assert call(client, lambda: runtime_of(client).triager.drain()) == 0


def test_mock_transport_is_used(client: TestClient) -> None:
    _ready(client)
    assert isinstance(runtime_of(client).ai_store.transport, httpx.MockTransport)


def test_a_budget_past_80_percent_is_said_by_the_button(
    make_triage_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    with make_triage_client(monthly_tokens=1600) as c:
        _ready(c)
        canary_hit(c)
        assert "More than 80%" not in c.get(f"/episodes/{first_event(c)}").text
        run(c, first_event(c))  # 1500 of 1600 tokens
        page = c.get(f"/episodes/{first_event(c)}").text
        assert "More than 80% of this month's token budget of mistral is used." in page


def test_a_confirmed_location_reads_as_one_sentence(client: TestClient) -> None:
    """Where inference ran and that the provider confirmed it are one sentence: as two,
    they read as contradicting each other."""
    from sqlalchemy import update

    from teufelsberg.db.models import AiTriage

    _ready(client)
    canary_hit(client)
    run(client, first_event(client))
    rt = runtime_of(client)

    async def confirm() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(update(AiTriage).values(location_check="confirmed"))

    call(client, confirm)
    page = client.get(f"/episodes/{first_event(client)}").text
    assert "Inference: Europe (EU/EFTA), confirmed by the provider." in page
    assert "The provider confirmed where inference ran." not in page
