"""The Events list says which episodes AI has triaged or investigated (ADR 0047, 0060),
in the AI colour; the layout keeps a one-line form inside its panel."""

from __future__ import annotations

from pathlib import Path

from starlette.testclient import TestClient

from .test_ai_investigation import (  # noqa: F401 - fixtures
    HISTORY,
    _triaged,
    asks,
    client,
    concludes,
    investigate,
)
from .test_ai_triage import make_triage_client  # noqa: F401 - fixture

CSS = Path(__file__).parents[1] / "src/teufelsberg/web/static/app.css"


def test_untriaged_episodes_carry_no_ai_tag(client: TestClient) -> None:  # noqa: F811
    from .test_ai_triage import canary_hit

    canary_hit(client)
    page = client.get("/events").text
    assert "ai-pill" not in page


def test_a_triaged_then_investigated_episode_is_tagged(client: TestClient) -> None:  # noqa: F811
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    events = client.get("/events").text
    assert '<span class="pill ai-pill"' in events
    assert "AI: an intrusion attempt" in events
    assert ">Investigated</span>" not in events
    investigate(client, triage)
    for page in (client.get("/events").text, client.get("/").text):
        assert "AI: an intrusion attempt" in page
        assert ">Investigated</span>" in page


def test_episodes_say_their_first_event(client: TestClient) -> None:  # noqa: F811
    _fake, triage = _triaged(client)
    body = client.get("/api/v1/episodes").json()
    assert body["items"][0]["first_event_id"] == triage.first_event_id


def test_a_one_line_form_keeps_its_button_in_the_panel() -> None:
    css = CSS.read_text()
    assert ".inline-form { display: inline-flex; flex-wrap: wrap;" in css
    assert ".inline-form > label:has(.input-text) { flex: 1 1 12rem; min-width: 0; }" in css
    # a hidden explanation is fixed in a corner, so it never widens the page
    assert ".tip:not(.tip-fixed) { position: fixed; left: 0; top: 0; transform: none; }" in css
