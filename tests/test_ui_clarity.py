"""Clarity and legibility of the pages: plurals, the level held by a trigger, where you are,
the kill switch, names that wrap, and the contrast of field and button borders."""

from __future__ import annotations

import re
from pathlib import Path

from starlette.testclient import TestClient

from .test_pages import _raise_to_4, client  # noqa: F401

CSS = Path(__file__).parents[1] / "src/teufelsberg/web/static/app.css"


def _event_url(c: TestClient) -> str:
    m = re.search(r'href="(/events/[0-9A-Za-z-]+)"', c.get("/events?view=events").text)
    assert m
    return m.group(1)


def test_one_event_is_singular(client: TestClient) -> None:  # noqa: F811
    _raise_to_4(client)
    for page in (client.get("/").text, client.get("/events").text):
        assert "1 event, " in page
        assert "1 events" not in page


def test_the_history_says_when_a_trigger_holds_the_level(client: TestClient) -> None:  # noqa: F811
    _raise_to_4(client)
    page = client.get("/history").text
    assert "A trigger holds the level at 4: the scores alone would give level" in page
    assert "Scores: risk" in page
    assert "top entity" not in page


def test_detail_pages_say_where_you_are(client: TestClient) -> None:  # noqa: F811
    _raise_to_4(client)
    event = client.get(_event_url(client)).text
    header = event.split('<header class="header">')[1].split("</header>")[0]
    assert '<span class="here" aria-current="page">Event</span>' in header
    assert ">Events</a>" in header
    # a dotted type wraps only after its dots and underscores
    assert "opencanary.<wbr>ssh.<wbr>login_<wbr>attempt" in event
    overview = client.get("/").text.split('<header class="header">')[1].split("</header>")[0]
    assert 'class="here"' not in overview


def test_the_kill_switch_does_not_look_like_a_main_action(client: TestClient) -> None:  # noqa: F811
    page = client.get("/settings/response").text
    section = page.split('id="switch"')[1].split("</section>")[0]
    assert 'class="danger"' in section
    assert "Stop all actions" in section
    assert 'class="switch-state"' in section


def test_sources_explain_unknown_liveness_once(client: TestClient) -> None:  # noqa: F811
    page = client.get("/settings/sources").text
    assert page.count("Liveness unknown: the tool only sends events") == 1


def _luminance(hex_colour: str) -> float:
    rgb = [int(hex_colour[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_field_and_button_borders_reach_3_to_1() -> None:
    tokens = dict(re.findall(r"--([a-z0-9-]+):\s*#([0-9a-f]{6})", CSS.read_text()))
    for line, grounds in (
        ("field-line", ("field-bg", "surface")),
        ("button-line", ("surface", "raised")),
    ):
        for ground in grounds:
            assert _ratio(tokens[line], tokens[ground]) >= 3, (line, ground)
