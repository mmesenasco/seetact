# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""One gesture in the lists, and the same start on the page of an event, of an episode
and of a campaign: what to do next, and where it is done."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from starlette.testclient import TestClient

from teufelsberg.web.campaigns import start_with

from .test_campaigns import NOW, _campaigns, _episodes, _sweep, _token, _visit, client  # noqa: F401


def _row(page: str, start: str) -> str:
    return page[page.index(start) :].split("</li>", 1)[0]


def test_a_title_opens_and_never_unfolds(client: TestClient) -> None:  # noqa: F811
    for hours in (6, 4):
        _visit(client, "203.0.113.5", hours)
    _visit(client, "198.51.100.9", 3, type_="other", target="mail")
    _sweep(client)
    (found,) = _campaigns(client)
    page = client.get("/events").text
    assert f'<a class="row-title" href="/campaigns/{found["id"]}"' in page
    for e in _episodes(client):
        assert f'<a class="row-title" href="/episodes/{e["first_event_id"]}"' in page
    for summary in re.findall(r"<summary[^>]*>.*?</summary>", page, re.S):
        assert "row-title" not in summary
        assert not ("row-meta" in summary and "<a " in summary)


def test_one_event_is_not_shown_twice(client: TestClient) -> None:  # noqa: F811
    _visit(client, "198.51.100.9", 3)
    (alone,) = _episodes(client)
    page = client.get("/events").text
    assert "<details" not in _row(page, '<li class="episode">')
    assert f'href="/events/{alone["first_event_id"]}"' not in page
    _visit(client, "198.51.100.9", 3, type_="other")  # a second one: now there is something inside
    page = client.get("/events").text
    assert "<details" in _row(page, '<li class="episode">')
    assert f'href="/events/{alone["first_event_id"]}"' in page


def test_the_event_sends_to_its_episode_and_campaign(client: TestClient) -> None:  # noqa: F811
    for hours in (6, 4):
        _visit(client, "203.0.113.5", hours)
    _sweep(client)
    (found,) = _campaigns(client)
    event = _episodes(client)[0]["first_event_id"]
    page = client.get(f"/events/{event}").text
    assert "What to do next" in page
    assert f'<a class="button" href="/episodes/{event}">Open the episode</a>' in page
    path = page[page.index('class="crumbs"') : page.index("</nav>", page.index('class="crumbs"'))]
    steps = [">Events<", f'/campaigns/{found["id"]}"', f'/episodes/{event}"', ">Event<"]
    assert [path.index(s) for s in steps] == sorted(path.index(s) for s in steps)
    assert f'/campaigns/{found["id"]}"' in client.get(f"/episodes/{event}").text.split("</nav>")[1]


def test_the_episode_says_the_steps_and_its_case(client: TestClient) -> None:  # noqa: F811
    _visit(client, "198.51.100.9", 3)
    event = _episodes(client)[0]["first_event_id"]
    page = client.get(f"/episodes/{event}").text
    steps = page[page.index('id="next"') : page.index('id="assess"')]
    assert 'href="#assess"' in steps
    assert 'href="#case"' in steps
    case = client.post("/api/v1/cases", json={"title": "A visit", "episode": event}).json()
    page = client.get(f"/episodes/{event}").text
    steps = page[page.index('id="next"') : page.index('id="assess"')]
    assert f'href="/cases/{case["id"]}"' in steps
    assert "A visit" in steps


def test_the_campaign_says_where_to_start_and_its_case(client: TestClient) -> None:  # noqa: F811
    for hours in (6, 4, 2):
        _visit(client, "203.0.113.5", hours)
    _sweep(client)
    (found,) = _campaigns(client)
    url = f"/campaigns/{found['id']}"
    newest = _episodes(client)[0]["first_event_id"]
    page = client.get(url).text
    assert f'<a class="button" href="/episodes/{newest}">Open the episode</a>' in page
    r = client.post(
        f"{url}/case", data={**_token(client), "title": "All of it"}, follow_redirects=False
    )
    page = client.get(url).text
    assert f'href="{r.headers["location"]}"' in page
    assert "All of it" in page
    assert f'action="{url}/case"' not in page  # all three are in it


def test_the_most_serious_first() -> None:
    def visit(name: str, reach: str | None, severity: int, hours: int, **kw: Any) -> dict[str, Any]:
        seen = (NOW - timedelta(hours=hours)).isoformat()
        base = {"id": name, "reach": reach, "max_severity": severity, "last_seen_at": seen}
        return {**base, "events": 2, "dismissed": 0, **kw}

    knock, severe = visit("knock", "knock", 40, 1), visit("severe", None, 90, 2)
    inside, gone = visit("inside", "inside", 30, 9), visit("gone", "advancing", 90, 1, dismissed=2)
    found = start_with([knock, severe, inside, gone])
    assert found is not None
    assert found["id"] == "inside"
    assert start_with([gone]) is None
