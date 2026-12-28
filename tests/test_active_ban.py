# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""An active CrowdSec ban beside an event of another tool: read only, one address at a
time, and never an outcome. Against a fake Local API; addresses are RFC 5737."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import bans
from teufelsberg.app import create_app
from teufelsberg.bans import ActiveBans
from teufelsberg.collectors.crowdsec.decisions import LookupFailed, active_ban, duration, longest
from teufelsberg.config import Settings
from teufelsberg.db.models import Event

from .conftest import login
from .ingest_support import _process, call, ev, runtime_of

NOW = datetime(2026, 12, 28, 9, 0, tzinfo=UTC)
ACTOR = "203.0.113.12"
KEY = "bouncer-key-never-shown-0123456789"
COMMUNITY = {
    "origin": "CAPI",
    "type": "ban",
    "scope": "Ip",
    "value": ACTOR,
    "scenario": "http:scan",
    "duration": "165h59m12.3s",
}


class Lapi:
    """A fake Local API; ``status`` and ``answer`` say what it does."""

    def __init__(self) -> None:
        self.calls: list[httpx2.Request] = []
        self.answer: Any = [COMMUNITY]
        self.status = 200

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        if request.url.params.get("ip") == "192.0.2.1":  # the liveness probe
            return httpx2.Response(200, json=None)
        self.calls.append(request)
        if self.status == 0:
            raise httpx2.ConnectError("refused")
        return httpx2.Response(
            self.status,
            content=json.dumps(self.answer),  # "null" when there is none, as CrowdSec says
            headers={"Location": "https://elsewhere.example/"},
        )


# --- what the Local API says ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "left"),
    [
        ("4h0m0s", timedelta(hours=4)),
        ("165h59m12.3s", timedelta(hours=165, minutes=59, seconds=12)),
        ("30s", timedelta(seconds=30)),
        ("-3m2s", None),
        ("0s", None),
        ("", None),
        ("4 hours", None),
        (12, None),
        (None, None),
    ],
)
def test_durations(text: Any, left: timedelta | None) -> None:
    assert duration(text) == left


def test_the_ban_that_ends_last_counts() -> None:
    short = {**COMMUNITY, "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf"}
    found = longest([{**short, "duration": "1h"}, COMMUNITY], NOW)
    assert found is not None
    assert (found.scenario, found.origin) == ("http:scan", "community")
    assert found.until == NOW + timedelta(hours=165, minutes=59, seconds=12)


@pytest.mark.parametrize(
    "decision",
    [
        {**COMMUNITY, "type": "captcha"},
        {**COMMUNITY, "simulated": True},
        {**COMMUNITY, "duration": "-1s"},
        "not a decision",
    ],
)
def test_what_is_not_a_ban_in_force(decision: Any) -> None:
    assert longest([decision], NOW) is None
    assert longest(None, NOW) is None  # CrowdSec's answer when there is none


def test_odd_text_is_left_out() -> None:
    found = longest([{**COMMUNITY, "scenario": "<b>x</b>", "origin": "?"}], NOW)
    assert found is not None
    assert (found.scenario, found.origin) == (None, None)


@pytest.mark.parametrize("answer", [{"message": "x"}, [0] * 200_000])
async def test_an_odd_answer_is_not_read_as_no_ban(answer: Any) -> None:
    lapi = Lapi()
    lapi.answer = answer
    with pytest.raises(LookupFailed):
        await active_ban(
            "http://lapi.example", KEY, ACTOR, NOW, transport=httpx2.MockTransport(lapi)
        )


@pytest.mark.parametrize("status", [0, 302, 403, 500])
async def test_no_answer_and_no_redirect(status: int) -> None:
    lapi = Lapi()
    lapi.status = status
    with pytest.raises(LookupFailed):
        await active_ban(
            "http://lapi.example", KEY, ACTOR, NOW, transport=httpx2.MockTransport(lapi)
        )
    assert len(lapi.calls) == 1  # the key is not carried elsewhere


# --- beside the event --------------------------------------------------------------------------


@pytest.fixture
def lapi(monkeypatch: pytest.MonkeyPatch) -> Lapi:
    fake = Lapi()
    monkeypatch.setattr(ActiveBans, "transport", httpx2.MockTransport(fake))
    return fake


def _settings(
    make_settings: Callable[..., Settings], secret_file: str, options: dict[str, Any]
) -> Settings:
    return make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {
                "name": "cs",
                "plugin": "crowdsec",
                "secret_file": secret_file,
                "options": options,
            },
        ],
    )


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: str, tmp_path: Path, lapi: Lapi
) -> Iterator[TestClient]:
    key = tmp_path / "bouncer"
    key.write_text(KEY)
    options = {"lapi_url": "http://127.0.0.1:9", "bouncer_key_file": str(key)}
    settings = _settings(make_settings, secret_file, options)
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        yield c


def _event(c: TestClient, actor: str | None = ACTOR) -> str:
    _process(c, [ev(actor=actor, type_="ids.alert", target="192.0.2.10")], datetime.now(UTC))

    async def newest() -> str:
        async with runtime_of(c).sessionmaker() as s:
            return str(await s.scalar(select(Event.id).order_by(Event.received_at.desc()).limit(1)))

    return str(call(c, newest))


def test_a_ban_is_shown_and_the_outcome_stays(client: TestClient, lapi: Lapi) -> None:
    event_id = _event(client)
    before = client.get(f"/api/v1/events/{event_id}").json()["outcome"]
    found = client.get(f"/api/v1/events/{event_id}/ban").json()
    assert (found["status"], found["origin"], found["source"]) == ("banned", "community", "cs")
    assert found["scenario"] == "http:scan"
    page = client.get(f"/events/{event_id}").text
    assert f'hx-get="/events/{event_id}/ban"' in page  # asked after the page
    line = client.get(f"/events/{event_id}/ban").text
    assert "CrowdSec has an active ban on this address" in line
    assert "the community blocklist" in line
    assert "does not say that the event was stopped" in line
    assert client.get(f"/api/v1/events/{event_id}").json()["outcome"] == before
    assert KEY not in page + line + str(found)
    (asked,) = lapi.calls  # the answer is kept for a while
    assert (asked.method, asked.url.path) == ("GET", "/v1/decisions")
    assert dict(asked.url.params) == {"ip": ACTOR}
    assert asked.headers["X-Api-Key"] == KEY


def test_no_ban_and_no_answer_are_two_things(client: TestClient, lapi: Lapi) -> None:
    lapi.answer = None
    event_id = _event(client)
    assert client.get(f"/api/v1/events/{event_id}/ban").json()["status"] == "none"
    assert "No active ban" in client.get(f"/events/{event_id}/ban").text
    lapi.status = 500
    other = _event(client, "203.0.113.13")
    assert client.get(f"/api/v1/events/{other}/ban").json()["status"] == "unknown"
    assert "did not answer" in client.get(f"/events/{other}/ban").text


def test_an_inside_address_is_never_asked(client: TestClient, lapi: Lapi) -> None:
    for actor in ("192.0.2.44", None):
        event_id = _event(client, actor)
        assert client.get(f"/api/v1/events/{event_id}/ban").json()["status"] == "not_set_up"
        assert f"/events/{event_id}/ban" not in client.get(f"/events/{event_id}").text
    assert lapi.calls == []


def test_not_too_many_questions(
    client: TestClient, lapi: Lapi, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bans, "PER_MINUTE", 2)
    said = []
    for n in range(20, 23):
        event_id = _event(client, f"203.0.113.{n}")
        said.append(client.get(f"/api/v1/events/{event_id}/ban").json()["status"])
    assert said == ["banned", "banned", "unknown"]
    assert len(lapi.calls) == 2


def test_without_the_local_api_nothing_is_asked(
    make_settings: Callable[..., Settings], secret_file: str, lapi: Lapi
) -> None:
    settings = _settings(make_settings, secret_file, {})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        event_id = _event(c)
        assert c.get(f"/api/v1/events/{event_id}/ban").json()["status"] == "not_set_up"
        assert f"/events/{event_id}/ban" not in c.get(f"/events/{event_id}").text
        assert c.get("/api/v1/events/none/ban").status_code == 404
    assert lapi.calls == []
