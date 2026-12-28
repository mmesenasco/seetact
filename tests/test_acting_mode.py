"""Observe-only, or acting: computed, never written in (ADR 0072).

seetact is observe-only until a responder of the site can change another system:
enabled, out of dry run, with its credential. Notifications, `/api/v1/status`, the
`teufelsberg_info` metric and the response guides say which, per site; a dry run
changes nothing, and another site's responder does not change a site's mode.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.config import Settings
from teufelsberg.notify.event import reminder_event
from teufelsberg.notify.outbox import Outbox
from teufelsberg.notify.render import email_message, facts

from .ingest_support import runtime_of
from .test_actions import _responder, client_factory, install_fake

ACTING = "only through actions a person approved or allowed in advance"
OBSERVING = "seetact runs in observe-only mode: it changes nothing on your systems."


@pytest.fixture(autouse=True)
def fake_actuator() -> Iterator[None]:
    yield from install_fake()


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    with client_factory(ingest_settings, tmp_path)() as c:
        yield c


def _mode(c: TestClient) -> tuple[str, str]:
    status = c.get("/api/v1/status").json()
    assert {x["mode"] for x in status["sites"]} == {status["mode"]}  # one site here
    info = status["mode"]
    metrics = c.get("/metrics").text
    line = next(x for x in metrics.splitlines() if x.startswith("teufelsberg_info{"))
    return info, line


def test_info_and_metrics_follow_the_responders(client: TestClient) -> None:
    _responder(client, dry_run=True)
    info, line = _mode(client)
    assert info == "observe-only"  # a dry run changes nothing
    assert 'mode="observe-only"' in line
    rev = client.get("/api/v1/actuators/lapi").json()["revision"]
    client.patch("/api/v1/actuators/lapi", json={"revision": rev, "dry_run": False})
    info, line = _mode(client)
    assert info == "acting"
    assert 'mode="acting"' in line
    rt = runtime_of(client)
    assert rt.actuators.acting("default") is True
    assert rt.actuators.acting("elsewhere") is False


def test_notifications_say_the_mode_of_their_site() -> None:
    at = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    outbox = Outbox({}, None, acting_for=lambda site: site == "north")

    def event(site: str) -> dict[str, object]:
        payload = reminder_event(site, at, key="k", text="t", case_id="c", public_url=None)
        return outbox.with_mode(site, payload)

    north, south = event("north"), event("south")
    assert north["observe_only"] is False
    assert south["observe_only"] is True
    # an action's notification says it acted, whatever the site's responders
    acted = outbox.with_mode("south", {**north, "observe_only": False})
    assert acted["observe_only"] is False
    observing = email_message(south, "seetact@example.com", ["it@example.com"]).get_content()
    assert OBSERVING in observing
    acting = email_message(north, "seetact@example.com", ["it@example.com"]).get_content()
    assert ACTING in acting
    assert "observe-only" not in acting
    assert dict(facts(north))["Mode"].startswith("acts on other systems")
