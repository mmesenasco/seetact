"""Pages show times in the site's time zone; the API, exports and
evidence stay UTC."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from starlette.testclient import TestClient

from teufelsberg.web import localtime

from .conftest import login
from .ingest_support import _process, ev, runtime_of

WINTER = datetime(2026, 12, 8, 16, 19, tzinfo=UTC)  # 17:19 in Rome (CET)
SUMMER = datetime(2026, 7, 8, 16, 19, tzinfo=UTC)  # 18:19 in Rome (CEST)


def _zone(client: TestClient, name: str) -> None:
    runtime_of(client).settings_store.runtime["sites.default.profile"] = {"timezone": name}


def test_the_helpers_follow_the_zone_and_summer_time() -> None:
    from zoneinfo import ZoneInfo

    token = localtime.use(ZoneInfo("Europe/Rome"))
    try:
        assert localtime.stamp(WINTER) == "2026-12-08 17:19 CET"
        assert localtime.stamp(SUMMER) == "2026-07-08 18:19 CEST"
        assert localtime.utc_stamp(WINTER) == "2026-12-08 16:19 UTC"
        assert localtime.stamp(WINTER.replace(tzinfo=None)) == "2026-12-08 17:19 CET"
    finally:
        localtime.reset(token)
    assert localtime.stamp(WINTER) == "2026-12-08 16:19 UTC"  # no site zone: UTC, said
    token = localtime.use(ZoneInfo("Asia/Dubai"))
    try:
        assert localtime.abbreviation(WINTER) == "UTC+04"  # a zone with no abbreviation
    finally:
        localtime.reset(token)


def test_pages_show_the_site_time_and_utc_on_hover(ingest_client: TestClient) -> None:
    login(ingest_client)
    _zone(ingest_client, "Europe/Rome")
    _process(ingest_client, [ev(actor="203.0.113.9", type_="probe")], WINTER)
    (event,) = ingest_client.get("/api/v1/events").json()["items"]
    assert event["received_at"].startswith("2026-12-08T16:19")  # the API stays UTC

    page = ingest_client.get(f"/events/{event['id']}").text
    assert "2026-12-08 17:19 CET" in page
    assert "16:19 UTC" not in page.replace('title="2026-12-08 16:19 UTC"', "")

    # every event: the episodes view shows a recent window, and WINTER is a fixed day
    events = ingest_client.get("/events?view=all").text
    assert re.search(r'title="2026-12-08 16:19 UTC"[^>]*>[^<]*17:19', events)
    assert "received them, in UTC" not in events
    assert "Europe/Rome" in events  # the note says which zone the times are in


def test_without_a_site_zone_pages_say_utc(ingest_client: TestClient) -> None:
    login(ingest_client)
    _process(ingest_client, [ev(actor="203.0.113.9", type_="probe")], WINTER)
    (event,) = ingest_client.get("/api/v1/events").json()["items"]
    assert "2026-12-08 16:19 UTC" in ingest_client.get(f"/events/{event['id']}").text


def test_no_page_formats_a_time_by_hand() -> None:
    """Every time a page shows goes through ``web.localtime``: no ``strftime`` in the
    page code or the templates, and no 'UTC' pasted after a time in a template."""
    web = Path(__file__).parents[1] / "src" / "teufelsberg" / "web"
    allowed = {"localtime.py", "display.py"}  # the live display converts in the browser
    for path in web.glob("*.py"):
        if path.name in allowed:
            continue
        assert "strftime" not in path.read_text(), path.name
        assert not re.search(r"%Y-%m-%d %H:%M", path.read_text()), path.name
    for path in (web / "templates").glob("*.html"):
        text = path.read_text()
        assert "strftime" not in text, path.name
        assert not re.search(r"\}\}\s*UTC", text), path.name  # "{{ at }} UTC"
        assert "[:16]" not in text, path.name
