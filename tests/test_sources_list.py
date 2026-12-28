"""Sources list in the look of Connect a tool: compact rows per site, sources that need
attention first, filters by state as links (no script needed), Connect a tool always in
the bar at the top. Each row is one link, says its state in words and its sign of life,
and tools are kept apart from feeds."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import IngestWindow, Source
from teufelsberg.feeds import ioc
from teufelsberg.ingest.pipeline import window_start

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

STATES = {"fw-a": "ok", "fw-b": "stale", "fw-c": "error", "fw-d": "pending", "fw-e": "disabled"}


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = csrf_header(c)["X-CSRF-Token"]
        for name in STATES:
            r = c.post(
                "/settings/sources/new",
                data={"csrf_token": token, "plugin": "opencanary", "name": name},
            )
            assert r.status_code == 200, r.text

        async def set_states() -> None:
            async with runtime_of(c).sessionmaker.begin() as s:
                for name, status in STATES.items():
                    await s.execute(
                        update(Source).where(Source.config_ref == name).values(status=status)
                    )

        call(c, set_states)
        yield c


def _names(page: str) -> list[str]:
    return re.findall(r'<a class="src src-[a-z]+" href="/settings/sources/([a-z0-9-]+)"', page)


def _row(page: str, name: str) -> str:
    return page.split(f'href="/settings/sources/{name}"', 1)[1].split("</li>", 1)[0]


def _chip(bar: str, href: str) -> str:
    return re.search(rf'<a class="([^"]*)" href="{re.escape(href)}"[^>]*>(.*?)</a>', bar).group(0)  # type: ignore[union-attr]


def _bar(page: str) -> str:
    return page.split('class="list-bar"', 1)[1].split("</div>", 1)[0]


def test_sources_that_need_attention_come_first(client: TestClient) -> None:
    page = client.get("/settings/sources").text
    assert _names(page) == ["fw-c", "fw-b", "fw-d", "fw-a", "fw-e"]
    assert " style=" not in page


def test_the_bar_counts_each_state_and_keeps_connect_a_tool(client: TestClient) -> None:
    page = client.get("/settings/sources").text
    bar = _bar(page)
    assert 'href="/settings/sources/new"' in page.split('class="list-bar"', 1)[1]
    count = r'<span class="count">{}</span>'
    assert re.search(
        r'href="/settings/sources"[^>]*aria-current="page"[^>]*>All ' + count.format(5), bar
    )
    assert re.search(r'show=attention"[^>]*>Needs attention ' + count.format(2), bar)
    assert re.search(r'show=waiting"[^>]*>Waiting for data ' + count.format(1), bar)
    assert re.search(r'show=paused"[^>]*>Paused ' + count.format(1), bar)
    assert 'href="/settings/sources?retired=true"' in bar


def test_a_zero_counter_is_quiet_and_attention_warns_only_above_zero(client: TestClient) -> None:
    bar = _bar(client.get("/settings/sources").text)
    attention = _chip(bar, "/settings/sources?show=attention")
    assert "chip-warn" in attention
    assert "chip-zero" not in attention

    async def all_ok() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(update(Source).values(status="ok"))

    call(client, all_ok)
    bar = _bar(client.get("/settings/sources").text)
    attention = _chip(bar, "/settings/sources?show=attention")
    assert "chip-warn" not in attention
    assert "chip-zero" in attention
    assert "chip-zero" not in _chip(bar, "/settings/sources")


@pytest.mark.parametrize(
    ("show", "names"),
    [("attention", ["fw-c", "fw-b"]), ("waiting", ["fw-d"]), ("paused", ["fw-e"])],
)
def test_a_filter_keeps_one_kind(client: TestClient, show: str, names: list[str]) -> None:
    page = client.get("/settings/sources", params={"show": show}).text
    assert _names(page) == names
    assert re.search(rf'href="/settings/sources\?show={show}"[^>]*aria-current="page"', page)


def test_an_empty_filter_says_so(client: TestClient) -> None:
    async def all_ok() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(update(Source).values(status="ok"))

    call(client, all_ok)
    page = client.get("/settings/sources", params={"show": "attention"}).text
    assert _names(page) == []
    assert "Every source is reporting." in page


def test_an_unknown_filter_shows_everything(client: TestClient) -> None:
    assert len(_names(client.get("/settings/sources", params={"show": "x"}).text)) == 5


def test_every_row_is_one_link(client: TestClient) -> None:
    """The whole row opens the source, not only its name; no link inside the link."""
    page = client.get("/settings/sources").text
    rows = re.findall(r"<li>(.*?)</li>", page.split('class="src-group"', 1)[1], re.S)
    assert rows
    for row in rows:
        assert row.strip().startswith('<a class="src src-')
        assert row.count("<a ") == 1


def test_rows_say_the_state_in_words(client: TestClient) -> None:
    """Colour alone is not enough: the lamp has a word beside it."""
    page = client.get("/settings/sources").text
    words = {"fw-a": "OK", "fw-b": "Silent", "fw-c": "Error", "fw-d": "Waiting", "fw-e": "Paused"}
    for name, word in words.items():
        assert f'<span class="src-status">{word}</span>' in _row(page, name), name


def test_rows_name_the_tool(client: TestClient) -> None:
    row = _row(client.get("/settings/sources").text, "fw-a")
    assert "OpenCanary" in row  # the tool's title, not only the plugin id
    assert "sends to seetact" not in row  # the group says it once


def _add_list(c: TestClient, addresses: int) -> None:
    r = c.post(
        "/api/v1/sources",
        json={
            "name": "ti",
            "plugin": "ioc-feed",
            "options": {"url": "https://feeds.example/list.txt", "kind": "malicious"},
        },
    )
    assert r.status_code == 201, r.text

    async def counts() -> None:
        async with runtime_of(c).sessionmaker.begin() as s:
            await s.execute(
                update(Source)
                .where(Source.config_ref == "ti")
                .values(plugin_state={ioc.STATE_KEY: {"addresses": addresses, "c2": 0}})
            )

    call(c, counts)


def test_tools_and_feeds_are_grouped(client: TestClient) -> None:
    _add_list(client, 12)
    page = client.get("/settings/sources").text
    tools, feeds = page.split("Tools that report to seetact", 1)[1].split(
        "Threat intelligence and vulnerability feeds", 1
    )
    assert set(_names(tools)) == set(STATES)
    assert _names(feeds) == ["ti"]


def test_a_syslog_device_is_a_tool(client: TestClient) -> None:
    r = client.post(
        "/api/v1/sources",
        json={"name": "fgt", "plugin": "fortigate", "senders": {"addresses": ["127.0.0.1"]}},
    )
    assert r.status_code == 201, r.text
    page = client.get("/settings/sources").text
    assert "Threat intelligence and vulnerability feeds" not in page
    assert "fgt" in _names(page.split("Tools that report to seetact", 1)[1])


def test_a_list_row_counts_its_addresses(client: TestClient) -> None:
    _add_list(client, 35760)
    assert "35,760 addresses" in _row(client.get("/settings/sources").text, "ti")


def test_a_tool_row_counts_its_events_of_the_last_day(client: TestClient) -> None:
    async def window() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "fw-a"))).scalar_one()
            s.add(
                IngestWindow(
                    source_id=row.id,
                    site_id=row.site_id,
                    window_start=window_start(datetime.now(UTC)),
                    accepted=10,
                    deduplicated=2,
                    filtered=40,
                )
            )

    call(client, window)
    page = client.get("/settings/sources").text
    assert "12 events in 24 h" in _row(page, "fw-a")
    assert "0 events in 24 h" in _row(page, "fw-b")


def test_a_heartbeat_row_says_it_is_alive_and_when_the_last_event_came(
    client: TestClient,
) -> None:
    """A decoy is quiet for days: the heartbeat, not the last event, says it works."""
    r = client.patch("/api/v1/sources/fw-a", json={"heartbeat_interval_s": 300})
    assert r.status_code == 200, r.text
    now = datetime.now(UTC)

    async def beat() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(
                update(Source)
                .where(Source.config_ref == "fw-a")
                .values(
                    status="ok",
                    last_heartbeat_at=now - timedelta(minutes=2),
                    last_event_at=now - timedelta(days=11),
                )
            )

    call(client, beat)
    row = _row(client.get("/settings/sources").text, "fw-a")
    assert "heartbeat 2 min ago" in row
    assert "last event 11 d ago" in row
    assert "liveness unknown" not in row


NO_TACTICS = "None of the connected tools reports ATT&CK tactics"


def test_the_list_says_when_no_tool_reports_tactics(client: TestClient) -> None:
    """The live display only says so in a few words; here, under the tools, a tool can be
    connected."""
    page = client.get("/settings/sources").text
    assert NO_TACTICS in page.split("Tools that report to seetact", 1)[1]


def test_no_note_when_a_reporting_tool_reports_tactics(client: TestClient) -> None:
    async def suricata() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(
                update(Source).where(Source.config_ref == "fw-a").values(plugin_type="suricata")
            )

    call(client, suricata)
    assert NO_TACTICS not in client.get("/settings/sources").text


def test_no_note_when_crowdsec_reports_tactics_through_its_catalogue(
    client: TestClient,
) -> None:
    """The live display places CrowdSec's alerts on the kill chain from its scenario
    catalogue (ADR 0056); the list must not then say the display cannot."""

    async def crowdsec() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(
                update(Source).where(Source.config_ref == "fw-a").values(plugin_type="crowdsec")
            )

    call(client, crowdsec)
    assert runtime_of(client).scenarios.has_tactics()
    assert NO_TACTICS not in client.get("/settings/sources").text
