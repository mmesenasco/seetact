"""Web pages: Overview, History, Events, Event detail; escaping and the level 5 form."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.web.views import Change, hourly

from .conftest import csrf_header, login
from .ingest_support import call, ev, push, runtime_of

HOSTILE = '<script>alert("x")</script>'
CANARY = {
    "local_time_adjusted": "2026-11-24 09:41:05.000000",
    "logtype": 4002,
    "src_host": "203.0.113.7",
    "dst_host": "192.0.2.10",
    "dst_port": 22,
    "node_id": "nas-backup",
    "logdata": {"USERNAME": "root", "PASSWORD": "x"},
}


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _step(c: TestClient, at: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(at))


def _raise_to_4(c: TestClient) -> None:
    now = datetime.now(UTC)
    _step(c, now)
    assert push(c, "canary", CANARY).status_code == 202
    _step(c, now + timedelta(seconds=30))


# --- pure ------------------------------------------------------------------------------------


def test_hourly_cells_take_the_highest_level_and_mark_unknown_hours() -> None:
    now = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
    levels = [
        Change("level", 1, now - timedelta(hours=30), None, 1, ""),
        Change("level", 2, now - timedelta(hours=3, minutes=30), 1, 4, ""),
        Change("level", 3, now - timedelta(hours=3, minutes=10), 4, 2, ""),
    ]
    confidences = [
        Change("confidence", 1, now - timedelta(hours=30), None, "ok", ""),
        Change("confidence", 2, now - timedelta(minutes=30), "ok", "unknown", ""),
    ]
    cells = hourly(levels, confidences, now)
    assert len(cells) == 24
    assert cells[0].level == 1
    assert not cells[0].unknown
    assert cells[20].level == 4  # the hour 4 h to 3 h ago saw level 4, briefly
    assert cells[21].level == 2
    assert cells[23].unknown  # confidence unknown in the last hour


def test_no_level_yet_is_unknown_not_calm() -> None:
    now = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
    cells = hourly([], [], now)
    assert all(c.level is None and c.unknown for c in cells)


# --- pages -----------------------------------------------------------------------------------


def test_pages_need_a_session(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        for path in ("/", "/history", "/events", "/events/x"):
            r = c.get(path, follow_redirects=False)
            assert r.status_code in (302, 303), path
            assert r.headers["location"].startswith("/login")


def test_overview_shows_level_reason_attention_and_events(client: TestClient) -> None:
    _raise_to_4(client)
    page = client.get("/").text
    assert "seetact" in page
    assert "Level 4: an attack is likely under way" in page
    assert "The level rose from 1 to 4 because someone touched a decoy." in page
    assert "Why level 4" in page
    assert "Needs attention" in page
    assert re.search(r"crowdsec[^<]* reported yet", page)  # pending is visible, not calm
    assert "opencanary.ssh.login_attempt" in page  # the recent episode
    assert "Observe-only" in page
    assert 'aria-label="4"' in page  # the dot-matrix digit
    assert 'class="lvl-4 conf-' in page  # the blip follows the level


def test_overview_without_state_shows_no_number(
    ingest_settings: Callable[..., Settings],
) -> None:
    doc = ingest_settings().model_dump()
    doc["engine"]["enabled"] = False
    with TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1)) as c:
        login(c)
        page = c.get("/").text
    assert "No reliable level" in page
    assert 'aria-label="unknown"' in page
    assert "Confidence unknown." in page
    assert "Level 1" not in page


def test_unknown_site_is_404(client: TestClient) -> None:
    assert client.get("/", params={"site": "elsewhere"}).status_code == 404


def test_history_explains_the_current_level(client: TestClient) -> None:
    _raise_to_4(client)
    page = client.get("/history").text
    assert "Why the level is 4 now" in page
    assert "deception." in page  # the trigger in force
    assert "Top contributions" in page
    assert "/events/" in page  # contributions link to their events
    assert "The level rose from" in page


def test_events_list_filters_and_detail(client: TestClient) -> None:
    _raise_to_4(client)
    page = client.get("/events", params={"source": "canary"}).text
    assert "opencanary.ssh.login_attempt" in page
    start = page.index('href="/episodes/') + len('href="/episodes/')
    event_id = page[start : page.index('"', start)]
    detail = client.get(f"/events/{event_id}").text
    assert "What the source reported" in detail
    assert "203.0.113.7" in detail
    assert "Other events from this address" in detail
    assert "someone touched a decoy. It keeps the level at 4 or above." in detail
    assert "Not kept for this source." in detail  # decoy payloads hold passwords
    # nothing at any time: no way to older pages, and no promise of one
    none = client.get("/events", params={"source": "crowdsec"}).text
    assert "No events match these filters." in none
    assert ">Older</a>" not in none
    # links that promise every event do not open the 24-hour list of episodes
    assert re.search(r"/events\?view=all&amp;site=[a-z]+&amp;actor=203\.0\.113\.7\"", detail)
    every = client.get("/events", params={"source": "crowdsec", "view": "all"}).text
    assert "No events match" in every
    assert client.get("/events", params={"min_severity": "abc"}).status_code == 200
    assert client.get("/events", params={"site": "elsewhere"}).status_code == 404
    assert client.get("/events/does-not-exist").status_code == 404


def test_hostile_event_values_are_escaped_everywhere(client: TestClient) -> None:
    body = {"events": [ev(actor="198.51.100.66", target=HOSTILE, severity=50)]}
    assert push(client, "echo", body).status_code == 202
    for path in ("/", "/events"):
        page = client.get(path).text
        assert HOSTILE not in page
        assert "&lt;script&gt;" in page
    page = client.get("/events").text
    start = page.index('href="/episodes/') + len('href="/episodes/')
    detail = client.get(f"/events/{page[start : page.index(chr(34), start)]}").text
    assert HOSTILE not in detail
    assert "&lt;script&gt;" in detail
    assert "<pre>" in detail  # the raw body, escaped inside a pre block


def test_level_5_acknowledgement_form(client: TestClient) -> None:
    _raise_to_4(client)
    r = client.post("/api/v1/sites/default/incident", json={"reason": "ransomware note found"})
    assert r.status_code == 200, r.text
    page = client.get("/").text
    assert "Level 5" in page
    assert "Acknowledge level 5" in page
    token = csrf_header(client)["X-CSRF-Token"]
    # no CSRF token: refused
    r = client.post(
        "/sites/default/acknowledge",
        data={"reason": "contained"},
        headers={"X-CSRF-Token": ""},
        follow_redirects=False,
    )
    assert r.status_code == 403
    r = client.post(
        "/sites/default/acknowledge",
        data={"reason": "contained, hosts reimaged", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "Acknowledge level 5" not in client.get("/").text
    assert "after user admin acknowledged the incident" in client.get("/history").text


def test_event_detail_shows_its_correlation(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    failures = [
        ev(
            actor="198.51.100.31",
            category="authentication",
            type_=f"login{i}",
            target="vpn",
            attributes={"outcome": "failure"},
        )
        for i in range(20)
    ]
    assert push(client, "echo", {"events": failures}).status_code == 202
    _step(client, now + timedelta(seconds=30))
    page = client.get("/events", params={"actor": "198.51.100.31"}).text
    start = page.index('href="/events/') + len('href="/events/')
    detail = client.get(f"/events/{page[start : page.index(chr(34), start)]}").text
    assert "Correlation:" in detail
    assert "Many failed sign-ins" in detail


def test_history_shows_five_contributions_then_the_rest_on_demand(client: TestClient) -> None:
    now = datetime.now(UTC)
    _step(client, now)
    events = [
        ev(actor=f"198.51.100.{40 + i}", target=f"host-{i}", type_=f"probe{i}", severity=60)
        for i in range(8)
    ]
    assert push(client, "echo", {"events": events}).status_code == 202
    _step(client, now + timedelta(seconds=30))
    page = client.get("/history").text
    now_section = page.split('id="now"')[1].split("</section>")[0]
    first, _, rest = now_section.partition('<details class="more">')
    assert first.count("<tr>") == 6  # header plus five
    assert "Show 3 more" in rest


def test_dismissing_a_decoy_test_from_the_event_page(client: TestClient) -> None:
    _raise_to_4(client)
    page = client.get("/events", params={"source": "canary"}).text
    start = page.index('href="/episodes/') + len('href="/episodes/')
    event_id = page[start : page.index('"', start)]
    detail = client.get(f"/events/{event_id}").text
    assert "This was a test or a false positive" in detail
    r = client.post(
        f"/events/{event_id}/dismiss",
        data={
            "csrf_token": csrf_header(client)["X-CSRF-Token"],
            "category": "test",
            "reason": "my own SSH test",
            "related": "on",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    detail = client.get(f"/events/{event_id}").text
    assert "Dismissed at" in detail
    assert "as a test: my own SSH test" in detail
    assert "This was a test or a false positive" not in detail
    overview = client.get("/").text
    assert "Level 4" not in overview
    assert "after user admin dismissed 1 event as a test" in client.get("/history").text
    assert "dismissed" in client.get("/events").text  # the pill in the list


# --- history: the cause first (plan PR A) ------------------------------------------------------


def test_a_trigger_rise_shows_its_cause_outside_the_context(client: TestClient) -> None:
    noise = {"events": [ev(actor="198.51.100.70", target=None, severity=80)]}
    assert push(client, "echo", noise).status_code == 202
    _raise_to_4(client)
    page = client.get("/history").text
    changes = page.split('id="now"')[1].split("</section>", 1)[1]
    cause = changes.index("Cause:")
    row = changes[changes.rfind("<li>", 0, cause) : cause]
    assert "<details" not in row  # never folded away
    block = changes[cause : changes.index("</div>", cause)]
    assert "deception.interaction" in block
    assert "Open the event" in block
    assert "from 203.0.113.7 on" in block  # who touched the decoy, and which decoy
    assert "Context at that moment" in changes
    now_section = page.split('id="now"')[1].split("</section>")[0]
    assert "from 203.0.113.7" in now_section
    assert ">From<" in page
    assert "Signal score" in page
    assert ">Counted<" in page
    assert "198.51.100.70" in page  # the echo event's actor, in the From column


def test_old_rows_fall_back_to_the_trigger_class() -> None:
    from teufelsberg.web.routes import _causes

    rows = [
        {"signal": "e1", "class": "edge-detection", "source": "crowdsec", "link": True},
        {"signal": "e2", "class": "deception", "source": "canary", "link": True},
    ]
    (x,) = _causes([], rows, {}, level=4, trigger_ids=["deception.interaction"])
    assert (x["ref"], x["probable"]) == ("e2", True)
    current = [{"id": "deception.interaction", "ref": "e2", "effective": 4}]
    (y,) = _causes(current, rows, {"e2": None}, level=4)
    assert (y["ref"], y["probable"], y["event"]) == ("e2", False, True)
    assert _causes(current, rows, {}, level=5) == []  # below the new level: not the cause


def test_roles_of_stored_contributions() -> None:
    from teufelsberg.web.views import entity_role

    assert entity_role({"entity_role": "target", "entity": "pd:x"}) == "target"
    assert entity_role({"entity": "pd:abc"}) == "actor"  # an older row: a vault token
    assert entity_role({"entity": "source:crowdsec"}) == "source"
    assert entity_role({"entity": "nas-backup"}) == "target"


# --- side navigation (UI refresh) -------------------------------------------------------------


def _sidebar(html: str) -> str:
    start = html.index('<nav class="sidebar-nav"')
    return html[start : html.index("</nav>", start)]


@pytest.mark.parametrize(
    ("url", "current"),
    [("/", "/"), ("/events", "/events"), ("/history", "/history")],
)
def test_every_main_page_has_the_sidebar_with_its_section_marked(
    client: TestClient, url: str, current: str
) -> None:
    nav = _sidebar(client.get(url).text)
    for href in ("/", "/events", "/history", "/settings/sources", "/settings/rules"):
        assert f'href="{href}"' in nav
    assert f'href="{current}" aria-current="page"' in nav
    assert nav.count('aria-current="page"') == 1


@pytest.mark.parametrize(
    "url",
    [
        "/settings/sources",
        "/settings/inventory",
        "/settings/site",
        "/settings/exceptions",
        "/settings/rules",
        "/settings/retention",
    ],
)
def test_settings_pages_open_the_accordion_and_mark_their_entry(
    client: TestClient, url: str
) -> None:
    nav = _sidebar(client.get(url).text)
    assert '<details class="nav-group" open>' in nav
    assert f'href="{url}" aria-current="page"' in nav
    assert nav.count('aria-current="page"') == 1


def test_the_settings_index_opens_the_group_without_an_entry_of_its_own(
    client: TestClient,
) -> None:
    nav = _sidebar(client.get("/settings").text)
    assert '<details class="nav-group" open>' in nav
    assert 'href="/settings"' not in nav  # the breadcrumb leads there; no "All settings"
    assert "aria-current" not in nav


def test_icons_have_a_size_without_the_stylesheet(client: TestClient) -> None:
    nav = _sidebar(client.get("/").text)
    assert nav.count('width="20" height="20"') >= 4  # three sections and the gear


def test_the_accordion_is_closed_outside_settings(client: TestClient) -> None:
    nav = _sidebar(client.get("/events").text)
    assert '<details class="nav-group">' in nav


def test_a_source_page_marks_sources(client: TestClient) -> None:
    nav = _sidebar(client.get("/settings/sources/new").text)
    assert 'href="/settings/sources" aria-current="page"' in nav


def test_retention_is_listed_for_admins_only(client: TestClient) -> None:
    assert 'href="/settings/retention"' in _sidebar(client.get("/").text)
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    page = client.get("/", headers={"Authorization": f"Bearer {token}"})
    assert page.status_code == 200
    nav = _sidebar(page.text)
    assert 'href="/settings/sources"' in nav
    assert 'href="/settings/retention"' not in nav


def test_the_top_bar_shows_where_you_are(client: TestClient) -> None:
    text = client.get("/settings/rules").text
    crumbs = text[text.index('<nav class="crumbs"') :]
    crumbs = crumbs[: crumbs.index("</nav>")]
    assert 'href="/settings"' in crumbs
    assert "Rules" in crumbs


def test_the_login_page_has_no_sidebar(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings())) as c:
        text = c.get("/login").text
    assert "sidebar" not in text


def test_a_rise_caused_by_a_correlation_names_the_pattern(client: TestClient) -> None:
    """A correlation hit is no event of the event table (ADR 0019): the cause names the
    pattern and its guide, never "the event is no longer kept"."""
    _raise_to_4(client)
    failures = [
        ev(
            actor="198.51.100.30",
            type_=f"login-failed-{i}",
            category="authentication",
            attributes={"outcome": "failure"},
        )
        for i in range(20)
    ]
    assert push(client, "echo", {"events": failures}).status_code == 202
    _step(client, datetime.now(UTC) + timedelta(seconds=60))
    page = client.get("/history").text
    changes = page.split('id="now"')[1].split("</section>", 1)[1]
    cause = changes.index("attack.late_tactic")
    block = changes[cause : changes.index("</div>", cause)]
    assert "Many failed sign-ins from one actor in ten minutes" in block
    assert 'href="/guides/' in block
    assert "Open an event of the pattern" in block
    assert "no longer kept" not in block
    assert "correlation reported" not in block  # the pattern, not the virtual source


def test_every_page_has_the_seetact_icon(client: TestClient) -> None:
    """The small seetact mark as the browser tab's icon, signed in or not."""
    login_page = client.get("/login").text
    assert 'rel="icon" type="image/svg+xml" href="/static/favicon.svg' in login_page
    href = login_page.split('rel="icon" type="image/svg+xml" href="', 1)[1].split('"', 1)[0]
    icon = client.get(href)
    assert icon.status_code == 200
    assert icon.headers["content-type"].startswith("image/svg+xml")
    login(client)
    for path in ("/", "/events", "/settings", "/display", "/reports/default"):
        assert 'rel="icon"' in client.get(path).text, path
    # one version of the mark: the outline only, no coloured sector
    assert "#4cc9ba" not in icon.text
    assert set(re.findall(r'fill="([^"]+)"', icon.text)) == {"#101316", "none"}
